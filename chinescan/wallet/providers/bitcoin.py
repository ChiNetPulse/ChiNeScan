"""Bitcoin wallet provider backed by the mempool.space REST API."""

from __future__ import annotations

import hashlib
import json
import os
import ssl
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from http.client import HTTPConnection, HTTPSConnection
from typing import Any, Literal
from urllib.parse import urlsplit

from chinescan.wallet.providers.base import (
    NormalizedBalance,
    NormalizedTx,
    NormalizedTxPage,
    ProviderRateLimitError,
    ProviderUnavailableError,
    WalletProvider,
)
from chinescan.wallet.providers.evm import format_decimal_units

DEFAULT_MEMPOOL_API_URL = "https://mempool.space/api"
MEMPOOL_EXPLORER_BASE = "https://mempool.space"
MAX_RESPONSE_BYTES = 4_000_000
DEFAULT_TIMEOUT_SECONDS = 8.0
BTC_DECIMALS = 8

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_INDEX = {ch: idx for idx, ch in enumerate(BASE58_ALPHABET)}

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_INDEX = {ch: idx for idx, ch in enumerate(BECH32_CHARSET)}
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3

HttpGetter = Callable[[str, float], tuple[int, bytes]]


def _bech32_polymod(values: list[int]) -> int:
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(
    data: list[int], frombits: int, tobits: int, *, pad: bool = True
) -> list[int] | None:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def _validate_bech32_btc(address: str) -> str:
    if any(ord(c) < 33 or ord(c) > 126 for c in address):
        raise ValueError("Invalid Bitcoin bech32 address.")
    if address.lower() != address and address.upper() != address:
        raise ValueError("Invalid Bitcoin bech32 address: mixed case is not allowed.")
    lowered = address.lower()
    pos = lowered.rfind("1")
    if pos < 1 or pos + 7 > len(lowered) or len(lowered) > 90:
        raise ValueError("Invalid Bitcoin bech32 address.")
    hrp = lowered[:pos]
    if hrp != "bc":
        raise ValueError("Unsupported Bitcoin network HRP; expected mainnet 'bc1'.")
    data_part = lowered[pos + 1 :]
    data: list[int] = []
    for ch in data_part:
        idx = BECH32_INDEX.get(ch)
        if idx is None:
            raise ValueError("Invalid Bitcoin bech32 character.")
        data.append(idx)

    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
    if polymod == BECH32_CONST:
        encoding = "bech32"
    elif polymod == BECH32M_CONST:
        encoding = "bech32m"
    else:
        raise ValueError("Invalid Bitcoin bech32 checksum.")

    witver = data[0]
    if witver > 16:
        raise ValueError("Invalid Bitcoin witness version.")
    if witver == 0 and encoding != "bech32":
        raise ValueError("Bitcoin witness v0 must use Bech32 encoding.")
    if witver != 0 and encoding != "bech32m":
        raise ValueError("Bitcoin witness v1+ must use Bech32m encoding.")

    decoded = _convertbits(data[1:-6], 5, 8, pad=False)
    if decoded is None or len(decoded) < 2 or len(decoded) > 40:
        raise ValueError("Invalid Bitcoin witness program length.")
    if witver == 0 and len(decoded) not in (20, 32):
        raise ValueError("Invalid Bitcoin witness v0 program length.")
    return lowered


def _validate_base58check_btc(address: str) -> str:
    if len(address) < 26 or len(address) > 35:
        raise ValueError("Invalid Bitcoin Base58Check address length.")
    num = 0
    for ch in address:
        digit = BASE58_INDEX.get(ch)
        if digit is None:
            raise ValueError("Invalid Bitcoin Base58Check character.")
        num = num * 58 + digit
    try:
        raw = num.to_bytes(25, "big")
    except OverflowError as exc:
        raise ValueError("Invalid Bitcoin Base58Check address.") from exc
    payload, checksum = raw[:21], raw[21:]
    if payload[0] not in (0x00, 0x05):
        raise ValueError("Unsupported Bitcoin Base58Check version prefix.")
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if checksum != expected:
        raise ValueError("Invalid Bitcoin Base58Check checksum.")
    return address


def validate_bitcoin_address(address: str) -> str:
    """Validate a mainnet Bitcoin address (Base58Check 1/3 or Bech32/Bech32m bc1)."""
    cleaned = address.strip()
    if not cleaned:
        raise ValueError("Invalid Bitcoin address.")
    if cleaned.lower().startswith("bc1"):
        return _validate_bech32_btc(cleaned)
    if cleaned.startswith(("1", "3")):
        return _validate_base58check_btc(cleaned)
    raise ValueError("Invalid Bitcoin address. Expected mainnet 1..., 3..., or bc1... address.")


def resolve_mempool_api_url(explicit: str | None = None) -> str:
    raw = (explicit if explicit is not None else os.getenv("MEMPOOL_API_URL", "")).strip()
    return (raw or DEFAULT_MEMPOOL_API_URL).rstrip("/")


def _default_mempool_get(url: str, timeout: float) -> tuple[int, bytes]:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ProviderUnavailableError("Invalid MEMPOOL_API_URL configuration.")
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    conn: HTTPConnection = (
        HTTPSConnection(parsed.netloc, timeout=timeout, context=ssl.create_default_context())
        if parsed.scheme == "https"
        else HTTPConnection(parsed.netloc, timeout=timeout)
    )
    try:
        conn.request(
            "GET",
            path or "/",
            headers={"Accept": "application/json", "User-Agent": "ChiNeScan-WalletTracer/1.0"},
        )
        resp = conn.getresponse()
        body = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ProviderUnavailableError("Upstream mempool response exceeded size limit.")
        return resp.status, body
    except ProviderUnavailableError:
        raise
    except OSError as exc:
        raise ProviderUnavailableError("Upstream mempool request failed or timed out.") from exc
    finally:
        conn.close()


def _format_unix_timestamp(unix_seconds: Any) -> str:
    try:
        ts = int(unix_seconds)
    except (TypeError, ValueError):
        return ""
    if ts <= 0:
        return ""
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _addr_matches(candidate: Any, normalized_addr: str) -> bool:
    if not isinstance(candidate, str):
        return False
    if normalized_addr.startswith("bc1"):
        return candidate.lower() == normalized_addr
    return candidate == normalized_addr


class BitcoinProvider(WalletProvider):
    """Bitcoin adapter using the mempool.space REST API (no API key required)."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        http_get: HttpGetter | None = None,
    ) -> None:
        self._explicit_base_url = base_url
        self._timeout = timeout
        self._http_get = http_get or _default_mempool_get
        self._cursor_lock = threading.Lock()
        self._cursors: dict[tuple[str, int, int], str] = {}

    def detect(self, address: str) -> bool:
        try:
            validate_bitcoin_address(address)
            return True
        except ValueError:
            return False

    def _call_json(self, path: str) -> Any:
        base = resolve_mempool_api_url(self._explicit_base_url)
        status, raw_body = self._http_get(f"{base}{path}", self._timeout)
        if status == 429:
            raise ProviderRateLimitError("mempool.space rate limit reached; retry shortly.")
        if status < 200 or status >= 400:
            raise ProviderUnavailableError(f"Upstream mempool API returned HTTP {status}.")
        try:
            return json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderUnavailableError("Upstream mempool API returned invalid JSON.") from exc

    def get_balance(self, address: str, chain: str = "bitcoin") -> NormalizedBalance:
        if chain.strip().lower() != "bitcoin":
            raise ValueError(f"BitcoinProvider does not support chain '{chain}'.")
        clean_addr = validate_bitcoin_address(address)
        payload = self._call_json(f"/address/{clean_addr}")
        if not isinstance(payload, dict):
            raise ProviderUnavailableError(
                "Upstream mempool API returned an unexpected address payload."
            )

        chain_stats = payload.get("chain_stats") or {}
        mempool_stats = payload.get("mempool_stats") or {}
        confirmed_sats = int(chain_stats.get("funded_txo_sum", 0) or 0) - int(
            chain_stats.get("spent_txo_sum", 0) or 0
        )
        unconfirmed_sats = int(mempool_stats.get("funded_txo_sum", 0) or 0) - int(
            mempool_stats.get("spent_txo_sum", 0) or 0
        )
        total_sats = confirmed_sats + unconfirmed_sats

        return NormalizedBalance(
            chain="bitcoin",
            chain_label="Bitcoin",
            chain_id=0,
            symbol="BTC",
            balance=format_decimal_units(str(total_sats), BTC_DECIMALS),
            balance_wei=str(total_sats),
            explorer_url=f"{MEMPOOL_EXPLORER_BASE}/address/{clean_addr}",
            confirmed_balance=format_decimal_units(str(confirmed_sats), BTC_DECIMALS),
            unconfirmed_balance=format_decimal_units(str(unconfirmed_sats), BTC_DECIMALS),
        )

    def _get_cursor(self, address: str, page: int, page_size: int) -> str | None:
        with self._cursor_lock:
            return self._cursors.get((address, page, page_size))

    def _set_cursor(self, address: str, page: int, page_size: int, last_txid: str) -> None:
        with self._cursor_lock:
            if len(self._cursors) >= 1024:
                self._cursors.pop(next(iter(self._cursors)))
            self._cursors[(address, page, page_size)] = last_txid

    def _normalize_tx(self, tx: dict[str, Any], clean_addr: str) -> NormalizedTx:
        txid = str(tx.get("txid", ""))
        raw_vins = tx.get("vin")
        vins = raw_vins if isinstance(raw_vins, list) else []
        raw_vouts = tx.get("vout")
        vouts = raw_vouts if isinstance(raw_vouts, list) else []

        spent_sats = 0
        in_addresses: list[str] = []
        is_coinbase = False
        for vin in vins:
            if not isinstance(vin, dict):
                continue
            if vin.get("is_coinbase"):
                is_coinbase = True
            prevout = vin.get("prevout")
            if not isinstance(prevout, dict):
                continue
            addr = prevout.get("scriptpubkey_address")
            if isinstance(addr, str) and addr:
                in_addresses.append(addr)
            if _addr_matches(addr, clean_addr):
                spent_sats += int(prevout.get("value", 0) or 0)

        received_sats = 0
        external_out_addresses: list[str] = []
        for vout in vouts:
            if not isinstance(vout, dict):
                continue
            addr = vout.get("scriptpubkey_address")
            val = int(vout.get("value", 0) or 0)
            if _addr_matches(addr, clean_addr):
                received_sats += val
            elif isinstance(addr, str) and addr and val > 0:
                external_out_addresses.append(addr)

        net_sats = received_sats - spent_sats
        direction: Literal["in", "out", "self"]
        if spent_sats > 0 and received_sats > 0 and not external_out_addresses:
            direction = "self"
            value_sats = received_sats
        elif net_sats >= 0:
            direction = "in"
            value_sats = net_sats
        else:
            direction = "out"
            value_sats = -net_sats

        if direction == "in":
            from_addr = (
                "coinbase"
                if is_coinbase
                else next(
                    (a for a in in_addresses if not _addr_matches(a, clean_addr)),
                    in_addresses[0] if in_addresses else "",
                )
            )
            to_addr = clean_addr
        elif direction == "out":
            from_addr = clean_addr
            to_addr = external_out_addresses[0] if external_out_addresses else ""
        else:
            from_addr = clean_addr
            to_addr = clean_addr

        raw_status = tx.get("status")
        tx_status = raw_status if isinstance(raw_status, dict) else {}
        confirmed = bool(tx_status.get("confirmed"))
        block_height = int(tx_status.get("block_height") or 0) if confirmed else 0
        timestamp = _format_unix_timestamp(tx_status.get("block_time")) if confirmed else ""
        fee_sats = int(tx.get("fee", 0) or 0)

        return NormalizedTx(
            hash=txid,
            timestamp=timestamp,
            from_address=from_addr,
            to=to_addr,
            value=format_decimal_units(str(value_sats), BTC_DECIMALS),
            symbol="BTC",
            fee=format_decimal_units(str(fee_sats), BTC_DECIMALS),
            status="success" if confirmed else "unconfirmed",
            direction=direction,
            block=block_height,
            explorer_url=f"{MEMPOOL_EXPLORER_BASE}/tx/{txid}",
            tx_type="native",
        )

    def get_transactions(
        self,
        address: str,
        chain: str = "bitcoin",
        page: int = 1,
        page_size: int = 25,
    ) -> NormalizedTxPage:
        if chain.strip().lower() != "bitcoin":
            raise ValueError(f"BitcoinProvider does not support chain '{chain}'.")
        clean_addr = validate_bitcoin_address(address)
        bounded_page = max(1, page)
        bounded_size = max(1, min(page_size, 50))

        if bounded_page == 1:
            raw_txs = self._call_json(f"/address/{clean_addr}/txs")
        else:
            cursor = self._get_cursor(clean_addr, bounded_page, bounded_size)
            if not cursor:
                return NormalizedTxPage(
                    chain="bitcoin",
                    address=clean_addr,
                    page=bounded_page,
                    page_size=bounded_size,
                    has_more=False,
                    items=[],
                )
            raw_txs = self._call_json(f"/address/{clean_addr}/txs/chain/{cursor}")

        if not isinstance(raw_txs, list):
            raise ProviderUnavailableError(
                "Upstream mempool API returned an unexpected txs payload."
            )

        tx_dicts = [row for row in raw_txs if isinstance(row, dict)]
        sliced = tx_dicts[:bounded_size]
        items = [self._normalize_tx(row, clean_addr) for row in sliced]

        # mempool.space returns up to 25 confirmed chain txs per /txs/chain/{last_seen_txid} call.
        has_more = len(tx_dicts) > bounded_size or (
            len(tx_dicts) >= min(25, bounded_size)
            and any(
                isinstance(r.get("status"), dict) and r["status"].get("confirmed") for r in sliced
            )
        )
        if sliced and has_more:
            last_confirmed = next(
                (
                    str(r.get("txid", ""))
                    for r in reversed(sliced)
                    if isinstance(r.get("status"), dict) and r["status"].get("confirmed")
                ),
                str(sliced[-1].get("txid", "")),
            )
            if last_confirmed:
                self._set_cursor(clean_addr, bounded_page + 1, bounded_size, last_confirmed)

        return NormalizedTxPage(
            chain="bitcoin",
            address=clean_addr,
            page=bounded_page,
            page_size=bounded_size,
            has_more=has_more,
            items=items,
        )
