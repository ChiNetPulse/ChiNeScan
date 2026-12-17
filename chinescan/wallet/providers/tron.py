"""Tron wallet provider backed by the TronGrid v1 REST API."""

from __future__ import annotations

import hashlib
import json
import os
import ssl
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from http.client import HTTPSConnection
from typing import Any, Literal
from urllib.parse import urlencode

from chinescan.wallet.providers.base import (
    NormalizedBalance,
    NormalizedTx,
    NormalizedTxPage,
    ProviderRateLimitError,
    ProviderUnavailableError,
    TokenBalance,
    WalletProvider,
)
from chinescan.wallet.providers.evm import format_decimal_units

TRONGRID_HOST = "api.trongrid.io"
MAX_RESPONSE_BYTES = 2_000_000
DEFAULT_TIMEOUT_SECONDS = 8.0
TRX_DECIMALS = 6
TRON_ADDRESS_PREFIX = 0x41
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_INDEX = {ch: idx for idx, ch in enumerate(BASE58_ALPHABET)}

# Well-known TRC-20 contracts surfaced on the Tron balance card.
KNOWN_TRC20_TOKENS: dict[str, tuple[str, int]] = {
    "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t": ("USDT", 6),
    "TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8": ("USDC", 6),
}
USDT_CONTRACT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"

HttpGetter = Callable[[str, dict[str, str], dict[str, str], float], tuple[int, bytes]]


def _b58decode_25(address: str) -> bytes:
    if not address or len(address) != 34 or not address.startswith("T"):
        raise ValueError("Invalid Tron address. Expected a 34-character Base58Check T-address.")
    num = 0
    for ch in address:
        digit = BASE58_INDEX.get(ch)
        if digit is None:
            raise ValueError("Invalid Tron address. Expected a 34-character Base58Check T-address.")
        num = num * 58 + digit
    raw = num.to_bytes(25, "big")
    return raw


def _b58encode(raw: bytes) -> str:
    num = int.from_bytes(raw, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(BASE58_ALPHABET[rem])
    for byte in raw:
        if byte == 0:
            chars.append("1")
        else:
            break
    return "".join(reversed(chars))


def validate_tron_address(address: str) -> str:
    """Validate a Tron Base58Check address (0x41 prefix + double-SHA256 checksum)."""
    cleaned = address.strip()
    try:
        raw = _b58decode_25(cleaned)
    except OverflowError as exc:
        raise ValueError(
            "Invalid Tron address. Expected a 34-character Base58Check T-address."
        ) from exc
    payload, checksum = raw[:21], raw[21:]
    if payload[0] != TRON_ADDRESS_PREFIX:
        raise ValueError("Invalid Tron address prefix.")
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if checksum != expected:
        raise ValueError("Invalid Tron address checksum.")
    return cleaned


def hex_to_tron_base58(value: str) -> str:
    """Convert a 41-prefixed Tron hex address to Base58Check if needed."""
    cleaned = value.strip()
    if cleaned.startswith("T") and len(cleaned) == 34:
        return cleaned
    if len(cleaned) == 42 and cleaned.startswith("41"):
        try:
            payload = bytes.fromhex(cleaned)
        except ValueError:
            return cleaned
        checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
        return _b58encode(payload + checksum)
    return cleaned


def _resolve_trongrid_api_key(explicit: str | None = None) -> str:
    if explicit is not None:
        return explicit.strip()
    return os.getenv("TRONGRID_API_KEY", "").strip()


def _format_ms_timestamp(ms_value: Any) -> str:
    try:
        ms = int(ms_value)
    except (TypeError, ValueError):
        return ""
    if ms <= 0:
        return ""
    return datetime.fromtimestamp(ms / 1000.0, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _compute_direction(
    from_addr: str, to_addr: str, queried_addr: str
) -> Literal["in", "out", "self"]:
    if from_addr == queried_addr and to_addr == queried_addr:
        return "self"
    if from_addr == queried_addr:
        return "out"
    return "in"


def _default_trongrid_get(
    path: str,
    params: dict[str, str],
    headers: dict[str, str],
    timeout: float,
) -> tuple[int, bytes]:
    query = urlencode(params) if params else ""
    full_path = f"{path}?{query}" if query else path
    conn = HTTPSConnection(
        TRONGRID_HOST,
        timeout=timeout,
        context=ssl.create_default_context(),
    )
    try:
        conn.request(
            "GET",
            full_path,
            headers={
                "Accept": "application/json",
                "User-Agent": "ChiNeScan-WalletTracer/1.0",
                **headers,
            },
        )
        resp = conn.getresponse()
        body = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ProviderUnavailableError("Upstream TronGrid response exceeded size limit.")
        return resp.status, body
    except ProviderUnavailableError:
        raise
    except OSError as exc:
        raise ProviderUnavailableError("Upstream TronGrid request failed or timed out.") from exc
    finally:
        conn.close()


class TronGridProvider(WalletProvider):
    """Tron adapter using the TronGrid v1 API."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        http_get: HttpGetter | None = None,
    ) -> None:
        self._explicit_api_key = api_key
        self._timeout = timeout
        self._http_get = http_get or _default_trongrid_get
        self._fp_lock = threading.Lock()
        self._fingerprints: dict[tuple[str, int, int], tuple[str | None, str | None]] = {}

    def detect(self, address: str) -> bool:
        try:
            validate_tron_address(address)
            return True
        except ValueError:
            return False

    def _call_api(self, path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        api_key = _resolve_trongrid_api_key(self._explicit_api_key)
        headers: dict[str, str] = {}
        if api_key:
            headers["TRON-PRO-API-KEY"] = api_key
        status, raw_body = self._http_get(path, params or {}, headers, self._timeout)
        if status == 429:
            raise ProviderRateLimitError("TronGrid rate limit reached; retry shortly.")
        if status < 200 or status >= 400:
            raise ProviderUnavailableError(f"Upstream TronGrid returned HTTP {status}.")
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderUnavailableError("Upstream TronGrid returned invalid JSON.") from exc
        if not isinstance(payload, dict):
            raise ProviderUnavailableError("Upstream TronGrid returned an unexpected response.")
        if payload.get("success") is False:
            error_msg = str(payload.get("error") or "TronGrid request failed.")
            if "rate" in error_msg.lower() or "limit" in error_msg.lower():
                raise ProviderRateLimitError("TronGrid rate limit reached; retry shortly.")
            raise ProviderUnavailableError(f"Upstream TronGrid error: {error_msg}")
        return payload

    def get_balance(self, address: str, chain: str = "tron") -> NormalizedBalance:
        if chain.strip().lower() != "tron":
            raise ValueError(f"TronGridProvider does not support chain '{chain}'.")
        clean_addr = validate_tron_address(address)
        payload = self._call_api(f"/v1/accounts/{clean_addr}")
        accounts = payload.get("data")
        account = accounts[0] if isinstance(accounts, list) and accounts else {}
        if not isinstance(account, dict):
            account = {}

        raw_sun = str(account.get("balance", "0") or "0")
        trc20_list = account.get("trc20")
        tokens: list[TokenBalance] = []
        usdt_seen = False

        if isinstance(trc20_list, list):
            for entry in trc20_list:
                if not isinstance(entry, dict):
                    continue
                for contract, raw_amt in entry.items():
                    info = KNOWN_TRC20_TOKENS.get(contract)
                    if info is None:
                        continue
                    symbol, decimals = info
                    if contract == USDT_CONTRACT:
                        usdt_seen = True
                    tokens.append(
                        TokenBalance(
                            symbol=symbol,
                            balance=format_decimal_units(str(raw_amt), decimals),
                            contract_address=contract,
                        )
                    )

        if not usdt_seen:
            tokens.insert(
                0,
                TokenBalance(symbol="USDT", balance="0", contract_address=USDT_CONTRACT),
            )

        return NormalizedBalance(
            chain="tron",
            chain_label="Tron",
            chain_id=0,
            symbol="TRX",
            balance=format_decimal_units(raw_sun, TRX_DECIMALS),
            balance_wei=raw_sun,
            explorer_url=f"https://tronscan.org/#/address/{clean_addr}",
            token_balances=tokens,
        )

    def _get_fingerprints(
        self, address: str, page: int, page_size: int
    ) -> tuple[str | None, str | None]:
        with self._fp_lock:
            return self._fingerprints.get((address, page, page_size), (None, None))

    def _set_fingerprints(
        self,
        address: str,
        page: int,
        page_size: int,
        native_fp: str | None,
        trc20_fp: str | None,
    ) -> None:
        with self._fp_lock:
            if len(self._fingerprints) >= 1024:
                self._fingerprints.pop(next(iter(self._fingerprints)))
            self._fingerprints[(address, page, page_size)] = (native_fp, trc20_fp)

    def get_transactions(
        self,
        address: str,
        chain: str = "tron",
        page: int = 1,
        page_size: int = 25,
    ) -> NormalizedTxPage:
        if chain.strip().lower() != "tron":
            raise ValueError(f"TronGridProvider does not support chain '{chain}'.")
        clean_addr = validate_tron_address(address)
        bounded_page = max(1, page)
        bounded_size = max(1, min(page_size, 100))

        native_fp, trc20_fp = (
            (None, None)
            if bounded_page == 1
            else self._get_fingerprints(clean_addr, bounded_page, bounded_size)
        )

        native_rows: list[dict[str, Any]] = []
        next_native_fp: str | None = None
        if bounded_page == 1 or native_fp is not None:
            native_params = {"limit": str(bounded_size)}
            if native_fp:
                native_params["fingerprint"] = native_fp
            native_payload = self._call_api(
                f"/v1/accounts/{clean_addr}/transactions", native_params
            )
            raw_native = native_payload.get("data")
            if isinstance(raw_native, list):
                native_rows = [row for row in raw_native if isinstance(row, dict)]
            meta = native_payload.get("meta")
            if isinstance(meta, dict) and isinstance(meta.get("fingerprint"), str):
                next_native_fp = meta["fingerprint"] or None

        trc20_rows: list[dict[str, Any]] = []
        next_trc20_fp: str | None = None
        if bounded_page == 1 or trc20_fp is not None:
            trc20_params = {"limit": str(bounded_size)}
            if trc20_fp:
                trc20_params["fingerprint"] = trc20_fp
            trc20_payload = self._call_api(
                f"/v1/accounts/{clean_addr}/transactions/trc20", trc20_params
            )
            raw_trc20 = trc20_payload.get("data")
            if isinstance(raw_trc20, list):
                trc20_rows = [row for row in raw_trc20 if isinstance(row, dict)]
            meta = trc20_payload.get("meta")
            if isinstance(meta, dict) and isinstance(meta.get("fingerprint"), str):
                next_trc20_fp = meta["fingerprint"] or None

        if next_native_fp or next_trc20_fp:
            self._set_fingerprints(
                clean_addr, bounded_page + 1, bounded_size, next_native_fp, next_trc20_fp
            )

        normalized: list[NormalizedTx] = []
        for row in native_rows:
            tx_hash = str(row.get("txID", ""))
            ret_list = row.get("ret")
            ret0 = ret_list[0] if isinstance(ret_list, list) and ret_list else {}
            if not isinstance(ret0, dict):
                ret0 = {}
            contract_ret = str(ret0.get("contractRet", "SUCCESS")).upper()
            fee_sun = ret0.get("fee", 0)

            raw_data = row.get("raw_data") if isinstance(row.get("raw_data"), dict) else {}
            contracts = raw_data.get("contract") if isinstance(raw_data, dict) else []
            c0 = contracts[0] if isinstance(contracts, list) and contracts else {}
            if not isinstance(c0, dict):
                c0 = {}
            param = c0.get("parameter") if isinstance(c0.get("parameter"), dict) else {}
            pval = param.get("value") if isinstance(param, dict) else {}
            if not isinstance(pval, dict):
                pval = {}

            from_addr = hex_to_tron_base58(str(pval.get("owner_address", "")))
            to_raw = pval.get("to_address") or pval.get("contract_address") or ""
            to_addr = hex_to_tron_base58(str(to_raw))
            amount_sun = (
                pval.get("amount") if pval.get("amount") is not None else pval.get("call_value", 0)
            )

            normalized.append(
                NormalizedTx(
                    hash=tx_hash,
                    timestamp=_format_ms_timestamp(row.get("block_timestamp")),
                    from_address=from_addr,
                    to=to_addr,
                    value=format_decimal_units(str(amount_sun or "0"), TRX_DECIMALS),
                    symbol="TRX",
                    fee=format_decimal_units(str(fee_sun or "0"), TRX_DECIMALS),
                    status="success" if contract_ret == "SUCCESS" else "failed",
                    direction=_compute_direction(from_addr, to_addr, clean_addr),
                    block=int(row.get("blockNumber") or 0),
                    explorer_url=f"https://tronscan.org/#/transaction/{tx_hash}",
                    tx_type="native",
                )
            )

        for row in trc20_rows:
            tx_hash = str(row.get("transaction_id", ""))
            from_addr = hex_to_tron_base58(str(row.get("from", "")))
            to_addr = hex_to_tron_base58(str(row.get("to", "")))
            token_info = row.get("token_info") if isinstance(row.get("token_info"), dict) else {}
            if not isinstance(token_info, dict):
                token_info = {}
            try:
                decimals = int(token_info.get("decimals", 6))
            except (TypeError, ValueError):
                decimals = 6
            symbol = str(token_info.get("symbol") or "TRC20").strip() or "TRC20"
            normalized.append(
                NormalizedTx(
                    hash=tx_hash,
                    timestamp=_format_ms_timestamp(row.get("block_timestamp")),
                    from_address=from_addr,
                    to=to_addr,
                    value=format_decimal_units(str(row.get("value", "0")), decimals),
                    symbol=symbol,
                    fee="0",
                    status="success",
                    direction=_compute_direction(from_addr, to_addr, clean_addr),
                    block=int(row.get("block", 0) or 0),
                    explorer_url=f"https://tronscan.org/#/transaction/{tx_hash}",
                    tx_type="trc20",
                )
            )

        normalized.sort(
            key=lambda item: (item.timestamp, item.block, item.hash),
            reverse=True,
        )
        has_more = bool(next_native_fp or next_trc20_fp or len(normalized) > bounded_size)
        return NormalizedTxPage(
            chain="tron",
            address=clean_addr,
            page=bounded_page,
            page_size=bounded_size,
            has_more=has_more,
            items=normalized[:bounded_size],
        )
