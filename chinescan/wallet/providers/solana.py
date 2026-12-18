"""Solana wallet provider backed by Solana JSON-RPC."""

from __future__ import annotations

import json
import os
import ssl
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from datetime import UTC, datetime
from decimal import Decimal
from http.client import HTTPConnection, HTTPSConnection
from typing import Any, Literal
from urllib.parse import urlsplit

from chinescan.wallet.providers.base import (
    NormalizedBalance,
    NormalizedTx,
    NormalizedTxPage,
    ProviderError,
    ProviderRateLimitError,
    ProviderUnavailableError,
    TokenBalance,
    WalletProvider,
)
from chinescan.wallet.providers.evm import format_decimal_units

DEFAULT_SOLANA_RPC_URL = "https://api.mainnet-beta.solana.com"
SOLSCAN_EXPLORER_BASE = "https://solscan.io"
MAX_RESPONSE_BYTES = 4_000_000
DEFAULT_TIMEOUT_SECONDS = 8.0
SOL_DECIMALS = 9
DEFAULT_SOLANA_PAGE_SIZE = 10
MAX_SOLANA_PAGE_SIZE = 25

SPL_TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
SPL_TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"

KNOWN_SPL_MINTS: dict[str, str] = {
    "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v": "USDC",
    "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB": "USDT",
    "So11111111111111111111111111111111111111112": "WSOL",
}

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_INDEX = {ch: idx for idx, ch in enumerate(BASE58_ALPHABET)}

RpcCaller = Callable[[str, str, list[Any], float], tuple[int, bytes]]


def _b58decode(value: str) -> bytes:
    if not value:
        raise ValueError("Invalid Solana address.")
    num = 0
    for ch in value:
        digit = BASE58_INDEX.get(ch)
        if digit is None:
            raise ValueError("Invalid Solana address: non-Base58 character.")
        num = num * 58 + digit
    leading_zeros = len(value) - len(value.lstrip("1"))
    byte_length = (num.bit_length() + 7) // 8
    raw = (b"\x00" * leading_zeros) + (num.to_bytes(byte_length, "big") if byte_length else b"")
    return raw


def validate_solana_address(address: str) -> str:
    """Validate a Solana Base58 public key (decodes to exactly 32 bytes)."""
    cleaned = address.strip()
    if len(cleaned) < 32 or len(cleaned) > 44:
        raise ValueError("Invalid Solana address length.")
    raw = _b58decode(cleaned)
    if len(raw) != 32:
        raise ValueError("Invalid Solana address: must decode to 32 bytes.")
    return cleaned


def resolve_solana_rpc_url(explicit: str | None = None) -> str:
    raw = (explicit if explicit is not None else os.getenv("SOLANA_RPC_URL", "")).strip()
    return raw or DEFAULT_SOLANA_RPC_URL


def _default_rpc_call(
    url: str, method: str, params: list[Any], timeout: float
) -> tuple[int, bytes]:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ProviderUnavailableError("Invalid SOLANA_RPC_URL configuration.")
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    conn: HTTPConnection = (
        HTTPSConnection(parsed.netloc, timeout=timeout, context=ssl.create_default_context())
        if parsed.scheme == "https"
        else HTTPConnection(parsed.netloc, timeout=timeout)
    )
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(
        "utf-8"
    )
    try:
        conn.request(
            "POST",
            path,
            body=body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "ChiNeScan-WalletTracer/1.0",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ProviderUnavailableError("Upstream Solana RPC response exceeded size limit.")
        return resp.status, raw
    except ProviderUnavailableError:
        raise
    except OSError as exc:
        raise ProviderUnavailableError("Upstream Solana RPC request failed or timed out.") from exc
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


def _mint_label(mint: str) -> str:
    if mint in KNOWN_SPL_MINTS:
        return KNOWN_SPL_MINTS[mint]
    if len(mint) > 10:
        return f"{mint[:4]}…{mint[-4:]}"
    return mint or "SPL"


def _account_keys_list(tx_obj: dict[str, Any]) -> list[str]:
    transaction = tx_obj.get("transaction")
    if not isinstance(transaction, dict):
        return []
    message = transaction.get("message")
    if not isinstance(message, dict):
        return []
    raw_keys = message.get("accountKeys")
    if not isinstance(raw_keys, list):
        return []
    keys: list[str] = []
    for item in raw_keys:
        if isinstance(item, str):
            keys.append(item)
        elif isinstance(item, dict) and isinstance(item.get("pubkey"), str):
            keys.append(item["pubkey"])
    return keys


class SolanaProvider(WalletProvider):
    """Solana adapter using Solana JSON-RPC (no API key required; Helius recommended)."""

    def __init__(
        self,
        *,
        rpc_url: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        rpc_call: RpcCaller | None = None,
    ) -> None:
        self._explicit_rpc_url = rpc_url
        self._timeout = timeout
        self._rpc_call = rpc_call or _default_rpc_call
        self._cursor_lock = threading.Lock()
        self._cursors: dict[tuple[str, int, int], str] = {}

    def detect(self, address: str) -> bool:
        try:
            validate_solana_address(address)
            return True
        except ValueError:
            return False

    def _call_rpc(self, method: str, params: list[Any]) -> Any:
        url = resolve_solana_rpc_url(self._explicit_rpc_url)
        status, raw_body = self._rpc_call(url, method, params, self._timeout)
        if status == 429:
            raise ProviderRateLimitError("Solana RPC rate limit reached; retry shortly.")
        if status < 200 or status >= 400:
            raise ProviderUnavailableError(f"Upstream Solana RPC returned HTTP {status}.")
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderUnavailableError("Upstream Solana RPC returned invalid JSON.") from exc
        if not isinstance(payload, dict):
            raise ProviderUnavailableError("Upstream Solana RPC returned an unexpected response.")
        if "error" in payload and payload["error"] is not None:
            err = payload["error"]
            msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
            if "429" in msg or "rate" in msg.lower() or "too many" in msg.lower():
                raise ProviderRateLimitError("Solana RPC rate limit reached; retry shortly.")
            raise ProviderUnavailableError(f"Upstream Solana RPC error: {msg}")
        return payload.get("result")

    def get_balance(self, address: str, chain: str = "solana") -> NormalizedBalance:
        if chain.strip().lower() != "solana":
            raise ValueError(f"SolanaProvider does not support chain '{chain}'.")
        clean_addr = validate_solana_address(address)

        bal_result = self._call_rpc("getBalance", [clean_addr])
        lamports = (
            int(bal_result.get("value", 0) or 0)
            if isinstance(bal_result, dict)
            else int(bal_result or 0)
        )

        tokens: list[TokenBalance] = []
        seen_mints: set[str] = set()
        for program_id in (SPL_TOKEN_PROGRAM, SPL_TOKEN_2022_PROGRAM):
            try:
                tok_res = self._call_rpc(
                    "getTokenAccountsByOwner",
                    [clean_addr, {"programId": program_id}, {"encoding": "jsonParsed"}],
                )
            except ProviderError:
                continue
            accounts = tok_res.get("value") if isinstance(tok_res, dict) else []
            if not isinstance(accounts, list):
                continue
            for acc in accounts:
                if not isinstance(acc, dict):
                    continue
                account_data = acc.get("account")
                if not isinstance(account_data, dict):
                    continue
                data_obj = account_data.get("data")
                if not isinstance(data_obj, dict):
                    continue
                parsed = data_obj.get("parsed")
                if not isinstance(parsed, dict):
                    continue
                info = parsed.get("info")
                if not isinstance(info, dict):
                    continue
                mint = str(info.get("mint", ""))
                token_amount = info.get("tokenAmount")
                if not isinstance(token_amount, dict):
                    continue
                raw_amt = str(token_amount.get("amount", "0") or "0")
                if raw_amt == "0":
                    continue
                decimals = int(token_amount.get("decimals", 0) or 0)
                ui_amount = format_decimal_units(raw_amt, decimals)
                if ui_amount == "0" or mint in seen_mints:
                    continue
                seen_mints.add(mint)
                tokens.append(
                    TokenBalance(
                        symbol=_mint_label(mint),
                        balance=ui_amount,
                        contract_address=mint,
                    )
                )

        return NormalizedBalance(
            chain="solana",
            chain_label="Solana",
            chain_id=0,
            symbol="SOL",
            balance=format_decimal_units(str(lamports), SOL_DECIMALS),
            balance_wei=str(lamports),
            explorer_url=f"{SOLSCAN_EXPLORER_BASE}/account/{clean_addr}",
            token_balances=tokens,
        )

    def _get_cursor(self, address: str, page: int, page_size: int) -> str | None:
        with self._cursor_lock:
            return self._cursors.get((address, page, page_size))

    def _set_cursor(self, address: str, page: int, page_size: int, before_sig: str) -> None:
        with self._cursor_lock:
            if len(self._cursors) >= 1024:
                self._cursors.pop(next(iter(self._cursors)))
            self._cursors[(address, page, page_size)] = before_sig

    def _normalize_tx(
        self, sig_info: dict[str, Any], tx_obj: dict[str, Any] | None, clean_addr: str
    ) -> NormalizedTx:
        signature = str(sig_info.get("signature", ""))
        slot = int(sig_info.get("slot") or 0)
        block_time = (
            tx_obj.get("blockTime") if isinstance(tx_obj, dict) else sig_info.get("blockTime")
        )
        timestamp = _format_unix_timestamp(block_time)

        meta = tx_obj.get("meta") if isinstance(tx_obj, dict) else None
        if not isinstance(meta, dict):
            failed = sig_info.get("err") is not None
            return NormalizedTx(
                hash=signature,
                timestamp=timestamp,
                from_address=clean_addr,
                to="",
                value="0",
                symbol="SOL",
                fee="0",
                status="failed" if failed else "success",
                direction="out",
                block=slot,
                explorer_url=f"{SOLSCAN_EXPLORER_BASE}/tx/{signature}",
                tx_type="native",
            )

        failed = meta.get("err") is not None or sig_info.get("err") is not None
        fee_lamports = int(meta.get("fee") or 0)
        keys = _account_keys_list(tx_obj) if isinstance(tx_obj, dict) else []
        raw_pre_bals = meta.get("preBalances")
        pre_bals = raw_pre_bals if isinstance(raw_pre_bals, list) else []
        raw_post_bals = meta.get("postBalances")
        post_bals = raw_post_bals if isinstance(raw_post_bals, list) else []

        sol_delta = 0
        if clean_addr in keys:
            idx = keys.index(clean_addr)
            if idx < len(pre_bals) and idx < len(post_bals):
                sol_delta = int(post_bals[idx] or 0) - int(pre_bals[idx] or 0)
                if idx == 0:
                    # Fee payer pays fee_lamports; isolate transfer net change when fee payer.
                    sol_delta += fee_lamports

        # Check SPL token balance deltas for this owner
        raw_pre_toks = meta.get("preTokenBalances")
        pre_toks = raw_pre_toks if isinstance(raw_pre_toks, list) else []
        raw_post_toks = meta.get("postTokenBalances")
        post_toks = raw_post_toks if isinstance(raw_post_toks, list) else []
        spl_deltas: dict[str, tuple[Decimal, int]] = {}
        for entry in pre_toks:
            if not isinstance(entry, dict) or entry.get("owner") != clean_addr:
                continue
            mint = str(entry.get("mint", ""))
            ui = entry.get("uiTokenAmount") or {}
            amt = Decimal(str(ui.get("amount", "0") or "0"))
            dec = int(ui.get("decimals", 0) or 0)
            prev_val, _ = spl_deltas.get(mint, (Decimal(0), dec))
            spl_deltas[mint] = (prev_val - amt, dec)
        for entry in post_toks:
            if not isinstance(entry, dict) or entry.get("owner") != clean_addr:
                continue
            mint = str(entry.get("mint", ""))
            ui = entry.get("uiTokenAmount") or {}
            amt = Decimal(str(ui.get("amount", "0") or "0"))
            dec = int(ui.get("decimals", 0) or 0)
            prev_val, _ = spl_deltas.get(mint, (Decimal(0), dec))
            spl_deltas[mint] = (prev_val + amt, dec)

        nonzero_spl = [(m, d, dec) for m, (d, dec) in spl_deltas.items() if d != 0]
        direction: Literal["in", "out", "self"]
        if nonzero_spl:
            mint, delta_raw, dec = nonzero_spl[0]
            symbol = _mint_label(mint)
            tx_type: Literal["native", "spl"] = "spl"
            if delta_raw > 0:
                direction = "in"
                value_str = format_decimal_units(str(int(delta_raw)), dec)
            else:
                direction = "out"
                value_str = format_decimal_units(str(int(-delta_raw)), dec)
        else:
            symbol = "SOL"
            tx_type = "native"
            if sol_delta > 0:
                direction = "in"
                value_str = format_decimal_units(str(sol_delta), SOL_DECIMALS)
            elif sol_delta < 0:
                direction = "out"
                value_str = format_decimal_units(str(-sol_delta), SOL_DECIMALS)
            else:
                direction = "self"
                value_str = "0"

        counterparty = next((k for k in keys if k != clean_addr), "")
        from_addr = counterparty if direction == "in" else clean_addr
        to_addr = clean_addr if direction in ("in", "self") else counterparty

        return NormalizedTx(
            hash=signature,
            timestamp=timestamp,
            from_address=from_addr,
            to=to_addr,
            value=value_str,
            symbol=symbol,
            fee=format_decimal_units(str(fee_lamports), SOL_DECIMALS),
            status="failed" if failed else "success",
            direction=direction,
            block=slot,
            explorer_url=f"{SOLSCAN_EXPLORER_BASE}/tx/{signature}",
            tx_type=tx_type,
        )

    def get_transactions(
        self,
        address: str,
        chain: str = "solana",
        page: int = 1,
        page_size: int = DEFAULT_SOLANA_PAGE_SIZE,
    ) -> NormalizedTxPage:
        if chain.strip().lower() != "solana":
            raise ValueError(f"SolanaProvider does not support chain '{chain}'.")
        clean_addr = validate_solana_address(address)
        bounded_page = max(1, page)
        bounded_size = max(1, min(page_size, MAX_SOLANA_PAGE_SIZE))

        opts: dict[str, Any] = {"limit": bounded_size + 1}
        if bounded_page > 1:
            cursor = self._get_cursor(clean_addr, bounded_page, bounded_size)
            if not cursor:
                return NormalizedTxPage(
                    chain="solana",
                    address=clean_addr,
                    page=bounded_page,
                    page_size=bounded_size,
                    has_more=False,
                    items=[],
                )
            opts["before"] = cursor

        raw_sigs = self._call_rpc("getSignaturesForAddress", [clean_addr, opts])
        if not isinstance(raw_sigs, list):
            raise ProviderUnavailableError(
                "Upstream Solana RPC returned an unexpected signature list."
            )

        sig_dicts = [row for row in raw_sigs if isinstance(row, dict)]
        has_more = len(sig_dicts) > bounded_size
        page_sigs = sig_dicts[:bounded_size]

        if has_more and page_sigs:
            last_sig = str(page_sigs[-1].get("signature", ""))
            if last_sig:
                self._set_cursor(clean_addr, bounded_page + 1, bounded_size, last_sig)

        tx_results: dict[str, dict[str, Any] | None] = {}
        warnings: list[str] = []
        rate_limited = 0
        timed_out = 0

        if page_sigs:
            with ThreadPoolExecutor(max_workers=min(4, len(page_sigs))) as pool:
                futures = {
                    str(s.get("signature", "")): pool.submit(
                        self._call_rpc,
                        "getTransaction",
                        [
                            str(s.get("signature", "")),
                            {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0},
                        ],
                    )
                    for s in page_sigs
                    if s.get("signature")
                }
                for sig, fut in futures.items():
                    try:
                        res = fut.result(timeout=self._timeout)
                        tx_results[sig] = res if isinstance(res, dict) else None
                    except ProviderRateLimitError:
                        rate_limited += 1
                        tx_results[sig] = None
                    except (ProviderError, FuturesTimeoutError):
                        timed_out += 1
                        tx_results[sig] = None

        if rate_limited:
            warnings.append(
                f"Solana RPC rate-limited {rate_limited} transaction detail call(s); "
                "configure SOLANA_RPC_URL (e.g. Helius free tier) for full details."
            )
        if timed_out:
            warnings.append(f"Solana RPC timed out on {timed_out} transaction detail call(s).")

        items = [
            self._normalize_tx(
                sig_info, tx_results.get(str(sig_info.get("signature", ""))), clean_addr
            )
            for sig_info in page_sigs
        ]
        return NormalizedTxPage(
            chain="solana",
            address=clean_addr,
            page=bounded_page,
            page_size=bounded_size,
            has_more=has_more,
            items=items,
            warnings=warnings,
        )
