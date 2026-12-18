"""EVM wallet provider backed by the Etherscan V2 unified API."""

from __future__ import annotations

import json
import os
import re
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from http.client import HTTPSConnection
from typing import Any, Literal
from urllib.parse import urlencode

from chinescan.wallet.providers.base import (
    NormalizedBalance,
    NormalizedTx,
    NormalizedTxPage,
    ProviderRateLimitError,
    ProviderUnavailableError,
    WalletProvider,
)

ETHERSCAN_V2_HOST = "api.etherscan.io"
ETHERSCAN_V2_PATH = "/v2/api"
MAX_RESPONSE_BYTES = 2_000_000
DEFAULT_TIMEOUT_SECONDS = 8.0
EVM_ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
WEI_DECIMALS = 18


@dataclass(frozen=True)
class EvmChainConfig:
    """Metadata for an Etherscan V2-supported EVM chain."""

    key: str
    label: str
    chain_id: int
    symbol: str
    explorer_base: str


EVM_CHAINS: dict[str, EvmChainConfig] = {
    "ethereum": EvmChainConfig("ethereum", "Ethereum", 1, "ETH", "https://etherscan.io"),
    "bsc": EvmChainConfig("bsc", "BNB Chain", 56, "BNB", "https://bscscan.com"),
    "polygon": EvmChainConfig("polygon", "Polygon", 137, "POL", "https://polygonscan.com"),
    "arbitrum": EvmChainConfig("arbitrum", "Arbitrum", 42161, "ETH", "https://arbiscan.io"),
    "base": EvmChainConfig("base", "Base", 8453, "ETH", "https://basescan.org"),
    "optimism": EvmChainConfig(
        "optimism", "Optimism", 10, "ETH", "https://optimistic.etherscan.io"
    ),
    "avalanche": EvmChainConfig("avalanche", "Avalanche", 43114, "AVAX", "https://snowscan.xyz"),
}


def validate_evm_address(address: str) -> str:
    """Validate an EVM address (0x + 40 hex chars, checksum-tolerant) and return trimmed form."""
    cleaned = address.strip()
    if not EVM_ADDRESS_RE.fullmatch(cleaned):
        raise ValueError("Invalid EVM address. Expected 0x followed by 40 hexadecimal characters.")
    return cleaned


def resolve_etherscan_api_key(explicit: str | None = None) -> str:
    """Resolve the Etherscan API key from explicit value or environment variables."""
    if explicit is not None:
        return explicit.strip()
    return (
        os.getenv("ETHERSCAN_API_KEY", "").strip()
        or os.getenv("CHINESCAN_ETHERSCAN_KEY", "").strip()
    )


def format_decimal_units(raw_amount: str | int, decimals: int = WEI_DECIMALS) -> str:
    """Convert an integer base-unit string into a human-readable decimal string."""
    try:
        amount = Decimal(str(raw_amount or "0"))
    except (InvalidOperation, ValueError):
        return "0"
    if decimals < 0 or decimals > 36:
        decimals = WEI_DECIMALS
    scaled = amount / (Decimal(10) ** decimals)
    text = format(scaled, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text or "0"


def _compute_direction(
    from_addr: str, to_addr: str, queried_addr: str
) -> Literal["in", "out", "self"]:
    q = queried_addr.lower()
    f = from_addr.lower()
    t = to_addr.lower()
    if f == q and t == q:
        return "self"
    if f == q:
        return "out"
    return "in"


def _format_timestamp(unix_seconds: str | int) -> str:
    try:
        ts = int(unix_seconds)
    except (TypeError, ValueError):
        return ""
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _compute_fee_eth(gas_used: Any, gas_price: Any) -> str:
    try:
        used = Decimal(str(gas_used or "0"))
        price = Decimal(str(gas_price or "0"))
    except (InvalidOperation, ValueError):
        return "0"
    fee_wei = used * price
    return format_decimal_units(str(int(fee_wei)), WEI_DECIMALS)


def _default_http_get(params: dict[str, str], timeout: float) -> tuple[int, bytes]:
    query = urlencode(params)
    conn = HTTPSConnection(
        ETHERSCAN_V2_HOST,
        timeout=timeout,
        context=ssl.create_default_context(),
    )
    try:
        conn.request(
            "GET",
            f"{ETHERSCAN_V2_PATH}?{query}",
            headers={"Accept": "application/json", "User-Agent": "ChiNeScan-WalletTracer/1.0"},
        )
        resp = conn.getresponse()
        body = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ProviderUnavailableError("Upstream explorer response exceeded size limit.")
        return resp.status, body
    except ProviderUnavailableError:
        raise
    except OSError as exc:
        raise ProviderUnavailableError("Upstream explorer request failed or timed out.") from exc
    finally:
        conn.close()


HttpGetter = Callable[[dict[str, str], float], tuple[int, bytes]]


class EtherscanV2Provider(WalletProvider):
    """EVM chain adapter using the Etherscan V2 unified multi-chain API."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        http_get: HttpGetter | None = None,
    ) -> None:
        self._explicit_api_key = api_key
        self._timeout = timeout
        self._http_get = http_get or _default_http_get

    def detect(self, address: str) -> bool:
        return bool(EVM_ADDRESS_RE.fullmatch(address.strip()))

    def _require_chain(self, chain: str) -> EvmChainConfig:
        config = EVM_CHAINS.get(chain.strip().lower())
        if config is None:
            supported = ", ".join(EVM_CHAINS.keys())
            raise ValueError(f"Unsupported EVM chain '{chain}'. Supported: {supported}.")
        return config

    def _call_api(self, chain_cfg: EvmChainConfig, params: dict[str, str]) -> Any:
        api_key = resolve_etherscan_api_key(self._explicit_api_key)
        if not api_key:
            raise ProviderUnavailableError("Etherscan API key is not configured on the server.")
        request_params = {
            **params,
            "chainid": str(chain_cfg.chain_id),
            "apikey": api_key,
        }
        status, raw_body = self._http_get(request_params, self._timeout)
        if status == 429:
            raise ProviderRateLimitError()
        if status >= 500 or status < 200 or status >= 400:
            raise ProviderUnavailableError(f"Upstream explorer returned HTTP {status}.")
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderUnavailableError("Upstream explorer returned invalid JSON.") from exc

        if not isinstance(payload, dict):
            raise ProviderUnavailableError("Upstream explorer returned an unexpected response.")

        status_flag = str(payload.get("status", ""))
        message = str(payload.get("message", ""))
        result = payload.get("result")

        if status_flag == "0":
            combined = f"{message} {result if isinstance(result, str) else ''}".lower()
            if "no transactions found" in combined or "no records found" in combined:
                return []
            if "rate limit" in combined or "max calls per sec" in combined:
                raise ProviderRateLimitError()
            if "invalid api key" in combined or "missing/invalid api key" in combined:
                raise ProviderUnavailableError("Upstream explorer rejected the server API key.")
            safe_msg = (message or "unknown error").replace(api_key, "[REDACTED]")
            raise ProviderUnavailableError(
                f"Upstream explorer error on {chain_cfg.label}: {safe_msg}."
            )

        return result

    def get_balance(self, address: str, chain: str) -> NormalizedBalance:
        clean_addr = validate_evm_address(address)
        chain_cfg = self._require_chain(chain)
        result = self._call_api(
            chain_cfg,
            {
                "module": "account",
                "action": "balance",
                "address": clean_addr,
                "tag": "latest",
            },
        )
        raw_wei = str(result) if result not in (None, [], "") else "0"
        return NormalizedBalance(
            chain=chain_cfg.key,
            chain_label=chain_cfg.label,
            chain_id=chain_cfg.chain_id,
            symbol=chain_cfg.symbol,
            balance=format_decimal_units(raw_wei, WEI_DECIMALS),
            balance_wei=raw_wei,
            explorer_url=f"{chain_cfg.explorer_base}/address/{clean_addr}",
        )

    def get_transactions(
        self,
        address: str,
        chain: str,
        page: int = 1,
        page_size: int = 25,
    ) -> NormalizedTxPage:
        clean_addr = validate_evm_address(address)
        chain_cfg = self._require_chain(chain)
        bounded_page = max(1, page)
        bounded_size = max(1, min(page_size, 100))

        normal_raw = self._call_api(
            chain_cfg,
            {
                "module": "account",
                "action": "txlist",
                "address": clean_addr,
                "startblock": "0",
                "endblock": "99999999",
                "page": str(bounded_page),
                "offset": str(bounded_size),
                "sort": "desc",
            },
        )
        token_raw = self._call_api(
            chain_cfg,
            {
                "module": "account",
                "action": "tokentx",
                "address": clean_addr,
                "startblock": "0",
                "endblock": "99999999",
                "page": str(bounded_page),
                "offset": str(bounded_size),
                "sort": "desc",
            },
        )

        normal_list = normal_raw if isinstance(normal_raw, list) else []
        token_list = token_raw if isinstance(token_raw, list) else []

        normalized: list[NormalizedTx] = []
        for tx in normal_list:
            if not isinstance(tx, dict):
                continue
            tx_hash = str(tx.get("hash", ""))
            from_addr = str(tx.get("from", ""))
            to_addr = str(tx.get("to", ""))
            is_error = str(tx.get("isError", "0")) == "1"
            receipt_failed = str(tx.get("txreceipt_status", "1")) == "0"
            normalized.append(
                NormalizedTx(
                    hash=tx_hash,
                    timestamp=_format_timestamp(tx.get("timeStamp", "")),
                    from_address=from_addr,
                    to=to_addr,
                    value=format_decimal_units(str(tx.get("value", "0")), WEI_DECIMALS),
                    symbol=chain_cfg.symbol,
                    fee=_compute_fee_eth(tx.get("gasUsed"), tx.get("gasPrice")),
                    status="failed" if (is_error or receipt_failed) else "success",
                    direction=_compute_direction(from_addr, to_addr, clean_addr),
                    block=int(tx.get("blockNumber") or 0),
                    explorer_url=f"{chain_cfg.explorer_base}/tx/{tx_hash}",
                    tx_type="native",
                )
            )

        for tx in token_list:
            if not isinstance(tx, dict):
                continue
            tx_hash = str(tx.get("hash", ""))
            from_addr = str(tx.get("from", ""))
            to_addr = str(tx.get("to", ""))
            try:
                token_decimals = int(tx.get("tokenDecimal") or 18)
            except (TypeError, ValueError):
                token_decimals = 18
            token_symbol = str(tx.get("tokenSymbol") or "ERC20").strip() or "ERC20"
            normalized.append(
                NormalizedTx(
                    hash=tx_hash,
                    timestamp=_format_timestamp(tx.get("timeStamp", "")),
                    from_address=from_addr,
                    to=to_addr,
                    value=format_decimal_units(str(tx.get("value", "0")), token_decimals),
                    symbol=token_symbol,
                    fee=_compute_fee_eth(tx.get("gasUsed"), tx.get("gasPrice")),
                    status="success",
                    direction=_compute_direction(from_addr, to_addr, clean_addr),
                    block=int(tx.get("blockNumber") or 0),
                    explorer_url=f"{chain_cfg.explorer_base}/tx/{tx_hash}",
                    tx_type="erc20",
                )
            )

        normalized.sort(
            key=lambda item: (item.block, item.timestamp, item.hash),
            reverse=True,
        )
        has_more = (
            len(normal_list) >= bounded_size
            or len(token_list) >= bounded_size
            or len(normalized) > bounded_size
        )
        return NormalizedTxPage(
            chain=chain_cfg.key,
            address=clean_addr,
            page=bounded_page,
            page_size=bounded_size,
            has_more=has_more,
            items=normalized[:bounded_size],
        )
