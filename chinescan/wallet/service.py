"""Service layer for multi-chain wallet lookup with short TTL caching."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from decimal import Decimal, InvalidOperation

from pydantic import BaseModel, ConfigDict, Field

from chinescan.wallet.providers.base import (
    NormalizedBalance,
    NormalizedTxPage,
    ProviderError,
    ProviderRateLimitError,
    ProviderUnavailableError,
    WalletProvider,
)
from chinescan.wallet.providers.bitcoin import (
    BitcoinProvider,
    validate_bitcoin_address,
)
from chinescan.wallet.providers.evm import (
    EVM_CHAINS,
    EtherscanV2Provider,
    validate_evm_address,
)
from chinescan.wallet.providers.solana import (
    DEFAULT_SOLANA_PAGE_SIZE,
    MAX_SOLANA_PAGE_SIZE,
    SolanaProvider,
    validate_solana_address,
)
from chinescan.wallet.providers.tron import (
    TronGridProvider,
    validate_tron_address,
)


class ChainWalletResult(BaseModel):
    """Combined balance and paginated transactions for a single chain."""

    model_config = ConfigDict(extra="forbid")

    balance: NormalizedBalance
    transactions: NormalizedTxPage


class WalletLookupResult(BaseModel):
    """Response payload for GET /api/wallet/lookup."""

    model_config = ConfigDict(extra="forbid")

    address: str
    family: str = "evm"
    queried_chain: str | None = None
    chains: list[ChainWalletResult]
    warnings: list[str] = Field(default_factory=list)
    cached: bool = False


def _has_activity(balance: NormalizedBalance, tx_page: NormalizedTxPage) -> bool:
    if tx_page.items:
        return True
    try:
        return Decimal(balance.balance_wei) > 0 or Decimal(balance.balance) > 0
    except (InvalidOperation, ValueError):
        return False


class WalletLookupService:
    """Coordinates provider calls, multi-chain fan-out, and 60s in-memory caching."""

    def __init__(
        self,
        provider: WalletProvider | None = None,
        *,
        tron_provider: WalletProvider | None = None,
        bitcoin_provider: WalletProvider | None = None,
        solana_provider: WalletProvider | None = None,
        cache_ttl_seconds: float = 60.0,
        max_cache_entries: int = 512,
        per_chain_timeout_seconds: float = 8.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._provider = provider or EtherscanV2Provider()
        self._tron_provider = tron_provider or TronGridProvider()
        self._bitcoin_provider = bitcoin_provider or BitcoinProvider()
        self._solana_provider = solana_provider or SolanaProvider()
        self._cache_ttl = cache_ttl_seconds
        self._max_cache_entries = max_cache_entries
        self._per_chain_timeout = per_chain_timeout_seconds
        self._clock = clock
        self._cache: dict[tuple[str, str, int, int], tuple[float, WalletLookupResult]] = {}
        self._lock = threading.Lock()

    def _get_cached(self, key: tuple[str, str, int, int]) -> WalletLookupResult | None:
        now = self._clock()
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                return None
            expires_at, result = entry
            if now >= expires_at:
                del self._cache[key]
                return None
            return result.model_copy(update={"cached": True})

    def _put_cached(self, key: tuple[str, str, int, int], result: WalletLookupResult) -> None:
        now = self._clock()
        with self._lock:
            if len(self._cache) >= self._max_cache_entries:
                oldest_key = next(iter(self._cache))
                del self._cache[oldest_key]
            self._cache[key] = (now + self._cache_ttl, result)

    def _fetch_single_chain(
        self,
        provider: WalletProvider,
        address: str,
        chain_key: str,
        page: int,
        page_size: int,
    ) -> ChainWalletResult:
        balance = provider.get_balance(address, chain_key)
        transactions = provider.get_transactions(address, chain_key, page=page, page_size=page_size)
        return ChainWalletResult(balance=balance, transactions=transactions)

    def _lookup_tron(
        self,
        address: str,
        *,
        chain: str | None,
        page: int,
        page_size: int,
    ) -> WalletLookupResult:
        clean_addr = validate_tron_address(address)
        chain_key = chain.strip().lower() if chain and chain.strip() else None
        if chain_key is not None and chain_key != "tron":
            raise ValueError(f"Unsupported Tron chain '{chain}'. Expected 'tron'.")

        bounded_page = max(1, page)
        bounded_size = max(1, min(page_size, 100))
        cache_key = (clean_addr, "tron", bounded_page, bounded_size)
        cached = self._get_cached(cache_key)
        if cached is not None:
            return cached

        single = self._fetch_single_chain(
            self._tron_provider, clean_addr, "tron", bounded_page, bounded_size
        )
        result = WalletLookupResult(
            address=clean_addr,
            family="tron",
            queried_chain=chain_key,
            chains=[single],
        )
        self._put_cached(cache_key, result)
        return result

    def _lookup_bitcoin(
        self,
        address: str,
        *,
        chain: str | None,
        page: int,
        page_size: int,
    ) -> WalletLookupResult:
        clean_addr = validate_bitcoin_address(address)
        chain_key = chain.strip().lower() if chain and chain.strip() else None
        if chain_key is not None and chain_key != "bitcoin":
            raise ValueError(f"Unsupported Bitcoin chain '{chain}'. Expected 'bitcoin'.")

        bounded_page = max(1, page)
        bounded_size = max(1, min(page_size, 50))
        cache_key = (clean_addr, "bitcoin", bounded_page, bounded_size)
        cached = self._get_cached(cache_key)
        if cached is not None:
            return cached

        single = self._fetch_single_chain(
            self._bitcoin_provider, clean_addr, "bitcoin", bounded_page, bounded_size
        )
        result = WalletLookupResult(
            address=clean_addr,
            family="bitcoin",
            queried_chain=chain_key,
            chains=[single],
        )
        self._put_cached(cache_key, result)
        return result

    def _lookup_solana(
        self,
        address: str,
        *,
        chain: str | None,
        page: int,
        page_size: int,
    ) -> WalletLookupResult:
        clean_addr = validate_solana_address(address)
        chain_key = chain.strip().lower() if chain and chain.strip() else None
        if chain_key is not None and chain_key != "solana":
            raise ValueError(f"Unsupported Solana chain '{chain}'. Expected 'solana'.")

        bounded_page = max(1, page)
        bounded_size = max(1, min(page_size, MAX_SOLANA_PAGE_SIZE))
        cache_key = (clean_addr, "solana", bounded_page, bounded_size)
        cached = self._get_cached(cache_key)
        if cached is not None:
            return cached

        single = self._fetch_single_chain(
            self._solana_provider, clean_addr, "solana", bounded_page, bounded_size
        )
        result = WalletLookupResult(
            address=clean_addr,
            family="solana",
            queried_chain=chain_key,
            chains=[single],
            warnings=list(single.transactions.warnings),
        )
        self._put_cached(cache_key, result)
        return result

    def lookup(
        self,
        address: str,
        *,
        chain: str | None = None,
        page: int = 1,
        page_size: int = 25,
    ) -> WalletLookupResult:
        trimmed = address.strip()
        if trimmed.startswith(("0x", "0X")):
            pass  # EVM fan-out below
        elif trimmed.lower().startswith("bc1"):
            return self._lookup_bitcoin(trimmed, chain=chain, page=page, page_size=page_size)
        else:
            # Checksum-valid Tron (25B, 0x41) or Bitcoin Base58Check (25B, 0x00/0x05)
            # must run before Solana (32B Base58) so Solana keys starting with T/1/3 never collide.
            try:
                validate_tron_address(trimmed)
            except ValueError:
                pass
            else:
                return self._lookup_tron(trimmed, chain=chain, page=page, page_size=page_size)

            try:
                validate_bitcoin_address(trimmed)
            except ValueError:
                pass
            else:
                return self._lookup_bitcoin(trimmed, chain=chain, page=page, page_size=page_size)

            try:
                validate_solana_address(trimmed)
            except ValueError as exc:
                raise ValueError(
                    "Invalid wallet address. Expected an EVM (0x...), "
                    "Tron (T...), Bitcoin (1/3/bc1), or Solana address."
                ) from exc
            sol_size = (
                DEFAULT_SOLANA_PAGE_SIZE
                if page_size == 25
                else min(page_size, MAX_SOLANA_PAGE_SIZE)
            )
            return self._lookup_solana(trimmed, chain=chain, page=page, page_size=sol_size)

        clean_addr = validate_evm_address(trimmed)
        chain_key = chain.strip().lower() if chain and chain.strip() else None
        if chain_key is not None and chain_key not in EVM_CHAINS:
            supported = ", ".join(EVM_CHAINS.keys())
            raise ValueError(f"Unsupported EVM chain '{chain}'. Supported: {supported}.")

        bounded_page = max(1, page)
        bounded_size = max(1, min(page_size, 100))
        cache_key = (clean_addr.lower(), chain_key or "", bounded_page, bounded_size)
        cached = self._get_cached(cache_key)
        if cached is not None:
            return cached

        if chain_key is not None:
            single = self._fetch_single_chain(
                self._provider, clean_addr, chain_key, bounded_page, bounded_size
            )
            result = WalletLookupResult(
                address=clean_addr,
                queried_chain=chain_key,
                chains=[single],
            )
            self._put_cached(cache_key, result)
            return result

        chain_keys = list(EVM_CHAINS.keys())
        active_chains: list[ChainWalletResult] = []
        warnings: list[str] = []
        errors: list[ProviderError] = []

        with ThreadPoolExecutor(max_workers=len(chain_keys)) as pool:
            futures = {
                key: pool.submit(
                    self._fetch_single_chain,
                    self._provider,
                    clean_addr,
                    key,
                    bounded_page,
                    bounded_size,
                )
                for key in chain_keys
            }
            for key, future in futures.items():
                label = EVM_CHAINS[key].label
                try:
                    chain_result = future.result(timeout=self._per_chain_timeout)
                    if _has_activity(chain_result.balance, chain_result.transactions):
                        active_chains.append(chain_result)
                except FuturesTimeoutError:
                    err = ProviderUnavailableError(f"{label} lookup timed out.")
                    errors.append(err)
                    warnings.append(f"{label}: lookup timed out.")
                except ProviderError as exc:
                    errors.append(exc)
                    warnings.append(f"{label}: {exc}")

        if len(errors) == len(chain_keys):
            if any(isinstance(err, ProviderRateLimitError) for err in errors):
                raise ProviderRateLimitError()
            raise errors[0]

        result = WalletLookupResult(
            address=clean_addr,
            queried_chain=None,
            chains=active_chains,
            warnings=warnings,
        )
        self._put_cached(cache_key, result)
        return result
