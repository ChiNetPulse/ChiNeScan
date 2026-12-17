"""Provider interface and normalized models for wallet lookups."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ProviderError(RuntimeError):
    """Base error for upstream wallet data provider failures."""

    def __init__(
        self, message: str, *, code: str = "provider_error", status_code: int = 502
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code


class ProviderRateLimitError(ProviderError):
    """Raised when the upstream provider throttles requests."""

    def __init__(
        self, message: str = "Upstream explorer rate limit reached; retry shortly."
    ) -> None:
        super().__init__(message, code="provider_rate_limited", status_code=429)


class ProviderUnavailableError(ProviderError):
    """Raised when the upstream provider is unreachable, misconfigured, or errors."""

    def __init__(self, message: str = "Upstream explorer is temporarily unavailable.") -> None:
        super().__init__(message, code="provider_unavailable", status_code=502)


class TokenBalance(BaseModel):
    """Normalized fungible token balance attached to a chain balance card."""

    model_config = ConfigDict(extra="forbid")

    symbol: str
    balance: str
    contract_address: str = ""


class NormalizedBalance(BaseModel):
    """Normalized native balance for a single chain."""

    model_config = ConfigDict(extra="forbid")

    chain: str
    chain_label: str
    chain_id: int
    symbol: str
    balance: str
    balance_wei: str
    explorer_url: str
    token_balances: list[TokenBalance] = Field(default_factory=list)
    confirmed_balance: str | None = None
    unconfirmed_balance: str | None = None


class NormalizedTx(BaseModel):
    """Normalized transaction or token transfer entry."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    hash: str
    timestamp: str
    from_address: str = Field(alias="from", serialization_alias="from")
    to: str
    value: str
    symbol: str
    fee: str
    status: Literal["success", "failed", "unconfirmed"]
    direction: Literal["in", "out", "self"]
    block: int
    explorer_url: str
    tx_type: Literal["native", "erc20", "trc20", "spl"] = "native"


class NormalizedTxPage(BaseModel):
    """Paginated normalized transactions for a single chain."""

    model_config = ConfigDict(extra="forbid")

    chain: str
    address: str
    page: int
    page_size: int
    has_more: bool
    items: list[NormalizedTx]
    warnings: list[str] = Field(default_factory=list)


class WalletProvider(ABC):
    """Abstract provider interface for chain-family wallet adapters."""

    @abstractmethod
    def detect(self, address: str) -> bool:
        """Return True if this provider can handle the given address format."""

    @abstractmethod
    def get_balance(self, address: str, chain: str) -> NormalizedBalance:
        """Fetch and normalize the native balance for `address` on `chain`."""

    @abstractmethod
    def get_transactions(
        self,
        address: str,
        chain: str,
        page: int = 1,
        page_size: int = 25,
    ) -> NormalizedTxPage:
        """Fetch and normalize paginated transactions for `address` on `chain`."""
