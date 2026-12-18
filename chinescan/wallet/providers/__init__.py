"""Wallet lookup provider interfaces and chain adapters."""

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
from chinescan.wallet.providers.bitcoin import (
    BitcoinProvider,
    validate_bitcoin_address,
)
from chinescan.wallet.providers.evm import (
    EVM_CHAINS,
    EtherscanV2Provider,
    EvmChainConfig,
    validate_evm_address,
)
from chinescan.wallet.providers.solana import (
    SolanaProvider,
    validate_solana_address,
)
from chinescan.wallet.providers.tron import (
    TronGridProvider,
    validate_tron_address,
)

__all__ = [
    "BitcoinProvider",
    "EVM_CHAINS",
    "EtherscanV2Provider",
    "EvmChainConfig",
    "NormalizedBalance",
    "NormalizedTx",
    "NormalizedTxPage",
    "ProviderError",
    "ProviderRateLimitError",
    "ProviderUnavailableError",
    "SolanaProvider",
    "TokenBalance",
    "TronGridProvider",
    "WalletProvider",
    "validate_bitcoin_address",
    "validate_evm_address",
    "validate_solana_address",
    "validate_tron_address",
]
