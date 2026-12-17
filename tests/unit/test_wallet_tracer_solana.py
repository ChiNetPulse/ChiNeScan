"""Unit tests for the Solana Wallet Tracer provider and collision-free routing."""

from __future__ import annotations

import json
import os
from typing import Any

import pytest
from fastapi.testclient import TestClient

from chinescan.core.accounts import create_operator
from chinescan.wallet.providers.base import (
    NormalizedBalance,
    NormalizedTx,
    NormalizedTxPage,
    ProviderRateLimitError,
    ProviderUnavailableError,
    TokenBalance,
    WalletProvider,
)
from chinescan.wallet.providers.solana import (
    SPL_TOKEN_2022_PROGRAM,
    SPL_TOKEN_PROGRAM,
    SolanaProvider,
    validate_solana_address,
)
from chinescan.wallet.service import WalletLookupService
from chinescan.web.app import create_app

SOL_ADDR = "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg"
# Solana addresses starting with 'T' and '1' to test routing collision safety
SOL_T_ADDR = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
SOL_1_ADDR = "11111111111111111111111111111111"
OTHER_SOL_ADDR = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"
USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
EVM_ADDR = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
TRON_ADDR = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
BTC_ADDR = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"


def test_validate_solana_address_accepts_32_byte_base58_and_rejects_others() -> None:
    assert validate_solana_address(f"  {SOL_ADDR}  ") == SOL_ADDR
    assert validate_solana_address(SOL_T_ADDR) == SOL_T_ADDR
    assert validate_solana_address(SOL_1_ADDR) == SOL_1_ADDR

    for invalid in [
        "",
        "short",
        EVM_ADDR,
        TRON_ADDR,  # 25 bytes, not 32
        BTC_ADDR,  # 25 bytes, not 32
        "0" * 44,  # '0' not in base58
    ]:
        with pytest.raises(ValueError, match="Invalid Solana"):
            validate_solana_address(invalid)


def test_solana_provider_balance_lamports_and_spl_tokens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed_urls: list[str] = []

    def fake_rpc(url: str, method: str, params: list[Any], _timeout: float) -> tuple[int, bytes]:
        observed_urls.append(url)
        if method == "getBalance":
            return 200, json.dumps(
                {"jsonrpc": "2.0", "id": 1, "result": {"value": 2_500_000_000}}
            ).encode()
        if method == "getTokenAccountsByOwner":
            program_id = params[1]["programId"]
            if program_id == SPL_TOKEN_PROGRAM:
                return 200, json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "value": [
                                {
                                    "account": {
                                        "data": {
                                            "parsed": {
                                                "info": {
                                                    "mint": USDC_MINT,
                                                    "tokenAmount": {
                                                        "amount": "15000000",
                                                        "decimals": 6,
                                                    },
                                                }
                                            }
                                        }
                                    }
                                },
                                {
                                    "account": {
                                        "data": {
                                            "parsed": {
                                                "info": {
                                                    "mint": "ZeroMint1111111111111111111111111111",
                                                    "tokenAmount": {"amount": "0", "decimals": 6},
                                                }
                                            }
                                        }
                                    }
                                },
                            ]
                        },
                    }
                ).encode()
            assert program_id == SPL_TOKEN_2022_PROGRAM
            return 200, json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"value": []}}).encode()
        raise AssertionError(f"Unexpected RPC method {method}")

    monkeypatch.setenv("SOLANA_RPC_URL", "https://mainnet.helius-rpc.com/?api-key=demo")
    provider = SolanaProvider(rpc_call=fake_rpc)
    bal = provider.get_balance(SOL_ADDR, "solana")

    assert all(u == "https://mainnet.helius-rpc.com/?api-key=demo" for u in observed_urls)
    assert bal.chain == "solana"
    assert bal.symbol == "SOL"
    assert bal.balance == "2.5"
    assert bal.balance_wei == "2500000000"
    assert bal.explorer_url == f"https://solscan.io/account/{SOL_ADDR}"
    assert bal.token_balances == [
        TokenBalance(symbol="USDC", balance="15", contract_address=USDC_MINT)
    ]


def test_solana_provider_history_deltas_failed_tx_pagination_and_429_warning() -> None:
    sig_calls: list[dict[str, Any]] = []

    def fake_rpc(_url: str, method: str, params: list[Any], _timeout: float) -> tuple[int, bytes]:
        if method == "getSignaturesForAddress":
            opts = params[1]
            sig_calls.append(opts)
            if opts.get("before") == "sig_3":
                return 200, json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": [
                            {
                                "signature": "sig_4",
                                "slot": 200,
                                "blockTime": 1_700_000_000,
                                "err": None,
                            }
                        ],
                    }
                ).encode()
            return 200, json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": [
                        {
                            "signature": "sig_1",
                            "slot": 203,
                            "blockTime": 1_700_000_300,
                            "err": None,
                        },
                        {
                            "signature": "sig_2",
                            "slot": 202,
                            "blockTime": 1_700_000_200,
                            "err": {"InstructionError": [0, "Custom"]},
                        },
                        {
                            "signature": "sig_3",
                            "slot": 201,
                            "blockTime": 1_700_000_100,
                            "err": None,
                        },
                        {
                            "signature": "sig_4",
                            "slot": 200,
                            "blockTime": 1_700_000_000,
                            "err": None,
                        },
                    ],
                }
            ).encode()

        if method == "getTransaction":
            sig = params[0]
            if sig == "sig_1":
                # SPL USDC incoming +12.5 USDC
                return 200, json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "blockTime": 1_700_000_300,
                            "transaction": {"message": {"accountKeys": [OTHER_SOL_ADDR, SOL_ADDR]}},
                            "meta": {
                                "err": None,
                                "fee": 5000,
                                "preBalances": [1_000_000_000, 2_000_000_000],
                                "postBalances": [999_995_000, 2_000_000_000],
                                "preTokenBalances": [
                                    {
                                        "owner": SOL_ADDR,
                                        "mint": USDC_MINT,
                                        "uiTokenAmount": {"amount": "10000000", "decimals": 6},
                                    }
                                ],
                                "postTokenBalances": [
                                    {
                                        "owner": SOL_ADDR,
                                        "mint": USDC_MINT,
                                        "uiTokenAmount": {"amount": "22500000", "decimals": 6},
                                    }
                                ],
                            },
                        },
                    }
                ).encode()
            if sig == "sig_2":
                # Failed native SOL outgoing (-0.5 SOL transfer, fee 5000 lamports)
                return 200, json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "blockTime": 1_700_000_200,
                            "transaction": {"message": {"accountKeys": [SOL_ADDR, OTHER_SOL_ADDR]}},
                            "meta": {
                                "err": {"InstructionError": [0, "Custom"]},
                                "fee": 5000,
                                "preBalances": [2_000_000_000, 1_000_000_000],
                                "postBalances": [1_499_995_000, 1_500_000_000],
                            },
                        },
                    }
                ).encode()
            if sig == "sig_3":
                # Rate-limited detail fetch -> graceful partial warning
                return 429, b"{}"
            return 200, json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "blockTime": 1_700_000_000,
                        "transaction": {"message": {"accountKeys": [OTHER_SOL_ADDR, SOL_ADDR]}},
                        "meta": {
                            "err": None,
                            "fee": 5000,
                            "preBalances": [2_000_000_000, 1_000_000_000],
                            "postBalances": [1_749_995_000, 1_250_000_000],
                        },
                    },
                }
            ).encode()
        raise AssertionError(f"Unexpected RPC method {method}")

    provider = SolanaProvider(rpc_call=fake_rpc)
    page1 = provider.get_transactions(SOL_ADDR, "solana", page=1, page_size=3)
    assert page1.has_more is True
    assert len(page1.items) == 3
    assert len(page1.warnings) == 1
    assert "rate-limited 1" in page1.warnings[0]

    spl_tx, failed_tx, partial_tx = page1.items
    assert spl_tx.symbol == "USDC"
    assert spl_tx.value == "12.5"
    assert spl_tx.direction == "in"
    assert spl_tx.tx_type == "spl"
    assert spl_tx.explorer_url == "https://solscan.io/tx/sig_1"

    assert failed_tx.status == "failed"
    assert failed_tx.direction == "out"
    assert failed_tx.value == "0.5"
    assert failed_tx.fee == "0.000005"

    assert partial_tx.hash == "sig_3"

    page2 = provider.get_transactions(SOL_ADDR, "solana", page=2, page_size=3)
    assert page2.has_more is False
    assert page2.items[0].hash == "sig_4"
    assert page2.items[0].value == "0.25"
    assert page2.items[0].direction == "in"
    assert sig_calls[1]["before"] == "sig_3"


def test_solana_provider_errors() -> None:
    limited = SolanaProvider(rpc_call=lambda *_args: (429, b"{}"))
    with pytest.raises(ProviderRateLimitError):
        limited.get_balance(SOL_ADDR, "solana")

    down = SolanaProvider(rpc_call=lambda *_args: (503, b"down"))
    with pytest.raises(ProviderUnavailableError):
        down.get_balance(SOL_ADDR, "solana")


class _MockSolanaProvider(WalletProvider):
    def __init__(self) -> None:
        self.calls = 0

    def detect(self, address: str) -> bool:
        return True

    def get_balance(self, address: str, chain: str) -> NormalizedBalance:
        self.calls += 1
        return NormalizedBalance(
            chain="solana",
            chain_label="Solana",
            chain_id=0,
            symbol="SOL",
            balance="4.2",
            balance_wei="4200000000",
            explorer_url=f"https://solscan.io/account/{address}",
            token_balances=[
                TokenBalance(symbol="USDC", balance="99.5", contract_address=USDC_MINT)
            ],
        )

    def get_transactions(
        self, address: str, chain: str, page: int = 1, page_size: int = 10
    ) -> NormalizedTxPage:
        self.calls += 1
        return NormalizedTxPage(
            chain="solana",
            address=address,
            page=page,
            page_size=page_size,
            has_more=False,
            items=[
                NormalizedTx(
                    hash="sol_sig_1",
                    timestamp="2026-12-17T14:00:00Z",
                    from_address=OTHER_SOL_ADDR,
                    to=address,
                    value="99.5",
                    symbol="USDC",
                    fee="0.000005",
                    status="success",
                    direction="in",
                    block=300,
                    explorer_url="https://solscan.io/tx/sol_sig_1",
                    tx_type="spl",
                )
            ],
            warnings=["Solana RPC rate-limited 1 transaction detail call(s);"],
        )


def test_wallet_lookup_service_routes_solana_without_tron_or_btc_collision() -> None:
    sol_mock = _MockSolanaProvider()
    service = WalletLookupService(solana_provider=sol_mock)

    # Solana address starting with 'T' must route to Solana, NOT Tron
    res_t = service.lookup(SOL_T_ADDR)
    assert res_t.family == "solana"
    assert res_t.warnings == ["Solana RPC rate-limited 1 transaction detail call(s);"]

    # Solana address starting with '1' must route to Solana, NOT Bitcoin
    res_1 = service.lookup(SOL_1_ADDR)
    assert res_1.family == "solana"

    # Cached hit
    res_t_cached = service.lookup(SOL_T_ADDR)
    assert res_t_cached.cached is True
    assert sol_mock.calls == 4  # 2 for SOL_T_ADDR, 2 for SOL_1_ADDR


def test_wallet_lookup_route_handles_solana_address(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "wallet-sol-api.sqlite3"
    credentials = tmp_path / "private" / "operator.json"
    create_operator(credentials, "sol@example.test", "safe local password")
    os.environ["CHINESCAN_OPERATOR_CREDENTIAL_FILE"] = str(credentials)
    setup = create_app(database, credentials, serve_frontend=False)
    setup.state.repository.close()
    application = create_app(database, credentials, serve_frontend=False)

    sol_mock = _MockSolanaProvider()
    monkeypatch.setattr(
        SolanaProvider,
        "get_balance",
        lambda _self, address, chain="solana": sol_mock.get_balance(address, chain),
    )
    monkeypatch.setattr(
        SolanaProvider,
        "get_transactions",
        lambda _self, address, chain="solana", page=1, page_size=10: sol_mock.get_transactions(
            address, chain, page=page, page_size=page_size
        ),
    )

    client = TestClient(application, base_url="http://127.0.0.1", client=("127.0.0.1", 50000))
    origin = {"Origin": "http://127.0.0.1"}
    login = client.post(
        "/api/auth/login",
        json={"email": "sol@example.test", "password": "safe local password"},
        headers=origin,
    )
    assert login.status_code == 200

    res = client.get(f"/api/wallet/lookup?address={SOL_ADDR}", headers=origin)
    assert res.status_code == 200
    body = res.json()
    assert body["family"] == "solana"
    assert body["chains"][0]["balance"]["symbol"] == "SOL"
    assert body["chains"][0]["balance"]["token_balances"][0]["symbol"] == "USDC"
    assert body["chains"][0]["transactions"]["items"][0]["explorer_url"].startswith(
        "https://solscan.io/"
    )
