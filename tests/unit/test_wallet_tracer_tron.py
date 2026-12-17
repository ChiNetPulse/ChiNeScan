"""Unit tests for the Tron Wallet Tracer provider and service routing."""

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
from chinescan.wallet.providers.tron import (
    USDT_CONTRACT,
    TronGridProvider,
    hex_to_tron_base58,
    validate_tron_address,
)
from chinescan.wallet.service import WalletLookupService
from chinescan.web.app import create_app

TRON_ADDR = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
OTHER_TRON_ADDR = "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL"
EVM_ADDR = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"


def test_validate_tron_address_accepts_valid_and_rejects_malformed() -> None:
    assert validate_tron_address(f"  {TRON_ADDR}  ") == TRON_ADDR
    assert validate_tron_address(OTHER_TRON_ADDR) == OTHER_TRON_ADDR

    # Bad checksum (last char altered)
    bad_checksum = TRON_ADDR[:-1] + ("u" if TRON_ADDR[-1] != "u" else "v")
    with pytest.raises(ValueError, match="checksum"):
        validate_tron_address(bad_checksum)

    for invalid in [
        "",
        "T123",
        TRON_ADDR + "a",
        "T000000000000000000000000000000000",  # '0' not in base58
        EVM_ADDR,
        "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
    ]:
        with pytest.raises(ValueError, match="Invalid Tron address"):
            validate_tron_address(invalid)


def test_trongrid_provider_balance_with_and_without_api_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed_headers: list[dict[str, str]] = []

    def fake_get(
        path: str, _params: dict[str, str], headers: dict[str, str], _timeout: float
    ) -> tuple[int, bytes]:
        observed_headers.append(headers)
        assert path == f"/v1/accounts/{TRON_ADDR}"
        return 200, json.dumps(
            {
                "success": True,
                "data": [
                    {
                        "balance": 12_500_000,
                        "trc20": [
                            {USDT_CONTRACT: "250050000"},
                        ],
                    }
                ],
            }
        ).encode("utf-8")

    monkeypatch.delenv("TRONGRID_API_KEY", raising=False)
    no_key_provider = TronGridProvider(http_get=fake_get)
    assert no_key_provider.detect(TRON_ADDR) is True
    assert no_key_provider.detect(EVM_ADDR) is False

    bal = no_key_provider.get_balance(TRON_ADDR, "tron")
    assert bal.chain == "tron"
    assert bal.symbol == "TRX"
    assert bal.balance == "12.5"
    assert bal.explorer_url == f"https://tronscan.org/#/address/{TRON_ADDR}"
    assert bal.token_balances == [
        TokenBalance(symbol="USDT", balance="250.05", contract_address=USDT_CONTRACT)
    ]
    assert "TRON-PRO-API-KEY" not in observed_headers[0]

    monkeypatch.setenv("TRONGRID_API_KEY", "tron-secret-key")
    keyed_provider = TronGridProvider(http_get=fake_get)
    keyed_provider.get_balance(TRON_ADDR, "tron")
    assert observed_headers[1]["TRON-PRO-API-KEY"] == "tron-secret-key"


def test_trongrid_provider_merges_sorts_and_paginates_native_and_trc20() -> None:
    calls: list[tuple[str, dict[str, str]]] = []
    # Convert TRON_ADDR and OTHER_TRON_ADDR to 41-hex to verify hex->base58 conversion
    # Using known hex for TRON_ADDR: 41a614f803b6fd780986a42c78ec9c7f77e6ded13c
    tron_hex = "41a614f803b6fd780986a42c78ec9c7f77e6ded13c"
    assert hex_to_tron_base58(tron_hex) == TRON_ADDR

    def fake_get(
        path: str, params: dict[str, str], _headers: dict[str, str], _timeout: float
    ) -> tuple[int, bytes]:
        calls.append((path, params))
        if path.endswith("/transactions/trc20"):
            if params.get("fingerprint") == "trc20_fp_2":
                return 200, json.dumps(
                    {
                        "success": True,
                        "data": [
                            {
                                "transaction_id": "tx_trc20_p2",
                                "block_timestamp": 1_700_000_000_000,
                                "from": OTHER_TRON_ADDR,
                                "to": TRON_ADDR,
                                "value": "5000000",
                                "block": 50,
                                "token_info": {"symbol": "USDT", "decimals": 6},
                            }
                        ],
                        "meta": {},
                    }
                ).encode("utf-8")
            return 200, json.dumps(
                {
                    "success": True,
                    "data": [
                        {
                            "transaction_id": "tx_trc20_newest",
                            "block_timestamp": 1_700_000_300_000,
                            "from": OTHER_TRON_ADDR,
                            "to": TRON_ADDR,
                            "value": "42500000",
                            "block": 102,
                            "token_info": {"symbol": "USDT", "decimals": 6},
                        }
                    ],
                    "meta": {"fingerprint": "trc20_fp_2"},
                }
            ).encode("utf-8")

        return 200, json.dumps(
            {
                "success": True,
                "data": [
                    {
                        "txID": "tx_trx_out",
                        "blockNumber": 101,
                        "block_timestamp": 1_700_000_200_000,
                        "ret": [{"contractRet": "SUCCESS", "fee": 1_100_000}],
                        "raw_data": {
                            "contract": [
                                {
                                    "type": "TransferContract",
                                    "parameter": {
                                        "value": {
                                            "owner_address": tron_hex,
                                            "to_address": OTHER_TRON_ADDR,
                                            "amount": 3_000_000,
                                        }
                                    },
                                }
                            ]
                        },
                    },
                    {
                        "txID": "tx_trx_self_fail",
                        "blockNumber": 100,
                        "block_timestamp": 1_700_000_100_000,
                        "ret": [{"contractRet": "OUT_OF_ENERGY", "fee": 500_000}],
                        "raw_data": {
                            "contract": [
                                {
                                    "type": "TransferContract",
                                    "parameter": {
                                        "value": {
                                            "owner_address": tron_hex,
                                            "to_address": tron_hex,
                                            "amount": 0,
                                        }
                                    },
                                }
                            ]
                        },
                    },
                ],
                "meta": {},
            }
        ).encode("utf-8")

    provider = TronGridProvider(http_get=fake_get)
    page1 = provider.get_transactions(TRON_ADDR, "tron", page=1, page_size=10)
    assert page1.has_more is True
    assert [tx.hash for tx in page1.items] == [
        "tx_trc20_newest",
        "tx_trx_out",
        "tx_trx_self_fail",
    ]

    trc20_tx, out_tx, self_tx = page1.items
    assert trc20_tx.direction == "in"
    assert trc20_tx.value == "42.5"
    assert trc20_tx.symbol == "USDT"
    assert trc20_tx.tx_type == "trc20"
    assert trc20_tx.explorer_url == "https://tronscan.org/#/transaction/tx_trc20_newest"

    assert out_tx.direction == "out"
    assert out_tx.from_address == TRON_ADDR
    assert out_tx.value == "3"
    assert out_tx.fee == "1.1"
    assert out_tx.status == "success"

    assert self_tx.direction == "self"
    assert self_tx.status == "failed"

    page2 = provider.get_transactions(TRON_ADDR, "tron", page=2, page_size=10)
    assert page2.has_more is False
    assert [tx.hash for tx in page2.items] == ["tx_trc20_p2"]
    assert any(p.get("fingerprint") == "trc20_fp_2" for _path, p in calls)


def test_trongrid_provider_error_handling() -> None:
    limited = TronGridProvider(http_get=lambda *_args: (429, b"{}"))
    with pytest.raises(ProviderRateLimitError):
        limited.get_balance(TRON_ADDR, "tron")

    down = TronGridProvider(http_get=lambda *_args: (503, b"service unavailable"))
    with pytest.raises(ProviderUnavailableError):
        down.get_balance(TRON_ADDR, "tron")

    api_err = TronGridProvider(
        http_get=lambda *_args: (200, json.dumps({"success": False, "error": "bad"}).encode())
    )
    with pytest.raises(ProviderUnavailableError, match="bad"):
        api_err.get_balance(TRON_ADDR, "tron")


class _MockTronProvider(WalletProvider):
    def __init__(self) -> None:
        self.calls = 0

    def detect(self, address: str) -> bool:
        return address.startswith("T")

    def get_balance(self, address: str, chain: str) -> NormalizedBalance:
        self.calls += 1
        return NormalizedBalance(
            chain="tron",
            chain_label="Tron",
            chain_id=0,
            symbol="TRX",
            balance="100",
            balance_wei="100000000",
            explorer_url=f"https://tronscan.org/#/address/{address}",
            token_balances=[
                TokenBalance(symbol="USDT", balance="500", contract_address=USDT_CONTRACT)
            ],
        )

    def get_transactions(
        self, address: str, chain: str, page: int = 1, page_size: int = 25
    ) -> NormalizedTxPage:
        self.calls += 1
        return NormalizedTxPage(
            chain="tron",
            address=address,
            page=page,
            page_size=page_size,
            has_more=False,
            items=[
                NormalizedTx(
                    hash="tx_tron_1",
                    timestamp="2026-12-17T12:00:00Z",
                    from_address=OTHER_TRON_ADDR,
                    to=address,
                    value="500",
                    symbol="USDT",
                    fee="0",
                    status="success",
                    direction="in",
                    block=999,
                    explorer_url="https://tronscan.org/#/transaction/tx_tron_1",
                    tx_type="trc20",
                )
            ],
        )


def test_wallet_lookup_service_routes_tron_and_caches() -> None:
    tron_mock = _MockTronProvider()
    service = WalletLookupService(tron_provider=tron_mock)

    first = service.lookup(TRON_ADDR)
    assert first.family == "tron"
    assert first.chains[0].balance.symbol == "TRX"
    assert first.chains[0].balance.token_balances[0].symbol == "USDT"
    assert first.cached is False
    assert tron_mock.calls == 2

    second = service.lookup(TRON_ADDR)
    assert second.cached is True
    assert tron_mock.calls == 2

    with pytest.raises(ValueError, match="Invalid wallet address"):
        service.lookup("not-an-address")


def test_wallet_lookup_route_handles_tron_address(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "wallet-tron-api.sqlite3"
    credentials = tmp_path / "private" / "operator.json"
    create_operator(credentials, "tron@example.test", "safe local password")
    os.environ["CHINESCAN_OPERATOR_CREDENTIAL_FILE"] = str(credentials)
    setup = create_app(database, credentials, serve_frontend=False)
    setup.state.repository.close()
    application = create_app(database, credentials, serve_frontend=False)

    tron_mock = _MockTronProvider()
    monkeypatch.setattr(
        TronGridProvider,
        "get_balance",
        lambda _self, address, chain="tron": tron_mock.get_balance(address, chain),
    )
    monkeypatch.setattr(
        TronGridProvider,
        "get_transactions",
        lambda _self, address, chain="tron", page=1, page_size=25: tron_mock.get_transactions(
            address, chain, page=page, page_size=page_size
        ),
    )

    client = TestClient(application, base_url="http://127.0.0.1", client=("127.0.0.1", 50000))
    origin = {"Origin": "http://127.0.0.1"}
    login = client.post(
        "/api/auth/login",
        json={"email": "tron@example.test", "password": "safe local password"},
        headers=origin,
    )
    assert login.status_code == 200

    res = client.get(f"/api/wallet/lookup?address={TRON_ADDR}", headers=origin)
    assert res.status_code == 200
    body = res.json()
    assert body["family"] == "tron"
    assert body["chains"][0]["balance"]["token_balances"][0]["symbol"] == "USDT"
    assert body["chains"][0]["transactions"]["items"][0]["explorer_url"].startswith(
        "https://tronscan.org/"
    )
