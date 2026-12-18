"""Unit tests for the Bitcoin Wallet Tracer provider and service routing."""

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
    WalletProvider,
)
from chinescan.wallet.providers.bitcoin import (
    BitcoinProvider,
    validate_bitcoin_address,
)
from chinescan.wallet.service import WalletLookupService
from chinescan.web.app import create_app

P2PKH_ADDR = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
P2SH_ADDR = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
BECH32_V0_ADDR = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
BECH32M_V1_ADDR = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
OTHER_BTC_ADDR = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
EVM_ADDR = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
TRON_ADDR = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"


def test_validate_bitcoin_address_accepts_valid_and_rejects_invalid() -> None:
    assert validate_bitcoin_address(f"  {P2PKH_ADDR}  ") == P2PKH_ADDR
    assert validate_bitcoin_address(P2SH_ADDR) == P2SH_ADDR
    assert validate_bitcoin_address(BECH32_V0_ADDR) == BECH32_V0_ADDR
    assert validate_bitcoin_address(BECH32_V0_ADDR.upper()) == BECH32_V0_ADDR
    assert validate_bitcoin_address(BECH32M_V1_ADDR) == BECH32M_V1_ADDR

    bad_p2pkh = P2PKH_ADDR[:-1] + ("b" if P2PKH_ADDR[-1] != "b" else "c")
    with pytest.raises(ValueError, match="checksum"):
        validate_bitcoin_address(bad_p2pkh)

    bad_bech32 = BECH32_V0_ADDR[:-1] + ("q" if BECH32_V0_ADDR[-1] != "q" else "p")
    with pytest.raises(ValueError, match="checksum"):
        validate_bitcoin_address(bad_bech32)

    # Mixed case bech32 is invalid per BIP-173
    with pytest.raises(ValueError, match="mixed case"):
        validate_bitcoin_address("BC1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")

    for invalid in [
        "",
        "2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc",  # testnet prefix
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",  # testnet HRP
        EVM_ADDR,
        TRON_ADDR,
    ]:
        with pytest.raises(ValueError, match="Invalid Bitcoin"):
            validate_bitcoin_address(invalid)


def test_bitcoin_provider_balance_math_and_custom_base_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed_urls: list[str] = []

    def fake_get(url: str, _timeout: float) -> tuple[int, bytes]:
        observed_urls.append(url)
        return 200, json.dumps(
            {
                "address": BECH32_V0_ADDR,
                "chain_stats": {
                    "funded_txo_sum": 250_000_000,
                    "spent_txo_sum": 100_000_000,
                },
                "mempool_stats": {
                    "funded_txo_sum": 25_000_000,
                    "spent_txo_sum": 5_000_000,
                },
            }
        ).encode("utf-8")

    monkeypatch.setenv("MEMPOOL_API_URL", "https://custom-mempool.local/api/")
    provider = BitcoinProvider(http_get=fake_get)
    assert provider.detect(BECH32_V0_ADDR) is True
    assert provider.detect(EVM_ADDR) is False
    assert provider.detect(TRON_ADDR) is False

    bal = provider.get_balance(BECH32_V0_ADDR.upper(), "bitcoin")
    assert observed_urls == [f"https://custom-mempool.local/api/address/{BECH32_V0_ADDR}"]
    assert bal.chain == "bitcoin"
    assert bal.symbol == "BTC"
    assert bal.confirmed_balance == "1.5"
    assert bal.unconfirmed_balance == "0.2"
    assert bal.balance == "1.7"
    assert bal.balance_wei == "170000000"
    assert bal.explorer_url == f"https://mempool.space/address/{BECH32_V0_ADDR}"


def test_bitcoin_provider_utxo_net_value_direction_and_pagination() -> None:
    calls: list[str] = []

    def fake_get(url: str, _timeout: float) -> tuple[int, bytes]:
        calls.append(url)
        if url.endswith("/txs/chain/tx_self_unconf"):
            return 200, json.dumps(
                [
                    {
                        "txid": "tx_page2",
                        "fee": 500,
                        "status": {
                            "confirmed": True,
                            "block_height": 800000,
                            "block_time": 1_700_000_000,
                        },
                        "vin": [{"is_coinbase": True}],
                        "vout": [{"scriptpubkey_address": BECH32_V0_ADDR, "value": 625_000_000}],
                    }
                ]
            ).encode("utf-8")

        return 200, json.dumps(
            [
                # 1) Outgoing tx with change output back to BECH32_V0_ADDR
                # Spent 1.0 BTC, change 0.35 BTC -> net out 0.65 BTC (fee 0.0001 BTC)
                {
                    "txid": "tx_out_change",
                    "fee": 10_000,
                    "status": {
                        "confirmed": True,
                        "block_height": 850002,
                        "block_time": 1_700_000_200,
                    },
                    "vin": [
                        {
                            "prevout": {
                                "scriptpubkey_address": BECH32_V0_ADDR,
                                "value": 100_000_000,
                            }
                        }
                    ],
                    "vout": [
                        {"scriptpubkey_address": OTHER_BTC_ADDR, "value": 64_990_000},
                        {"scriptpubkey_address": BECH32_V0_ADDR, "value": 35_000_000},
                    ],
                },
                # 2) Incoming tx
                {
                    "txid": "tx_in_conf",
                    "fee": 2_000,
                    "status": {
                        "confirmed": True,
                        "block_height": 850001,
                        "block_time": 1_700_000_100,
                    },
                    "vin": [
                        {
                            "prevout": {
                                "scriptpubkey_address": OTHER_BTC_ADDR,
                                "value": 50_000_000,
                            }
                        }
                    ],
                    "vout": [{"scriptpubkey_address": BECH32_V0_ADDR, "value": 49_998_000}],
                },
                # 3) Unconfirmed self-send / consolidation
                {
                    "txid": "tx_self_unconf",
                    "fee": 1_500,
                    "status": {"confirmed": False},
                    "vin": [
                        {
                            "prevout": {
                                "scriptpubkey_address": BECH32_V0_ADDR,
                                "value": 20_000_000,
                            }
                        }
                    ],
                    "vout": [{"scriptpubkey_address": BECH32_V0_ADDR, "value": 19_998_500}],
                },
            ]
        ).encode("utf-8")

    provider = BitcoinProvider(http_get=fake_get)
    page1 = provider.get_transactions(BECH32_V0_ADDR, "bitcoin", page=1, page_size=2)
    assert page1.has_more is True
    assert len(page1.items) == 2

    out_tx, in_tx = page1.items
    assert out_tx.direction == "out"
    assert out_tx.value == "0.65"
    assert out_tx.fee == "0.0001"
    assert out_tx.status == "success"
    assert out_tx.to == OTHER_BTC_ADDR
    assert out_tx.explorer_url == "https://mempool.space/tx/tx_out_change"

    assert in_tx.direction == "in"
    assert in_tx.value == "0.49998"
    assert in_tx.from_address == OTHER_BTC_ADDR

    # Check page_size=3 to verify unconfirmed self-send normalization + cursor chaining
    page1_all = provider.get_transactions(BECH32_V0_ADDR, "bitcoin", page=1, page_size=3)
    self_tx = page1_all.items[2]
    assert self_tx.direction == "self"
    assert self_tx.status == "unconfirmed"
    assert self_tx.block == 0
    assert self_tx.value == "0.199985"

    # Force a cursor to verify /txs/chain/{cursor} pagination
    provider._set_cursor(BECH32_V0_ADDR, 2, 3, "tx_self_unconf")
    page2 = provider.get_transactions(BECH32_V0_ADDR, "bitcoin", page=2, page_size=3)
    assert page2.items[0].hash == "tx_page2"
    assert page2.items[0].from_address == "coinbase"
    assert page2.items[0].value == "6.25"
    assert any(u.endswith("/txs/chain/tx_self_unconf") for u in calls)


def test_bitcoin_provider_error_handling() -> None:
    limited = BitcoinProvider(http_get=lambda *_args: (429, b"rate limited"))
    with pytest.raises(ProviderRateLimitError):
        limited.get_balance(BECH32_V0_ADDR, "bitcoin")

    down = BitcoinProvider(http_get=lambda *_args: (503, b"down"))
    with pytest.raises(ProviderUnavailableError):
        down.get_balance(BECH32_V0_ADDR, "bitcoin")

    bad_json = BitcoinProvider(http_get=lambda *_args: (200, b"not-json"))
    with pytest.raises(ProviderUnavailableError, match="invalid JSON"):
        bad_json.get_transactions(BECH32_V0_ADDR, "bitcoin")


class _MockBitcoinProvider(WalletProvider):
    def __init__(self) -> None:
        self.calls = 0

    def detect(self, address: str) -> bool:
        return address.startswith(("1", "3", "bc1"))

    def get_balance(self, address: str, chain: str) -> NormalizedBalance:
        self.calls += 1
        return NormalizedBalance(
            chain="bitcoin",
            chain_label="Bitcoin",
            chain_id=0,
            symbol="BTC",
            balance="1.25",
            balance_wei="125000000",
            explorer_url=f"https://mempool.space/address/{address}",
            confirmed_balance="1.2",
            unconfirmed_balance="0.05",
        )

    def get_transactions(
        self, address: str, chain: str, page: int = 1, page_size: int = 25
    ) -> NormalizedTxPage:
        self.calls += 1
        return NormalizedTxPage(
            chain="bitcoin",
            address=address,
            page=page,
            page_size=page_size,
            has_more=False,
            items=[
                NormalizedTx(
                    hash="btc_tx_1",
                    timestamp="",
                    from_address=OTHER_BTC_ADDR,
                    to=address,
                    value="0.05",
                    symbol="BTC",
                    fee="0.00002",
                    status="unconfirmed",
                    direction="in",
                    block=0,
                    explorer_url="https://mempool.space/tx/btc_tx_1",
                )
            ],
        )


def test_wallet_lookup_service_routes_bitcoin_and_normalizes_bech32_cache() -> None:
    btc_mock = _MockBitcoinProvider()
    service = WalletLookupService(bitcoin_provider=btc_mock)

    first = service.lookup(BECH32_V0_ADDR.upper())
    assert first.family == "bitcoin"
    assert first.address == BECH32_V0_ADDR
    assert first.chains[0].balance.symbol == "BTC"
    assert first.cached is False
    assert btc_mock.calls == 2

    second = service.lookup(BECH32_V0_ADDR)
    assert second.cached is True
    assert btc_mock.calls == 2


def test_wallet_lookup_route_handles_bitcoin_address(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "wallet-btc-api.sqlite3"
    credentials = tmp_path / "private" / "operator.json"
    create_operator(credentials, "btc@example.test", "safe local password")
    os.environ["CHINESCAN_OPERATOR_CREDENTIAL_FILE"] = str(credentials)
    setup = create_app(database, credentials, serve_frontend=False)
    setup.state.repository.close()
    application = create_app(database, credentials, serve_frontend=False)

    btc_mock = _MockBitcoinProvider()
    monkeypatch.setattr(
        BitcoinProvider,
        "get_balance",
        lambda _self, address, chain="bitcoin": btc_mock.get_balance(address, chain),
    )
    monkeypatch.setattr(
        BitcoinProvider,
        "get_transactions",
        lambda _self, address, chain="bitcoin", page=1, page_size=25: btc_mock.get_transactions(
            address, chain, page=page, page_size=page_size
        ),
    )

    client = TestClient(application, base_url="http://127.0.0.1", client=("127.0.0.1", 50000))
    origin = {"Origin": "http://127.0.0.1"}
    login = client.post(
        "/api/auth/login",
        json={"email": "btc@example.test", "password": "safe local password"},
        headers=origin,
    )
    assert login.status_code == 200

    res = client.get(f"/api/wallet/lookup?address={BECH32_V0_ADDR}", headers=origin)
    assert res.status_code == 200
    body = res.json()
    assert body["family"] == "bitcoin"
    assert body["chains"][0]["balance"]["confirmed_balance"] == "1.2"
    assert body["chains"][0]["balance"]["unconfirmed_balance"] == "0.05"
    assert body["chains"][0]["transactions"]["items"][0]["status"] == "unconfirmed"
    assert body["chains"][0]["transactions"]["items"][0]["explorer_url"].startswith(
        "https://mempool.space/"
    )
