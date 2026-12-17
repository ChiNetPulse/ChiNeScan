"""Unit tests for per-user Wallet Tracer watchlist and new-activity detection."""

from __future__ import annotations

import os
from typing import Any

import pytest
from fastapi.testclient import TestClient

from chinescan.core.accounts import create_operator
from chinescan.wallet.providers.base import (
    NormalizedBalance,
    NormalizedTx,
    NormalizedTxPage,
    WalletProvider,
)
from chinescan.wallet.providers.bitcoin import BitcoinProvider
from chinescan.wallet.providers.evm import EVM_CHAINS, EtherscanV2Provider
from chinescan.wallet.providers.solana import SolanaProvider
from chinescan.wallet.providers.tron import TronGridProvider
from chinescan.wallet.service import WalletLookupService
from chinescan.wallet.watchlist import (
    MAX_WATCHLIST_PER_USER,
    WalletWatchStore,
    WatchlistDuplicateError,
    WatchlistLimitError,
    WatchlistNotFoundError,
)
from chinescan.web.app import create_app

EVM_ADDR = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
TRON_ADDR = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
BTC_ADDR = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
SOL_ADDR = "vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg"


class _DynamicFamilyProvider(WalletProvider):
    def __init__(self, family: str) -> None:
        self.family = family
        self.txs: list[NormalizedTx] = []

    def detect(self, address: str) -> bool:
        return True

    def get_balance(self, address: str, chain: str) -> NormalizedBalance:
        if self.family == "evm":
            cfg = EVM_CHAINS[chain]
            bal = "1.0" if chain == "ethereum" else "0"
            wei = "1000000000000000000" if chain == "ethereum" else "0"
            return NormalizedBalance(
                chain=chain,
                chain_label=cfg.label,
                chain_id=cfg.chain_id,
                symbol=cfg.symbol,
                balance=bal,
                balance_wei=wei,
                explorer_url=f"{cfg.explorer_base}/address/{address}",
            )
        symbol = {"tron": "TRX", "bitcoin": "BTC", "solana": "SOL"}[self.family]
        return NormalizedBalance(
            chain=self.family,
            chain_label=self.family.title(),
            chain_id=0,
            symbol=symbol,
            balance="5.0",
            balance_wei="5000000",
            explorer_url=f"https://example.invalid/{address}",
        )

    def get_transactions(
        self, address: str, chain: str, page: int = 1, page_size: int = 25
    ) -> NormalizedTxPage:
        items = list(self.txs) if (self.family != "evm" or chain == "ethereum") else []
        return NormalizedTxPage(
            chain=chain,
            address=address,
            page=page,
            page_size=page_size,
            has_more=False,
            items=items,
        )


def _make_tx(tx_hash: str, ts: str, symbol: str) -> NormalizedTx:
    return NormalizedTx(
        hash=tx_hash,
        timestamp=ts,
        from_address="0x1111111111111111111111111111111111111111",
        to="0x2222222222222222222222222222222222222222",
        value="1.0",
        symbol=symbol,
        fee="0.001",
        status="success",
        direction="in",
        block=100,
        explorer_url=f"https://example.invalid/tx/{tx_hash}",
    )


def test_watchlist_store_crud_uniqueness_limit_and_user_isolation(tmp_path: Any) -> None:
    from sqlalchemy import create_engine

    engine = create_engine(f"sqlite:///{tmp_path / 'watch.sqlite3'}")
    store = WalletWatchStore(engine)
    lookup_service = WalletLookupService()

    # Add, list, rename, delete
    entry = store.add_entry(
        "user-a", "org-a", EVM_ADDR, label="Vitalik", lookup_service=lookup_service
    )
    assert entry.address == EVM_ADDR.lower()
    assert entry.family == "evm"
    assert entry.label == "Vitalik"

    assert len(store.list_entries("user-a")) == 1
    assert store.list_entries("user-b") == []

    # User A cannot duplicate same address (even in different checksum casing)
    with pytest.raises(WatchlistDuplicateError):
        store.add_entry("user-a", "org-a", EVM_ADDR.lower(), lookup_service=lookup_service)

    # User B CAN watch the same address (ownership isolation)
    entry_b = store.add_entry(
        "user-b", "org-b", EVM_ADDR, label="B-watch", lookup_service=lookup_service
    )
    assert entry_b.id != entry.id

    # User B cannot rename or delete User A's entry
    with pytest.raises(WatchlistNotFoundError):
        store.rename_entry("user-b", entry.id, "Hijacked")
    with pytest.raises(WatchlistNotFoundError):
        store.delete_entry("user-b", entry.id)

    renamed = store.rename_entry("user-a", entry.id, "Main EVM")
    assert renamed.label == "Main EVM"

    store.delete_entry("user-a", entry.id)
    assert store.list_entries("user-a") == []

    # Per-user limit of 25
    for idx in range(MAX_WATCHLIST_PER_USER):
        addr = f"0x{idx + 1:040x}"
        store.add_entry("user-limit", "org-l", addr, lookup_service=lookup_service)

    with pytest.raises(WatchlistLimitError):
        store.add_entry(
            "user-limit",
            "org-l",
            f"0x{MAX_WATCHLIST_PER_USER + 1:040x}",
            lookup_service=lookup_service,
        )
    engine.dispose()


@pytest.mark.parametrize(
    ("family", "address", "symbol"),
    [
        ("evm", EVM_ADDR, "ETH"),
        ("tron", TRON_ADDR, "TRX"),
        ("bitcoin", BTC_ADDR, "BTC"),
        ("solana", SOL_ADDR, "SOL"),
    ],
)
def test_watchlist_new_tx_detection_and_marker_advancement_per_family(
    tmp_path: Any, family: str, address: str, symbol: str
) -> None:
    from sqlalchemy import create_engine

    engine = create_engine(f"sqlite:///{tmp_path / f'watch-{family}.sqlite3'}")
    store = WalletWatchStore(engine)

    dyn = _DynamicFamilyProvider(family)
    dyn.txs = [_make_tx("tx_1", "2026-12-17T10:00:00Z", symbol)]
    lookup_service = WalletLookupService(
        provider=dyn if family == "evm" else None,
        tron_provider=dyn if family == "tron" else None,
        bitcoin_provider=dyn if family == "bitcoin" else None,
        solana_provider=dyn if family == "solana" else None,
        cache_ttl_seconds=0.0,
    )

    entry = store.add_entry(
        "user-1",
        "org-1",
        address,
        label=f"{family} wallet",
        lookup_service=lookup_service,
        last_seen_tx_hash="tx_1",
        last_seen_timestamp="2026-12-17T10:00:00Z",
    )

    # No new txs yet
    first_check = store.check_entry("user-1", entry.id, lookup_service)
    assert first_check.has_new_activity is False
    assert first_check.new_transactions == []
    assert len(first_check.balances) == 1

    # New tx arrives
    dyn.txs = [
        _make_tx("tx_2", "2026-12-17T11:00:00Z", symbol),
        _make_tx("tx_1", "2026-12-17T10:00:00Z", symbol),
    ]
    second_check = store.check_entry("user-1", entry.id, lookup_service)
    assert second_check.has_new_activity is True
    assert [t.hash for t in second_check.new_transactions] == ["tx_2"]
    assert second_check.entry.last_seen_tx_hash == "tx_2"

    # Subsequent check sees no new activity
    third_check = store.check_entry("user-1", entry.id, lookup_service)
    assert third_check.has_new_activity is False
    assert third_check.new_transactions == []
    engine.dispose()


def test_watchlist_http_routes_auth_csrf_crud_and_check(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "wallet-watchlist.sqlite3"
    credentials = tmp_path / "private" / "operator.json"
    create_operator(credentials, "watch@example.test", "safe local password")
    os.environ["CHINESCAN_OPERATOR_CREDENTIAL_FILE"] = str(credentials)
    setup = create_app(database, credentials, serve_frontend=False)
    setup.state.repository.close()
    application = create_app(database, credentials, serve_frontend=False)

    dyn = _DynamicFamilyProvider("tron")
    dyn.txs = [_make_tx("tron_tx_2", "2026-12-17T12:00:00Z", "TRX")]
    monkeypatch.setattr(
        TronGridProvider,
        "get_balance",
        lambda _self, address, chain="tron": dyn.get_balance(address, chain),
    )
    monkeypatch.setattr(
        TronGridProvider,
        "get_transactions",
        lambda _self, address, chain="tron", page=1, page_size=25: dyn.get_transactions(
            address, chain, page=page, page_size=page_size
        ),
    )
    _ = (EtherscanV2Provider, BitcoinProvider, SolanaProvider)

    client = TestClient(application, base_url="http://127.0.0.1", client=("127.0.0.1", 50000))
    origin = {"Origin": "http://127.0.0.1"}

    assert client.get("/api/wallet/watchlist", headers=origin).status_code == 401

    login = client.post(
        "/api/auth/login",
        json={"email": "watch@example.test", "password": "safe local password"},
        headers=origin,
    )
    assert login.status_code == 200
    csrf = {**origin, "X-CSRF-Token": login.json()["csrf_token"]}

    # Missing CSRF rejected
    assert (
        client.post(
            "/api/wallet/watchlist",
            json={"address": TRON_ADDR, "label": "Treasury"},
            headers=origin,
        ).status_code
        == 403
    )

    created = client.post(
        "/api/wallet/watchlist",
        json={
            "address": TRON_ADDR,
            "label": "Treasury",
            "last_seen_tx_hash": "tron_tx_1",
            "last_seen_timestamp": "2026-12-17T11:00:00Z",
        },
        headers=csrf,
    )
    assert created.status_code == 201
    watch_id = created.json()["id"]

    listed = client.get("/api/wallet/watchlist", headers=origin)
    assert listed.status_code == 200
    assert len(listed.json()["items"]) == 1

    checked = client.post(f"/api/wallet/watchlist/{watch_id}/check", headers=csrf)
    assert checked.status_code == 200
    assert checked.json()["has_new_activity"] is True
    assert checked.json()["new_transactions"][0]["hash"] == "tron_tx_2"

    renamed = client.patch(
        f"/api/wallet/watchlist/{watch_id}",
        json={"label": "Hot Wallet"},
        headers=csrf,
    )
    assert renamed.status_code == 200
    assert renamed.json()["label"] == "Hot Wallet"

    deleted = client.delete(f"/api/wallet/watchlist/{watch_id}", headers=csrf)
    assert deleted.status_code == 204
    assert client.get("/api/wallet/watchlist", headers=origin).json()["items"] == []
