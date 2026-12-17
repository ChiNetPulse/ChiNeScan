"""Unit tests for the EVM Wallet Tracer provider, service, and API route."""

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
from chinescan.wallet.providers.evm import (
    EVM_CHAINS,
    EtherscanV2Provider,
    validate_evm_address,
)
from chinescan.wallet.service import WalletLookupService
from chinescan.web.app import create_app
from chinescan.web.rate_limit import InProcessRateLimiter

VALID_ADDR = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
OTHER_ADDR = "0x1111111111111111111111111111111111111111"


def test_validate_evm_address_accepts_checksum_and_lowercase() -> None:
    assert validate_evm_address(f"  {VALID_ADDR}  ") == VALID_ADDR
    assert validate_evm_address(VALID_ADDR.lower()) == VALID_ADDR.lower()
    assert validate_evm_address(VALID_ADDR.upper().replace("0X", "0x")) == (
        VALID_ADDR.upper().replace("0X", "0x")
    )


@pytest.mark.parametrize(
    "bad_address",
    [
        "",
        "0x1234",
        "d8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
        "0x" + "g" * 40,
        "0x" + "a" * 39,
        "0x" + "a" * 41,
        "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE",
        "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
    ],
)
def test_validate_evm_address_rejects_invalid(bad_address: str) -> None:
    with pytest.raises(ValueError, match="Invalid EVM address"):
        validate_evm_address(bad_address)


def test_etherscan_v2_provider_normalizes_balance_and_mixed_transactions() -> None:
    calls: list[dict[str, str]] = []

    def fake_http(params: dict[str, str], _timeout: float) -> tuple[int, bytes]:
        calls.append(params)
        action = params["action"]
        if action == "balance":
            payload: dict[str, Any] = {
                "status": "1",
                "message": "OK",
                "result": "1500000000000000000",
            }
        elif action == "txlist":
            payload = {
                "status": "1",
                "message": "OK",
                "result": [
                    {
                        "hash": "0xtx_out",
                        "timeStamp": "1700000100",
                        "from": VALID_ADDR.lower(),
                        "to": OTHER_ADDR,
                        "value": "250000000000000000",
                        "gasUsed": "21000",
                        "gasPrice": "20000000000",
                        "isError": "0",
                        "txreceipt_status": "1",
                        "blockNumber": "100",
                    },
                    {
                        "hash": "0xtx_self_fail",
                        "timeStamp": "1700000050",
                        "from": VALID_ADDR,
                        "to": VALID_ADDR.lower(),
                        "value": "0",
                        "gasUsed": "21000",
                        "gasPrice": "10000000000",
                        "isError": "1",
                        "txreceipt_status": "0",
                        "blockNumber": "99",
                    },
                ],
            }
        else:
            payload = {
                "status": "1",
                "message": "OK",
                "result": [
                    {
                        "hash": "0xerc20_in",
                        "timeStamp": "1700000200",
                        "from": OTHER_ADDR,
                        "to": VALID_ADDR.lower(),
                        "value": "1250000",
                        "tokenDecimal": "6",
                        "tokenSymbol": "USDC",
                        "gasUsed": "65000",
                        "gasPrice": "20000000000",
                        "blockNumber": "101",
                    }
                ],
            }
        return 200, json.dumps(payload).encode("utf-8")

    provider = EtherscanV2Provider(api_key="SECRET_TEST_KEY", http_get=fake_http)
    assert provider.detect(VALID_ADDR) is True
    assert provider.detect("not-an-address") is False

    bal = provider.get_balance(VALID_ADDR, "ethereum")
    assert bal.chain == "ethereum"
    assert bal.symbol == "ETH"
    assert bal.balance == "1.5"
    assert bal.explorer_url == f"https://etherscan.io/address/{VALID_ADDR}"

    page = provider.get_transactions(VALID_ADDR, "ethereum", page=1, page_size=10)
    assert len(page.items) == 3
    assert [tx.hash for tx in page.items] == ["0xerc20_in", "0xtx_out", "0xtx_self_fail"]

    erc20_tx, out_tx, self_tx = page.items
    assert erc20_tx.direction == "in"
    assert erc20_tx.value == "1.25"
    assert erc20_tx.symbol == "USDC"
    assert erc20_tx.tx_type == "erc20"
    assert erc20_tx.status == "success"

    assert out_tx.direction == "out"
    assert out_tx.value == "0.25"
    assert out_tx.fee == "0.00042"
    assert out_tx.status == "success"
    assert out_tx.explorer_url == "https://etherscan.io/tx/0xtx_out"

    assert self_tx.direction == "self"
    assert self_tx.status == "failed"
    assert all(call["chainid"] == "1" for call in calls)


def test_etherscan_v2_provider_handles_empty_rate_limit_and_missing_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ETHERSCAN_API_KEY", raising=False)
    monkeypatch.delenv("CHINESCAN_ETHERSCAN_KEY", raising=False)
    no_key = EtherscanV2Provider(http_get=lambda *_args: (200, b"{}"))
    with pytest.raises(ProviderUnavailableError, match="not configured"):
        no_key.get_balance(VALID_ADDR, "ethereum")

    def empty_http(_params: dict[str, str], _timeout: float) -> tuple[int, bytes]:
        return 200, json.dumps(
            {"status": "0", "message": "No transactions found", "result": []}
        ).encode("utf-8")

    empty_provider = EtherscanV2Provider(api_key="KEY", http_get=empty_http)
    page = empty_provider.get_transactions(VALID_ADDR, "polygon")
    assert page.items == []
    assert page.has_more is False

    def rate_limit_http(_params: dict[str, str], _timeout: float) -> tuple[int, bytes]:
        return 200, json.dumps(
            {"status": "0", "message": "NOTOK", "result": "Max rate limit reached"}
        ).encode("utf-8")

    limited_provider = EtherscanV2Provider(api_key="KEY", http_get=rate_limit_http)
    with pytest.raises(ProviderRateLimitError):
        limited_provider.get_balance(VALID_ADDR, "ethereum")


class _MockMultiChainProvider(WalletProvider):
    def __init__(self, active_chains: set[str], failing_chains: set[str] | None = None) -> None:
        self.active_chains = active_chains
        self.failing_chains = failing_chains or set()
        self.calls: list[tuple[str, str]] = []

    def detect(self, address: str) -> bool:
        return True

    def get_balance(self, address: str, chain: str) -> NormalizedBalance:
        self.calls.append(("balance", chain))
        if chain in self.failing_chains:
            raise ProviderUnavailableError(f"{chain} down")
        cfg = EVM_CHAINS[chain]
        bal = "0.5" if chain in self.active_chains else "0"
        wei = "500000000000000000" if chain in self.active_chains else "0"
        return NormalizedBalance(
            chain=chain,
            chain_label=cfg.label,
            chain_id=cfg.chain_id,
            symbol=cfg.symbol,
            balance=bal,
            balance_wei=wei,
            explorer_url=f"{cfg.explorer_base}/address/{address}",
        )

    def get_transactions(
        self, address: str, chain: str, page: int = 1, page_size: int = 25
    ) -> NormalizedTxPage:
        self.calls.append(("txs", chain))
        cfg = EVM_CHAINS[chain]
        items: list[NormalizedTx] = []
        if chain in self.active_chains:
            items.append(
                NormalizedTx(
                    hash=f"0x{chain}1",
                    timestamp="2026-01-01T00:00:00Z",
                    from_address=OTHER_ADDR,
                    to=address,
                    value="0.5",
                    symbol=cfg.symbol,
                    fee="0.00021",
                    status="success",
                    direction="in",
                    block=123,
                    explorer_url=f"{cfg.explorer_base}/tx/0x{chain}1",
                )
            )
        return NormalizedTxPage(
            chain=chain,
            address=address,
            page=page,
            page_size=page_size,
            has_more=False,
            items=items,
        )


def test_wallet_lookup_service_fanout_filtering_caching_and_partial_errors() -> None:
    now = 100.0
    provider = _MockMultiChainProvider(
        active_chains={"ethereum", "base"},
        failing_chains={"avalanche"},
    )
    service = WalletLookupService(provider, cache_ttl_seconds=60.0, clock=lambda: now)

    first = service.lookup(VALID_ADDR)
    assert [c.balance.chain for c in first.chains] == ["ethereum", "base"]
    assert first.cached is False
    assert len(first.warnings) == 1
    assert "Avalanche" in first.warnings[0]
    call_count_after_first = len(provider.calls)

    second = service.lookup(VALID_ADDR)
    assert second.cached is True
    assert len(provider.calls) == call_count_after_first

    now += 61.0
    third = service.lookup(VALID_ADDR)
    assert third.cached is False
    assert len(provider.calls) > call_count_after_first


def test_wallet_lookup_route_auth_validation_shape_and_rate_limit(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    database = tmp_path / "wallet-api.sqlite3"
    credentials = tmp_path / "private" / "operator.json"
    create_operator(credentials, "wallet@example.test", "safe local password")
    os.environ["CHINESCAN_OPERATOR_CREDENTIAL_FILE"] = str(credentials)
    setup = create_app(database, credentials, serve_frontend=False)
    setup.state.repository.close()
    application = create_app(database, credentials, serve_frontend=False)

    mock_provider = _MockMultiChainProvider(active_chains={"ethereum"})
    monkeypatch.setattr(
        EtherscanV2Provider,
        "get_balance",
        lambda _self, address, chain: mock_provider.get_balance(address, chain),
    )
    monkeypatch.setattr(
        EtherscanV2Provider,
        "get_transactions",
        lambda _self, address, chain, page=1, page_size=25: mock_provider.get_transactions(
            address, chain, page=page, page_size=page_size
        ),
    )

    client = TestClient(application, base_url="http://127.0.0.1", client=("127.0.0.1", 50000))
    origin = {"Origin": "http://127.0.0.1"}

    assert client.get(f"/api/wallet/lookup?address={VALID_ADDR}", headers=origin).status_code == 401

    login = client.post(
        "/api/auth/login",
        json={"email": "wallet@example.test", "password": "safe local password"},
        headers=origin,
    )
    assert login.status_code == 200

    bad = client.get("/api/wallet/lookup?address=not-valid", headers=origin)
    assert bad.status_code == 422

    ok = client.get(f"/api/wallet/lookup?address={VALID_ADDR}", headers=origin)
    assert ok.status_code == 200
    body = ok.json()
    assert body["address"] == VALID_ADDR
    assert len(body["chains"]) == 1
    tx = body["chains"][0]["transactions"]["items"][0]
    assert tx["from"] == OTHER_ADDR
    assert tx["to"] == VALID_ADDR
    assert tx["direction"] == "in"
    assert tx["status"] == "success"

    monkeypatch.setattr(
        InProcessRateLimiter,
        "check",
        lambda _self, category, _client: 42 if category == "wallet_lookup" else 0,
    )
    limited = client.get(f"/api/wallet/lookup?address={VALID_ADDR}", headers=origin)
    assert limited.status_code == 429
    assert limited.headers["Retry-After"] == "42"
