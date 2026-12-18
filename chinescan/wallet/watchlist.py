"""Per-user wallet watchlist persistence and new-activity detection."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import (
    Column,
    Index,
    MetaData,
    String,
    Table,
    UniqueConstraint,
    and_,
    delete,
    func,
    select,
    text,
    update,
)
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import IntegrityError

from chinescan.wallet.providers.base import NormalizedBalance, NormalizedTx
from chinescan.wallet.service import WalletLookupResult, WalletLookupService

MAX_WATCHLIST_PER_USER = 25

watchlist_metadata = MetaData()

wallet_watch_table = Table(
    "wallet_watch",
    watchlist_metadata,
    Column("id", String(36), primary_key=True),
    Column("owner_user_id", String(36), nullable=False),
    Column("organization_id", String(36), nullable=False, default=""),
    Column("address", String(128), nullable=False),
    Column("family", String(16), nullable=False),
    Column("label", String(80), nullable=False, default=""),
    Column("last_seen_tx_hash", String(128), nullable=True),
    Column("last_seen_timestamp", String(40), nullable=True),
    Column("last_checked_at", String(40), nullable=True),
    Column("created_at", String(40), nullable=False),
    UniqueConstraint("owner_user_id", "address", name="uq_wallet_watch_owner_address"),
    Index("ix_wallet_watch_owner_created", "owner_user_id", "created_at"),
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class WatchlistLimitError(ValueError):
    """Raised when a user reaches the maximum watchlist size."""


class WatchlistDuplicateError(ValueError):
    """Raised when a user tries to watch an already-watched address."""


class WatchlistNotFoundError(LookupError):
    """Raised when a watchlist entry does not exist for the current user."""


class WalletWatchEntry(BaseModel):
    """Persisted watchlist entry scoped to an owner user."""

    model_config = ConfigDict(extra="forbid")

    id: str
    address: str
    family: str
    label: str
    last_seen_tx_hash: str | None = None
    last_seen_timestamp: str | None = None
    last_checked_at: str | None = None
    created_at: str


class WalletWatchCheckResult(BaseModel):
    """Result of checking a watched wallet for new transactions."""

    model_config = ConfigDict(extra="forbid")

    entry: WalletWatchEntry
    balances: list[NormalizedBalance] = Field(default_factory=list)
    new_transactions: list[NormalizedTx] = Field(default_factory=list)
    has_new_activity: bool = False
    warnings: list[str] = Field(default_factory=list)


def _row_to_entry(row: Any) -> WalletWatchEntry:
    mapping = row._mapping
    return WalletWatchEntry(
        id=str(mapping["id"]),
        address=str(mapping["address"]),
        family=str(mapping["family"]),
        label=str(mapping["label"] or ""),
        last_seen_tx_hash=mapping["last_seen_tx_hash"],
        last_seen_timestamp=mapping["last_seen_timestamp"],
        last_checked_at=mapping["last_checked_at"],
        created_at=str(mapping["created_at"]),
    )


def _canonical_watch_address(address: str, lookup_service: WalletLookupService) -> tuple[str, str]:
    """Validate address using existing family validators and return (canonical_addr, family)."""
    trimmed = address.strip()
    if trimmed.startswith(("0x", "0X")):
        from chinescan.wallet.providers.evm import validate_evm_address

        return validate_evm_address(trimmed).lower(), "evm"
    if trimmed.lower().startswith("bc1"):
        from chinescan.wallet.providers.bitcoin import validate_bitcoin_address

        return validate_bitcoin_address(trimmed), "bitcoin"
    from chinescan.wallet.providers.bitcoin import validate_bitcoin_address
    from chinescan.wallet.providers.solana import validate_solana_address
    from chinescan.wallet.providers.tron import validate_tron_address

    try:
        return validate_tron_address(trimmed), "tron"
    except ValueError:
        pass
    try:
        return validate_bitcoin_address(trimmed), "bitcoin"
    except ValueError:
        pass
    try:
        return validate_solana_address(trimmed), "solana"
    except ValueError as exc:
        _ = lookup_service
        raise ValueError(
            "Invalid wallet address. Expected an EVM (0x...), "
            "Tron (T...), Bitcoin (1/3/bc1), or Solana address."
        ) from exc


def _collect_sorted_txs(lookup_result: WalletLookupResult) -> list[NormalizedTx]:
    txs: list[NormalizedTx] = []
    for chain_res in lookup_result.chains:
        txs.extend(chain_res.transactions.items)
    txs.sort(key=lambda item: (item.timestamp, item.block, item.hash), reverse=True)
    return txs


def filter_new_transactions(
    txs: list[NormalizedTx],
    last_seen_tx_hash: str | None,
    last_seen_timestamp: str | None,
) -> list[NormalizedTx]:
    """Return transactions strictly newer than the stored marker."""
    if not txs:
        return []
    if not last_seen_tx_hash and not last_seen_timestamp:
        return list(txs)

    newer: list[NormalizedTx] = []
    for tx in txs:
        if last_seen_tx_hash and tx.hash == last_seen_tx_hash:
            break
        if last_seen_timestamp and tx.timestamp and tx.timestamp < last_seen_timestamp:
            break
        if (
            last_seen_timestamp
            and tx.timestamp
            and tx.timestamp == last_seen_timestamp
            and not last_seen_tx_hash
        ):
            break
        newer.append(tx)
    return newer


class WalletWatchStore:
    """SQLAlchemy Core store for per-user wallet watchlist entries."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        if engine.dialect.name == "sqlite":
            watchlist_metadata.create_all(engine, checkfirst=True)

    def _bind_pg_user(self, conn: Connection, owner_user_id: str) -> None:
        if self._engine.dialect.name == "postgresql":
            conn.execute(
                text("SELECT set_config('chinescan.user_id', :user_id, true)"),
                {"user_id": owner_user_id},
            )

    def list_entries(self, owner_user_id: str) -> list[WalletWatchEntry]:
        stmt = (
            select(wallet_watch_table)
            .where(wallet_watch_table.c.owner_user_id == owner_user_id)
            .order_by(wallet_watch_table.c.created_at.desc())
        )
        with self._engine.begin() as conn:
            self._bind_pg_user(conn, owner_user_id)
            rows = conn.execute(stmt).fetchall()
        return [_row_to_entry(row) for row in rows]

    def get_entry(self, owner_user_id: str, watch_id: str) -> WalletWatchEntry:
        stmt = select(wallet_watch_table).where(
            and_(
                wallet_watch_table.c.id == watch_id,
                wallet_watch_table.c.owner_user_id == owner_user_id,
            )
        )
        with self._engine.begin() as conn:
            self._bind_pg_user(conn, owner_user_id)
            row = conn.execute(stmt).fetchone()
        if row is None:
            raise WatchlistNotFoundError("Watchlist entry not found.")
        return _row_to_entry(row)

    def add_entry(
        self,
        owner_user_id: str,
        organization_id: str,
        address: str,
        *,
        label: str = "",
        lookup_service: WalletLookupService,
        last_seen_tx_hash: str | None = None,
        last_seen_timestamp: str | None = None,
    ) -> WalletWatchEntry:
        canonical_addr, family = _canonical_watch_address(address, lookup_service)
        clean_label = label.strip()[:80]
        now = _utc_now_iso()
        watch_id = str(uuid.uuid4())

        with self._engine.begin() as conn:
            self._bind_pg_user(conn, owner_user_id)
            count_stmt = (
                select(func.count())
                .select_from(wallet_watch_table)
                .where(wallet_watch_table.c.owner_user_id == owner_user_id)
            )
            current_count = int(conn.execute(count_stmt).scalar_one())
            if current_count >= MAX_WATCHLIST_PER_USER:
                raise WatchlistLimitError(
                    f"Watchlist limit of {MAX_WATCHLIST_PER_USER} addresses reached."
                )

            existing = conn.execute(
                select(wallet_watch_table.c.id).where(
                    and_(
                        wallet_watch_table.c.owner_user_id == owner_user_id,
                        wallet_watch_table.c.address == canonical_addr,
                    )
                )
            ).fetchone()
            if existing is not None:
                raise WatchlistDuplicateError("Address is already in your watchlist.")

            try:
                conn.execute(
                    wallet_watch_table.insert().values(
                        id=watch_id,
                        owner_user_id=owner_user_id,
                        organization_id=organization_id,
                        address=canonical_addr,
                        family=family,
                        label=clean_label,
                        last_seen_tx_hash=last_seen_tx_hash,
                        last_seen_timestamp=last_seen_timestamp,
                        last_checked_at=now if (last_seen_tx_hash or last_seen_timestamp) else None,
                        created_at=now,
                    )
                )
            except IntegrityError as exc:
                raise WatchlistDuplicateError("Address is already in your watchlist.") from exc

        return self.get_entry(owner_user_id, watch_id)

    def rename_entry(self, owner_user_id: str, watch_id: str, label: str) -> WalletWatchEntry:
        clean_label = label.strip()[:80]
        stmt = (
            update(wallet_watch_table)
            .where(
                and_(
                    wallet_watch_table.c.id == watch_id,
                    wallet_watch_table.c.owner_user_id == owner_user_id,
                )
            )
            .values(label=clean_label)
        )
        with self._engine.begin() as conn:
            self._bind_pg_user(conn, owner_user_id)
            res = conn.execute(stmt)
            if res.rowcount == 0:
                raise WatchlistNotFoundError("Watchlist entry not found.")
        return self.get_entry(owner_user_id, watch_id)

    def delete_entry(self, owner_user_id: str, watch_id: str) -> None:
        stmt = delete(wallet_watch_table).where(
            and_(
                wallet_watch_table.c.id == watch_id,
                wallet_watch_table.c.owner_user_id == owner_user_id,
            )
        )
        with self._engine.begin() as conn:
            self._bind_pg_user(conn, owner_user_id)
            res = conn.execute(stmt)
            if res.rowcount == 0:
                raise WatchlistNotFoundError("Watchlist entry not found.")

    def check_entry(
        self,
        owner_user_id: str,
        watch_id: str,
        lookup_service: WalletLookupService,
    ) -> WalletWatchCheckResult:
        entry = self.get_entry(owner_user_id, watch_id)
        lookup_res = lookup_service.lookup(entry.address, page=1, page_size=25)
        all_txs = _collect_sorted_txs(lookup_res)
        new_txs = filter_new_transactions(
            all_txs, entry.last_seen_tx_hash, entry.last_seen_timestamp
        )

        now = _utc_now_iso()
        latest_hash = all_txs[0].hash if all_txs else entry.last_seen_tx_hash
        latest_ts = all_txs[0].timestamp if all_txs else entry.last_seen_timestamp

        stmt = (
            update(wallet_watch_table)
            .where(
                and_(
                    wallet_watch_table.c.id == watch_id,
                    wallet_watch_table.c.owner_user_id == owner_user_id,
                )
            )
            .values(
                last_seen_tx_hash=latest_hash,
                last_seen_timestamp=latest_ts,
                last_checked_at=now,
            )
        )
        with self._engine.begin() as conn:
            self._bind_pg_user(conn, owner_user_id)
            conn.execute(stmt)

        updated = self.get_entry(owner_user_id, watch_id)
        balances = [c.balance for c in lookup_res.chains]
        return WalletWatchCheckResult(
            entry=updated,
            balances=balances,
            new_transactions=new_txs,
            has_new_activity=bool(new_txs),
            warnings=list(lookup_res.warnings),
        )
