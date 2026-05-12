from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional, Sequence

from sqlalchemy import delete, literal_column, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import Row
from sqlalchemy.ext.asyncio import AsyncSession

from store.crypto import decrypt_token, encrypt_token
from store.models import Account, AccountStatus, Alert, Snapshot, Zone


class AccountRepo:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create(self, name: str, api_token: str) -> Account:
        enc = encrypt_token(api_token)
        account = Account(name=name, api_token_enc=enc, status=AccountStatus.active)
        self.session.add(account)
        await self.session.commit()
        await self.session.refresh(account)
        return account

    async def get_all(self) -> list[Account]:
        result = await self.session.execute(
            select(Account).order_by(Account.created_at)
        )
        return list(result.scalars().all())

    async def get_by_id(self, account_id: uuid.UUID) -> Optional[Account]:
        result = await self.session.execute(
            select(Account).where(Account.id == account_id)
        )
        return result.scalar_one_or_none()

    async def delete(self, account_id: uuid.UUID) -> bool:
        result = await self.session.execute(
            delete(Account).where(Account.id == account_id)
        )
        await self.session.commit()
        # rowcount may be on cursor-result; access via .rowcount attribute
        deleted: int = getattr(result, "rowcount", 0) or 0
        return deleted > 0

    async def mark_invalid(self, account_id: uuid.UUID, error: str) -> None:
        account = await self.get_by_id(account_id)
        if account:
            # Use setattr to bypass Pyright Column[X] type narrowing
            object.__setattr__(account, "status", AccountStatus.invalid)
            object.__setattr__(account, "last_error", error)
            await self.session.commit()

    @staticmethod
    def get_token(account: Account) -> str:
        return decrypt_token(account.api_token_enc)


class ZoneRepo:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def upsert_zones(
        self, account_id: uuid.UUID, zones: list[dict]
    ) -> list[Zone]:
        """Upsert zones for an account, deleting any that are no longer present."""
        now = datetime.now(timezone.utc)

        if zones:
            values = [
                {
                    "id": uuid.uuid4(),
                    "account_id": account_id,
                    "zone_id": z["id"],
                    "zone_name": z["name"],
                    "last_seen_at": now,
                }
                for z in zones
            ]
            stmt = pg_insert(Zone).values(values)
            stmt = stmt.on_conflict_do_update(
                constraint="uq_account_zone",
                set_={
                    "zone_name": stmt.excluded.zone_name,
                    "last_seen_at": stmt.excluded.last_seen_at,
                },
            )
            await self.session.execute(stmt)

            # Remove zones for this account that are no longer in the provided list
            current_zone_ids = [z["id"] for z in zones]
            await self.session.execute(
                delete(Zone).where(
                    Zone.account_id == account_id,
                    Zone.zone_id.not_in(current_zone_ids),
                )
            )
        else:
            # No zones provided — remove all for this account
            await self.session.execute(
                delete(Zone).where(Zone.account_id == account_id)
            )

        await self.session.commit()
        return await self.get_zones_for_account(account_id)

    async def get_zones_for_account(self, account_id: uuid.UUID) -> list[Zone]:
        result = await self.session.execute(
            select(Zone).where(Zone.account_id == account_id).order_by(Zone.zone_name)
        )
        return list(result.scalars().all())

    async def get_all_active_zones(self) -> Sequence[Row[tuple[Account, Zone]]]:
        """Return (Account, Zone) tuples for all active accounts."""
        result = await self.session.execute(
            select(Account, Zone)
            .join(Zone, Zone.account_id == Account.id)
            .where(Account.status == AccountStatus.active)
            .order_by(Account.id, Zone.zone_name)
        )
        return result.all()


class SnapshotRepo:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get_snapshot(
        self,
        account_id: uuid.UUID,
        zone_id: str | None,
        category: str,
    ) -> Snapshot | None:
        stmt = select(Snapshot).where(
            Snapshot.account_id == account_id,
            Snapshot.zone_id == zone_id,
            Snapshot.category == category,
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def save_snapshot(
        self,
        account_id: uuid.UUID,
        zone_id: str | None,
        category: str,
        payload_hash: str,
        payload: str,
    ) -> Snapshot:
        """Upsert a snapshot; insert on first sight, update on conflict.

        PostgreSQL treats NULL != NULL in UNIQUE constraints, so we use two
        partial unique indexes (created in migration c3d4e5f6a7b8):
          - uq_snapshot_account_null_zone_cat  (WHERE zone_id IS NULL)
          - uq_snapshot_account_zone_cat       (WHERE zone_id IS NOT NULL)

        ON CONFLICT must reference the index columns + predicate that matches
        the row being inserted so PostgreSQL picks the right partial index.
        """
        now = datetime.now(timezone.utc)
        stmt = pg_insert(Snapshot).values(
            id=uuid.uuid4(),
            account_id=account_id,
            zone_id=zone_id,
            category=category,
            payload_hash=payload_hash,
            payload=payload,
            captured_at=now,
        )

        update_set = {
            "payload_hash": stmt.excluded.payload_hash,
            "payload": stmt.excluded.payload,
            "captured_at": stmt.excluded.captured_at,
        }

        if zone_id is None:
            # Partial index: (account_id, category) WHERE zone_id IS NULL
            stmt = stmt.on_conflict_do_update(
                index_elements=["account_id", "category"],
                index_where=literal_column("zone_id") == None,  # noqa: E711
                set_=update_set,
            ).returning(Snapshot)
        else:
            # Partial index: (account_id, zone_id, category) WHERE zone_id IS NOT NULL
            stmt = stmt.on_conflict_do_update(
                index_elements=["account_id", "zone_id", "category"],
                index_where=literal_column("zone_id") != None,  # noqa: E711
                set_=update_set,
            ).returning(Snapshot)

        result = await self.session.execute(stmt)
        await self.session.commit()
        row = result.scalar_one()
        return row

    async def create_alert(
        self,
        account_id: uuid.UUID,
        zone_id: str | None,
        zone_name: str | None,
        category: str,
        severity: str,
        title: str,
        payload: str,
    ) -> Alert:
        alert = Alert(
            account_id=account_id,
            zone_id=zone_id,
            zone_name=zone_name,
            category=category,
            severity=severity,
            title=title,
            payload=payload,
        )
        self.session.add(alert)
        await self.session.commit()
        await self.session.refresh(alert)
        return alert

    async def get_recent_alerts(
        self, account_id: uuid.UUID, limit: int = 20
    ) -> list[Alert]:
        result = await self.session.execute(
            select(Alert)
            .where(Alert.account_id == account_id)
            .order_by(Alert.sent_at.desc())
            .limit(limit)
        )
        return list(result.scalars().all())
