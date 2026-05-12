"""fix_snapshot_null_zone_unique

PostgreSQL treats NULL != NULL in UNIQUE constraints, so rows with
zone_id IS NULL are never considered duplicates. This migration replaces
the single composite UNIQUE constraint with two partial unique indexes:
  - one covering rows where zone_id IS NULL
  - one covering rows where zone_id IS NOT NULL

Revision ID: c3d4e5f6a7b8
Revises: b2c3d4e5f6a7
Create Date: 2026-05-12 09:00:00.000000
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "c3d4e5f6a7b8"
down_revision: Union[str, None] = "b2c3d4e5f6a7"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Remove duplicate rows that accumulated due to the NULL bug,
    #    keeping the most recently captured snapshot for each (account_id, category)
    #    where zone_id IS NULL.
    op.execute("""
        DELETE FROM snapshots
        WHERE zone_id IS NULL
          AND id NOT IN (
              SELECT DISTINCT ON (account_id, category) id
              FROM snapshots
              WHERE zone_id IS NULL
              ORDER BY account_id, category, captured_at DESC NULLS LAST
          )
    """)

    # 2. Drop the old UNIQUE constraint (which didn't work for NULLs).
    op.drop_constraint("uq_snapshot_account_zone_cat", "snapshots", type_="unique")

    # 3a. Partial unique index for account-level snapshots (zone_id IS NULL).
    op.execute("""
        CREATE UNIQUE INDEX uq_snapshot_account_null_zone_cat
        ON snapshots (account_id, category)
        WHERE zone_id IS NULL
    """)

    # 3b. Partial unique index for zone-level snapshots (zone_id IS NOT NULL).
    op.execute("""
        CREATE UNIQUE INDEX uq_snapshot_account_zone_cat
        ON snapshots (account_id, zone_id, category)
        WHERE zone_id IS NOT NULL
    """)


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS uq_snapshot_account_null_zone_cat")
    op.execute("DROP INDEX IF EXISTS uq_snapshot_account_zone_cat")

    # Restore original constraint (will fail if duplicates exist again).
    op.create_unique_constraint(
        "uq_snapshot_account_zone_cat",
        "snapshots",
        ["account_id", "zone_id", "category"],
    )
