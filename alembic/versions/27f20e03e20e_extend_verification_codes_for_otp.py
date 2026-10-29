"""extend verification codes for OTP

Revision ID: 27f20e03e20e
Revises: 0a875071eb23
Create Date: 2026-10-23 14:35:42.684676

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '27f20e03e20e'
down_revision: Union[str, Sequence[str], None] = '0a875071eb23'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None



def upgrade() -> None:
    """Upgrade schema for phone-based OTP."""

    # Add phone_number as nullable first so existing rows
    # can be backfilled from the associated user.
    op.add_column(
        "verification_codes",
        sa.Column("phone_number", sa.String(length=20), nullable=True),
    )

    op.add_column(
        "verification_codes",
        sa.Column(
            "attempts_count",
            sa.Integer(),
            server_default="0",
            nullable=False,
        ),
    )

    op.add_column(
        "verification_codes",
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
    )

    # Existing verification records were associated with users.
    op.execute(
        """
        UPDATE verification_codes AS vc
        SET phone_number = u.phone_number
        FROM users AS u
        WHERE vc.user_id = u.id
          AND vc.phone_number IS NULL
        """
    )

    # Legacy OTP records missing required information cannot
    # be used safely. Verification codes are temporary data.
    op.execute(
        """
        DELETE FROM verification_codes
        WHERE phone_number IS NULL
           OR type IS NULL
           OR code_hash IS NULL
           OR expires_at IS NULL
           OR created_at IS NULL
        """
    )

    op.alter_column(
        "verification_codes",
        "phone_number",
        existing_type=sa.String(length=20),
        nullable=False,
    )

    op.alter_column(
        "verification_codes",
        "user_id",
        existing_type=sa.UUID(),
        nullable=True,
    )

    op.alter_column(
        "verification_codes",
        "type",
        existing_type=sa.String(length=50),
        nullable=False,
    )

    op.alter_column(
        "verification_codes",
        "code_hash",
        existing_type=sa.String(length=255),
        nullable=False,
    )

    op.alter_column(
        "verification_codes",
        "expires_at",
        existing_type=postgresql.TIMESTAMP(),
        nullable=False,
    )

    op.alter_column(
        "verification_codes",
        "created_at",
        existing_type=postgresql.TIMESTAMP(),
        nullable=False,
        server_default=sa.text("now()"),
    )

    op.create_index(
        "ix_verification_codes_phone_created_at",
        "verification_codes",
        ["phone_number", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    """Revert OTP schema changes."""

    # Pending sign-up OTPs cannot be represented by the old schema,
    # where user_id was required. Invalidate those temporary records.
    op.execute(
        "DELETE FROM verification_codes WHERE user_id IS NULL"
    )

    op.drop_index(
        "ix_verification_codes_phone_created_at",
        table_name="verification_codes",
    )

    op.alter_column(
        "verification_codes",
        "created_at",
        existing_type=postgresql.TIMESTAMP(),
        nullable=True,
        server_default=None,
    )

    op.alter_column(
        "verification_codes",
        "expires_at",
        existing_type=postgresql.TIMESTAMP(),
        nullable=True,
    )

    op.alter_column(
        "verification_codes",
        "code_hash",
        existing_type=sa.String(length=255),
        nullable=True,
    )

    op.alter_column(
        "verification_codes",
        "type",
        existing_type=sa.String(length=50),
        nullable=True,
    )

    op.alter_column(
        "verification_codes",
        "user_id",
        existing_type=sa.UUID(),
        nullable=False,
    )

    op.drop_column("verification_codes", "revoked_at")
    op.drop_column("verification_codes", "attempts_count")
    op.drop_column("verification_codes", "phone_number")
