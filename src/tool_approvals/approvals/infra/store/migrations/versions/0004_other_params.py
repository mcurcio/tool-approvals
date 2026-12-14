"""The call's other params: approvals.other_params_json, every top-level params member but `name`, `arguments` and
`_meta`, as one JSON object of their exact bytes.

Not null, empty when the call has none, which is also what every row stored before this migration and every row a
replica of the previous release writes while the roll is under way holds. Such a replica does not show an approver the
other params, and its digests do not cover this field at all, so any yes it records on an Approval a replica of this
release opened carries another digest, even for a call with no other params, and a claim does not spend it
(`approvals.domain.approval.Approval.claim`). (An Approval the previous release opened has that release's fingerprint,
which only that release's replicas claim by.) No CHECK: the size is bounded with the whole params, by the parser.

Revision ID: 0004_other_params
Revises: 0003_delivery
"""

from typing import Final

import sqlalchemy as sa
from alembic import op

revision: Final = "0004_other_params"
down_revision: Final = "0003_delivery"
phase: Final = "expand"


def upgrade() -> None:
    op.add_column("approvals", sa.Column("other_params_json", sa.LargeBinary, nullable=False, server_default=""))


def downgrade() -> None:
    op.drop_column("approvals", "other_params_json")
