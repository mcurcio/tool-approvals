"""The call's other params: approvals.other_params_json, every top-level params member but `name`, `arguments` and
`_meta`, as one JSON object of their exact bytes.

Not null, empty when the call has none, which is also what every row stored before this migration and every row a
replica of the previous release writes while the roll is under way holds. Such a replica shows an approver the call
without its other params, so the answer it records carries another digest, and a claim does not spend it
(`approvals.domain.approval.Approval.claim`). No CHECK: the size is bounded with the whole params, by the parser.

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
