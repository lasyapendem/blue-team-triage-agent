"""Initial schema for Blue Team Security Triage Agent (SQLite & PostgreSQL).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-17
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0001_initial_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "user_accounts",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("email", sa.String(length=200), nullable=False),
        sa.Column("full_name", sa.String(length=160), nullable=False),
        sa.Column("role", sa.String(length=80), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_user_accounts_email", "user_accounts", ["email"], unique=True)

    op.create_table(
        "known_ips",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("cidr_or_ip", sa.String(length=64), nullable=False),
        sa.Column("label", sa.String(length=160), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("trusted", sa.Boolean(), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_known_ips_cidr_or_ip", "known_ips", ["cidr_or_ip"], unique=True)

    op.create_table(
        "deploy_windows",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("repository_slug", sa.String(length=160), nullable=False),
        sa.Column("service_name", sa.String(length=160), nullable=False),
        sa.Column("pipeline_uuid", sa.String(length=128), nullable=False),
        sa.Column("build_number", sa.Integer(), nullable=True),
        sa.Column("state", sa.String(length=40), nullable=False),
        sa.Column("actor_name", sa.String(length=120), nullable=True),
        sa.Column("branch", sa.String(length=120), nullable=True),
        sa.Column("runner_ip", sa.String(length=64), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_deploy_windows_pipeline_uuid", "deploy_windows", ["pipeline_uuid"], unique=True)
    op.create_index("ix_deploy_windows_repository_slug", "deploy_windows", ["repository_slug"], unique=False)
    op.create_index("ix_deploy_windows_service_name", "deploy_windows", ["service_name"], unique=False)
    op.create_index("ix_deploy_windows_service_state", "deploy_windows", ["service_name", "state"], unique=False)
    op.create_index("ix_deploy_windows_state", "deploy_windows", ["state"], unique=False)

    op.create_table(
        "asset_owners",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("resource_pattern", sa.String(length=255), nullable=False),
        sa.Column("service_name", sa.String(length=160), nullable=False),
        sa.Column("owner_team", sa.String(length=120), nullable=False),
        sa.Column("owner_name", sa.String(length=120), nullable=False),
        sa.Column("oncall_phone", sa.String(length=40), nullable=True),
        sa.Column("slack_channel", sa.String(length=120), nullable=True),
        sa.Column("is_pci_scope", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_asset_owners_resource_pattern", "asset_owners", ["resource_pattern"], unique=True)
    op.create_index("ix_asset_owners_service_name", "asset_owners", ["service_name"], unique=False)

    op.create_table(
        "security_findings",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("finding_uid", sa.String(length=160), nullable=False),
        sa.Column("external_finding_id", sa.String(length=255), nullable=False),
        sa.Column("source_detector", sa.String(length=64), nullable=False),
        sa.Column("ingest_channel", sa.String(length=40), nullable=False),
        sa.Column("rule_or_type", sa.String(length=200), nullable=False),
        sa.Column("raw_severity_label", sa.String(length=30), nullable=False),
        sa.Column("raw_severity_score", sa.Integer(), nullable=True),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("account_id", sa.String(length=32), nullable=True),
        sa.Column("region", sa.String(length=40), nullable=True),
        sa.Column("resource_type", sa.String(length=120), nullable=True),
        sa.Column("resource_id", sa.String(length=255), nullable=True),
        sa.Column("service_name", sa.String(length=160), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("actor", sa.String(length=160), nullable=True),
        sa.Column("access_key_id", sa.String(length=64), nullable=True),
        sa.Column("is_simulated", sa.Boolean(), nullable=False),
        sa.Column("triage_status", sa.String(length=30), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("raw_payload_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_findings_detector_status", "security_findings", ["source_detector", "triage_status"], unique=False)
    op.create_index("ix_findings_observed_at", "security_findings", ["observed_at"], unique=False)
    op.create_index("ix_security_findings_external_finding_id", "security_findings", ["external_finding_id"], unique=False)
    op.create_index("ix_security_findings_finding_uid", "security_findings", ["finding_uid"], unique=True)
    op.create_index("ix_security_findings_resource_id", "security_findings", ["resource_id"], unique=False)
    op.create_index("ix_security_findings_rule_or_type", "security_findings", ["rule_or_type"], unique=False)
    op.create_index("ix_security_findings_source_detector", "security_findings", ["source_detector"], unique=False)
    op.create_index("ix_security_findings_triage_status", "security_findings", ["triage_status"], unique=False)

    op.create_table(
        "triage_results",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("finding_id", sa.Integer(), nullable=False),
        sa.Column("severity_score", sa.String(length=10), nullable=False),
        sa.Column("matched_rule", sa.String(length=120), nullable=False),
        sa.Column("scoring_reason", sa.Text(), nullable=False),
        sa.Column("ip_status", sa.String(length=40), nullable=False),
        sa.Column("deploy_status", sa.String(length=40), nullable=False),
        sa.Column("is_pci_scope", sa.Boolean(), nullable=False),
        sa.Column("enrichment_json", sa.Text(), nullable=False),
        sa.Column("recommended_channel", sa.String(length=40), nullable=False),
        sa.Column("recommended_break_glass", sa.String(length=64), nullable=True),
        sa.Column("plain_english_summary", sa.Text(), nullable=False),
        sa.Column("recommended_next_steps_json", sa.Text(), nullable=False),
        sa.Column("model_name", sa.String(length=120), nullable=False),
        sa.Column("generation_mode", sa.String(length=40), nullable=False),
        sa.Column("digested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["security_findings.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("finding_id"),
    )
    op.create_index("ix_triage_results_severity_score", "triage_results", ["severity_score"], unique=False)

    op.create_table(
        "alert_deliveries",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("finding_id", sa.Integer(), nullable=True),
        sa.Column("channel", sa.String(length=40), nullable=False),
        sa.Column("severity_score", sa.String(length=10), nullable=False),
        sa.Column("recipient", sa.String(length=160), nullable=False),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("dedup_key", sa.String(length=200), nullable=True),
        sa.Column("message_preview", sa.Text(), nullable=False),
        sa.Column("provider_response", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["security_findings.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_alert_deliveries_channel", "alert_deliveries", ["channel"], unique=False)
    op.create_index("ix_alert_deliveries_dedup_key", "alert_deliveries", ["dedup_key"], unique=False)
    op.create_index("ix_alert_deliveries_finding_id", "alert_deliveries", ["finding_id"], unique=False)

    op.create_table(
        "break_glass_actions",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("action_uid", sa.String(length=100), nullable=False),
        sa.Column("finding_id", sa.Integer(), nullable=False),
        sa.Column("playbook_id", sa.String(length=64), nullable=False),
        sa.Column("target_resource", sa.String(length=255), nullable=False),
        sa.Column("approved_by", sa.String(length=120), nullable=False),
        sa.Column("approval_reason", sa.Text(), nullable=False),
        sa.Column("execution_mode", sa.String(length=30), nullable=False),
        sa.Column("status", sa.String(length=30), nullable=False),
        sa.Column("ssm_command_payload_json", sa.Text(), nullable=False),
        sa.Column("outcome_detail", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["security_findings.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_break_glass_actions_action_uid", "break_glass_actions", ["action_uid"], unique=True)
    op.create_index("ix_break_glass_actions_finding_id", "break_glass_actions", ["finding_id"], unique=False)
    op.create_index("ix_break_glass_actions_playbook_id", "break_glass_actions", ["playbook_id"], unique=False)

    op.create_table(
        "incident_register",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("incident_uid", sa.String(length=120), nullable=False),
        sa.Column("finding_id", sa.Integer(), nullable=False),
        sa.Column("event_kind", sa.String(length=40), nullable=False),
        sa.Column("severity_score", sa.String(length=10), nullable=False),
        sa.Column("source_detector", sa.String(length=64), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("canonical_payload_json", sa.Text(), nullable=False),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("record_hash", sa.String(length=64), nullable=False),
        sa.Column("worm_exported", sa.Boolean(), nullable=False),
        sa.Column("worm_uri", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["security_findings.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("record_hash"),
    )
    op.create_index("ix_incident_register_finding_id", "incident_register", ["finding_id"], unique=False)
    op.create_index("ix_incident_register_incident_uid", "incident_register", ["incident_uid"], unique=True)
    op.create_index("ix_register_severity_created", "incident_register", ["severity_score", "created_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_register_severity_created", table_name="incident_register")
    op.drop_index("ix_incident_register_incident_uid", table_name="incident_register")
    op.drop_index("ix_incident_register_finding_id", table_name="incident_register")
    op.drop_table("incident_register")

    op.drop_index("ix_break_glass_actions_playbook_id", table_name="break_glass_actions")
    op.drop_index("ix_break_glass_actions_finding_id", table_name="break_glass_actions")
    op.drop_index("ix_break_glass_actions_action_uid", table_name="break_glass_actions")
    op.drop_table("break_glass_actions")

    op.drop_index("ix_alert_deliveries_finding_id", table_name="alert_deliveries")
    op.drop_index("ix_alert_deliveries_dedup_key", table_name="alert_deliveries")
    op.drop_index("ix_alert_deliveries_channel", table_name="alert_deliveries")
    op.drop_table("alert_deliveries")

    op.drop_index("ix_triage_results_severity_score", table_name="triage_results")
    op.drop_table("triage_results")

    op.drop_index("ix_security_findings_triage_status", table_name="security_findings")
    op.drop_index("ix_security_findings_source_detector", table_name="security_findings")
    op.drop_index("ix_security_findings_rule_or_type", table_name="security_findings")
    op.drop_index("ix_security_findings_resource_id", table_name="security_findings")
    op.drop_index("ix_security_findings_finding_uid", table_name="security_findings")
    op.drop_index("ix_security_findings_external_finding_id", table_name="security_findings")
    op.drop_index("ix_findings_observed_at", table_name="security_findings")
    op.drop_index("ix_findings_detector_status", table_name="security_findings")
    op.drop_table("security_findings")

    op.drop_index("ix_asset_owners_service_name", table_name="asset_owners")
    op.drop_index("ix_asset_owners_resource_pattern", table_name="asset_owners")
    op.drop_table("asset_owners")

    op.drop_index("ix_deploy_windows_state", table_name="deploy_windows")
    op.drop_index("ix_deploy_windows_service_state", table_name="deploy_windows")
    op.drop_index("ix_deploy_windows_service_name", table_name="deploy_windows")
    op.drop_index("ix_deploy_windows_repository_slug", table_name="deploy_windows")
    op.drop_index("ix_deploy_windows_pipeline_uuid", table_name="deploy_windows")
    op.drop_table("deploy_windows")

    op.drop_index("ix_known_ips_cidr_or_ip", table_name="known_ips")
    op.drop_table("known_ips")

    op.drop_index("ix_user_accounts_email", table_name="user_accounts")
    op.drop_table("user_accounts")
