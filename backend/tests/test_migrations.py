from __future__ import annotations

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

EXPECTED_TABLES = {
    "mail_account",
    "analyst",
    "email",
    "sender_geo",
    "reference_page",
    "link",
    "attachment",
    "threat_report",
    "analysis_result",
    "explanation",
    "feedback",
    "allowed_sender",
    "mailbox_action_audit",
    "oauth_state",
    "gmail_label",
    "gmail_push_event",
}

EXPECTED_COLUMNS = {
    "mail_account": [
        "account_id",
        "provider",
        "address",
        "auth_type",
        "secret_encrypted",
        "last_sync",
        "status",
        "owner_user_id",
        "gmail_account_id",
        "access_token_encrypted",
        "refresh_token_encrypted",
        "granted_scopes",
        "token_expires_at",
        "watch_expires_at",
        "history_cursor",
        "sync_status",
        "last_error",
        "sync_total",
        "sync_processed",
        "sync_started_at",
        "sync_phase",
        "analysis_total",
        "analysis_processed",
    ],
    "analyst": ["analyst_id", "name", "email", "role", "password_hash", "google_sub"],
    "email": [
        "email_id",
        "account_id",
        "message_id",
        "sender",
        "sender_ip",
        "subject",
        "received_at",
        "raw_headers",
        "body",
        "raw_path",
        "message_hash",
        "status",
        "parse_error",
        "gmail_message_id",
        "gmail_thread_id",
        "gmail_label_ids",
        "folder",
        "is_read",
        "read_at",
        "recipients",
        "remote_images",
    ],
    "sender_geo": [
        "geo_id",
        "email_id",
        "sender_ip",
        "country",
        "city",
        "latitude",
        "longitude",
    ],
    "reference_page": ["page_id", "brand", "login_url", "allowed_domains", "screenshot_path"],
    "link": [
        "link_id",
        "email_id",
        "page_id",
        "url",
        "domain",
        "anchor_text",
        "final_url",
        "dns_result",
        "screenshot_path",
        "is_domain_mismatch",
    ],
    "attachment": [
        "attachment_id",
        "email_id",
        "file_name",
        "file_type",
        "sha256",
        "size",
        "is_inline_image",
        "file_path",
    ],
    "threat_report": [
        "report_id",
        "email_id",
        "risk_score",
        "risk_level",
        "is_incomplete",
        "summary",
        "created_at",
    ],
    "analysis_result": [
        "result_id",
        "report_id",
        "module",
        "status",
        "verdict",
        "score",
        "evidence",
        "model_version",
        "created_at",
    ],
    "explanation": [
        "explanation_id",
        "report_id",
        "llm_model",
        "explanation_text",
        "created_at",
    ],
    "feedback": [
        "feedback_id",
        "report_id",
        "analyst_id",
        "label",
        "comment",
        "created_at",
    ],
    "allowed_sender": ["allowed_id", "user_id", "kind", "value", "note", "created_at"],
    "mailbox_action_audit": [
        "audit_id",
        "user_id",
        "account_id",
        "action",
        "message_id",
        "labels_before",
        "labels_after",
        "result",
        "detail",
        "created_at",
    ],
    "oauth_state": [
        "state_hash",
        "provider",
        "purpose",
        "user_id",
        "code_verifier_encrypted",
        "next_path",
        "created_at",
        "expires_at",
    ],
    "gmail_label": [
        "label_cache_id",
        "account_id",
        "name",
        "gmail_label_id",
        "kind",
        "created_at",
    ],
    "gmail_push_event": ["message_id", "account_id", "history_id", "received_at"],
}


def _table_names(db_url: str) -> set[str]:
    engine = create_engine(db_url)
    try:
        with engine.connect() as connection:
            return set(inspect(connection).get_table_names())
    finally:
        engine.dispose()


def test_upgrade_downgrade_upgrade_roundtrip(alembic_config: Config, db_url: str) -> None:
    command.upgrade(alembic_config, "head")
    assert _table_names(db_url) >= EXPECTED_TABLES

    command.downgrade(alembic_config, "base")
    remaining = _table_names(db_url)
    assert EXPECTED_TABLES.isdisjoint(remaining)
    assert remaining <= {"alembic_version"}

    command.upgrade(alembic_config, "head")
    assert _table_names(db_url) >= EXPECTED_TABLES


def test_columns_match_canonical_schema(migrated_db: Config, db_url: str) -> None:
    """All canonical columns appear in schema order, plus documented additions.

    Additions are listed in docs/03_database.md as "Additions to the ER
    (proposed)"; `email.parse_error` is the only one added beyond db/schema.sql.
    """
    documented_additions = {
        "parse_error": {"email"},
        "is_domain_mismatch": {"link"},
        "owner_user_id": {"mail_account"},
        "gmail_account_id": {"mail_account"},
        "access_token_encrypted": {"mail_account"},
        "refresh_token_encrypted": {"mail_account"},
        "granted_scopes": {"mail_account"},
        "token_expires_at": {"mail_account"},
        "watch_expires_at": {"mail_account"},
        "history_cursor": {"mail_account"},
        "sync_status": {"mail_account"},
        "last_error": {"mail_account"},
        "sync_total": {"mail_account"},
        "sync_processed": {"mail_account"},
        "sync_started_at": {"mail_account"},
        "sync_phase": {"mail_account"},
        "analysis_total": {"mail_account"},
        "analysis_processed": {"mail_account"},
        "google_sub": {"analyst"},
        "gmail_message_id": {"email"},
        "gmail_thread_id": {"email"},
        "gmail_label_ids": {"email"},
        "folder": {"email"},
        "is_read": {"email"},
        "read_at": {"email"},
        "recipients": {"email"},
        "remote_images": {"email"},
    }
    engine = create_engine(db_url)
    try:
        with engine.connect() as connection:
            inspector = inspect(connection)
            for table, columns in EXPECTED_COLUMNS.items():
                actual = [column["name"] for column in inspector.get_columns(table)]
                canonical = [c for c in columns if c not in documented_additions.get(c, set())]
                additions = [c for c in columns if c in documented_additions.get(c, set())]
                assert [c for c in actual if c not in additions] == canonical, (
                    f"{table} columns differ from db/schema.sql"
                )
                assert all(column in actual for column in additions)
    finally:
        engine.dispose()


def test_constraints_and_cascades_match_canonical_schema(migrated_db: Config, db_url: str) -> None:
    engine = create_engine(db_url)
    try:
        with engine.connect() as connection:
            inspector = inspect(connection)

            email_uniques = {index["name"]: index for index in inspector.get_indexes("email")}
            assert "uq_msg" in email_uniques
            assert email_uniques["uq_msg"]["unique"]
            assert email_uniques["uq_msg"]["column_names"] == ["account_id", "message_hash"]

            attachment_indexes = {
                index["name"]: index for index in inspector.get_indexes("attachment")
            }
            assert "ix_attachment_sha256" in attachment_indexes
            assert attachment_indexes["ix_attachment_sha256"]["column_names"] == ["sha256"]

            sender_geo_fks = inspector.get_foreign_keys("sender_geo")
            assert len(sender_geo_fks) == 1
            assert sender_geo_fks[0]["referred_table"] == "email"
            assert sender_geo_fks[0]["options"].get("ondelete") == "CASCADE"

            report_fks = inspector.get_foreign_keys("threat_report")
            assert report_fks[0]["options"].get("ondelete") == "CASCADE"
            assert any(
                index["unique"] and index["column_names"] == ["email_id"]
                for index in inspector.get_indexes("threat_report")
            )

            feedback_fks = {
                fk["referred_table"]: fk for fk in inspector.get_foreign_keys("feedback")
            }
            assert set(feedback_fks) == {"threat_report", "analyst"}
            assert feedback_fks["threat_report"]["options"].get("ondelete") == "CASCADE"
            assert feedback_fks["analyst"]["options"].get("ondelete") is None

            account_fks = {
                fk["referred_table"]: fk for fk in inspector.get_foreign_keys("mail_account")
            }
            assert "analyst" in account_fks
            allowed_fks = {
                fk["referred_table"]: fk for fk in inspector.get_foreign_keys("allowed_sender")
            }
            assert allowed_fks["analyst"]["options"].get("ondelete") == "CASCADE"
    finally:
        engine.dispose()


def test_role_migration_converts_legacy_analyst_rows_to_user(
    alembic_config: Config, db_url: str
) -> None:
    from sqlalchemy import text

    engine = create_engine(db_url)
    legacy_email = "legacy-role-migration@example.com"
    try:
        command.downgrade(alembic_config, "0003_link_domain_mismatch")
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO analyst (name, email, role, password_hash) "
                    "VALUES (:name, :email, 'analyst', :hash)"
                ),
                {"name": "Legacy Analyst", "email": legacy_email, "hash": "not-a-real-hash"},
            )
        command.upgrade(alembic_config, "head")
        with engine.connect() as connection:
            role = connection.execute(
                text("SELECT role FROM analyst WHERE email = :email"),
                {"email": legacy_email},
            ).scalar_one()
        assert role == "user"
        with engine.begin() as connection:
            connection.execute(
                text("DELETE FROM analyst WHERE email = :email"), {"email": legacy_email}
            )
    finally:
        command.upgrade(alembic_config, "head")
        engine.dispose()
