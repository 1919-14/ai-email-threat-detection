"""Mail ingestion: raw MIME storage, connectors and idempotent ingest."""

from app.ingest.connectors import (
    EmlFolderConnector,
    IncomingEmail,
    MailConnector,
    MailTooLargeError,
)
from app.ingest.factory import ConnectorConfigError, build_connector
from app.ingest.gmail_connector import GMAIL_READONLY_SCOPE, GmailConnector, GmailError
from app.ingest.imap_connector import ImapConnector, ImapError
from app.ingest.service import (
    UPLOAD_ACCOUNT_ADDRESS,
    IngestResult,
    IngestSummary,
    compute_message_hash,
    extract_message_id,
    get_or_create_upload_account,
    ingest_connector_emails,
    ingest_raw_email,
)
from app.ingest.storage import RawMailStore
from app.ingest.sync import SyncResult, sync_account

__all__ = [
    "GMAIL_READONLY_SCOPE",
    "UPLOAD_ACCOUNT_ADDRESS",
    "ConnectorConfigError",
    "EmlFolderConnector",
    "GmailConnector",
    "GmailError",
    "ImapConnector",
    "ImapError",
    "IncomingEmail",
    "IngestResult",
    "IngestSummary",
    "MailConnector",
    "MailTooLargeError",
    "RawMailStore",
    "SyncResult",
    "build_connector",
    "compute_message_hash",
    "extract_message_id",
    "get_or_create_upload_account",
    "ingest_connector_emails",
    "ingest_raw_email",
    "sync_account",
]
