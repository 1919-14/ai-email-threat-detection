"""Mail ingestion: raw MIME storage, connectors and idempotent ingest."""

from app.ingest.connectors import (
    EmlFolderConnector,
    IncomingEmail,
    MailConnector,
    MailTooLargeError,
)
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

__all__ = [
    "UPLOAD_ACCOUNT_ADDRESS",
    "EmlFolderConnector",
    "IncomingEmail",
    "IngestResult",
    "IngestSummary",
    "MailConnector",
    "MailTooLargeError",
    "RawMailStore",
    "compute_message_hash",
    "extract_message_id",
    "get_or_create_upload_account",
    "ingest_connector_emails",
    "ingest_raw_email",
]
