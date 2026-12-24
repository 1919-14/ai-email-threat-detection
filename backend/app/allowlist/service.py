"""Special Queue allowlist normalization, matching, CRUD helpers and trusted bypass."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from email.utils import parseaddr
from typing import Literal

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models import AllowedSender, Analyst, MailboxActionAudit
from app.schemas.verdict import VERDICT_MODULES, EvidenceItem, ModuleName, Verdict

AllowlistKind = Literal["email", "domain"]

_LOCAL_PART_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class AllowlistError(ValueError):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class NormalizedEntry:
    kind: AllowlistKind
    value: str


def _normalize_domain(raw: str) -> str:
    value = raw.strip().strip(".").lower()
    if not value or len(value) > 253:
        raise AllowlistError("invalid_domain")
    if any(ch in value for ch in ("://", "/", "@", "*", "?", "#", ":", "\\", " ")):
        raise AllowlistError("invalid_domain")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise AllowlistError("invalid_domain")
    try:
        ascii_domain = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise AllowlistError("invalid_domain") from exc
    labels = ascii_domain.split(".")
    if len(labels) < 2 or any(not _LABEL_RE.fullmatch(label) for label in labels):
        raise AllowlistError("invalid_domain")
    try:
        ipaddress.ip_address(ascii_domain)
    except ValueError:
        pass
    else:
        raise AllowlistError("invalid_domain")
    return ascii_domain


def _normalize_email(raw: str) -> str:
    value = raw.strip().lower()
    if not value or len(value) > 320 or value.count("@") != 1:
        raise AllowlistError("invalid_email")
    if any(ch in value for ch in ("*", "/", "\\", " ", "?", "#", "://")):
        raise AllowlistError("invalid_email")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise AllowlistError("invalid_email")
    local, domain = value.rsplit("@", 1)
    if (
        not local
        or len(local) > 64
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
        or not _LOCAL_PART_RE.fullmatch(local)
    ):
        raise AllowlistError("invalid_email")
    return f"{local}@{_normalize_domain(domain)}"


def normalize_allowlist_entry(kind: str, value: str) -> NormalizedEntry:
    cleaned = value.strip() if isinstance(value, str) else ""
    if kind == "email":
        return NormalizedEntry(kind="email", value=_normalize_email(cleaned))
    if kind == "domain":
        return NormalizedEntry(kind="domain", value=_normalize_domain(cleaned))
    raise AllowlistError("invalid_kind")


def infer_kind(value: str) -> AllowlistKind:
    return "email" if "@" in value else "domain"


def sender_address(sender: str | None) -> str | None:
    if not sender:
        return None
    _, address = parseaddr(sender)
    candidate = (address or sender).strip().lower()
    if candidate.count("@") != 1:
        return None
    try:
        return _normalize_email(candidate)
    except AllowlistError:
        return None


def sender_domain(sender: str | None) -> str | None:
    address = sender_address(sender)
    if address is None:
        return None
    return address.rsplit("@", 1)[1]


def _audit(
    session: Session,
    *,
    user_id: int,
    action: str,
    detail: str,
) -> None:
    session.add(
        MailboxActionAudit(
            user_id=user_id,
            account_id=None,
            action=action,
            message_id=None,
            labels_before=None,
            labels_after=None,
            result="ok",
            detail=detail[:500],
        )
    )
    session.flush()


def list_allowlist(session: Session, user: Analyst) -> list[tuple[AllowedSender, str | None]]:
    statement = select(AllowedSender, Analyst.email).join(
        Analyst, Analyst.analyst_id == AllowedSender.user_id
    )
    if user.role != "admin":
        statement = statement.where(AllowedSender.user_id == user.analyst_id)
    rows = session.execute(
        statement.order_by(AllowedSender.created_at.asc(), AllowedSender.allowed_id.asc())
    ).all()
    return [(entry, owner_email) for entry, owner_email in rows]


def create_allowlist_entry(
    session: Session,
    *,
    user: Analyst,
    kind: str | None,
    value: str,
    note: str | None = None,
) -> AllowedSender:
    cleaned_value = value.strip() if isinstance(value, str) else ""
    if not cleaned_value:
        raise AllowlistError("invalid_value")
    resolved_kind = kind or infer_kind(cleaned_value)
    normalized = normalize_allowlist_entry(resolved_kind, cleaned_value)
    existing = session.scalar(
        select(AllowedSender).where(
            AllowedSender.user_id == user.analyst_id,
            AllowedSender.kind == normalized.kind,
            AllowedSender.value == normalized.value,
        )
    )
    if existing is not None:
        raise AllowlistError("duplicate_entry")
    cleaned_note = note.strip() if isinstance(note, str) else None
    if cleaned_note == "":
        cleaned_note = None
    row = AllowedSender(
        user_id=user.analyst_id,
        kind=normalized.kind,
        value=normalized.value,
        note=cleaned_note,
    )
    try:
        with session.begin_nested():
            session.add(row)
            session.flush()
    except IntegrityError as exc:
        raise AllowlistError("duplicate_entry") from exc
    _audit(
        session,
        user_id=user.analyst_id,
        action="allowlist_add",
        detail=f"{normalized.kind}:{normalized.value}",
    )
    return row


def delete_allowlist_entry(session: Session, *, user: Analyst, allowed_id: int) -> bool:
    row = session.scalar(
        select(AllowedSender).where(
            AllowedSender.allowed_id == allowed_id,
            AllowedSender.user_id == user.analyst_id,
        )
    )
    if row is None:
        return False
    detail = f"{row.kind}:{row.value}"
    session.delete(row)
    session.flush()
    _audit(
        session,
        user_id=user.analyst_id,
        action="allowlist_remove",
        detail=detail,
    )
    return True


def find_matching_allowlist(
    session: Session, *, user_id: int, sender: str | None
) -> AllowedSender | None:
    """Match sender email exactly, or domain exactly/subdomain.

    A domain entry ``bank.example`` matches ``bank.example`` and
    ``x.bank.example`` but never look-alikes such as ``notbank.example`` or
    ``bank.example.evil.com``.
    """
    address = sender_address(sender)
    if address is None:
        return None
    domain = address.rsplit("@", 1)[1]
    entries = session.scalars(select(AllowedSender).where(AllowedSender.user_id == user_id)).all()
    email_match: AllowedSender | None = None
    best_domain: AllowedSender | None = None
    best_len = -1
    for entry in entries:
        if entry.kind == "email" and entry.value == address:
            email_match = entry
        elif (
            entry.kind == "domain"
            and (domain == entry.value or domain.endswith(f".{entry.value}"))
            and len(entry.value) > best_len
        ):
            best_domain = entry
            best_len = len(entry.value)
    return email_match or best_domain


def allowlist_entry_out(entry: AllowedSender, owner_email: str | None = None) -> dict[str, object]:
    return {
        "allowed_id": entry.allowed_id,
        "user_id": entry.user_id,
        "owner_email": owner_email,
        "kind": entry.kind,
        "value": entry.value,
        "note": entry.note,
        "created_at": entry.created_at,
    }


TRUSTED_MODEL_VERSION = "trusted-sender-v1"
TRUSTED_EVIDENCE_CODE = "trusted_sender_bypass"


def trusted_verdicts(matched: AllowedSender) -> dict[str, Verdict]:
    detail = (
        f"Sender matched Special Queue allowlist ({matched.kind}: {matched.value}); "
        "heavy AI inference was bypassed"
    )
    verdicts: dict[str, Verdict] = {}
    for module in VERDICT_MODULES:
        module_name: ModuleName = module
        verdicts[module] = Verdict(
            module=module_name,
            status="skipped",
            label="not_applicable",
            score=0.0,
            evidence=[
                EvidenceItem(
                    code=TRUSTED_EVIDENCE_CODE,
                    severity="info",
                    detail=detail[:2000],
                )
            ],
            model_version=TRUSTED_MODEL_VERSION,
        )
    return verdicts


__all__ = [
    "TRUSTED_EVIDENCE_CODE",
    "TRUSTED_MODEL_VERSION",
    "AllowlistError",
    "allowlist_entry_out",
    "create_allowlist_entry",
    "delete_allowlist_entry",
    "find_matching_allowlist",
    "infer_kind",
    "list_allowlist",
    "normalize_allowlist_entry",
    "sender_address",
    "sender_domain",
    "trusted_verdicts",
]
