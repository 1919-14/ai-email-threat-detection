from __future__ import annotations

import logging
from pathlib import Path

import pytest
from app.ingest.connectors import (
    EmlFolderConnector,
    IncomingEmail,
    MailConnector,
    MailTooLargeError,
)
from app.ingest.storage import RawMailStore

SAMPLE_HASH = "a" * 64


def test_eml_folder_connector_yields_sorted_eml_files_only(tmp_path: Path) -> None:
    (tmp_path / "b.eml").write_bytes(b"Subject: B\r\n\r\nbody b")
    (tmp_path / "a.EML").write_bytes(b"Subject: A\r\n\r\nbody a")
    (tmp_path / "notes.txt").write_bytes(b"not mail")
    (tmp_path / "nested.eml").mkdir()

    connector = EmlFolderConnector(tmp_path, max_bytes=1024)
    assert isinstance(connector, MailConnector)

    fetched = list(connector.fetch_new_emails())

    assert [item.source_name for item in fetched] == ["a.EML", "b.eml"]
    assert all(isinstance(item, IncomingEmail) for item in fetched)
    assert fetched[0].raw_bytes == b"Subject: A\r\n\r\nbody a"
    assert fetched[1].raw_bytes == b"Subject: B\r\n\r\nbody b"


def test_eml_folder_connector_skips_oversize_files_and_logs(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    (tmp_path / "small.eml").write_bytes(b"tiny")
    (tmp_path / "huge.eml").write_bytes(b"x" * 200)

    with caplog.at_level(logging.WARNING, logger="app.ingest.connectors"):
        fetched = list(EmlFolderConnector(tmp_path, max_bytes=50).fetch_new_emails())

    assert [item.source_name for item in fetched] == ["small.eml"]
    skipped = [record for record in caplog.records if record.getMessage() == "eml_skipped_oversize"]
    assert [record.source_name for record in skipped] == ["huge.eml"]


def test_eml_folder_connector_missing_folder_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        list(EmlFolderConnector(tmp_path / "missing", max_bytes=1024).fetch_new_emails())


def test_eml_folder_connector_skips_symlink_escaping_folder(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    outside = tmp_path / "outside.eml"
    outside.write_bytes(b"Subject: secret\r\n\r\noutside")
    folder = tmp_path / "folder"
    folder.mkdir()
    link = folder / "link.eml"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks are not permitted on this host")

    with caplog.at_level(logging.WARNING, logger="app.ingest.connectors"):
        fetched = list(EmlFolderConnector(folder, max_bytes=1024).fetch_new_emails())

    assert fetched == []
    assert any(record.getMessage() == "eml_skipped_outside_folder" for record in caplog.records)


def test_raw_mail_store_generates_safe_paths_and_writes_atomically(tmp_path: Path) -> None:
    store = RawMailStore(tmp_path)

    path = store.save(7, SAMPLE_HASH, b"raw mime bytes")
    again = store.save(7, SAMPLE_HASH, b"raw mime bytes")

    assert path == again
    assert path == tmp_path / "accounts" / "7" / "aa" / f"{SAMPLE_HASH}.eml"
    assert path.read_bytes() == b"raw mime bytes"
    assert list(path.parent.iterdir()) == [path]


@pytest.mark.parametrize(
    ("account_id", "message_hash"),
    [
        (0, SAMPLE_HASH),
        (-1, SAMPLE_HASH),
        (1, "not-a-hash"),
        (1, "A" * 64),
        (1, "a" * 63),
        (1, "../" + "a" * 61),
    ],
)
def test_raw_mail_store_rejects_unsafe_path_components(
    tmp_path: Path, account_id: int, message_hash: str
) -> None:
    store = RawMailStore(tmp_path)

    with pytest.raises(ValueError):
        store.path_for(account_id, message_hash)


def test_mail_too_large_error_is_value_error() -> None:
    assert issubclass(MailTooLargeError, ValueError)
