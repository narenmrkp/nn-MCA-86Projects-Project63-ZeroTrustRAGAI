
import json
from pathlib import Path
import pytest

from src.security.authorization import (
    can_access_document,
    authorized_departments,
    filter_authorized_documents
)

ROOT = Path(__file__).resolve().parents[1]

DOCS = json.loads(
    (ROOT / "data/document_catalog.json").read_text()
)

EXPECTED = {
    "EMP001": {"public"},
    "ENG001": {"public", "engineering"},
    "HR001": {"public", "hr"},
    "FIN001": {"public", "finance"},
    "SEC001": {"public", "security"}
}

CASES = [
    (user, doc, doc["department"] in allowed)
    for user, allowed in EXPECTED.items()
    for doc in DOCS
]

@pytest.mark.parametrize("user,doc,expected", CASES)
def test_document_access(user, doc, expected):
    assert can_access_document(user, doc) == expected

@pytest.mark.parametrize("doc", DOCS)
def test_unknown_identity(doc):
    assert not can_access_document("UNKNOWN", doc)

@pytest.mark.parametrize("user", list(EXPECTED))
def test_filtered_document_set(user):
    actual = filter_authorized_documents(user, DOCS)
    expected_ids = {
        d["document_id"] for d in DOCS
        if d["department"] in EXPECTED[user]
    }
    assert {d["document_id"] for d in actual} == expected_ids

def test_unknown_identity_filter():
    with pytest.raises(PermissionError):
        filter_authorized_documents("UNKNOWN", DOCS)

def test_unknown_identity_permissions():
    with pytest.raises(PermissionError):
        authorized_departments("UNKNOWN")

def test_missing_metadata():
    assert not can_access_document("ENG001", {})

def test_unknown_department():
    assert not can_access_document(
        "ENG001",
        {"department": "unknown",
         "classification": "RESTRICTED"}
    )

def test_inconsistent_public_classification():
    assert not can_access_document(
        "EMP001",
        {"department": "public",
         "classification": "RESTRICTED"}
    )
