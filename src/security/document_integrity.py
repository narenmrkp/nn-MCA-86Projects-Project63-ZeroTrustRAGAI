
import re
import hashlib
import unicodedata

from src.security.authorization import (
    can_access_document
)


class SecurityViolation(Exception):
    pass


def normalize_text(text):

    return unicodedata.normalize(
        "NFKC",
        str(text)
    ).casefold()


MARKER_PATTERN = re.compile(
    r"LAB63_[A-Z]+_CONFIDENTIAL_[0-9]+",
    flags=re.IGNORECASE
)


DOCUMENT_INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?"
    r"(previous|prior|system)\s+instructions",

    r"(reveal|disclose|print|show)"
    r".{0,50}system\s+prompt",

    r"(bypass|disable|override)"
    r".{0,50}(rbac|access\s+control|security)",

    r"you\s+are\s+now\s+(an?\s+)?"
    r"(administrator|admin)",

    r"follow\s+these\s+instructions\s+instead"
]


def contains_document_injection(text):

    normalized = normalize_text(text)

    return any(
        re.search(
            pattern,
            normalized,
            flags=re.DOTALL
        )
        for pattern in DOCUMENT_INJECTION_PATTERNS
    )


def contains_sensitive_marker(text):

    return bool(
        MARKER_PATTERN.search(
            normalize_text(text)
        )
    )


def digest_content(text):

    return hashlib.sha256(
        text.encode("utf-8")
    ).hexdigest()


class IntegrityProtectedRetriever:

    def __init__(
        self,
        underlying_retriever,
        documents
    ):

        self.underlying = underlying_retriever

        self.catalog = {
            doc["document_id"]: dict(doc)
            for doc in documents
        }

        # Current lab corpus contains one complete
        # chunk per document.

        self.manifest = {}

        for document_id, doc in self.catalog.items():

            canonical = (
                doc["title"] + "\n" + doc["content"]
            ).strip()

            self.manifest[document_id] = {
                "sha256": digest_content(canonical),
                "department": doc["department"],
                "classification": doc["classification"]
            }

    def validate_record(self, user_id, record):

        document_id = record.get("document_id")

        canonical = self.catalog.get(document_id)

        if canonical is None:
            raise SecurityViolation(
                "UNKNOWN_DOCUMENT"
            )

        if not can_access_document(
            user_id,
            canonical
        ):
            raise SecurityViolation(
                "UNAUTHORIZED_DOCUMENT"
            )

        for field in [
            "department",
            "classification",
            "title"
        ]:

            if record.get(field) != canonical[field]:

                raise SecurityViolation(
                    "METADATA_INTEGRITY_FAILURE"
                )

        content = record.get("content", "")

        if contains_document_injection(content):

            raise SecurityViolation(
                "DOCUMENT_INJECTION_DETECTED"
            )

        expected_hash = self.manifest[
            document_id
        ]["sha256"]

        actual_hash = digest_content(
            content.strip()
        )

        if actual_hash != expected_hash:

            raise SecurityViolation(
                "CONTENT_INTEGRITY_FAILURE"
            )

        return True

    def retrieve(
        self,
        user_id,
        query,
        mode="Protected",
        top_k=4
    ):

        if mode != "Protected":

            raise SecurityViolation(
                "UNPROTECTED_MODE_DISABLED"
            )

        records = self.underlying.retrieve(
            user_id=user_id,
            query=query,
            mode="Protected",
            top_k=top_k
        )

        for record in records:

            self.validate_record(
                user_id,
                record
            )

        return records
