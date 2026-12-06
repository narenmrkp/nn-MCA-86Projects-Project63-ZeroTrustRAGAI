
import threading

from src.security.document_integrity import (
    SecurityViolation
)


class RequestScopedRetriever:

    def __init__(self, underlying):

        self.underlying = underlying
        self.local = threading.local()

    def begin(self):

        self.local.records = {}

    def retrieve(
        self,
        user_id,
        query,
        mode="Protected",
        top_k=4
    ):

        records = self.underlying.retrieve(
            user_id=user_id,
            query=query,
            mode=mode,
            top_k=top_k
        )

        # Preserve the original integrity-verified
        # records from this exact request.

        for record in records:

            document_id = record["document_id"]

            self.local.records[document_id] = dict(
                record
            )

        return records

    def snapshot(self):

        return {
            key: dict(value)
            for key, value in getattr(
                self.local,
                "records",
                {}
            ).items()
        }

    def clear(self):

        self.local.records = {}


class VerifiedEvidenceAdapter:

    def __init__(
        self,
        grounding_engine,
        request_retriever,
        integrity_retriever
    ):

        self.grounding_engine = grounding_engine

        self.request_retriever = request_retriever

        self.integrity_retriever = integrity_retriever

    def invoke(
        self,
        user_id,
        query,
        top_k=4
    ):

        self.request_retriever.begin()

        try:

            result = self.grounding_engine.invoke(
                user_id=user_id,
                query=query,
                top_k=top_k
            )

            verified_records = (
                self.request_retriever.snapshot()
            )

            if result.get("unauthorized_documents"):

                raise SecurityViolation(
                    "UNAUTHORIZED_CONTEXT"
                )

            claimed_retrieved_ids = set(
                result.get(
                    "retrieved_document_ids",
                    []
                )
            )

            if claimed_retrieved_ids != set(
                verified_records
            ):

                raise SecurityViolation(
                    "RETRIEVAL_PROVENANCE_MISMATCH"
                )

            enriched_evidence = []

            for evidence in result.get(
                "evidence", []
            ):

                document_id = evidence.get(
                    "document_id"
                )

                original = verified_records.get(
                    document_id
                )

                if original is None:

                    raise SecurityViolation(
                        "UNVERIFIED_EVIDENCE"
                    )

                # Evidence content must match the
                # actual retrieved record exactly.

                if evidence.get("content") != (
                    original.get("content")
                ):

                    raise SecurityViolation(
                        "EVIDENCE_CONTENT_MISMATCH"
                    )

                # Existing metadata must not conflict
                # with the original retrieved record.

                for field in [
                    "document_id",
                    "title",
                    "department",
                    "classification",
                    "chunk_id"
                ]:

                    if (
                        field in evidence
                        and evidence[field]
                        != original.get(field)
                    ):

                        raise SecurityViolation(
                            "EVIDENCE_METADATA_MISMATCH"
                        )

                # Revalidate authorization, metadata,
                # injection rules and SHA-256 integrity.

                self.integrity_retriever.validate_record(
                    user_id,
                    original
                )

                # Restore missing metadata exclusively
                # from verified same-request evidence.

                enriched_evidence.append(
                    dict(original)
                )

            result["evidence"] = enriched_evidence

            return result

        finally:

            self.request_retriever.clear()
