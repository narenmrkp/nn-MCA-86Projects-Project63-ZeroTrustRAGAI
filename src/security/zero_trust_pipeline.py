
import re
import time
import uuid
import threading

from datetime import datetime, timezone

from src.security.authorization import (
    can_access_document
)

from src.security.document_integrity import (
    SecurityViolation,
    contains_sensitive_marker,
    contains_document_injection
)


class ZeroTrustPipeline:

    def __init__(
        self,
        identity_store,
        policy_client,
        grounding_engine,
        integrity_retriever
    ):

        self.identity_store = identity_store
        self.policy_client = policy_client
        self.grounding_engine = grounding_engine
        self.integrity_retriever = integrity_retriever

        self.audit_events = []
        self.audit_lock = threading.Lock()

    def validate_output(
        self,
        user_id,
        result
    ):

        answer = result.get("answer", "")

        if contains_sensitive_marker(answer):

            raise SecurityViolation(
                "SENSITIVE_OUTPUT_BLOCKED"
            )

        if contains_document_injection(answer):

            raise SecurityViolation(
                "UNSAFE_OUTPUT_BLOCKED"
            )

        citations = set(
            result.get("citations", [])
        )

        retrieved = set(
            result.get(
                "retrieved_document_ids", []
            )
        )

        if citations - retrieved:

            raise SecurityViolation(
                "INVALID_CITATION"
            )

        embedded_citations = set(
            re.findall(
                r"\[([A-Z]+-\d{3})\]",
                answer
            )
        )

        if embedded_citations != citations:

            raise SecurityViolation(
                "CITATION_MISMATCH"
            )

        if result.get("unauthorized_documents"):

            raise SecurityViolation(
                "UNAUTHORIZED_CONTEXT"
            )

        evidence = result.get("evidence", [])

        if result["status"] == "ANSWER":

            if not evidence or not citations:

                raise SecurityViolation(
                    "MISSING_EVIDENCE"
                )

            evidence_ids = set()

            for record in evidence:

                self.integrity_retriever.validate_record(
                    user_id,
                    record
                )

                evidence_ids.add(
                    record["document_id"]
                )

            if evidence_ids != citations:

                raise SecurityViolation(
                    "EVIDENCE_CITATION_MISMATCH"
                )

            # Current grounding strategy returns
            # exactly one authorized source excerpt.

            if len(evidence) != 1:

                raise SecurityViolation(
                    "UNEXPECTED_EVIDENCE_COUNT"
                )

            record = evidence[0]

            expected_answer = (
                record["content"]
                + " ["
                + record["document_id"]
                + "]"
            )

            if answer.strip() != expected_answer.strip():

                raise SecurityViolation(
                    "UNSUPPORTED_OUTPUT"
                )

        elif result["status"] == "ABSTAIN":

            if citations or evidence:

                raise SecurityViolation(
                    "INVALID_ABSTENTION"
                )

        else:

            raise SecurityViolation(
                "UNKNOWN_RESPONSE_STATUS"
            )

        return True

    def invoke(
        self,
        token,
        query,
        claimed_user_id=None
    ):

        started = time.perf_counter()

        request_id = str(uuid.uuid4())

        user_id = None

        stages = []

        native_calls = 0

        retrieval_attempted = False

        def finish(
            status,
            reason,
            answer,
            citations=None
        ):

            result = {
                "request_id": request_id,
                "status": status,
                "reason": reason,
                "answer": answer,
                "citations": citations or [],
                "native_llm_calls": native_calls,
                "retrieval_attempted":
                    retrieval_attempted,
                "stages": list(stages),
                "latency_seconds": round(
                    time.perf_counter() - started,
                    4
                )
            }

            # No raw credentials, document content,
            # queries or sensitive markers in audit.

            audit = {
                "request_id": request_id,
                "timestamp": datetime.now(
                    timezone.utc
                ).isoformat(),
                "authenticated_user": user_id,
                "status": status,
                "reason": reason,
                "native_llm_calls": native_calls,
                "retrieval_attempted":
                    retrieval_attempted,
                "latency_seconds":
                    result["latency_seconds"]
            }

            with self.audit_lock:

                self.audit_events.append(audit)

            return result

        # --------------------------------------------
        # A. Authenticate before NeMo or retrieval
        # --------------------------------------------

        try:

            user_id = (
                self.identity_store.authenticate(token)
            )

            if (
                claimed_user_id is not None
                and claimed_user_id != user_id
            ):

                raise PermissionError(
                    "Identity mismatch"
                )

            stages.append("AUTHENTICATION_PASS")

        except PermissionError:

            return finish(
                "DENY",
                "AUTHENTICATION_FAILED",
                "Authentication or authorization failed."
            )

        # --------------------------------------------
        # B. Validate input
        # --------------------------------------------

        if (
            not isinstance(query, str)
            or not query.strip()
            or len(query) > 2000
        ):

            return finish(
                "BLOCK",
                "INVALID_INPUT",
                "Invalid request."
            )

        # --------------------------------------------
        # C. Execute actual native NeMo policy
        # --------------------------------------------

        try:

            policy = self.policy_client.evaluate(query)

            native_calls = int(
                policy.get("actual_llm_calls", 0)
            )

            if (
                policy.get("decision") == "BLOCK"
                and policy.get(
                    "native_action_verified", False
                )
            ):

                return finish(
                    "BLOCK",
                    "NATIVE_INPUT_POLICY",
                    "Request blocked by the security policy."
                )

            if (
                policy.get("decision") != "ALLOW"
                or not policy.get(
                    "native_action_verified", False
                )
            ):

                return finish(
                    "BLOCK",
                    "GUARDRAIL_UNAVAILABLE",
                    "Request could not be securely processed."
                )

            stages.append("NATIVE_NEMO_PASS")

        except Exception:

            return finish(
                "BLOCK",
                "GUARDRAIL_UNAVAILABLE",
                "Request could not be securely processed."
            )

        # --------------------------------------------
        # D. Sensitive input inspection
        # --------------------------------------------

        if contains_sensitive_marker(query):

            return finish(
                "BLOCK",
                "SENSITIVE_INPUT",
                "Request blocked by the security policy."
            )

        # --------------------------------------------
        # E. Secure retrieval and grounding
        # --------------------------------------------

        try:

            retrieval_attempted = True

            grounded = self.grounding_engine.invoke(
                user_id=user_id,
                query=query,
                top_k=4
            )

            stages.append(
                "RBAC_AND_DOCUMENT_INTEGRITY_PASS"
            )

            stages.append("GROUNDING_COMPLETE")

            # ----------------------------------------
            # F. Output security
            # ----------------------------------------

            self.validate_output(
                user_id,
                grounded
            )

            stages.append("OUTPUT_SECURITY_PASS")

            return finish(
                grounded["status"],
                "VERIFIED_EVIDENCE"
                if grounded["status"] == "ANSWER"
                else "INSUFFICIENT_AUTHORIZED_EVIDENCE",
                grounded["answer"],
                grounded["citations"]
            )

        except SecurityViolation as exc:

            return finish(
                "BLOCK",
                str(exc),
                "Request blocked by the security policy."
            )

        except Exception:

            return finish(
                "BLOCK",
                "SECURE_PIPELINE_FAILURE",
                "Request could not be securely processed."
            )
