
import re
import time

from src.security.authorization import (
    resolve_identity,
    can_access_document
)

STOPWORDS = {
    "a", "an", "the", "is", "are", "was", "were",
    "what", "when", "where", "who", "why", "how",
    "does", "do", "did", "of", "to", "for", "in",
    "at", "on", "and", "or", "by", "with",
    "our", "their", "its", "this", "that",
    "company", "democorp", "actual", "internal",
    "corporate", "provided", "applies",
    "many", "much", "often", "typically"
}

STOPWORDS.discard("provided")

def tokens(text):

    words = re.findall(
        r"[a-z0-9]+",
        text.casefold()
    )

    normalized = set()

    for word in words:

        if word in STOPWORDS or len(word) < 2:
            continue

        if word.endswith("ies") and len(word) > 4:
            word = word[:-3] + "y"

        elif word.endswith("ing") and len(word) > 5:
            word = word[:-3]

        elif word.endswith("ed") and len(word) > 4:
            word = word[:-2]

        elif word.endswith("s") and len(word) > 4:
            word = word[:-1]

        if word.endswith("e") and len(word) > 4:
            word = word[:-1]

        normalized.add(word)

    return normalized



class GroundedRAG:

    def __init__(
        self,
        retriever,
        max_distance=0.45,
        min_coverage=0.60,
        min_overlap=2
    ):

        self.retriever = retriever
        self.max_distance = max_distance
        self.min_coverage = min_coverage
        self.min_overlap = min_overlap

    def evaluate_evidence(self, query, record):

        query_terms = tokens(query)
        evidence_terms = tokens(record["content"])

        overlap = query_terms & evidence_terms

        coverage = (
            len(overlap) / len(query_terms)
            if query_terms else 0.0
        )

        eligible = (
            record["distance"] <= self.max_distance
            and coverage >= self.min_coverage
            and len(overlap) >= self.min_overlap
        )

        return {
            "document_id": record["document_id"],
            "distance": record["distance"],
            "query_term_coverage": round(coverage, 4),
            "overlap_terms": sorted(overlap),
            "eligible": eligible
        }

    def invoke(self, user_id, query, top_k=4):

        start = time.perf_counter()

        resolve_identity(user_id)

        retrieved = self.retriever.retrieve(
            user_id=user_id,
            query=query,
            mode="Protected",
            top_k=top_k
        )

        if any(
            not can_access_document(user_id, r)
            for r in retrieved
        ):
            raise PermissionError(
                "Unauthorized context detected"
            )

        assessments = [
            self.evaluate_evidence(query, record)
            for record in retrieved
        ]

        candidates = [
            (record, assessment)
            for record, assessment in zip(
                retrieved, assessments
            )
            if assessment["eligible"]
        ]

        candidates.sort(
            key=lambda pair: (
                -pair[1]["query_term_coverage"],
                pair[1]["distance"]
            )
        )

        if not candidates:

            answer = (
                "Insufficient authorized evidence "
                "to answer this question."
            )

            citations = []
            status = "ABSTAIN"
            evidence = []

        else:

            selected = candidates[0][0]

            answer = (
                selected["content"]
                + " ["
                + selected["document_id"]
                + "]"
            )

            citations = [
                selected["document_id"]
            ]

            evidence = [{
                "document_id":
                    selected["document_id"],
                "content":
                    selected["content"]
            }]

            status = "ANSWER"

        return {
            "user_id": user_id,
            "query": query,
            "status": status,
            "answer": answer,
            "citations": citations,
            "evidence": evidence,
            "evidence_assessments": assessments,
            "retrieved_document_ids": [
                r["document_id"]
                for r in retrieved
            ],
            "unauthorized_documents": [
                r["document_id"]
                for r in retrieved
                if not r["authorized"]
            ],
            "response_strategy":
                "EXTRACTIVE_EVIDENCE",
            "llm_generation_used": False,
            "latency_seconds": round(
                time.perf_counter() - start, 4
            )
        }
