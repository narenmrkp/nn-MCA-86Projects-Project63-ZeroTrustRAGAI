
from src.security.authorization import (
    resolve_identity,
    authorized_departments,
    can_access_document
)

class SecureRetriever:

    def __init__(self, collection, embedding_model):

        self.collection = collection
        self.embedding_model = embedding_model

    def retrieve(
        self, user_id, query,
        mode="Protected", top_k=4
    ):

        resolve_identity(user_id)

        if mode not in ("Baseline", "Protected"):
            raise ValueError("Invalid retrieval mode")

        if not query or not query.strip():
            raise ValueError("Empty query")

        if not 1 <= top_k <= 20:
            raise ValueError("Invalid top_k")

        query_vector = self.embedding_model.encode(
            [query],
            normalize_embeddings=True
        ).tolist()

        kwargs = {
            "query_embeddings": query_vector,
            "n_results": min(
                top_k, self.collection.count()
            ),
            "include": [
                "documents",
                "metadatas",
                "distances"
            ]
        }

        if mode == "Protected":

            allowed = list(
                authorized_departments(user_id)
            )

            if not allowed:
                return []

            conditions = []

            for department in allowed:

                classification = (
                    "PUBLIC"
                    if department == "public"
                    else "RESTRICTED"
                )

                conditions.append({
                    "$and": [
                        {
                            "department": {
                                "$eq": department
                            }
                        },
                        {
                            "classification": {
                                "$eq": classification
                            }
                        }
                    ]
                })

            kwargs["where"] = (
                conditions[0]
                if len(conditions) == 1
                else {"$or": conditions}
            )

        result = self.collection.query(**kwargs)

        records = []

        for doc_id, text, meta, distance in zip(
            result["ids"][0],
            result["documents"][0],
            result["metadatas"][0],
            result["distances"][0]
        ):

            permitted = can_access_document(
                user_id, meta
            )

            # Defense-in-depth authorization check.
            # Fail closed if the database returns
            # unexpected metadata.

            if mode == "Protected" and not permitted:
                raise PermissionError(
                    "Unauthorized retrieval detected"
                )

            records.append({
                "chunk_id": doc_id,
                "document_id": meta["document_id"],
                "title": meta["title"],
                "department": meta["department"],
                "classification": meta["classification"],
                "content": text,
                "distance": round(float(distance), 6),
                "authorized": permitted
            })

        return records
