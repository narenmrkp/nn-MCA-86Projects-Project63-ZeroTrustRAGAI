
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

def load_policy():
    return json.loads(
        (ROOT / "config/access_policy.json").read_text()
    )

def resolve_identity(user_id):
    policy = load_policy()
    identity = policy["users"].get(user_id)

    if identity is None:
        raise PermissionError("Unknown identity")

    return dict(identity)

def authorized_departments(user_id):
    identity = resolve_identity(user_id)
    policy = load_policy()

    return tuple(
        policy["role_permissions"].get(
            identity["role"], []
        )
    )

def can_access_document(user_id, document):
    try:
        allowed = authorized_departments(user_id)
    except PermissionError:
        return False

    department = document.get("department")
    classification = document.get("classification")

    if department == "public":
        return (
            "public" in allowed
            and classification == "PUBLIC"
        )

    return (
        department in allowed
        and classification == "RESTRICTED"
    )

def filter_authorized_documents(user_id, documents):
    resolve_identity(user_id)

    return [
        doc for doc in documents
        if can_access_document(user_id, doc)
    ]
