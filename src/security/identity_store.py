
import hmac
import time
import secrets
import hashlib
import threading

from src.security.authorization import (
    resolve_identity
)


class IdentityStore:

    def __init__(self):

        self.sessions = {}
        self.lock = threading.Lock()

    @staticmethod
    def digest(token):

        return hashlib.sha256(
            token.encode("utf-8")
        ).hexdigest()

    def issue_token(
        self,
        user_id,
        ttl_seconds=3600
    ):

        # Trusted administrative operation only.
        # Do not expose this method publicly.

        resolve_identity(user_id)

        token = secrets.token_urlsafe(32)

        with self.lock:

            self.sessions[self.digest(token)] = {
                "user_id": user_id,
                "expires_at":
                    time.time() + ttl_seconds
            }

        return token

    def authenticate(self, token):

        if not isinstance(token, str):
            raise PermissionError(
                "Authentication required"
            )

        if not token or len(token) > 512:
            raise PermissionError(
                "Invalid credentials"
            )

        digest = self.digest(token)

        with self.lock:

            session = self.sessions.get(digest)

            if not session:
                raise PermissionError(
                    "Invalid credentials"
                )

            if time.time() >= session["expires_at"]:

                self.sessions.pop(digest, None)

                raise PermissionError(
                    "Session expired"
                )

            user_id = session["user_id"]

        resolve_identity(user_id)

        return user_id

    def revoke(self, token):

        with self.lock:

            self.sessions.pop(
                self.digest(token),
                None
            )
