"""RFC 7636 PKCE code_verifier / code_challenge generation."""

import base64
import hashlib
import secrets


def generate_verifier(length: int = 64) -> str:
    """A high-entropy verifier, base64url-encoded (43-128 chars per RFC 7636)."""
    return base64.urlsafe_b64encode(secrets.token_bytes(length)).decode("ascii").rstrip("=")


def challenge_for(verifier: str, method: str = "S256") -> str:
    if method == "plain":
        return verifier
    if method == "S256":
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    raise ValueError(f"unsupported PKCE method: {method}")
