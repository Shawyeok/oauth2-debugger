"""Decode (and optionally verify) JWTs without a heavy JOSE dependency."""

import base64
import json
import urllib.request
from typing import Tuple


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded)


def decode(token: str) -> Tuple[dict, dict]:
    header_b64, payload_b64, _sig = token.split(".")
    header = json.loads(_b64url_decode(header_b64))
    payload = json.loads(_b64url_decode(payload_b64))
    return header, payload


def verify_signature(token: str, jwks_uri: str) -> bool:
    """Best-effort RS256 verification against a JWKS endpoint. Requires `cryptography`."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise RuntimeError(
            "signature verification requires the 'cryptography' package "
            "(pip install 'oauth2-debugger[verify]')"
        ) from exc

    header_b64, payload_b64, sig_b64 = token.split(".")
    header = json.loads(_b64url_decode(header_b64))
    if header.get("alg") != "RS256":
        raise RuntimeError(f"only RS256 verification is supported (token uses {header.get('alg')})")

    with urllib.request.urlopen(jwks_uri, timeout=10) as resp:
        jwks = json.load(resp)
    key = next((k for k in jwks["keys"] if k["kid"] == header.get("kid")), None)
    if key is None:
        raise RuntimeError(f"no key with kid={header.get('kid')!r} found at {jwks_uri}")

    n = int.from_bytes(_b64url_decode(key["n"]), "big")
    e = int.from_bytes(_b64url_decode(key["e"]), "big")
    public_key = rsa.RSAPublicNumbers(e, n).public_key()
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = _b64url_decode(sig_b64)
    try:
        public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False
