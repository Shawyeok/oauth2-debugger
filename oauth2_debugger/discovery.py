"""Fetch OIDC / RFC 8414 OAuth2 discovery metadata."""

import json
import urllib.request


def fetch_metadata(issuer: str) -> dict:
    issuer = issuer.rstrip("/")
    last_error = None
    for suffix in ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"):
        url = issuer + suffix
        try:
            with urllib.request.urlopen(url, timeout=10) as resp:
                return json.load(resp)
        except Exception as exc:  # noqa: BLE001 - fall through and try the next discovery doc
            last_error = exc
    raise RuntimeError(f"could not fetch discovery metadata from {issuer}: {last_error}")
