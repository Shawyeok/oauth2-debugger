"""Entry point: starts the local web app for driving OAuth2/OIDC Authorization Code
(+ PKCE) flows. Client ID, scope, issuer, and PKCE method are all configured on the
page itself (http://127.0.0.1:<port>/) rather than as required CLI flags -- the flags
below only seed the form's defaults / control how the local server itself runs.
"""

import argparse
import sys
from typing import List, Optional

from . import webapp

DEFAULT_ISSUER = "https://auth.example.com"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oauth2-debugger",
        description=(
            "Local web app for driving an OAuth2/OIDC Authorization Code (+ PKCE) flow against a "
            "real authorization server. Configure client_id/scope/issuer on the page it opens."
        ),
    )
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind the local web app to (default: 127.0.0.1)")
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Port to bind the local web app to (default: 0 = OS-assigned ephemeral port, to avoid "
        "colliding with whatever else is already running on your machine). Loopback redirect_uris "
        "match on host+path regardless of port (RFC 8252), so any port works against a "
        "spec-compliant authorization server. Pass a fixed port if you want a bookmarkable URL.",
    )
    parser.add_argument("--issuer", default=DEFAULT_ISSUER, help=f"Default issuer shown on the form (default: {DEFAULT_ISSUER})")
    parser.add_argument(
        "--authorize-endpoint", default="", metavar="URL",
        help="Authorization endpoint override shown on the form (takes precedence over discovery)",
    )
    parser.add_argument(
        "--token-endpoint", default="", metavar="URL",
        help="Token endpoint override shown on the form (takes precedence over discovery)",
    )
    parser.add_argument("--client-id", default="", help="Default client_id shown on the form")
    parser.add_argument("--scope", default="openid", help="Default scope shown on the form")
    parser.add_argument(
        "--pkce-method",
        choices=["S256", "plain", "none"],
        default="S256",
        help="Default PKCE method shown on the form (default: S256)",
    )
    parser.add_argument(
        "--no-verify-jwks",
        action="store_true",
        help="Default the 'verify JWT signatures' toggle to off (it's on by default)",
    )
    parser.add_argument("--no-browser", action="store_true", help="Don't auto-open the form page in a browser")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    defaults = {
        "issuer": args.issuer,
        "client_id": args.client_id,
        "scope": args.scope,
        "pkce_method": args.pkce_method,
        "verify_jwks": "no" if args.no_verify_jwks else "yes",
        "authorize_endpoint": args.authorize_endpoint,
        "token_endpoint": args.token_endpoint,
    }
    try:
        webapp.run(host=args.host, port=args.port, defaults=defaults, open_browser=not args.no_browser)
    except OSError as exc:
        print(f"error: could not bind {args.host}:{args.port}: {exc}", file=sys.stderr)
        print("       try a different --port, or --port 0 for an OS-assigned one.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
