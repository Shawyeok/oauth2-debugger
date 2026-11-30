"""Exercise CLI-seeded overrides through the HTTP form and token exchange."""

import http.client
import json
import threading
import unittest
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

from oauth2_debugger import cli, webapp


class FormInputs(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.values = {}
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and "name" in attrs:
            self.values[attrs["name"]] = attrs.get("value", "")


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.discovery_requests += 1
        self._json({
            "authorization_endpoint": self.server.url + "/discovered-authorize",
            "token_endpoint": self.server.url + "/discovered-token",
        })

    def do_POST(self):
        fields = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        self.server.token_requests.append((self.path, fields))
        self._json({"access_token": "test-access-token", "token_type": "Bearer"})

    def _json(self, payload):
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class EndpointOverridesTest(unittest.TestCase):
    def start_server(self, server):
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def cleanup():
            server.shutdown()
            thread.join()
            server.server_close()

        self.addCleanup(cleanup)
        return server

    def test_cli_overrides_and_discovery_fallback(self):
        provider = self.start_server(HTTPServer(("127.0.0.1", 0), Provider))
        provider.url = "http://127.0.0.1:{}".format(provider.server_port)
        provider.token_requests = []
        provider.discovery_requests = 0

        for override_authorize, override_token in ((False, False), (True, False), (False, True), (True, True)):
            with self.subTest(authorize=override_authorize, token=override_token):
                args = ["--issuer", provider.url, "--client-id", "test-client", "--no-browser"]
                if override_authorize:
                    args += ["--authorize-endpoint", provider.url + "/custom-authorize"]
                if override_token:
                    args += ["--token-endpoint", provider.url + "/custom-token"]
                with patch.object(webapp, "run") as run:
                    self.assertEqual(cli.main(args), 0)
                defaults = run.call_args.kwargs["defaults"]
                server = self.start_server(webapp.DebuggerServer(("127.0.0.1", 0), webapp.Handler, defaults))

                conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
                self.addCleanup(conn.close)
                conn.request("GET", "/")
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                form = FormInputs(response.read().decode()).values
                self.assertEqual(form["authorize_endpoint"], provider.url + "/custom-authorize" if override_authorize else "")
                self.assertEqual(form["token_endpoint"], provider.url + "/custom-token" if override_token else "")
                form.update(pkce_method="S256", verify_jwks="no")
                discoveries_before_start = provider.discovery_requests
                conn.request("POST", "/start", urlencode(form), {"Content-Type": "application/x-www-form-urlencoded"})
                response = conn.getresponse()
                self.assertEqual(response.status, 302)
                location = urlsplit(response.getheader("Location"))
                response.read()
                self.assertEqual(location.path, "/custom-authorize" if override_authorize else "/discovered-authorize")
                if override_authorize and override_token:
                    self.assertEqual(provider.discovery_requests, discoveries_before_start)
                query = parse_qs(location.query)
                self.assertEqual(query["client_id"], ["test-client"])
                self.assertEqual(query["code_challenge_method"], ["S256"])

                conn.request("GET", "/callback?" + urlencode({"code": "test-code", "state": query["state"][0]}))
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                self.assertIn("Authorization complete", response.read().decode())
                token_path, token_fields = provider.token_requests[-1]
                self.assertEqual(token_path, "/custom-token" if override_token else "/discovered-token")
                self.assertEqual(token_fields["code"], ["test-code"])
                self.assertEqual(token_fields["redirect_uri"], query["redirect_uri"])
                self.assertIn("code_verifier", token_fields)


if __name__ == "__main__":
    unittest.main()
