"""Tests for QR bridge: URI generation, HTML output, and AuthN8 verification."""

import json
import unittest
from http.server import HTTPServer, BaseHTTPRequestHandler
from threading import Thread
from urllib.parse import urlsplit, parse_qs, unquote

from backend.qr_bridge import (
    generate_otpauth_uri,
    generate_qr_html,
    verify_authn8_import,
)

SEED = "JBSWY3DPEHPK3PXP"


class OtpauthUriTest(unittest.TestCase):
    def test_basic_uri_format(self):
        uri = generate_otpauth_uri("Facebook", "user@example.com", SEED)
        parsed = urlsplit(uri)
        self.assertEqual(parsed.scheme, "otpauth")
        self.assertEqual(parsed.hostname, "totp")
        self.assertIn("Facebook", unquote(parsed.path))
        self.assertIn("user@example.com", unquote(parsed.path))
        params = parse_qs(parsed.query)
        self.assertEqual(params["secret"], [SEED])
        self.assertEqual(params["issuer"], ["Facebook"])
        self.assertEqual(params["digits"], ["6"])
        self.assertEqual(params["period"], ["30"])
        self.assertEqual(params["algorithm"], ["SHA1"])

    def test_custom_parameters(self):
        uri = generate_otpauth_uri("AWS", "root", SEED, digits=8, period=60, algorithm="sha256")
        params = parse_qs(urlsplit(uri).query)
        self.assertEqual(params["digits"], ["8"])
        self.assertEqual(params["period"], ["60"])
        self.assertEqual(params["algorithm"], ["SHA256"])

    def test_special_characters_in_issuer(self):
        uri = generate_otpauth_uri("My App (Test)", "a@b.com", SEED)
        self.assertIn("My%20App%20%28Test%29", uri)


class QrHtmlTest(unittest.TestCase):
    def test_html_contains_qr_image(self):
        uri = generate_otpauth_uri("Facebook", "user@example.com", SEED)
        html = generate_qr_html(uri, "Facebook", "user@example.com")
        self.assertIn("data:image/png;base64,", html)
        self.assertIn("<!DOCTYPE html>", html)

    def test_html_contains_hidden_uri(self):
        uri = generate_otpauth_uri("Facebook", "user@example.com", SEED)
        html = generate_qr_html(uri, "Facebook", "user@example.com")
        self.assertIn('id="otpauth-uri"', html)
        self.assertIn(uri, html)

    def test_secret_only_inside_uri(self):
        uri = generate_otpauth_uri("Facebook", "user@example.com", SEED)
        html = generate_qr_html(uri, "Facebook", "user@example.com")
        # The secret lives only inside the otpauth URI in the hidden div.
        # The QR image is a base64 PNG — the raw secret text does not leak.
        self.assertEqual(html.count(SEED), 1)

    def test_html_shows_issuer_and_account(self):
        uri = generate_otpauth_uri("Google", "admin@corp.com", SEED)
        html = generate_qr_html(uri, "Google", "admin@corp.com")
        self.assertIn("Google", html)
        self.assertIn("admin@corp.com", html)
        self.assertIn("Scan with AuthN8", html)


class VerifyAuthn8Test(unittest.TestCase):
    def setUp(self):
        self.handler_response = {"accounts": []}

        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                auth = self.headers.get("Authorization", "")
                if not auth.startswith("Bearer "):
                    self.send_response(401)
                    self.end_headers()
                    return
                body = json.dumps(parent.handler_response).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()

    @property
    def base(self):
        return f"http://127.0.0.1:{self.port}/api/v1"

    def test_found_account(self):
        self.handler_response = {"accounts": [
            {"name": "Facebook :: user@example.com", "id": "123"},
        ]}
        self.assertTrue(verify_authn8_import(
            "test_key", "Facebook :: user@example.com",
            timeout=3, poll_interval=1, base_url=self.base))

    def test_missing_account(self):
        self.handler_response = {"accounts": [
            {"name": "Google :: other@example.com", "id": "456"},
        ]}
        self.assertFalse(verify_authn8_import(
            "test_key", "Facebook :: user@example.com",
            timeout=2, poll_interval=1, base_url=self.base))

    def test_partial_name_match(self):
        self.handler_response = {"accounts": [
            {"name": "Facebook", "id": "789"},
        ]}
        self.assertTrue(verify_authn8_import(
            "test_key", "Facebook :: user@example.com",
            timeout=2, poll_interval=1, base_url=self.base))
