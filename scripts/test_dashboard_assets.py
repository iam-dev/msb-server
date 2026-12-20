"""Regression tests for the dashboard portion of the packaged CLI smoke test."""

from email.message import Message
from io import BytesIO
import unittest
from unittest.mock import patch

import smoke

ORIGIN = "http://127.0.0.1:8080"
INDEX = b'''<script type="module" src="/assets/app-HASH.js"></script>
<link rel="stylesheet" href="/assets/site-HASH.css">
<div id="root"></div>'''


def response(content_type, body):
    stream = BytesIO(body)
    stream.headers = Message()
    stream.headers["Content-Type"] = content_type
    return stream


class DashboardAssets(unittest.TestCase):
    def setUp(self):
        self.routes = {
            "/": ("text/html", INDEX),
            "/assets/app-HASH.js": ("text/javascript", b"export {};"),
            "/assets/site-HASH.css": ("text/css", b"body{}"),
        }

    def check(self):
        def fetch(url, **kwargs):
            self.assertTrue(url.startswith(ORIGIN + "/"))
            return response(*self.routes[url[len(ORIGIN):]])

        with patch.object(smoke, "urlopen", side_effect=fetch):
            smoke.check_dashboard(ORIGIN)

    def test_release_serves_both_assets(self):
        self.check()

    def test_html_fallback_cannot_stand_in_for_javascript(self):
        self.routes["/assets/app-HASH.js"] = ("text/html", INDEX)
        with self.assertRaises(AssertionError):
            self.check()

    def test_empty_stylesheet_is_rejected(self):
        self.routes["/assets/site-HASH.css"] = ("text/css", b"")
        with self.assertRaises(AssertionError):
            self.check()

    def test_html_shell_alone_is_insufficient(self):
        self.routes["/"] = ("text/html", b'<div id="root"></div>')
        with self.assertRaises(AssertionError):
            self.check()
