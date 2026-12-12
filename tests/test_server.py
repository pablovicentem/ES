import http.client
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

_DATA = tempfile.TemporaryDirectory()
os.environ["ESLENS_DATA_DIR"] = _DATA.name

import server  # noqa: E402  (data dir must be set before import)
import ssh_sources  # noqa: E402
from manage_users import ask_password
from auth_store import UserStore, hash_password, verify_password

PASSWORD = "Sup3rSecretPass!"


class AuthStoreTest(unittest.TestCase):
    def test_hash_roundtrip_and_wrong_password(self):
        h = hash_password(PASSWORD, iterations=1000)
        self.assertTrue(verify_password(PASSWORD, h))
        self.assertFalse(verify_password("nope", h))
        self.assertFalse(verify_password(PASSWORD, "garbage"))

    def test_password_prompt_accepts_pin_and_long_password(self):
        for password in ("0042", PASSWORD):
            with self.subTest(password=password), patch("manage_users.getpass.getpass", side_effect=[password, password]):
                self.assertEqual(ask_password(), password)

    def test_password_prompt_rejects_short_non_pin_and_mismatch(self):
        for password in ("123", "12345", "12ab", "１２３４"):
            with self.subTest(password=password), patch("manage_users.getpass.getpass", return_value=password):
                with self.assertRaises(SystemExit):
                    ask_password()
        with patch("manage_users.getpass.getpass", side_effect=["0042", "0043"]):
            with self.assertRaises(SystemExit):
                ask_password()


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.store = UserStore(Path(cls.tmp.name) / "users.json")
        cls.store.set_password("alice", PASSWORD, create=True)
        cls.httpd = server.build_server("127.0.0.1", 0, users=cls.store)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.tmp.cleanup()

    def setUp(self):
        server.Handler.limiter = server.RateLimiter()

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port)
        h = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=h)
        resp = conn.getresponse()
        payload = resp.read()
        conn.close()
        return resp, payload

    def login(self, user="alice", pw=PASSWORD):
        resp, _ = self.req("POST", "/api/login", {"username": user, "password": pw})
        cookie = resp.getheader("Set-Cookie")
        return resp.status, cookie

    def test_app_requires_login(self):
        resp, _ = self.req("GET", "/app/")
        self.assertEqual(resp.status, 302)
        self.assertEqual(resp.getheader("Location"), "/login")
        resp, _ = self.req("GET", "/api/me")
        self.assertEqual(resp.status, 401)

    def test_login_sets_hardened_cookie_and_grants_access(self):
        status, raw_cookie = self.login()
        self.assertEqual(status, 200)
        for flag in ("HttpOnly", "SameSite=Strict"):
            self.assertIn(flag, raw_cookie)
        cookie = raw_cookie.split(";")[0]
        _, body = self.req("GET", "/api/me", headers={"Cookie": cookie})
        self.assertEqual(json.loads(body)["user"], "alice")
        resp, _ = self.req("GET", "/app/", headers={"Cookie": cookie})
        self.assertEqual(resp.status, 200)
        self.assertIn("script-src 'self'", resp.getheader("Content-Security-Policy"))

    def test_login_with_four_digit_pin(self):
        with patch("manage_users.getpass.getpass", side_effect=["0042", "0042"]):
            self.store.set_password("pin-user", ask_password(), create=True)
        try:
            self.assertEqual(self.login("pin-user", "0042")[0], 200)
            self.assertEqual(self.login("pin-user", "42")[0], 401)
        finally:
            self.store.delete("pin-user")

    def test_wrong_password_and_rate_limit(self):
        for _ in range(server.MAX_FAILS):
            self.assertEqual(self.login(pw="bad")[0], 401)
        self.assertEqual(self.login()[0], 429)

    def test_cross_origin_login_rejected(self):
        resp, _ = self.req("POST", "/api/login", {"username": "alice", "password": PASSWORD}, {"Origin": "http://evil.example"})
        self.assertEqual(resp.status, 403)

    def test_logout_invalidates_session(self):
        cookie = self.login()[1].split(";")[0]
        self.req("POST", "/api/logout", headers={"Cookie": cookie})
        resp, _ = self.req("GET", "/api/me", headers={"Cookie": cookie})
        self.assertEqual(resp.status, 401)

    def test_deleted_user_loses_access(self):
        self.store.set_password("bob", PASSWORD, create=True)
        cookie = self.login("bob")[1].split(";")[0]
        self.store.delete("bob")
        resp, _ = self.req("GET", "/api/me", headers={"Cookie": cookie})
        self.assertEqual(resp.status, 401)

    def test_path_traversal_blocked(self):
        cookie = self.login()[1].split(";")[0]
        for p in ("/app/../server.py", "/app/%2e%2e/server.py", "/public/../data/users.json", "/app/../auth_store.py"):
            resp, _ = self.req("GET", p, headers={"Cookie": cookie})
            self.assertEqual(resp.status, 404, p)

    def test_sources_api_requires_login(self):
        resp, _ = self.req("GET", "/api/sources")
        self.assertEqual(resp.status, 401)
        resp, _ = self.req("POST", "/api/sources/save", {"host": "h", "user": "u", "paths": ["/var/log/es.log"]})
        self.assertEqual(resp.status, 401)

    def test_source_validation_rejects_shell_injection(self):
        cookie = self.login()[1].split(";")[0]
        for bad in ["/var/log/$(id).log", "/var/log/a;rm -rf ~", "relative/es.log", "/var/log/`id`"]:
            resp, body = self.req("POST", "/api/sources/save", {"host": "es1", "user": "u", "paths": [bad]}, {"Cookie": cookie})
            self.assertEqual(resp.status, 400, bad)
        resp, body = self.req("POST", "/api/sources/save", {"host": "-oProxyCommand=x", "user": "u", "paths": ["/var/log/es.log"]}, {"Cookie": cookie})
        self.assertEqual(resp.status, 400)
        resp, body = self.req("POST", "/api/sources/save", {"name": "ES", "host": "es1.local", "user": "ops", "paths": ["/var/log/es/es.log*"]}, {"Cookie": cookie})
        self.assertEqual(resp.status, 200)
        sid = json.loads(body)["source"]["id"]
        resp, body = self.req("POST", "/api/sources/sync", {"id": sid, "paths": ["/etc/passwd"]}, {"Cookie": cookie})
        self.assertEqual(resp.status, 400)

    def test_cache_served_with_ranges_only_for_indexed_files(self):
        cookie = self.login()[1].split(";")[0]
        sid = "a1b2c3d4e5f6"
        d = Path(ssh_sources.CACHE_DIR) / sid
        d.mkdir(parents=True, exist_ok=True)
        (d / "es.log__1").write_bytes(b"0123456789")
        (d / "index.json").write_text(json.dumps({"es.log__1": {"rpath": "/x/es.log", "inode": "1", "size": 10}}))
        resp, body = self.req("GET", f"/api/cache/{sid}/es.log__1", headers={"Cookie": cookie, "Range": "bytes=3-6"})
        self.assertEqual((resp.status, body), (206, b"3456"))
        self.assertEqual(resp.getheader("Content-Range"), "bytes 3-6/10")
        resp, body = self.req("GET", f"/api/cache/{sid}/es.log__1", headers={"Cookie": cookie, "Range": "bytes=8-"})
        self.assertEqual(body, b"89")
        resp, _ = self.req("GET", f"/api/cache/{sid}/index.json", headers={"Cookie": cookie})
        self.assertEqual(resp.status, 400)
        resp, _ = self.req("GET", f"/api/cache/{sid}/es.log__1")
        self.assertEqual(resp.status, 401)


if __name__ == "__main__":
    unittest.main()
