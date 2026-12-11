import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

import server
from auth_store import UserStore, hash_password, verify_password

PASSWORD = "Sup3rSecretPass!"


class AuthStoreTest(unittest.TestCase):
    def test_hash_roundtrip_and_wrong_password(self):
        h = hash_password(PASSWORD, iterations=1000)
        self.assertTrue(verify_password(PASSWORD, h))
        self.assertFalse(verify_password("nope", h))
        self.assertFalse(verify_password(PASSWORD, "garbage"))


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


if __name__ == "__main__":
    unittest.main()
