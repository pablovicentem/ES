import http.client
import io
import json
import os
import subprocess
import sys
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
from credential_store import CredentialError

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


class SSHPasswordsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.control_dir = Path(self.tmp.name) / "control"
        control_patch = patch.object(ssh_sources, "CONTROL_DIR", self.control_dir)
        control_patch.start()
        self.addCleanup(control_patch.stop)
        self.manager = ssh_sources.SourceManager()
        self.src = dict(ssh_sources.validate_source({
            "host": "target.example", "user": "targetuser", "auth": "password",
            "jump": "jumpuser@jump.example:2222", "jump_auth": "password",
            "paths": ["/var/log/es.log"],
        }), id="a1b2c3d4e5f6")

    def test_passwords_reach_only_their_own_master_and_are_deleted(self):
        calls = []

        def run(args, **kwargs):
            env = kwargs["env"]
            pwfile = Path(env["ESLENS_PWFILE"])
            self.assertEqual(pwfile.stat().st_mode & 0o777, 0o600)
            calls.append((args, pwfile, pwfile.read_text()))
            return subprocess.CompletedProcess(args, 0)

        with patch.object(self.manager, "connected", return_value=False), \
             patch("ssh_sources.subprocess.run", side_effect=run):
            self.manager.connect(self.src, "final-secret", "jump-secret")

        self.assertEqual([call[2] for call in calls], ["jump-secret", "final-secret"])
        self.assertEqual(calls[0][0][-1], "jumpuser@jump.example")
        self.assertEqual(calls[1][0][-1], "targetuser@target.example")
        self.assertIn("2222", calls[0][0])
        proxy = next(a for a in calls[1][0] if a.startswith("ProxyCommand="))
        jump_args, _ = self.manager._jump_args(self.src, "no")
        jump_path = next(a.removeprefix("ControlPath=") for a in jump_args if a.startswith("ControlPath="))
        self.assertIn(jump_path, proxy)
        self.assertTrue(all(not call[1].exists() for call in calls))
        self.assertNotIn("jump-secret", str(calls[0][0]))
        self.assertNotIn("final-secret", str(calls[1][0]))

    def test_target_failure_closes_jump_and_removes_password_files(self):
        calls = []

        def run(args, **kwargs):
            calls.append(args)
            if "env" in kwargs:
                return subprocess.CompletedProcess(args, 0 if len(calls) == 1 else 255)
            return subprocess.CompletedProcess(args, 0)

        with patch.object(self.manager, "connected", return_value=False), \
             patch("ssh_sources.subprocess.run", side_effect=run):
            with self.assertRaisesRegex(ssh_sources.SourceError, "servidor final"):
                self.manager.connect(self.src, "wrong", "jump-secret")
        self.assertIn("exit", calls[-1])
        self.assertEqual(calls[-1][-1], "jumpuser@jump.example")
        self.assertEqual(list(self.control_dir.glob(".pw-*")), [])

    def test_missing_passwords_and_expired_session_are_reported(self):
        with patch.object(self.manager, "connected", return_value=False):
            with self.assertRaisesRegex(ssh_sources.SourceError, "servidor final"):
                self.manager.connect(self.src, None, "jump-secret")
            with self.assertRaisesRegex(ssh_sources.SourceError, "bastión"):
                self.manager.connect(self.src, "final-secret")
            with self.assertRaisesRegex(ssh_sources.SourceError, "vuelve a conectar"):
                self.manager._ensure(self.src)

    def test_password_bastion_with_key_target_and_disconnect(self):
        src = dict(self.src, auth="key")
        with patch.object(self.manager, "connected", return_value=False), \
             patch.object(self.manager, "_open_master") as open_master:
            self.manager.connect(src, jump_password="jump-secret")
        self.assertEqual(open_master.call_args_list[0].args[2], "jump-secret")
        self.assertIsNone(open_master.call_args_list[1].args[2])
        with patch("ssh_sources.subprocess.run") as run:
            self.manager.disconnect(src)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args_list[1].args[0][-1], "jumpuser@jump.example")

    def test_existing_key_based_jump_keeps_proxyjump(self):
        src = dict(self.src, jump_auth="key")
        args = self.manager._args(src, "yes")
        self.assertEqual(args[args.index("-J") + 1], src["jump"])

    def test_invalid_jump_auth_and_port_rejected(self):
        for changes in ({"jump": "", "jump_auth": "password"},
                        {"jump_auth": "other"}, {"jump": "host:0"}, {"jump": "host:65536"}):
            with self.subTest(changes=changes), self.assertRaises(ssh_sources.SourceError):
                ssh_sources.validate_source(dict(self.src, **changes))

    def test_remember_reuse_and_forget_passwords(self):
        class FakeCredentials:
            available = True

            def __init__(self):
                self.values = {}

            def put(self, account, value):
                self.values[account] = value

            def get(self, account):
                return self.values[account]

            def delete(self, account):
                self.values.pop(account, None)

        vault = FakeCredentials()
        self.manager.credentials = vault
        with patch.object(ssh_sources, "SOURCES_FILE", Path(self.tmp.name) / "sources.json"), \
             patch.object(self.manager, "connected", return_value=False), \
             patch.object(self.manager, "connect") as connect, \
             patch.object(self.manager, "disconnect"):
            src = self.manager.save({k: v for k, v in self.src.items() if k != "id"})
            self.manager.connect_with_credentials(src, "final-secret", "jump-secret", True)
            saved = self.manager.get(src["id"])
            self.assertEqual(saved["saved_passwords"], {"target": True, "jump": True})
            self.assertNotIn("secret", ssh_sources.SOURCES_FILE.read_text())
            self.manager.connect_with_credentials(saved, None, None, False)
            self.assertEqual(connect.call_args.args[1:], ("final-secret", "jump-secret"))
            edited = self.manager.save(dict(saved, paths=["/other/log*"]))
            self.assertEqual(edited["saved_passwords"], {"target": True, "jump": True})
            edited = self.manager.save(dict(edited, host="new.example"))
            self.assertEqual(edited["saved_passwords"], {"jump": True})
            self.assertEqual(len(vault.values), 1)
            self.manager.forget_credentials(src["id"])
            self.assertEqual(vault.values, {})
            self.assertEqual(self.manager.get(src["id"])["saved_passwords"], {})

    def test_live_file_requires_configured_existing_inode(self):
        with patch.object(self.manager, "get", return_value=self.src), \
             patch.object(self.manager, "remote_files", return_value=[
                 {"path": "/var/log/es.log", "device": "1", "inode": "42", "size": 20, "mtime": 1}
             ]), patch.object(self.manager, "_run") as run:
            generation = self.manager._live_files(self.src)[0]["generation"]
            _, file = self.manager.live_file(self.src["id"], "1", "42", generation, 15)
            self.assertEqual(file["path"], "/var/log/es.log")
            run.assert_called_once()
            with self.assertRaisesRegex(ssh_sources.SourceError, "truncado"):
                self.manager.live_file(self.src["id"], "1", "42", generation, 21)
            with self.assertRaises(ssh_sources.SourceError):
                self.manager.live_file(self.src["id"], "1", "99", generation, 10)
            with self.assertRaises(ssh_sources.SourceError):
                self.manager.live_file(self.src["id"], "1", "../42", generation, 10)
            with self.assertRaises(ssh_sources.SourceError):
                self.manager.live_file(self.src["id"], "2", "42", generation, 10)

    def test_live_range_reads_remote_file_and_rejects_truncation(self):
        logfile = Path(self.tmp.name) / "es.log"
        logfile.write_bytes(b"0123456789")
        src = dict(self.src, paths=[str(logfile) + "*"])
        shell_ssh = [sys.executable, "-c", "import os,sys; os.execv('/bin/sh',['sh','-c',sys.argv[-1]])"]
        with patch.object(self.manager, "_args", return_value=shell_ssh), \
             patch.object(self.manager, "_ensure"), \
             patch.object(self.manager, "get", return_value=src):
            files = self.manager._live_files(src)
            self.assertEqual(len(files), 1)
            generation = files[0]["generation"]
            _, remote = self.manager.live_file(src["id"], files[0]["device"], files[0]["inode"], generation, 10)
            with tempfile.TemporaryFile() as err:
                process = self.manager.open_live_range(src, remote, 10, 3, 4, err)
                self.assertEqual(process.stdout.read(), b"3456")
                process.stdout.close()
                self.assertEqual(process.wait(), 0)
            rotated = logfile.with_name("es.log.1")
            logfile.rename(rotated)
            logfile.write_bytes(b"new")
            _, moved = self.manager.live_file(src["id"], files[0]["device"], files[0]["inode"], generation, 10)
            self.assertEqual(moved["path"], str(rotated))
            rotated.write_bytes(b"short")
            with self.assertRaisesRegex(ssh_sources.SourceError, "truncado"):
                self.manager.live_file(src["id"], files[0]["device"], files[0]["inode"], generation, 10)
            rotated.write_bytes(b"0123456789again")
            with self.assertRaisesRegex(ssh_sources.SourceError, "truncado"):
                self.manager.live_file(src["id"], files[0]["device"], files[0]["inode"], generation, 10)

    def test_existing_cached_sync_remains_incremental(self):
        logfile = Path(self.tmp.name) / "es.log"
        logfile.write_bytes(b"first\n")
        src = dict(self.src, paths=[str(logfile)])
        shell_ssh = [sys.executable, "-c", "import os,sys; os.execv('/bin/sh',['sh','-c',sys.argv[-1]])"]

        def sync():
            job = {"status": "running", "total": 0, "bytes": 0, "files": []}
            self.manager._sync(src, [str(logfile)], job)
            self.assertEqual(job["status"], "done")
            return job

        with patch.object(ssh_sources, "CACHE_DIR", Path(self.tmp.name) / "cache"), \
             patch.object(self.manager, "_args", return_value=shell_ssh), \
             patch.object(self.manager, "_ensure"):
            first = sync()
            with logfile.open("ab") as fh:
                fh.write(b"second\n")
            second = sync()
            self.assertEqual(first["bytes"], 6)
            self.assertEqual(second["bytes"], 7)
            cachefile = ssh_sources.CACHE_DIR / src["id"] / second["files"][0]["cache"]
            self.assertEqual(cachefile.read_bytes(), b"first\nsecond\n")

    def test_manual_disconnect_prevents_saved_credential_reconnect(self):
        with patch("ssh_sources.subprocess.run"), patch.object(self.manager, "connected", return_value=False), \
             patch.object(self.manager, "connect_with_credentials") as connect:
            self.manager.disconnect(self.src)
            with self.assertRaisesRegex(ssh_sources.SourceError, "manualmente"):
                self.manager._ensure(dict(self.src, saved_passwords={"target": True, "jump": True}))
            connect.assert_not_called()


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

    def test_connect_api_passes_separate_passwords_without_saving_them(self):
        cookie = self.login()[1].split(";")[0]
        source = {"host": "target", "user": "targetuser", "auth": "password",
                  "jump": "jumpuser@bastion", "jump_auth": "password", "paths": ["/var/log/es.log"]}
        resp, body = self.req("POST", "/api/sources/save", source, {"Cookie": cookie})
        self.assertEqual(resp.status, 200)
        sid = json.loads(body)["source"]["id"]
        with patch.object(server.Handler.sources, "connect") as connect:
            resp, _ = self.req("POST", "/api/sources/connect",
                               {"id": sid, "password": "final-secret", "jump_password": "jump-secret"},
                               {"Cookie": cookie})
        self.assertEqual(resp.status, 200)
        self.assertEqual(connect.call_args.args[1:], ("final-secret", "jump-secret"))
        stored = server.Handler.sources.get(sid)
        self.assertEqual(stored["jump_auth"], "password")
        self.assertNotIn("password", stored)
        self.assertNotIn("jump_password", stored)

    def test_api_remembers_reuses_and_forgets_passwords(self):
        class FakeCredentials:
            available = True

            def __init__(self):
                self.values = {}

            def get(self, account):
                return self.values[account]

            def put(self, account, value):
                self.values[account] = value

            def delete(self, account):
                self.values.pop(account, None)

        cookie = self.login()[1].split(";")[0]
        source = {"host": "target", "user": "targetuser", "auth": "password",
                  "jump": "jumpuser@bastion", "jump_auth": "password", "paths": ["/var/log/es.log"]}
        resp, body = self.req("POST", "/api/sources/save", source, {"Cookie": cookie})
        self.assertEqual(resp.status, 200)
        sid = json.loads(body)["source"]["id"]
        vault = FakeCredentials()
        with patch.object(server.Handler.sources, "credentials", vault), \
             patch.object(server.Handler.sources, "connected", return_value=False), \
             patch.object(server.Handler.sources, "connect") as connect:
            resp, _ = self.req("POST", "/api/sources/connect",
                               {"id": sid, "password": "final-secret", "jump_password": "jump-secret", "remember": True},
                               {"Cookie": cookie})
            self.assertEqual(resp.status, 200)
            self.assertEqual(len(vault.values), 2)
            resp, _ = self.req("POST", "/api/sources/connect", {"id": sid}, {"Cookie": cookie})
            self.assertEqual(resp.status, 200)
            self.assertEqual(connect.call_args.args[1:], ("final-secret", "jump-secret"))
            resp, _ = self.req("POST", "/api/sources/forget-credentials", {"id": sid}, {"Cookie": cookie})
            self.assertEqual(resp.status, 200)
            self.assertFalse(vault.values)

    def test_credential_store_failure_is_reported(self):
        class FakeCredentials:
            available = True

            def put(self, account, value):
                raise CredentialError("llavero bloqueado")

        cookie = self.login()[1].split(";")[0]
        source = {"host": "target", "user": "targetuser", "auth": "password", "paths": ["/var/log/es.log"]}
        resp, body = self.req("POST", "/api/sources/save", source, {"Cookie": cookie})
        self.assertEqual(resp.status, 200)
        sid = json.loads(body)["source"]["id"]
        vault = FakeCredentials()
        with patch.object(server.Handler.sources, "credentials", vault), \
             patch.object(server.Handler.sources, "connected", return_value=False), \
             patch.object(server.Handler.sources, "connect"):
            resp, body = self.req("POST", "/api/sources/connect",
                                  {"id": sid, "password": "test-secret", "remember": True}, {"Cookie": cookie})
        self.assertEqual(resp.status, 400)
        self.assertIn("Conectado, pero", json.loads(body)["error"])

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

    def test_live_ranges_stream_without_cache(self):
        cookie = self.login()[1].split(";")[0]
        sid = "abcdef123456"
        data = b"0123456789"

        class Process:
            def __init__(self, content):
                self.stdout = io.BytesIO(content)

            def wait(self):
                return 0

            def poll(self):
                return 0

        def open_range(src, remote, snapshot_size, start, length, stderr):
            return Process(data[start:start + length])

        with patch.object(server.Handler.sources, "live_file", return_value=({}, {"path": "/log", "inode": "42", "size": 10})), \
             patch.object(server.Handler.sources, "open_live_range", side_effect=open_range):
            resp, body = self.req("GET", f"/api/live/{sid}/1/42?size=10",
                                  headers={"Cookie": cookie, "Range": "bytes=3-6"})
            self.assertEqual((resp.status, body), (206, b"3456"))
            self.assertEqual(resp.getheader("Content-Range"), "bytes 3-6/10")
            self.assertEqual(resp.getheader("Cache-Control"), "no-store")
            resp, body = self.req("GET", f"/api/live/{sid}/1/42?size=10", headers={"Cookie": cookie})
            self.assertEqual((resp.status, body), (200, data))
            resp, _ = self.req("GET", f"/api/live/{sid}/1/42?size=10",
                               headers={"Cookie": cookie, "Range": "bytes=10-"})
            self.assertEqual(resp.status, 416)
        self.assertFalse((Path(ssh_sources.CACHE_DIR) / sid).exists())
        resp, _ = self.req("GET", f"/api/live/{sid}/1/42?size=10")
        self.assertEqual(resp.status, 401)


if __name__ == "__main__":
    unittest.main()
