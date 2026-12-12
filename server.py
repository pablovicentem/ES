#!/usr/bin/env python3
"""ES Lens — servidor con autenticación para el analizador de logs de Entitlement Server.

Sólo sirve ficheros estáticos; el análisis de logs se hace íntegramente en el navegador.
"""
import argparse
import json
import re
import subprocess
import mimetypes
import secrets
import ssl
import sys
import threading
import time
import tempfile
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from auth_store import UserStore
from credential_store import CredentialError
from ssh_sources import SourceError, SourceManager

ROOT = Path(__file__).parent.resolve()
PUBLIC_DIR = ROOT / "public"
APP_DIR = ROOT / "app"
COOKIE_NAME = "eslens_session"
SESSION_ABSOLUTE_TTL = 8 * 3600
SESSION_IDLE_TTL = 60 * 60
MAX_FAILS = 5
FAIL_WINDOW = 15 * 60
MAX_BODY = 4096
MAX_API_BODY = 64 * 1024

CSP = (
    "default-src 'self'; script-src 'self'; worker-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; object-src 'none'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


class SessionStore:
    def __init__(self):
        self._sessions = {}
        self._lock = threading.Lock()

    def create(self, username: str) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            self._sessions[token] = {"user": username, "created": now, "seen": now}
        return token

    def get(self, token: str):
        if not token:
            return None
        now = time.time()
        with self._lock:
            sess = self._sessions.get(token)
            if not sess:
                return None
            if now - sess["created"] > SESSION_ABSOLUTE_TTL or now - sess["seen"] > SESSION_IDLE_TTL:
                del self._sessions[token]
                return None
            sess["seen"] = now
            return sess["user"]

    def delete(self, token: str) -> None:
        with self._lock:
            self._sessions.pop(token, None)


class RateLimiter:
    def __init__(self):
        self._fails = {}
        self._lock = threading.Lock()

    def _recent(self, key):
        cutoff = time.time() - FAIL_WINDOW
        self._fails[key] = [t for t in self._fails.get(key, []) if t > cutoff]
        return self._fails[key]

    def blocked(self, key) -> bool:
        with self._lock:
            return len(self._recent(key)) >= MAX_FAILS

    def fail(self, key) -> None:
        with self._lock:
            self._recent(key).append(time.time())

    def reset(self, key) -> None:
        with self._lock:
            self._fails.pop(key, None)


class Handler(BaseHTTPRequestHandler):
    server_version = "ESLens"
    sys_version = ""
    users: UserStore = None
    sessions: SessionStore = None
    limiter: RateLimiter = None
    sources: SourceManager = None
    secure_cookies = False

    # ---------- helpers ----------
    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.client_address[0], fmt % args))

    def _security_headers(self):
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if self.secure_cookies:
            self.send_header("Strict-Transport-Security", "max-age=31536000")

    def _send(self, status, body=b"", ctype="text/plain; charset=utf-8", headers=None):
        self.send_response(status)
        self._security_headers()
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status, obj, headers=None):
        self._send(status, json.dumps(obj).encode(), "application/json", headers)

    def _redirect(self, location):
        self._send(HTTPStatus.FOUND, headers={"Location": location})

    def _token(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            return None
        morsel = cookie.get(COOKIE_NAME)
        return morsel.value if morsel else None

    def _current_user(self):
        user = self.sessions.get(self._token())
        if user and user in self.users.list():
            return user
        return None

    def _cookie(self, value, max_age):
        parts = [f"{COOKIE_NAME}={value}", "Path=/", "HttpOnly", "SameSite=Strict", f"Max-Age={max_age}"]
        if self.secure_cookies:
            parts.append("Secure")
        return "; ".join(parts)

    def _same_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True  # non-browser clients; SameSite=Strict still protects the cookie
        return urlsplit(origin).netloc == self.headers.get("Host")

    def _serve_file(self, base: Path, rel: str):
        target = (base / rel.lstrip("/")).resolve()
        if base not in target.parents and target != base:
            return self._send(HTTPStatus.NOT_FOUND, b"Not found")
        if target.is_dir():
            target = target / "index.html"
        if not target.is_file():
            return self._send(HTTPStatus.NOT_FOUND, b"Not found")
        ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        self._send(HTTPStatus.OK, target.read_bytes(), ctype)

    # ---------- routes ----------
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ("/login", "/login/"):
            if self._current_user():
                return self._redirect("/app/")
            return self._serve_file(PUBLIC_DIR, "login.html")
        if path.startswith("/public/"):
            return self._serve_file(PUBLIC_DIR, path[len("/public/"):])
        if path == "/favicon.ico":
            return self._serve_file(PUBLIC_DIR, "favicon.svg")

        user = self._current_user()
        if path == "/api/me":
            return self._json(200, {"user": user}) if user else self._json(401, {"error": "unauthorized"})
        if not user:
            if path.startswith("/api/"):
                return self._json(401, {"error": "unauthorized"})
            return self._redirect("/login")
        if path == "/":
            return self._redirect("/app/")
        if path.startswith("/api/"):
            return self._api_get(path)
        if path.startswith("/app/"):
            return self._serve_file(APP_DIR, path[len("/app/"):])
        return self._send(HTTPStatus.NOT_FOUND, b"Not found")

    def do_POST(self):
        path = urlsplit(self.path).path
        if not self._same_origin():
            return self._json(403, {"error": "origin"})
        if path == "/api/login":
            return self._login()
        if path == "/api/logout":
            self.sessions.delete(self._token())
            return self._json(200, {"ok": True}, {"Set-Cookie": self._cookie("", 0)})
        if not self._current_user():
            return self._json(401, {"error": "unauthorized"})
        return self._api_post(path)

    # ---------- SSH sources API (authenticated) ----------
    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_API_BODY:
            raise SourceError("Petición inválida")
        try:
            data = json.loads(self.rfile.read(length))
        except ValueError:
            raise SourceError("JSON inválido")
        if not isinstance(data, dict):
            raise SourceError("JSON inválido")
        return data

    def _api_get(self, path):
        q = parse_qs(urlsplit(self.path).query)
        arg = lambda k: (q.get(k) or [""])[0]
        try:
            if path == "/api/sources":
                return self._json(200, {"sources": self.sources.list()})
            if path == "/api/sources/files":
                return self._json(200, self.sources.status(arg("id")))
            if path == "/api/jobs":
                return self._json(200, self.sources.job(arg("id")))
            if path.startswith("/api/live/"):
                parts = path.split("/")
                if len(parts) != 6 or not arg("size").isdigit():
                    raise SourceError("Petición de fichero remoto inválida")
                return self._serve_live(parts[3], parts[4], parts[5], arg("generation"), int(arg("size")))
            if path.startswith("/api/cache/"):
                parts = path.split("/")
                if len(parts) != 5:
                    return self._send(HTTPStatus.NOT_FOUND, b"Not found")
                return self._serve_range(self.sources.cache_path(parts[3], parts[4]))
        except (SourceError, CredentialError) as exc:
            return self._json(400, {"error": str(exc)})
        except subprocess.TimeoutExpired:
            return self._json(504, {"error": "El servidor remoto no responde"})
        return self._json(404, {"error": "not found"})

    def _serve_live(self, sid: str, device: str, inode: str, generation: str, size: int):
        src, remote = self.sources.live_file(sid, device, inode, generation, size)
        start, end = 0, size - 1
        status = HTTPStatus.OK
        rng = self.headers.get("Range")
        if rng:
            m = re.fullmatch(r"bytes=(\d+)-(\d*)", rng)
            if not m:
                return self._send(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
            start = int(m.group(1))
            end = min(int(m.group(2)), size - 1) if m.group(2) else size - 1
            if start >= size or end < start:
                return self._send(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
            status = HTTPStatus.PARTIAL_CONTENT
        length = max(0, end - start + 1)
        if self.command == "HEAD" or not length:
            self.send_response(status)
            self._security_headers()
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(length))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Cache-Control", "no-store")
            if status == HTTPStatus.PARTIAL_CONTENT:
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            self.end_headers()
            return
        with tempfile.TemporaryFile() as err:
            process = self.sources.open_live_range(src, remote, size, start, length, err)
            self.send_response(status)
            self._security_headers()
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(length))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Cache-Control", "no-store")
            if status == HTTPStatus.PARTIAL_CONTENT:
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            self.end_headers()
            sent = 0
            try:
                while sent < length:
                    chunk = process.stdout.read(min(1 << 20, length - sent))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    sent += len(chunk)
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True
            finally:
                if sent < length and process.poll() is None:
                    process.terminate()
                process.stdout.close()
                code = process.wait()
            if sent != length or code:
                self.close_connection = True
                self.log_error("Error al leer el fichero remoto de la fuente %s", sid)

    def _api_post(self, path):
        try:
            data = self._read_json()
            if path == "/api/sources/save":
                return self._json(200, {"source": self.sources.save(data)})
            src = self.sources.get(str(data.get("id", "")))
            if path == "/api/sources/delete":
                self.sources.delete(src["id"])
                return self._json(200, {"ok": True})
            if path == "/api/sources/connect":
                self.sources.connect_with_credentials(src, str(data.get("password") or "") or None,
                                                      str(data.get("jump_password") or "") or None,
                                                      data.get("remember") is True)
                self.log_message("ssh connect source=%s host=%s", src["id"], src["host"])
                return self._json(200, {"ok": True})
            if path == "/api/sources/disconnect":
                self.sources.disconnect(src)
                return self._json(200, {"ok": True})
            if path == "/api/sources/forget-credentials":
                self.sources.forget_credentials(src["id"])
                return self._json(200, {"ok": True})
            if path == "/api/sources/sync":
                paths = data.get("paths")
                if not isinstance(paths, list) or not paths:
                    raise SourceError("Indica los ficheros a sincronizar")
                return self._json(200, {"job": self.sources.start_sync(src["id"], paths)})
            if path == "/api/sources/clear-cache":
                self.sources.clear_cache(src["id"])
                return self._json(200, {"ok": True})
        except (SourceError, CredentialError) as exc:
            return self._json(400, {"error": str(exc)})
        except subprocess.TimeoutExpired:
            return self._json(504, {"error": "El servidor remoto no responde"})
        return self._json(404, {"error": "not found"})

    def _serve_range(self, target: Path):
        size = target.stat().st_size
        start, end = 0, size - 1
        rng = self.headers.get("Range")
        status = HTTPStatus.OK
        if rng:
            m = re.match(r"bytes=(\d*)-(\d*)$", rng.strip())
            if not m or (not m.group(1) and not m.group(2)):
                return self._send(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE, headers={"Content-Range": f"bytes */{size}"})
            if m.group(1):
                start = int(m.group(1))
                end = min(int(m.group(2)), size - 1) if m.group(2) else size - 1
            else:
                start = max(0, size - int(m.group(2)))
            if start >= size and size > 0 or start > end + 1:
                return self._send(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE, headers={"Content-Range": f"bytes */{size}"})
            status = HTTPStatus.PARTIAL_CONTENT
        length = max(0, end - start + 1)
        self.send_response(status)
        self._security_headers()
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(length))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Cache-Control", "no-store")
        if status == HTTPStatus.PARTIAL_CONTENT:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        if self.command == "HEAD" or not length:
            return
        with target.open("rb") as fh:
            fh.seek(start)
            left = length
            while left:
                chunk = fh.read(min(1 << 20, left))
                if not chunk:
                    break
                try:
                    self.wfile.write(chunk)
                except (BrokenPipeError, ConnectionResetError):
                    return
                left -= len(chunk)

    def _login(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            return self._json(400, {"error": "Petición inválida"})
        try:
            data = json.loads(self.rfile.read(length))
            username = str(data.get("username", ""))[:64]
            password = str(data.get("password", ""))[:256]
        except (ValueError, AttributeError):
            return self._json(400, {"error": "Petición inválida"})

        ip = self.client_address[0]
        keys = (f"ip:{ip}", f"user:{username.lower()}")
        if any(self.limiter.blocked(k) for k in keys):
            return self._json(429, {"error": "Demasiados intentos. Espera 15 minutos."})
        if not username or not password or not self.users.authenticate(username, password):
            for k in keys:
                self.limiter.fail(k)
            time.sleep(0.4)
            return self._json(401, {"error": "Usuario o contraseña incorrectos"})
        for k in keys:
            self.limiter.reset(k)
        token = self.sessions.create(username)
        self.log_message("login OK user=%s", username)
        return self._json(200, {"user": username}, {"Set-Cookie": self._cookie(token, SESSION_ABSOLUTE_TTL)})


def build_server(host, port, users=None, secure_cookies=False):
    Handler.users = users or UserStore()
    Handler.sessions = SessionStore()
    Handler.limiter = RateLimiter()
    Handler.sources = SourceManager()
    Handler.secure_cookies = secure_cookies
    return ThreadingHTTPServer((host, port), Handler)


def main():
    p = argparse.ArgumentParser(description="ES Lens — Entitlement Server log analyzer")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--cert", help="Certificado TLS (PEM)")
    p.add_argument("--key", help="Clave privada TLS (PEM)")
    p.add_argument("--secure-cookies", action="store_true", help="Forzar cookie Secure (detrás de un proxy HTTPS)")
    args = p.parse_args()

    tls = bool(args.cert and args.key)
    httpd = build_server(args.host, args.port, secure_cookies=tls or args.secure_cookies)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(args.cert, args.key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

    if Handler.users.count() == 0:
        print("⚠  No hay usuarios. Crea uno con:  python3 manage_users.py add <usuario>")
    scheme = "https" if tls else "http"
    print(f"ES Lens escuchando en {scheme}://{args.host}:{args.port}/login")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
