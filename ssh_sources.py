"""Remote log sources over SSH (system OpenSSH client, no extra dependencies).

Each source is a server + a list of absolute paths/globs. Remote files are mirrored incrementally
into a local cache (only new bytes are transferred, with compression) and served to the browser
with HTTP Range so the in-browser engine can analyse just the appended part.

Authentication: keys/agent/~/.ssh/config, or separate passwords used once to open OpenSSH
ControlMaster connections.
"""
import fnmatch
import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

from credential_store import CredentialError, CredentialStore

DATA_DIR = Path(os.environ.get("ESLENS_DATA_DIR", Path(__file__).parent / "data"))
SOURCES_FILE = DATA_DIR / "sources.json"
CACHE_DIR = DATA_DIR / "cache"
CONTROL_DIR = Path(tempfile.gettempdir()) / f"eslens-ssh-{os.getuid()}"

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,253}$")
USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$")
JUMP_RE = re.compile(r"^(?:[A-Za-z0-9_][A-Za-z0-9._-]*@)?[A-Za-z0-9][A-Za-z0-9._-]*(?::\d{1,5})?$")
DIR_RE = re.compile(r"^/[^\x00-\x1f]*$")
# Basename globs are expanded by the remote shell, so only a safe character set is allowed.
PAT_RE = re.compile(r"^[A-Za-z0-9._@+=,~*?\[\]-]+$")
ID_RE = re.compile(r"^[a-f0-9]{12}$")
CHUNK = 1 << 20
CMD_TIMEOUT = 60


class SourceError(Exception):
    pass


def _sanitize(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name).strip("_")[:180]


def validate_source(data: dict) -> dict:
    name = str(data.get("name", "")).strip()[:80]
    host = str(data.get("host", "")).strip()
    user = str(data.get("user", "")).strip()
    auth = data.get("auth", "key")
    identity = str(data.get("identity", "") or "").strip()
    jump = str(data.get("jump", "") or "").strip()
    jump_auth = data.get("jump_auth", "key")
    try:
        port = int(data.get("port") or 22)
    except (TypeError, ValueError):
        raise SourceError("Puerto inválido")
    paths = [p.strip() for p in data.get("paths", []) if str(p).strip()] if isinstance(data.get("paths"), list) else \
        [p.strip() for p in str(data.get("paths", "")).splitlines() if p.strip()]
    if not HOST_RE.match(host):
        raise SourceError("Host inválido")
    if not USER_RE.match(user):
        raise SourceError("Usuario SSH inválido")
    if not 1 <= port <= 65535:
        raise SourceError("Puerto inválido")
    if auth not in ("key", "password"):
        raise SourceError("Autenticación inválida")
    if jump and not JUMP_RE.match(jump):
        raise SourceError("Jump host inválido (usuario@host:puerto)")
    if jump_auth not in ("key", "password") or (jump_auth == "password" and not jump):
        raise SourceError("Autenticación del bastión inválida")
    if jump and ":" in jump and not 1 <= int(jump.rsplit(":", 1)[1]) <= 65535:
        raise SourceError("Puerto del bastión inválido")
    if identity and (identity.startswith("-") or "\x00" in identity):
        raise SourceError("Ruta de clave inválida")
    if not paths or len(paths) > 50:
        raise SourceError("Indica entre 1 y 50 rutas de logs")
    for p in paths:
        d, pat = os.path.split(p)
        if not DIR_RE.match(d or "") or not PAT_RE.match(pat or ""):
            raise SourceError(f"Ruta no válida: {p} (debe ser absoluta; en el nombre sólo letras, números, . _ - y comodines * ? [ ])")
    return {"name": name or host, "host": host, "port": port, "user": user, "auth": auth,
            "identity": identity, "jump": jump, "jump_auth": jump_auth, "paths": paths}


class SourceManager:
    def __init__(self, credentials=None):
        self._lock = threading.Lock()
        self._connection_lock = threading.RLock()
        self._live_lock = threading.RLock()
        self._jobs = {}
        self._listing = {}
        self._live_versions = {}
        self._disconnected = set()
        self.credentials = credentials if credentials is not None else CredentialStore()
        CONTROL_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(CONTROL_DIR, 0o700)

    # ---------- persistence ----------
    def _load(self) -> dict:
        if not SOURCES_FILE.exists():
            return {}
        with SOURCES_FILE.open(encoding="utf-8") as fh:
            return json.load(fh)

    def _save(self, sources: dict) -> None:
        SOURCES_FILE.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=SOURCES_FILE.parent, prefix=".sources-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(sources, fh, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, SOURCES_FILE)

    def get(self, sid: str) -> dict:
        src = self._load().get(sid) if ID_RE.match(sid or "") else None
        if not src:
            raise SourceError("Fuente no encontrada")
        return dict(src, id=sid)

    def list(self) -> list:
        return [dict(s, id=k, connected=self.connected(dict(s, id=k)),
                     credential_store_available=self.credentials.available) for k, s in self._load().items()]

    @staticmethod
    def _credential_account(sid: str, kind: str) -> str:
        return f"{sid}:{kind}"

    def _forget_locked(self, sid: str, source: dict, kinds: list) -> None:
        saved = source.get("saved_passwords", {}).copy()
        for kind in kinds:
            if saved.get(kind):
                self.credentials.delete(self._credential_account(sid, kind))
                saved.pop(kind)
        source["saved_passwords"] = saved

    def forget_credentials(self, sid: str) -> None:
        with self._lock:
            sources = self._load()
            if sid not in sources:
                raise SourceError("Fuente no encontrada")
            self._forget_locked(sid, sources[sid], ["target", "jump"])
            self._save(sources)

    def connect_with_credentials(self, src: dict, password: str, jump_password: str, remember: bool) -> None:
        supplied_target, supplied_jump = bool(password), bool(jump_password)
        if remember and self.connected(src):
            raise SourceError("Desconecta antes de guardar o cambiar las contraseñas")
        if remember and not self.credentials.available:
            raise SourceError("El almacén seguro solo está disponible en macOS")
        saved = src.get("saved_passwords", {})
        if src["auth"] == "password" and not password and saved.get("target"):
            password = self.credentials.get(self._credential_account(src["id"], "target"))
        if src.get("jump") and src.get("jump_auth", "key") == "password" and not jump_password and saved.get("jump"):
            jump_password = self.credentials.get(self._credential_account(src["id"], "jump"))
        self.connect(src, password, jump_password)
        if remember:
            with self._lock:
                sources = self._load()
                if src["id"] not in sources:
                    raise SourceError("Conectado, pero la fuente ya no existe y no se guardaron las contraseñas")
                stored = sources[src["id"]]
                if any(stored.get(k) != src.get(k) for k in ("host", "user", "port", "auth", "jump", "jump_auth")):
                    raise SourceError("Conectado, pero la fuente ha cambiado y no se guardaron las contraseñas")
                flags = stored.get("saved_passwords", {}).copy()
                for kind, value, enabled in (("target", password, supplied_target and src["auth"] == "password"),
                                             ("jump", jump_password, supplied_jump and bool(src.get("jump")) and src.get("jump_auth") == "password")):
                    if value and enabled:
                        try:
                            self.credentials.put(self._credential_account(src["id"], kind), value)
                        except CredentialError as exc:
                            raise CredentialError(f"Conectado, pero no se pudieron guardar todas las contraseñas: {exc}")
                        flags[kind] = True
                        stored["saved_passwords"] = flags.copy()
                        self._save(sources)

    def save(self, data: dict) -> dict:
        src = validate_source(data)
        with self._lock:
            sources = self._load()
            sid = data.get("id")
            if sid:
                if sid not in sources:
                    raise SourceError("Fuente no encontrada")
                previous = sources[sid]
                self.disconnect(dict(previous, id=sid))
                forget = []
                if any(previous.get(k) != src.get(k) for k in ("host", "port", "user", "auth")):
                    forget.append("target")
                if any(previous.get(k, "key" if k == "jump_auth" else "") != src.get(k) for k in ("jump", "jump_auth")):
                    forget.append("jump")
                self._forget_locked(sid, previous, forget)
                if any(previous.get(k) != src.get(k) for k in ("host", "port", "user", "jump")):
                    with self._live_lock:
                        self._live_versions.pop(sid, None)
                src["saved_passwords"] = previous.get("saved_passwords", {})
            else:
                sid = uuid.uuid4().hex[:12]
            sources[sid] = src
            self._save(sources)
        return dict(src, id=sid)

    def delete(self, sid: str) -> None:
        with self._lock:
            sources = self._load()
            if sid not in sources:
                raise SourceError("Fuente no encontrada")
            self.disconnect(dict(sources[sid], id=sid))
            self._forget_locked(sid, sources[sid], ["target", "jump"])
            with self._live_lock:
                self._live_versions.pop(sid, None)
            del sources[sid]
            self._save(sources)

    # ---------- ssh plumbing ----------
    def _control_path(self, src: dict) -> str:
        key = f"{src['id']}|{src['user']}@{src['host']}:{src['port']}|{src.get('jump', '')}"
        return str(CONTROL_DIR / hashlib.sha1(key.encode()).hexdigest()[:16])

    def _jump_args(self, src: dict, master: str) -> tuple:
        jump = src["jump"]
        target, separator, port = jump.rpartition(":")
        if not separator:
            target = jump
        jump_path = CONTROL_DIR / ("j" + Path(self._control_path(src)).name[:12])
        args = ["ssh", "-o", f"ControlPath={jump_path}",
                "-o", f"ControlMaster={master}", "-o", "StrictHostKeyChecking=accept-new",
                "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30", "-o", "LogLevel=ERROR"]
        if separator:
            args += ["-p", port]
        return args, target

    def _args(self, src: dict, master: str) -> list:
        args = ["ssh", "-p", str(src["port"]),
                "-o", f"ControlPath={self._control_path(src)}", "-o", f"ControlMaster={master}",
                "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=15",
                "-o", "ServerAliveInterval=30", "-o", "Compression=yes", "-o", "LogLevel=ERROR"]
        if src.get("identity"):
            args += ["-i", os.path.expanduser(src["identity"]), "-o", "IdentitiesOnly=yes"]
        if src.get("jump"):
            if src.get("jump_auth", "key") == "password":
                jump_args, jump_target = self._jump_args(src, "no")
                proxy = shlex.join(jump_args + ["-o", "BatchMode=yes", "-W", "%h:%p", jump_target])
                args += ["-o", f"ProxyCommand={proxy}"]
            else:
                args += ["-J", src["jump"]]
        return args

    def connected(self, src: dict) -> bool:
        r = subprocess.run(self._args(src, "no") + ["-O", "check", f"{src['user']}@{src['host']}"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        return r.returncode == 0

    def _open_master(self, args: list, target: str, password: str, label: str) -> None:
        env = dict(os.environ)
        pwfile = None
        args = args + ["-f", "-N", "-o", "ControlPersist=8h"]
        try:
            if password:
                askpass = CONTROL_DIR / "askpass.sh"
                if not askpass.exists():
                    askpass.write_text('#!/bin/sh\ncat "$ESLENS_PWFILE"\n')
                    os.chmod(askpass, 0o700)
                fd, pwfile = tempfile.mkstemp(dir=CONTROL_DIR, prefix=".pw-")
                with os.fdopen(fd, "w") as fh:
                    fh.write(password)
                env.update({"SSH_ASKPASS": str(askpass), "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0", "ESLENS_PWFILE": pwfile})
                args += ["-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=1",
                         "-o", "PreferredAuthentications=password,keyboard-interactive"]
            else:
                args += ["-o", "BatchMode=yes"]
            # stderr goes to a file: a pipe would stay open in the backgrounded master and block us
            with tempfile.TemporaryFile() as err:
                try:
                    r = subprocess.run(args + [target], stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=err, env=env, timeout=45)
                except subprocess.TimeoutExpired:
                    raise SourceError(f"Tiempo de conexión agotado ({label})")
                err.seek(0)
                msg = err.read().decode(errors="replace").strip()
            if r.returncode != 0:
                raise SourceError(f"No se pudo conectar ({label}): {msg or 'código ' + str(r.returncode)}")
        finally:
            if pwfile and os.path.exists(pwfile):
                os.remove(pwfile)

    def connect(self, src: dict, password: str = None, jump_password: str = None) -> None:
        with self._connection_lock:
            if self.connected(src):
                self._disconnected.discard(src["id"])
                return
            if src["auth"] == "password" and not password:
                raise SourceError("Esta fuente necesita la contraseña del servidor final")
            jump_with_password = bool(src.get("jump") and src.get("jump_auth", "key") == "password")
            if jump_with_password and not jump_password:
                raise SourceError("Esta fuente necesita la contraseña del bastión")
            if jump_with_password:
                jump_args, jump_target = self._jump_args(src, "yes")
                self._open_master(jump_args, jump_target, jump_password, "bastión")
            try:
                self._open_master(self._args(src, "yes"), f"{src['user']}@{src['host']}", password, "servidor final")
            except (SourceError, subprocess.SubprocessError, OSError):
                if jump_with_password:
                    self._disconnect_jump(src)
                raise
            self._disconnected.discard(src["id"])

    def _disconnect_jump(self, src: dict) -> None:
        args, target = self._jump_args(src, "no")
        subprocess.run(args + ["-O", "exit", target], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)

    def disconnect(self, src: dict) -> None:
        with self._connection_lock:
            self._disconnected.add(src["id"])
            try:
                subprocess.run(self._args(src, "no") + ["-O", "exit", f"{src['user']}@{src['host']}"],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            finally:
                if src.get("jump") and src.get("jump_auth", "key") == "password":
                    self._disconnect_jump(src)

    def _ensure(self, src: dict) -> None:
        if self.connected(src):
            return
        if src["id"] in self._disconnected:
            raise SourceError("Sesión SSH desconectada: vuelve a conectar manualmente")
        target_needs_password = src["auth"] == "password"
        jump_needs_password = src.get("jump") and src.get("jump_auth", "key") == "password"
        saved = src.get("saved_passwords", {})
        if (target_needs_password and not saved.get("target")) or (jump_needs_password and not saved.get("jump")):
            raise SourceError("Sesión SSH cerrada: vuelve a conectar con tu contraseña")
        self.connect_with_credentials(src, None, None, False)

    def _run(self, src: dict, command: str, timeout=CMD_TIMEOUT) -> str:
        self._ensure(src)
        r = subprocess.run(self._args(src, "no") + ["-o", "BatchMode=yes", f"{src['user']}@{src['host']}", command],
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
        if r.returncode != 0:
            raise SourceError(r.stderr.decode(errors="replace").strip() or f"Comando remoto falló ({r.returncode})")
        return r.stdout.decode(errors="replace")

    # ---------- remote files ----------
    @staticmethod
    def _stat_cmd(expr: str, include_device: bool = False) -> str:
        """`expr` must already be shell-safe ("$f" or a shlex-quoted path). GNU stat, then BSD stat."""
        gnu = "%d %i %s %Y" if include_device else "%i %s %Y"
        bsd = "%d %i %z %m" if include_device else "%i %z %m"
        return f"s=$(stat -c '{gnu}' -- {expr} 2>/dev/null || stat -f '{bsd}' -- {expr} 2>/dev/null)"

    def _matches(self, src: dict, rpath: str) -> bool:
        d, b = os.path.split(rpath)
        for p in src["paths"]:
            pd, pb = os.path.split(p)
            if os.path.normpath(pd) == os.path.normpath(d) and fnmatch.fnmatchcase(b, pb):
                return True
        return False

    def remote_files(self, src: dict) -> list:
        parts = []
        for p in src["paths"]:
            d, pat = os.path.split(p)
            parts.append(f"( cd -- {shlex.quote(d)} 2>/dev/null && for f in {pat}; do [ -f \"$f\" ] || continue; "
                         f"{self._stat_cmd(chr(34) + '$f' + chr(34), include_device=True)}; [ -n \"$s\" ] && printf '%s\\t%s\\n' \"$s\" \"$PWD/$f\"; done )")
        out = self._run(src, "; ".join(parts) + "; true")
        files, seen = [], set()
        for line in out.splitlines():
            if "\t" not in line:
                continue
            meta, path = line.split("\t", 1)
            bits = meta.split()
            if len(bits) != 4 or path in seen or not self._matches(src, path):
                continue
            seen.add(path)
            files.append({"path": path, "device": bits[0], "inode": bits[1], "size": int(bits[2]), "mtime": int(bits[3])})
        files.sort(key=lambda f: (-f["mtime"], f["path"]))
        return files

    def _live_files(self, src: dict) -> list:
        with self._live_lock:
            files = self.remote_files(src)
            sid = src["id"]
            previous = self._live_versions.get(sid, {})
            current = {}
            for f in files:
                key = (f["device"], f["inode"])
                old = current.get(key) or previous.get(key)
                generation = old["generation"] if old and f["size"] >= old["size"] else uuid.uuid4().hex[:16]
                current[key] = {"size": f["size"], "generation": generation}
                f["generation"] = generation
            self._live_versions[sid] = current
            return files

    def live_file(self, sid: str, device: str, inode: str, generation: str, snapshot_size: int):
        if (not re.fullmatch(r"[0-9]+", device or "") or not re.fullmatch(r"[0-9]+", inode or "")
                or not re.fullmatch(r"[a-f0-9]{16}", generation or "") or snapshot_size < 0):
            raise SourceError("Fichero remoto inválido")
        src = self.get(sid)
        matches = [f for f in self._live_files(src) if f["device"] == device and f["inode"] == inode]
        if not matches:
            raise SourceError("El fichero remoto ya no está disponible en las rutas configuradas")
        remote = matches[0]
        if remote["generation"] != generation:
            raise SourceError("El fichero remoto se ha truncado o sustituido; vuelve a analizarlo")
        if remote["size"] < snapshot_size:
            raise SourceError("El fichero remoto se ha truncado; vuelve a analizarlo")
        self._run(src, f"test -r {shlex.quote(remote['path'])}")
        return src, remote

    def open_live_range(self, src: dict, remote: dict, snapshot_size: int, start: int, length: int, stderr):
        path = shlex.quote(remote["path"])
        stat = self._stat_cmd(path, include_device=True)
        command = (f"{stat}; set -- $s; "
                   f'[ "$1" = {shlex.quote(remote["device"])} ] && [ "$2" = {shlex.quote(remote["inode"])} ] '
                   f'&& [ "$3" -ge {snapshot_size} ] '
                   f'&& [ -r {path} ] || exit 1; '
                   f"tail -c +{start + 1} -- {path} | head -c {length}")
        self._ensure(src)
        return subprocess.Popen(self._args(src, "no") + ["-o", "BatchMode=yes",
                                f"{src['user']}@{src['host']}", command],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=stderr)

    # ---------- local cache ----------
    def _cache_dir(self, sid: str) -> Path:
        return CACHE_DIR / sid

    def _index(self, sid: str) -> dict:
        f = self._cache_dir(sid) / "index.json"
        if not f.exists():
            return {}
        with f.open(encoding="utf-8") as fh:
            return json.load(fh)

    def _save_index(self, sid: str, idx: dict) -> None:
        d = self._cache_dir(sid)
        d.mkdir(parents=True, exist_ok=True)
        tmp = d / ".index.tmp"
        tmp.write_text(json.dumps(idx, indent=1))
        os.replace(tmp, d / "index.json")

    @staticmethod
    def cache_name(rpath: str, inode: str) -> str:
        return f"{_sanitize(rpath)}__{_sanitize(inode)}"

    def _resolve(self, idx: dict, rpath: str, inode: str, size: int, mtime: int = 0):
        """Find the cache entry for a remote file. A file renamed by logrotate keeps its inode, so it
        maps to the same cache (no re-download, no duplicated events). Returns (name, cached_size, renamed)."""
        gz = rpath.endswith(".gz")
        name = self.cache_name(rpath, inode)
        if name in idx:
            local = idx[name]["size"]
            if size < local and not gz:  # truncated or inode reused by a different file
                return f"{name}_{mtime or int(time.time())}", 0, False
            return name, local, False
        if not gz:
            for other, m in idx.items():
                if m.get("inode") == inode and not m.get("gz") and m["size"] <= size:
                    return other, m["size"], True
        return name, 0, False

    def status(self, sid: str) -> dict:
        """Remote listing merged with what is cached locally."""
        src = self.get(sid)
        remote = self._live_files(src)
        idx = self._index(sid)
        by_path = {}
        for name, m in idx.items():
            by_path.setdefault(m["rpath"], []).append(dict(m, cache=name))
        out = []
        for f in remote:
            name, local, renamed = self._resolve(idx, f["path"], f["inode"], f["size"], f["mtime"])
            gz = f["path"].endswith(".gz")
            if name not in idx:
                state = "rotated" if by_path.get(f["path"]) else "new"
            elif gz and f["size"] != local:
                state = "changed"
            elif f["size"] == local:
                state = "synced"
            else:
                state = "behind"
            pending = 0 if state == "synced" else (f["size"] - local if state == "behind" else f["size"])
            out.append(dict(f, cache=name, cached=local if name in idx else 0, pending=pending, state=state, gz=gz,
                            renamedFrom=idx[name]["rpath"] if renamed and idx[name]["rpath"] != f["path"] else None,
                            url=f"/api/cache/{sid}/{name}"))
        with self._lock:
            self._listing[sid] = {f["path"]: f for f in remote}
        return {"source": dict(src, connected=True), "files": out, "checkedAt": int(time.time())}

    def cache_path(self, sid: str, name: str) -> Path:
        if not ID_RE.match(sid or "") or name not in self._index(sid):
            raise SourceError("Fichero no encontrado en caché")
        return self._cache_dir(sid) / name

    def clear_cache(self, sid: str) -> None:
        d = self._cache_dir(sid)
        if d.exists():
            for f in d.iterdir():
                f.unlink()
            d.rmdir()

    # ---------- sync jobs ----------
    def start_sync(self, sid: str, paths: list) -> str:
        src = self.get(sid)
        for p in paths:
            if not isinstance(p, str) or not self._matches(src, p):
                raise SourceError(f"Ruta fuera de la fuente: {p}")
        self._ensure(src)
        job = {"id": uuid.uuid4().hex, "status": "running", "bytes": 0, "total": 0, "files": [], "error": None, "started": time.time()}
        with self._lock:
            self._jobs = {k: v for k, v in self._jobs.items() if time.time() - v["started"] < 3600}
            self._jobs[job["id"]] = job
        threading.Thread(target=self._sync, args=(src, paths, job), daemon=True).start()
        return job["id"]

    def job(self, jid: str) -> dict:
        with self._lock:
            j = self._jobs.get(jid)
            if not j:
                raise SourceError("Trabajo no encontrado")
            return json.loads(json.dumps(j))

    def _sync(self, src: dict, paths: list, job: dict) -> None:
        sid = src["id"]
        try:
            idx = self._index(sid)
            plan = []
            for rpath in paths:
                out = self._run(src, f"{self._stat_cmd(shlex.quote(rpath))}; printf '%s' \"$s\"")
                bits = out.split()
                if len(bits) != 3:
                    job["files"].append({"path": rpath, "error": "no encontrado"})
                    continue
                inode, size, mtime = bits[0], int(bits[1]), int(bits[2])
                name, local, _ = self._resolve(idx, rpath, inode, size, mtime)
                gz = rpath.endswith(".gz")
                if gz and local != size:
                    local = 0
                plan.append((rpath, inode, size, name, local, gz))
                job["total"] += max(0, size - local)
            d = self._cache_dir(sid)
            d.mkdir(parents=True, exist_ok=True)
            for rpath, inode, size, name, local, gz in plan:
                target = d / name
                want = size - local
                if want > 0:
                    mode = "ab" if local and target.exists() else "wb"
                    if mode == "wb":
                        local = 0
                    cmd = f"tail -c +{local + 1} -- {shlex.quote(rpath)} | head -c {want}"
                    self._ensure(src)
                    with open(target, mode) as fh, tempfile.TemporaryFile() as err:
                        p = subprocess.Popen(self._args(src, "no") + ["-o", "BatchMode=yes", f"{src['user']}@{src['host']}", cmd],
                                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=err)
                        got = 0
                        with p.stdout:
                            while True:
                                chunk = p.stdout.read(CHUNK)
                                if not chunk:
                                    break
                                fh.write(chunk)
                                got += len(chunk)
                                job["bytes"] += len(chunk)
                        p.wait()
                        if p.returncode != 0:
                            err.seek(0)
                            raise SourceError(f"{rpath}: {err.read().decode(errors='replace').strip() or 'error descargando'}")
                    local += got
                idx[name] = {"rpath": rpath, "inode": inode, "size": local, "remoteSize": size, "gz": gz, "synced": int(time.time())}
                self._save_index(sid, idx)
                job["files"].append({"path": rpath, "cache": name, "size": local, "gz": gz, "url": f"/api/cache/{sid}/{name}",
                                     "name": f"{src['name']}:{rpath}"})
            job["status"] = "done"
        except (SourceError, CredentialError, subprocess.SubprocessError, OSError) as exc:
            job["status"] = "error"
            job["error"] = str(exc)
