"""Local web server for the viewer. Listens on 127.0.0.1 only."""

import csv
import io
import json
import mimetypes
import os
import re
import secrets
import string
import sys
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import docker_src, picker, search
from .store import LOG_PATTERNS, Store

COOKIE = "slv_key"
MAX_JSON = 1 << 20                 # 1 MB for API requests
MAX_UPLOAD = 2 << 30               # 2 GB per uploaded file
LOCKED_PAGE = """<!DOCTYPE html><meta charset="utf-8"><title>SailPoint Log Viewer</title>
<body style="font:15px system-ui;background:#171d21;color:#e3e8eb;padding:40px">
<h2>SailPoint Log Viewer</h2><p>This browser hasn't been opened with the app's start-up link yet.</p>
<p>Start the app with <b>run.bat</b> (it opens the right link), or copy the link shown in its console window.</p>"""
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")


def make_handler(store, token, port_holder):

    class Handler(BaseHTTPRequestHandler):
        server_version = "SailPointLogViewer"
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):   # keep the console quiet
            pass

        # ------------------------------------------------------------ helpers
        def _host_ok(self):
            host = (self.headers.get("Host") or "").lower()
            port = port_holder[0]
            return host in ("127.0.0.1:%d" % port, "localhost:%d" % port)

        def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
            if isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                             "connect-src 'self'; frame-ancestors 'none'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code=200):
            self._send(code, json.dumps(obj, default=str))

        def _err(self, msg, code=400):
            self._json({"error": msg}, code)

        def _length(self, limit):
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                raise ValueError("Bad Content-Length")
            if n < 0 or n > limit:
                raise ValueError("Request too large")
            return n

        def _body(self):
            n = self._length(MAX_JSON)
            return self.rfile.read(n) if n else b""

        def _cookie_ok(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == COOKIE and secrets.compare_digest(v, token):
                    return True
            return False

        def _authed(self):
            # Both the browser cookie (set only via the start-up link) and the page's key are needed.
            return self._cookie_ok() and secrets.compare_digest(self.headers.get("X-SLV-Token", ""), token)

        # ------------------------------------------------------------ routes
        def do_GET(self):
            if not self._host_ok():
                return self._err("Forbidden host", 403)
            url = urlparse(self.path)
            p = url.path
            if p in ("/", "/index.html"):
                key = parse_qs(url.query).get("key", [""])[0]
                if key and secrets.compare_digest(key, token):
                    # start-up link: remember this browser with an HttpOnly cookie, drop the key from the URL
                    self.send_response(303)
                    self.send_header("Location", "/")
                    self.send_header("Set-Cookie", "%s=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000"
                                     % (COOKIE, token))
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if not self._cookie_ok():
                    return self._send(403, LOCKED_PAGE, "text/html; charset=utf-8")
                with open(os.path.join(STATIC, "index.html"), encoding="utf-8") as fh:
                    html = fh.read().replace("__SLV_TOKEN__", token)
                return self._send(200, html, "text/html; charset=utf-8")
            if p.startswith("/static/"):
                name = os.path.basename(p)
                full = os.path.join(STATIC, name)
                if not os.path.isfile(full):
                    return self._err("Not found", 404)
                ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
                if ctype.startswith("text/") or ctype.endswith("javascript"):
                    ctype += "; charset=utf-8"
                with open(full, "rb") as fh:
                    return self._send(200, fh.read(), ctype)
            return self._err("Not found", 404)

        def do_POST(self):
            if not self._host_ok():
                return self._err("Forbidden host", 403)
            if not self._authed():
                return self._err("Missing or wrong session key; reload the page", 403)
            url = urlparse(self.path)
            p = url.path
            qs = parse_qs(url.query)
            try:
                if p == "/api/upload":
                    name = os.path.basename(qs.get("name", ["upload.log"])[0]) or "upload.log"
                    name = re.sub(r"[^\w.\-]+", "_", name)[-120:]
                    updir = os.path.join(store.data_dir, "uploads")
                    os.makedirs(updir, exist_ok=True)
                    dest = os.path.join(updir, "%s-%s" % (secrets.token_hex(4), name))
                    remaining = self._length(MAX_UPLOAD)
                    with open(dest, "wb") as fh:      # copy kept in the app's own folder
                        while remaining > 0:
                            chunk = self.rfile.read(min(remaining, 1 << 20))
                            if not chunk:
                                break
                            fh.write(chunk)
                            remaining -= len(chunk)
                    return self._json(store.add_path(dest))
                data = json.loads(self._body() or b"{}")
                if p == "/api/search":
                    with_fields = data.get("fields", True)
                    res = search.run_search(store.conn(), data.get("q", ""), data.get("earliest"),
                                            data.get("latest"), clamp(data.get("offset", 0), 0, 10 ** 9),
                                            clamp(data.get("limit", 100), 1, 2000), with_fields)
                    return self._json(res)
                if p == "/api/export":
                    res = search.run_search(store.conn(), data.get("q", ""), data.get("earliest"),
                                            data.get("latest"), 0, 100000, False)
                    return self._send(200, to_csv(res), "text/csv; charset=utf-8",
                                      {"Content-Disposition": 'attachment; filename="results.csv"'})
                if p == "/api/sources":
                    return self._json(store.list_sources())
                if p == "/api/sources/add":
                    return self._json(store.add_path(data.get("path", "")))
                if p == "/api/sources/remove":
                    store.remove_source(int(data["id"]))
                    return self._json({"ok": True})
                if p == "/api/sources/sourcetype":
                    store.set_sourcetype(int(data["id"]), str(data["sourcetype"])[:100])
                    return self._json({"ok": True})
                if p == "/api/sources/clear":
                    store.clear_all()
                    return self._json({"ok": True})
                if p == "/api/refresh":
                    return self._json(store.refresh_all())
                if p == "/api/browse":
                    return self._json(browse(data.get("path", "")))
                if p == "/api/pick":
                    try:
                        paths = picker.pick("folder" if data.get("kind") == "folder" else "files",
                                            data.get("initial") or None)
                    except picker.PickerUnavailable as e:
                        return self._err(str(e))
                    added = 0
                    for path in paths:
                        added += store.add_path(path).get("added_files", 0)
                    return self._json({"paths": paths, "added_files": added})
                if p == "/api/docker":
                    try:
                        return self._json({"containers": docker_src.list_containers()})
                    except docker_src.DockerError as e:
                        return self._json({"containers": [], "error": str(e)})
                if p == "/api/saved":
                    return self._json(store.saved_list())
                if p == "/api/saved/put":
                    store.saved_put(str(data["name"])[:200], str(data["query"]))
                    return self._json({"ok": True})
                if p == "/api/saved/delete":
                    store.saved_delete(str(data["name"]))
                    return self._json({"ok": True})
                return self._err("Not found", 404)
            except search.SearchError as e:
                return self._err(str(e))
            except ValueError as e:
                return self._err(str(e))
            except Exception as e:   # noqa: BLE001  (show the problem in the UI)
                traceback.print_exc()
                return self._err("%s: %s" % (type(e).__name__, e), 500)

    return Handler


def cell(v):
    """CSV cell; text that Excel would run as a formula is prefixed with a quote."""
    if v is None:
        return ""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


def clamp(v, lo, hi):
    try:
        v = int(v)
    except (TypeError, ValueError):
        v = lo
    return max(lo, min(hi, v))


def to_csv(res):
    buf = io.StringIO()
    w = csv.writer(buf)
    if res.get("type") == "table":
        w.writerow(res["columns"])
        for r in res["rows"]:
            w.writerow([cell(v) for v in r])
    else:
        w.writerow(["_time", "level", "source", "sourcetype", "logger", "thread", "message"])
        for ev in res.get("events", []):
            f = ev["fields"]
            w.writerow([cell(x) for x in (ev["time"], ev["level"], ev["source"], ev["sourcetype"],
                                          f.get("logger", ""), f.get("thread", ""), ev["raw"])])
    return buf.getvalue()


def browse(path):
    """List sub-folders and log files of a folder (read-only)."""
    path = (path or "").strip().strip('"')
    if not path:
        roots = []
        if sys.platform.startswith("win"):
            for letter in string.ascii_uppercase:
                d = letter + ":\\"
                if os.path.exists(d):
                    roots.append({"name": d, "path": d, "dir": True})
        else:
            roots.append({"name": "/", "path": "/", "dir": True})
        home = os.path.expanduser("~")
        roots.append({"name": home, "path": home, "dir": True})
        return {"path": "", "parent": None, "entries": roots}
    path = os.path.abspath(os.path.expanduser(path))
    if not os.path.isdir(path):
        raise ValueError("Folder not found or not reachable: %s" % path)
    entries = []
    try:
        names = sorted(os.listdir(path), key=str.lower)
    except OSError as e:
        raise ValueError("Cannot open %s: %s" % (path, e))
    import fnmatch
    for n in names[:3000]:
        full = os.path.join(path, n)
        try:
            is_dir = os.path.isdir(full)
        except OSError:
            continue
        if is_dir:
            entries.append({"name": n, "path": full, "dir": True})
        elif any(fnmatch.fnmatch(n.lower(), pat) for pat in LOG_PATTERNS):
            try:
                size = os.path.getsize(full)
            except OSError:
                size = None
            entries.append({"name": n, "path": full, "dir": False, "size": size})
    parent = os.path.dirname(path.rstrip("\\/"))
    if parent == path:
        parent = ""
    return {"path": path, "parent": parent, "entries": entries}


def load_key(data_dir):
    """A random key kept in the user's own app folder, so the browser stays signed in across restarts."""
    path = os.path.join(data_dir, "key")
    try:
        with open(path, encoding="ascii") as fh:
            key = fh.read().strip()
        if len(key) >= 32 and re.fullmatch(r"[\w-]+", key):
            return key
    except OSError:
        pass
    key = secrets.token_urlsafe(32)
    os.makedirs(data_dir, exist_ok=True)
    with open(path, "w", encoding="ascii") as fh:
        fh.write(key)
    return key


def serve(data_dir, port=8765, open_browser=True, initial_paths=()):
    store = Store(data_dir)
    for p in initial_paths:
        try:
            r = store.add_path(p)
            print("Indexed %s: %s" % (p, r))
        except ValueError as e:
            print("Could not add %s: %s" % (p, e))
    token = load_key(data_dir)
    port_holder = [port]
    httpd = None
    for candidate in range(port, port + 20):
        try:
            port_holder[0] = candidate
            httpd = ThreadingHTTPServer(("127.0.0.1", candidate), make_handler(store, token, port_holder))
            break
        except OSError:
            continue
    if httpd is None:
        raise SystemExit("No free port found between %d and %d" % (port, port + 19))
    httpd.daemon_threads = True
    url = "http://127.0.0.1:%d/?key=%s" % (port_holder[0], token)
    print("SailPoint Log Viewer is running. Open this link (keep it private):")
    print("  %s" % url)
    print("Index folder: %s" % data_dir)
    print("Press Ctrl+C to stop.")
    if open_browser:
        import webbrowser
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("Stopping.")
    finally:
        httpd.server_close()
