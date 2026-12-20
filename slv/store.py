"""Local SQLite index of log events.

Log files are only ever opened read-only ("rb"). The index lives in the app's
own data folder on this laptop (default: ~/.sailpoint_log_viewer).
"""

import glob
import gzip
import json
import os
import sqlite3
import threading
import time

from . import docker_src, parsers

LOG_PATTERNS = ("*.log", "*.log.*", "*.txt", "*.out", "*.json", "*.jsonl", "*.ndjson",
                "*.csv", "*.gz", "*.err")
BATCH = 5000
MAX_WHOLE = 512 * 1024 * 1024     # formats that are read in one go (JSON arrays, CSV, .gz, UTF-16)
HEAD = 256                        # first bytes remembered to notice a replaced (rotated) file
CHUNK = 16 * 1024 * 1024

SCHEMA = """
CREATE TABLE IF NOT EXISTS sources(
    id INTEGER PRIMARY KEY,
    path TEXT UNIQUE,
    kind TEXT,                 -- text | jsonl | json | csv | gz | dir
    sourcetype TEXT,
    parent INTEGER,            -- folder source that discovered this file
    offset INTEGER DEFAULT 0,
    size INTEGER DEFAULT 0,
    mtime REAL DEFAULT 0,
    last_event_id INTEGER,
    events INTEGER DEFAULT 0,
    error TEXT,
    added REAL
);
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY,
    source_id INTEGER,
    ts REAL,
    level TEXT,
    thread TEXT,
    logger TEXT,
    message TEXT,
    raw TEXT,
    fields TEXT
);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ev_src ON events(source_id);
CREATE INDEX IF NOT EXISTS ev_level ON events(level);
CREATE TABLE IF NOT EXISTS saved(name TEXT PRIMARY KEY, query TEXT, created REAL);
"""


class Store:
    def __init__(self, data_dir):
        self.data_dir = data_dir
        os.makedirs(data_dir, exist_ok=True)
        self.db_path = os.path.join(data_dir, "index.db")
        self.local = threading.local()
        self.write_lock = threading.Lock()
        # Only one indexing job at a time, so overlapping Refresh / Follow / Add calls
        # can't read the same new lines twice.
        self.ingest_lock = threading.RLock()
        c = self.conn()
        c.executescript(SCHEMA)
        cols = {r[1] for r in c.execute("PRAGMA table_info(sources)")}
        if "extra" not in cols:
            c.execute("ALTER TABLE sources ADD COLUMN extra TEXT")
        c.commit()

    # ------------------------------------------------------------------ db
    def conn(self):
        c = getattr(self.local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.db_path, timeout=60, check_same_thread=False)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            c.execute("PRAGMA cache_size=-64000")
            self.local.conn = c
        return c

    # ------------------------------------------------------------- sources
    def list_sources(self):
        c = self.conn()
        rows = c.execute("SELECT * FROM sources ORDER BY parent IS NOT NULL, path").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            out.append(d)
        stats = c.execute("SELECT count(*), min(ts), max(ts) FROM events").fetchone()
        return {"sources": out, "total_events": stats[0], "min_ts": stats[1], "max_ts": stats[2]}

    def add_path(self, path):
        with self.ingest_lock:
            return self._add_path_locked(path)

    def _add_path_locked(self, path):
        """Add a file or a folder. Returns a summary dict."""
        path = os.path.expanduser(path.strip().strip('"'))
        if not path:
            raise ValueError("Empty path")
        if path.lower().startswith("docker:"):
            return self.add_docker(path)
        if os.path.isdir(path):
            path = os.path.abspath(path)
            sid = self._upsert_source(path, "dir", "folder", None)
            added = self._scan_dir(sid, path)
            return {"added_files": added, "folder": path}
        files = sorted(glob.glob(path)) if any(ch in path for ch in "*?[") else [path]
        files = [f for f in files if os.path.isfile(f)]
        if not files:
            raise ValueError("Path not found (or not reachable): %s" % path)
        n = 0
        for f in files:
            n += self._add_file(os.path.abspath(f), None)
        return {"added_files": n}

    def _scan_dir(self, dir_id, folder):
        found = set()
        for pattern in LOG_PATTERNS:
            for f in glob.glob(os.path.join(folder, "**", pattern), recursive=True):
                if os.path.isfile(f):
                    found.add(os.path.abspath(f))
        n = 0
        known = {r[0] for r in self.conn().execute("SELECT path FROM sources")}
        for f in sorted(found - known):
            n += self._add_file(f, dir_id, ingest_existing=False)
        return n

    def _add_file(self, path, parent, ingest_existing=True):
        c = self.conn()
        row = c.execute("SELECT id FROM sources WHERE path=?", (path,)).fetchone()
        if row:
            if ingest_existing:
                self.ingest_source(row["id"])
            return 0
        try:
            with open_readonly(path) as fh:
                head = fh.read(4096)
        except OSError as e:
            raise ValueError("Cannot read %s: %s" % (path, e))
        if path.lower().endswith(".gz"):
            kind = "gz"
            try:
                with gzip.GzipFile(fileobj=open_readonly(path), mode="rb") as gz:
                    inner_head = gz.read(4096)
            except OSError:
                inner_head = b""
            st = parsers.guess_sourcetype(path[:-3], parsers.sniff_kind(path[:-3], inner_head))
        else:
            kind = parsers.sniff_kind(path, head)
            if head.startswith((b"\xff\xfe", b"\xfe\xff")):
                kind = "utf16"
            st = parsers.guess_sourcetype(path, kind)
        sid = self._upsert_source(path, kind, st, parent)
        self.ingest_source(sid)
        return 1

    def _upsert_source(self, path, kind, sourcetype, parent):
        c = self.conn()
        with self.write_lock:
            c.execute("INSERT OR IGNORE INTO sources(path, kind, sourcetype, parent, added) "
                      "VALUES(?,?,?,?,?)", (path, kind, sourcetype, parent, time.time()))
            c.commit()
        return c.execute("SELECT id FROM sources WHERE path=?", (path,)).fetchone()["id"]

    def remove_source(self, sid):
        with self.ingest_lock:
            return self._remove_source_locked(sid)

    def _remove_source_locked(self, sid):
        c = self.conn()
        with self.write_lock:
            rows = c.execute("SELECT id, path FROM sources WHERE id=? OR parent=?", (sid, sid)).fetchall()
            for r in rows:
                c.execute("DELETE FROM events WHERE source_id=?", (r[0],))
                c.execute("DELETE FROM sources WHERE id=?", (r[0],))
            c.commit()
        for r in rows:
            self._delete_upload(r[1])

    def _uploads_dir(self):
        return os.path.join(self.data_dir, "uploads")

    def _delete_upload(self, path):
        """Remove a copy that was uploaded into the app's own folder (never a user's log file)."""
        up = os.path.abspath(self._uploads_dir())
        p = os.path.abspath(path)
        if os.path.dirname(p) == up and os.path.isfile(p):
            try:
                os.remove(p)
            except OSError:
                pass

    def clear_all(self):
        with self.ingest_lock:
            return self._clear_all_locked()

    def _clear_all_locked(self):
        c = self.conn()
        with self.write_lock:
            c.execute("DELETE FROM events")
            c.execute("DELETE FROM sources")
            c.commit()
            c.execute("VACUUM")
        up = self._uploads_dir()
        if os.path.isdir(up):
            for name in os.listdir(up):
                self._delete_upload(os.path.join(up, name))

    def set_sourcetype(self, sid, sourcetype):
        c = self.conn()
        with self.write_lock:
            c.execute("UPDATE sources SET sourcetype=? WHERE id=?", (sourcetype, sid))
            c.commit()

    # -------------------------------------------------------------- ingest
    def refresh_all(self):
        with self.ingest_lock:
            return self._refresh_all_locked()

    def _refresh_all_locked(self):
        """Pick up new files in watched folders and new lines in every file."""
        c = self.conn()
        new_files = 0
        new_events = 0
        errors = []
        for r in c.execute("SELECT id, path FROM sources WHERE kind='dir'").fetchall():
            if os.path.isdir(r["path"]):
                try:
                    new_files += self._scan_dir(r["id"], r["path"])
                except ValueError as e:
                    errors.append(str(e))
        for r in c.execute("SELECT * FROM sources WHERE kind='docker'").fetchall():
            new_files += self._refresh_docker(dict(r))
        for r in c.execute("SELECT id FROM sources WHERE kind NOT IN ('dir', 'docker')").fetchall():
            new_events += self.ingest_source(r["id"])
        return {"new_files": new_files, "new_events": new_events, "errors": errors}

    def ingest_source(self, sid):
        with self.ingest_lock:
            return self._ingest_source_locked(sid)

    def _ingest_source_locked(self, sid):
        c = self.conn()
        src = dict(c.execute("SELECT * FROM sources WHERE id=?", (sid,)).fetchone())
        path = src["path"]
        if src["kind"] in ("dockerfile", "dockerlogs"):
            try:
                if src["kind"] == "dockerfile":
                    return self._ingest_docker_file(src)
                return self._ingest_docker_console(src)
            except (docker_src.DockerError, OSError, ValueError) as e:
                self._set_error(sid, str(e))
                return 0
        if src["kind"] == "docker":
            return 0
        try:
            st = os.stat(path)
        except OSError as e:
            self._set_error(sid, "Not reachable: %s" % e)
            return 0
        if (st.st_size == src["size"] and st.st_mtime == src["mtime"]
                and src["offset"] > 0 and src["offset"] >= st.st_size):
            return 0
        kind = src["kind"]
        try:
            if kind in ("text", "jsonl"):
                return self._ingest_incremental(src, st)
            return self._ingest_whole(src, st)
        except (OSError, ValueError, EOFError) as e:
            self._set_error(sid, str(e))
            return 0

    def _set_error(self, sid, msg):
        c = self.conn()
        with self.write_lock:
            c.execute("UPDATE sources SET error=? WHERE id=?", (msg, sid))
            c.commit()

    def _ingest_incremental(self, src, st, opener=None):
        """Read only the bytes appended since last time (works while the file grows).

        Large files are read in chunks so memory use stays small.
        """
        offset = src["offset"] or 0
        if st.st_size < offset:      # file was rotated / truncated: start over
            offset = 0
        if offset and src.get("extra") and not src["path"].startswith("docker://"):
            # same name but different first bytes: the file was replaced (log rotation)
            try:
                with open_readonly(src["path"]) as fh:
                    head = fh.read(HEAD).hex()
                if not src["extra"].startswith(head[:len(src["extra"])]) and \
                        not head.startswith(src["extra"][:len(head)]):
                    offset = 0
            except OSError:
                pass
        tail_event_id = src["last_event_id"]
        is_text = src["kind"] == "text"
        parser = parsers.TextParser() if is_text else None
        total = 0
        first_chunk = True
        batch = []

        def flush_batch():
            nonlocal tail_event_id, total, batch
            if batch:
                tail_event_id = self._insert(src["id"], batch) or tail_event_id
                total += len(batch)
                batch = []

        if opener is None:
            def opener(off):
                fh = open_readonly(path_of(src))
                fh.seek(off)
                return fh
        with opener(offset) as fh:
            pending = b""
            while True:
                data = fh.read(CHUNK)
                if not data:
                    break
                buf = pending + data
                cut = buf.rfind(b"\n")
                if cut < 0:
                    pending = buf
                    continue
                chunk, pending = buf[:cut + 1], buf[cut + 1:]
                text = chunk.decode("utf-8", "replace")
                if offset == 0 and first_chunk:
                    text = text.lstrip("\ufeff")
                lines = text.split("\n")
                if lines and lines[-1] == "":
                    lines.pop()
                if first_chunk and is_text and tail_event_id and offset > 0:
                    # Lines that continue the previous run's last event (rest of a stack trace)
                    cont = []
                    while lines and parsers.parse_leading_timestamp(
                            parsers.DOCKER_PREFIX.sub("", lines[0]))[0] is None \
                            and not parsers.ACCESS_TS.search(lines[0][:200]):
                        cont.append(lines.pop(0).rstrip("\r"))
                    if cont:
                        self._append_to_event(tail_event_id, cont)
                first_chunk = False
                events = parser.feed(lines) if is_text else parsers.parse_jsonl_lines(lines)
                for ev in events:
                    batch.append(ev)
                    if len(batch) >= BATCH:
                        flush_batch()
            # A last line without newline: keep it for next time unless the file stopped growing
            if pending and time.time() - st.st_mtime > 5:
                text = pending.decode("utf-8", "replace")
                events = parser.feed([text]) if is_text else parsers.parse_jsonl_lines([text])
                batch.extend(events)
                pending = b""
            end_offset = fh.tell() - len(pending)
        if is_text:
            last = parser.flush()
            if last:
                batch.append(last)
        flush_batch()
        self._update_source(src["id"], end_offset, st, tail_event_id, total)
        if not src["path"].startswith("docker://") and end_offset:
            try:
                with open_readonly(src["path"]) as fh:
                    head = fh.read(min(HEAD, end_offset)).hex()
                with self.write_lock:
                    self.conn().execute("UPDATE sources SET extra=? WHERE id=?", (head, src["id"]))
                    self.conn().commit()
            except OSError:
                pass
        return total

    def _ingest_whole(self, src, st):
        """Formats that must be read in one go (JSON arrays, CSV, .gz, UTF-16)."""
        path = path_of(src)
        kind = src["kind"]
        if kind == "gz":
            with gzip.GzipFile(fileobj=open_readonly(path), mode="rb") as fh:
                data = fh.read(MAX_WHOLE + 1)
            if len(data) > MAX_WHOLE:
                raise ValueError("Compressed file is larger than %d MB when unpacked; unpack it first"
                                 % (MAX_WHOLE // 2**20))
            inner = path[:-3]
            kind = parsers.sniff_kind(inner, data[:4096])
        else:
            if st.st_size > MAX_WHOLE:
                raise ValueError("File is larger than %d MB; this format (JSON array, CSV or UTF-16) "
                                 "is read in one go. Split it or convert it to JSON lines." % (MAX_WHOLE // 2**20))
            with open_readonly(path) as fh:
                data = fh.read()
        if kind == "utf16":
            text = data.decode("utf-16", "replace")
            kind = "text"
        else:
            text = data.decode("utf-8", "replace").lstrip("\ufeff")
        c = self.conn()
        with self.write_lock:
            c.execute("DELETE FROM events WHERE source_id=?", (src["id"],))
            c.commit()
        if kind == "csv":
            events = parsers.parse_csv_text(text)
        elif kind in ("json", "jsonl"):
            events = parsers.parse_json_text(text)
        else:
            tp = parsers.TextParser()

            def gen():
                for ev in tp.feed(text.splitlines()):
                    yield ev
                last = tp.flush()
                if last:
                    yield last
            events = gen()
        total = 0
        last_id = None
        batch = []
        for ev in events:
            batch.append(ev)
            if len(batch) >= BATCH:
                last_id = self._insert(src["id"], batch)
                total += len(batch)
                batch = []
        if batch:
            last_id = self._insert(src["id"], batch)
            total += len(batch)
        with self.write_lock:
            c.execute("UPDATE sources SET offset=?, size=?, mtime=?, last_event_id=?, events=?, error=NULL "
                      "WHERE id=?", (st.st_size, st.st_size, st.st_mtime, last_id, total, src["id"]))
            c.commit()
        return total

    def _insert(self, sid, events):
        c = self.conn()
        rows = [(sid, ev.get("ts"), ev.get("level") or "", ev.get("thread") or "",
                 ev.get("logger") or "", ev.get("message") or "", ev.get("raw") or "",
                 json.dumps(ev.get("fields") or {}, ensure_ascii=False, default=str))
                for ev in events]
        with self.write_lock:
            c.executemany("INSERT INTO events(source_id, ts, level, thread, logger, message, raw, fields) "
                          "VALUES(?,?,?,?,?,?,?,?)", rows)
            last = c.execute("SELECT max(id) FROM events WHERE source_id=?", (sid,)).fetchone()[0]
            c.commit()
        return last

    def _append_to_event(self, event_id, lines):
        c = self.conn()
        row = c.execute("SELECT raw, message, fields FROM events WHERE id=?", (event_id,)).fetchone()
        if not row:
            return
        extra = "\n" + "\n".join(lines)
        ev = {"raw": row["raw"] + extra, "message": row["message"] + extra,
              "fields": json.loads(row["fields"] or "{}"), "logger": ""}
        parsers.enrich(ev)
        with self.write_lock:
            c.execute("UPDATE events SET raw=?, message=?, fields=? WHERE id=?",
                      (ev["raw"], ev["message"], json.dumps(ev["fields"], ensure_ascii=False, default=str),
                       event_id))
            c.commit()

    def _update_source(self, sid, offset, st, last_id, added):
        c = self.conn()
        with self.write_lock:
            c.execute("UPDATE sources SET offset=?, size=?, mtime=?, last_event_id=?, "
                      "events=events+?, error=NULL WHERE id=?",
                      (offset, st.st_size, st.st_mtime, last_id, added, sid))
            c.commit()

    # -------------------------------------------------------------- docker
    def add_docker(self, spec):
        """Index a running container: its console output plus Tomcat/IIQ log files inside it."""
        name, dirs = docker_src.parse_spec(spec)
        try:
            files = docker_src.find_log_files(name, dirs)
        except docker_src.DockerError as e:
            raise ValueError("Docker: %s" % e)
        parent = self._upsert_source("docker://" + name, "docker", "docker", None)
        c = self.conn()
        with self.write_lock:
            c.execute("UPDATE sources SET extra=? WHERE id=?", (json.dumps(dirs), parent))
            c.commit()
        n = self._docker_children(parent, name, files)
        return {"added_files": n, "container": name}

    def _docker_children(self, parent, name, files):
        c = self.conn()
        known = {r[0] for r in c.execute("SELECT path FROM sources")}
        n = 0
        wanted = []
        for f in files:
            st = parsers.guess_sourcetype(f, "text")
            wanted.append(("docker://%s:%s" % (name, f), "dockerfile", st))
        # console last, so it knows whether catalina files are indexed (to avoid duplicates)
        wanted.append(("docker://%s/console" % name, "dockerlogs", "docker:console"))
        for path, kind, st in wanted:
            if path in known:
                continue
            sid = self._upsert_source(path, kind, st, parent)
            self.ingest_source(sid)
            n += 1
        return n

    def _refresh_docker(self, row):
        name = row["path"][len("docker://"):]
        dirs = json.loads(row["extra"] or "[]")
        try:
            files = docker_src.find_log_files(name, dirs)
        except docker_src.DockerError as e:
            self._set_error(row["id"], str(e))
            return 0
        self._set_error(row["id"], None)
        return self._docker_children(row["id"], name, files)

    def _docker_target(self, src):
        """docker://NAME:/path -> (NAME, /path)"""
        rest = src["path"][len("docker://"):]
        name, _, path = rest.partition(":")
        return name, path

    def _ingest_docker_file(self, src):
        name, path = self._docker_target(src)
        try:
            size, mtime = docker_src.file_stat(name, path)
        except docker_src.DockerError as e:
            self._set_error(src["id"], "Not reachable: %s" % e)
            return 0
        st = os.stat_result((0, 0, 0, 0, 0, 0, size, mtime, mtime, mtime))
        if size == src["size"] and mtime == src["mtime"] and (src["offset"] or 0) >= size:
            return 0
        src = dict(src)
        src["kind"] = "text"
        offset = src["offset"] or 0
        if size < offset:
            offset = 0
            src["offset"] = 0
        proc = docker_src.open_file_from(name, path, offset)
        try:
            return self._ingest_incremental(src, st, opener=lambda off: _ProcReader(proc, offset))
        finally:
            proc.stdout.close()
            proc.wait()

    def _ingest_docker_console(self, src):
        """New console lines since the last docker timestamp we stored."""
        name = src["path"][len("docker://"):].rsplit("/", 1)[0]
        since = src["extra"] or None
        # Tomcat writes its lines both to the console and to catalina.*.log. When that file
        # is indexed too, skip Tomcat-format lines here so events are not shown twice.
        has_catalina = self.conn().execute(
            "SELECT 1 FROM sources WHERE parent=? AND kind='dockerfile' AND path LIKE '%catalina%'",
            (src["parent"],)).fetchone() is not None
        proc = docker_src.open_console_logs(name, since)
        state = {"last": since, "skipping": False}

        def lines():
            for raw in proc.stdout:
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                m = parsers.DOCKER_PREFIX.match(line)
                if m:
                    stamp = m.group(1)
                    if since and stamp <= since:
                        continue            # already indexed (--since is inclusive)
                    state["last"] = stamp
                if has_catalina:
                    body = line[m.end():] if m else line
                    if parsers.TOMCAT_TS.match(body):
                        state["skipping"] = True
                        continue
                    if parsers.parse_leading_timestamp(body)[0] is not None:
                        state["skipping"] = False
                    elif state["skipping"]:
                        continue            # rest of a skipped Tomcat event (stack trace)
                yield line
        try:
            total = self._ingest_lines(src, lines(), append_continuation=bool(since))
        finally:
            proc.stdout.close()
            proc.wait()
        c = self.conn()
        with self.write_lock:
            c.execute("UPDATE sources SET extra=?, error=NULL, mtime=? WHERE id=?",
                      (state["last"], time.time(), src["id"]))
            c.commit()
        return total

    def _ingest_lines(self, src, lines, append_continuation):
        tail_event_id = src["last_event_id"]
        parser = parsers.TextParser()
        total = 0
        batch = []
        lines = iter(lines)
        if append_continuation and tail_event_id:
            cont = []
            for line in lines:
                if parsers.parse_leading_timestamp(parsers.DOCKER_PREFIX.sub("", line))[0] is None \
                        and not parsers.ACCESS_TS.search(line):
                    cont.append(parsers.DOCKER_PREFIX.sub("", line))
                    continue
                lines = _chain([line], lines)
                break
            if cont:
                self._append_to_event(tail_event_id, cont)
        for ev in parser.feed(lines):
            batch.append(ev)
            if len(batch) >= BATCH:
                tail_event_id = self._insert(src["id"], batch) or tail_event_id
                total += len(batch)
                batch = []
        last = parser.flush()
        if last:
            batch.append(last)
        if batch:
            tail_event_id = self._insert(src["id"], batch) or tail_event_id
            total += len(batch)
        c = self.conn()
        with self.write_lock:
            c.execute("UPDATE sources SET last_event_id=?, events=events+?, error=NULL WHERE id=?",
                      (tail_event_id, total, src["id"]))
            c.commit()
        return total

    # --------------------------------------------------------------- saved
    def saved_list(self):
        return [dict(r) for r in self.conn().execute("SELECT * FROM saved ORDER BY name")]

    def saved_put(self, name, query):
        c = self.conn()
        with self.write_lock:
            c.execute("INSERT OR REPLACE INTO saved(name, query, created) VALUES(?,?,?)",
                      (name, query, time.time()))
            c.commit()

    def saved_delete(self, name):
        c = self.conn()
        with self.write_lock:
            c.execute("DELETE FROM saved WHERE name=?", (name,))
            c.commit()


def path_of(src):
    return src["path"]


class _ProcReader:
    """File-like wrapper around a docker process's output, starting at a byte offset."""

    def __init__(self, proc, offset):
        self.proc = proc
        self.pos = offset

    def read(self, n=-1):
        data = self.proc.stdout.read(n)
        self.pos += len(data)
        return data

    def tell(self):
        return self.pos

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _chain(first, rest):
    for x in first:
        yield x
    for x in rest:
        yield x


def open_readonly(path):
    """Open a file for reading only.

    On Windows the file is opened with FILE_SHARE_READ | WRITE | DELETE so the program writing
    the log (e.g. Tomcat on the server) can still append to, rename or rotate it while we read.
    """
    if os.name == "nt":
        try:
            import ctypes
            import msvcrt
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            create = kernel32.CreateFileW
            create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                               wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
            create.restype = wintypes.HANDLE
            GENERIC_READ, OPEN_EXISTING = 0x80000000, 3
            share = 0x1 | 0x2 | 0x4               # read | write | delete
            handle = create(os.path.abspath(path), GENERIC_READ, share, None, OPEN_EXISTING, 0x80, None)
            if handle in (None, wintypes.HANDLE(-1).value):
                raise ctypes.WinError(ctypes.get_last_error())
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
            return os.fdopen(fd, "rb")
        except (ImportError, AttributeError):
            pass
    return open(path, "rb")
