"""Parsers that turn SailPoint (and related) log files into events.

Supported formats
-----------------
* IdentityIQ log4j / log4j2 text logs (sailpoint.log, iiq.log, ...)
  e.g. ``2026-12-20T10:15:01,123  WARN http-nio-8080-exec-3 sailpoint.api.Aggregator:412 - message``
  Multi-line events (Java stack traces) are joined to the line that started them.
* Tomcat / catalina logs   ``20-Dec-2026 10:15:01.123 INFO [main] org.apache... message``
* IQService and other logs that start with a timestamp
* ``docker logs --timestamps`` output (the Docker timestamp prefix is removed)
* JSON lines / JSON arrays (Identity Security Cloud / IdentityNow audit and search exports)
* CSV exports (for example ISC search results or IIQ audit exports)

Each event is a dict with: ts (epoch seconds, float or None), level, thread,
logger, message, raw, fields (dict of extra extracted fields).
"""

import calendar
import csv
import io
import json
import re
import time
from datetime import datetime

LEVEL_ALIASES = {
    "WARNING": "WARN",
    "SEVERE": "ERROR",
    "ERR": "ERROR",
    "CRITICAL": "FATAL",
    "FINE": "DEBUG",
    "FINER": "TRACE",
    "FINEST": "TRACE",
    "CONFIG": "INFO",
    "NOTICE": "INFO",
    "INFORMATION": "INFO",
}
LEVELS = {"TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"} | set(LEVEL_ALIASES)

MONTHS = {m: i for i, m in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}

# Docker "--timestamps" prefix: 2026-12-20T10:15:01.123456789Z <line>
DOCKER_PREFIX = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z) ")

TS_PATTERNS = [
    # 2026-12-20 10:15:01,123  /  2026-12-20T10:15:01.123Z  /  [2026-12-20 10:15:01]
    ("iso", re.compile(
        r"^\[?(\d{4})[-/](\d{2})[-/](\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:[,.](\d{1,9}))?"
        r"\s*(Z|[+-]\d{2}:?\d{2})?\]?")),
    # 20-Dec-2026 10:15:01.123 (Tomcat)
    ("tomcat", re.compile(
        r"^\[?(\d{1,2})-([A-Za-z]{3})-(\d{4})[ :](\d{2}):(\d{2}):(\d{2})(?:[,.](\d{1,9}))?\]?")),
    # 12/20/2026 10:15:01 AM (US style, IQService / Windows tools)
    ("us", re.compile(
        r"^\[?(\d{1,2})/(\d{1,2})/(\d{4})[ ,]+(\d{1,2}):(\d{2}):(\d{2})(?:[,.](\d{1,9}))?"
        r"(?:\s*([AaPp][Mm]))?\]?")),
    # Dec 17, 2026 9:58:33 PM  (java.util.logging, Tomcat's old console format)
    ("jul", re.compile(
        r"^([A-Z][a-z]{2}) (\d{1,2}), (\d{4}) (\d{1,2}):(\d{2}):(\d{2})(?:[,.](\d{1,9}))? ?([AaPp][Mm])?")),
    # Dec 20 10:15:01 (syslog, no year)
    ("syslog", re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2})")),
]

LEVEL_TOKEN = re.compile(
    r"\b(TRACE|DEBUG|INFO|INFORMATION|NOTICE|WARN|WARNING|ERROR|ERR|SEVERE|FATAL|CRITICAL|FINEST|FINER|FINE|CONFIG)\b")
# Bounded and anchored so hostile log text (e.g. "a.a.a.a..." in a URL) can't make it slow.
EXCEPTION_RE = re.compile(
    r"(?<![\w$.])((?:[a-z_$][\w$]{0,60}\.){1,15}[A-Z][\w$]{0,80}(?:Exception|Error|Throwable|Fault))\b")
CAUSED_BY_RE = re.compile(
    r"Caused by: ((?:[a-z_$][\w$]{0,60}\.){1,15}[A-Z][\w$]{0,80})")
EXC_WORDS = ("Exception", "Error", "Throwable", "Fault")
SCAN_LINE = 2000          # characters of each line that are scanned for exceptions
SCAN_LINES = 400          # lines of an event that are scanned


def find_exception(raw):
    """First Java exception class and the last 'Caused by' class in an event."""
    first = None
    causes = []
    for line in raw.split("\n", SCAN_LINES)[:SCAN_LINES]:
        part = line[:SCAN_LINE]
        if first is None and any(w in part for w in EXC_WORDS):
            m = EXCEPTION_RE.search(part)
            if m:
                first = m.group(1)
        if part.startswith("Caused by: "):
            m = CAUSED_BY_RE.match(part)
            if m:
                causes.append(m.group(1))
    return first, (causes[-1] if causes else None)
KV_RE = re.compile(
    r"(?<![\w.\-/=:$@])([A-Za-z_][\w.\-]{0,40})=(\"([^\"]*)\"|'([^']*)'|[^\s,;&\]\)\[\(]+)")

# Tomcat / Apache access log:  1.2.3.4 - user [20/Dec/2026:19:50:01 +0000] "GET /x HTTP/1.1" 200 512
ACCESS_TS = re.compile(r"\[(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s*([+-]\d{4})?\]")
ACCESS_LINE = re.compile(
    r'^(?P<clientip>\S+) \S+ (?P<user>\S+) \[[^\]]+\] "(?P<method>[A-Z]+) (?P<uri>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<bytes>\S+)(?: (?P<rest>.*))?$')

JUL_LEVEL = re.compile(r"^(SEVERE|WARNING|INFO|CONFIG|FINE|FINER|FINEST): ?(.*)$")

CORE_FIELDS = {"level", "thread", "logger", "message", "raw", "_raw", "source",
               "sourcetype", "_time", "time", "ts"}


TOMCAT_TS = dict(TS_PATTERNS)["tomcat"]


def normalize_level(level):
    if not level:
        return ""
    level = level.upper()
    return LEVEL_ALIASES.get(level, level)


def _frac(s):
    if not s:
        return 0.0
    return float("0." + s)


def _epoch(y, mo, d, h, mi, s, frac=0.0, tz=None):
    try:
        base = calendar.timegm((int(y), int(mo), int(d), int(h), int(mi), int(s), 0, 0, 0))
    except (ValueError, OverflowError):
        return None
    # Times are kept exactly as written in the log (a zone suffix such as Z or +0000 is
    # not applied). Server logs rarely carry a zone, so this keeps every source of one
    # server on the same clock, e.g. Tomcat's access log and catalina log.
    return base + frac


def parse_leading_timestamp(line):
    """Return (epoch, rest_of_line) if the line starts with a timestamp, else (None, line)."""
    for kind, rx in TS_PATTERNS:
        m = rx.match(line)
        if not m:
            continue
        g = m.groups()
        if kind == "iso":
            ts = _epoch(g[0], g[1], g[2], g[3], g[4], g[5], _frac(g[6]), g[7])
        elif kind == "tomcat":
            mo = MONTHS.get(g[1].lower())
            if not mo:
                continue
            ts = _epoch(g[2], mo, g[0], g[3], g[4], g[5], _frac(g[6]))
        elif kind == "us":
            hour = int(g[3])
            if g[7]:
                ampm = g[7].upper()
                if ampm == "PM" and hour < 12:
                    hour += 12
                elif ampm == "AM" and hour == 12:
                    hour = 0
            ts = _epoch(g[2], g[0], g[1], hour, g[4], g[5], _frac(g[6]))
        elif kind == "jul":
            mo = MONTHS.get(g[0].lower())
            if not mo:
                continue
            hour = int(g[3])
            if g[7]:
                if g[7].upper() == "PM" and hour < 12:
                    hour += 12
                elif g[7].upper() == "AM" and hour == 12:
                    hour = 0
            ts = _epoch(g[2], mo, g[1], hour, g[4], g[5], _frac(g[6]))
        else:  # syslog
            mo = MONTHS.get(g[0].lower())
            if not mo:
                continue
            ts = _epoch(time.gmtime().tm_year, mo, g[1], g[2], g[3], g[4])
        if ts is not None:
            return ts, line[m.end():]
    return None, line


def parse_iso_any(value):
    """Parse a timestamp value from JSON/CSV (ISO string or epoch number)."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        v = float(value)
        if v > 1e14:      # microseconds
            v = v / 1e6
        elif v > 1e11:    # milliseconds
            v = v / 1000.0
        elif v <= 1e8:
            return None
        return v
    s = str(value).strip()
    if re.fullmatch(r"\d{10}(\.\d+)?|\d{13}", s):
        return parse_iso_any(float(s))
    ts, _ = parse_leading_timestamp(s)
    if ts is not None:
        return ts
    for fmt in ("%a %b %d %H:%M:%S %Z %Y", "%d %b %Y %H:%M:%S"):
        try:
            return calendar.timegm(datetime.strptime(s, fmt).timetuple())
        except ValueError:
            pass
    return None


def _split_header(rest):
    """Split the part after the timestamp into level, thread, logger, message."""
    rest = rest.strip()
    level = thread = logger = ""
    msg = rest

    # Level is usually the first or second token: "WARN thread logger - msg" / "[thread] WARN logger - msg"
    head = rest[:160]
    lm = LEVEL_TOKEN.search(head)
    if lm and lm.start() <= 80:
        level = normalize_level(lm.group(1))
        before = head[:lm.start()].strip()
        after = rest[lm.end():].strip()
        if before:
            thread = before.strip("[]: ")
        # "thread logger:line - message"
        dash = after.find(" - ")
        if 0 <= dash <= 220:
            header, msg = after[:dash].strip(), after[dash + 3:]
            parts = header.split()
            if parts:
                logger = parts[-1].strip("[]")
                if len(parts) > 1 and not thread:
                    thread = " ".join(parts[:-1]).strip("[]")
        else:
            # Tomcat: "[thread] logger.method message"
            m = re.match(r"^\[([^\]]*)\]\s+([\w$.]+)\s+(.*)$", after, re.S)
            if m:
                thread = thread or m.group(1)
                logger, msg = m.group(2), m.group(3)
            else:
                msg = after.lstrip(":- ")
    msg = msg.strip()
    return level, thread, logger, msg


def enrich(event):
    """Add SailPoint-aware extracted fields to an event (in place)."""
    fields = event.setdefault("fields", {})
    logger = event.get("logger") or ""
    if logger:
        name = logger.split(":")[0]
        line = logger.split(":")[1] if ":" in logger else ""
        event["logger"] = name
        if line.isdigit():
            fields["line"] = int(line)
        parts = name.split(".")
        fields["class"] = parts[-1]
        if parts[0] == "sailpoint" and len(parts) > 2:
            fields["component"] = parts[1]
        elif parts[0] in ("org", "com", "net", "java", "javax") and len(parts) > 2:
            fields["component"] = parts[0] + "." + parts[1]
    raw = event.get("raw") or ""
    exc, cause = find_exception(raw)
    if exc:
        fields["exception"] = exc
    if cause:
        fields["root_cause"] = cause
    first_line = (event.get("message") or "").split("\n", 1)[0][:4000]
    n = 0
    for km in KV_RE.finditer(first_line):
        key = km.group(1).strip(".-")
        if not key or key.lower() in CORE_FIELDS or key in fields:
            continue
        val = km.group(3) if km.group(3) is not None else (
            km.group(4) if km.group(4) is not None else km.group(2))
        fields[key] = val
        n += 1
        if n >= 25:
            break
    return event


MAX_EVENT_LINES = 5000           # a longer "event" is split, so one huge block can't stall indexing
MAX_EVENT_CHARS = 1000000


class TextParser:
    """Incremental line parser for timestamped text logs (handles multi-line events)."""

    def __init__(self):
        self.current = None

    @staticmethod
    def _start(ts, level, thread, logger, msg, line):
        return {"ts": ts, "level": level, "thread": thread, "logger": logger,
                "msg_lines": [msg], "raw_lines": [line], "chars": len(line), "fields": {}}

    def feed(self, lines):
        """Feed complete lines, yield finished events."""
        for line in lines:
            line = line.rstrip("\r\n")
            docker_ts = None
            dm = DOCKER_PREFIX.match(line)
            if dm:
                docker_ts = parse_iso_any(dm.group(1))
                line = line[dm.end():]
            cur = self.current
            if not line.strip():
                if cur is not None:
                    cur["raw_lines"].append("")
                continue
            ts, rest = parse_leading_timestamp(line)
            if ts is None:
                access = parse_access_line(line)
                if access is not None:
                    if cur is not None:
                        yield self._finish(cur)
                    self.current = None
                    yield access
                    continue
            if ts is not None:
                if cur is not None:
                    yield self._finish(cur)
                level, thread, logger, msg = _split_header(rest)
                self.current = self._start(ts if ts is not None else docker_ts, level, thread, logger, msg, line)
            elif cur is not None and not cur["level"] and len(cur["raw_lines"]) == 1 and JUL_LEVEL.match(line):
                # java.util.logging puts "LEVEL: message" on the line after the time + logger
                jm = JUL_LEVEL.match(line)
                header = cur["msg_lines"][0].split()
                cur["level"] = normalize_level(jm.group(1))
                if header and not cur["logger"]:
                    cur["logger"] = header[0]
                cur["msg_lines"] = [jm.group(2)]
                cur["raw_lines"].append(line)
            elif cur is not None and len(cur["raw_lines"]) < MAX_EVENT_LINES \
                    and cur["chars"] < MAX_EVENT_CHARS:
                # continuation (stack trace or wrapped message)
                cur["raw_lines"].append(line)
                cur["msg_lines"].append(line)
                cur["chars"] += len(line) + 1
            else:
                # no timestamp at all, or the previous block got too big: start a new event
                prev_ts = cur["ts"] if cur is not None else docker_ts
                if cur is not None:
                    yield self._finish(cur)
                level, thread, logger, msg = _split_header(line[:2000]) if len(line) < 2000 else ("", "", "", line)
                self.current = self._start(prev_ts if prev_ts is not None else docker_ts,
                                           level, thread, logger, msg if len(line) < 2000 else line, line)

    def flush(self):
        if self.current is not None:
            ev = self._finish(self.current)
            self.current = None
            return ev
        return None

    @staticmethod
    def _finish(cur):
        ev = {"ts": cur["ts"], "level": cur["level"], "thread": cur["thread"], "logger": cur["logger"],
              "raw": "\n".join(cur["raw_lines"]).rstrip("\n"),
              "message": "\n".join(cur["msg_lines"]).rstrip("\n"), "fields": cur["fields"]}
        return enrich(ev)


def parse_access_line(line):
    m = ACCESS_TS.search(line[:200])
    if not m:
        return None
    g = m.groups()
    mo = MONTHS.get(g[1].lower())
    if not mo:
        return None
    ts = _epoch(g[2], mo, g[0], g[3], g[4], g[5], _frac(g[6]), g[7])
    fields = {}
    lm = ACCESS_LINE.match(line)
    status = 0
    if lm:
        for k in ("clientip", "user", "method", "uri", "status", "bytes"):
            v = lm.group(k)
            if v and v != "-":
                fields[k] = int(v) if k in ("status", "bytes") and v.isdigit() else v
        status = int(lm.group("status"))
        if lm.group("uri"):
            fields["path"] = lm.group("uri").split("?", 1)[0]
        if lm.group("rest"):
            rest = lm.group("rest").strip()
            if rest.isdigit():
                fields["time_taken"] = int(rest)
    level = "ERROR" if status >= 500 else ("WARN" if status >= 400 else "INFO")
    return {"ts": ts, "level": level, "thread": "", "logger": "", "message": line,
            "raw": line, "fields": fields}


# --------------------------------------------------------------------------- JSON

TS_KEYS = ("created", "@timestamp", "timestamp", "time", "eventTime", "event_time",
           "date", "datetime", "logTime", "modified", "Created", "Timestamp", "Date")
MSG_KEYS = ("message", "msg", "Message", "description", "details", "log")
LEVEL_KEYS = ("level", "severity", "logLevel", "log_level", "Level", "Severity")


def flatten(obj, prefix="", out=None, depth=0):
    if out is None:
        out = {}
    if isinstance(obj, dict):
        if depth >= 5:
            out[prefix.rstrip(".")] = json.dumps(obj, ensure_ascii=False)[:2000]
            return out
        for k, v in obj.items():
            flatten(v, prefix + str(k) + ".", out, depth + 1)
    elif isinstance(obj, list):
        key = prefix.rstrip(".")
        if all(not isinstance(x, (dict, list)) for x in obj):
            out[key] = ", ".join("" if x is None else str(x) for x in obj)
        else:
            out[key] = json.dumps(obj, ensure_ascii=False)[:2000]
    else:
        out[prefix.rstrip(".")] = obj
    return out


def event_from_record(rec, raw_text=None):
    """Build an event from a dict (JSON object or CSV row)."""
    if not isinstance(rec, dict):
        rec = {"value": rec}
    flat = flatten(rec)
    ts = None
    for k in TS_KEYS:
        if k in flat and flat[k] not in (None, ""):
            ts = parse_iso_any(flat[k])
            if ts is not None:
                break
    if ts is None:
        for k, v in flat.items():
            if any(w in k.lower() for w in ("time", "date", "created")):
                ts = parse_iso_any(v)
                if ts is not None:
                    break
    level = ""
    for k in LEVEL_KEYS:
        if flat.get(k):
            level = normalize_level(str(flat[k]))
            break
    status = str(flat.get("status") or flat.get("Status") or "").upper()
    if not level:
        if status in ("FAILED", "FAILURE", "ERROR", "TERMINATED"):
            level = "ERROR"
        elif status in ("WARNING", "WARN"):
            level = "WARN"
        else:
            level = "INFO"
    msg = ""
    for k in MSG_KEYS:
        if flat.get(k):
            msg = str(flat[k])
            break
    if not msg:
        # Identity Security Cloud audit/event style (keys matched case-insensitively)
        low = {k.lower(): v for k, v in flat.items() if v not in (None, "")}
        parts = [low.get("type"), low.get("action") or low.get("name"),
                 low.get("technicalname"), low.get("status")]
        actor = low.get("actor.name") or low.get("actor")
        target = low.get("target.name") or low.get("target")
        text = " ".join(str(p) for p in parts if p)
        if actor:
            text += " actor=" + str(actor)
        if target:
            text += " target=" + str(target)
        msg = text.strip() or (raw_text or json.dumps(rec, ensure_ascii=False))[:300]
    logger = str(flat.get("logger") or flat.get("loggerName") or flat.get("logger_name") or "")
    thread = str(flat.get("thread") or flat.get("threadName") or "")
    fields = {}
    for k, v in flat.items():
        if k in ("message", "msg", "level", "logger", "thread") or v is None or v == "":
            continue
        key = k if k.lower() not in CORE_FIELDS else "json_" + k
        if isinstance(v, str) and len(v) > 2000:
            v = v[:2000]
        fields[key] = v
    if raw_text is None:
        raw_text = json.dumps(rec, ensure_ascii=False)
    ev = {"ts": ts, "level": level, "thread": thread, "logger": logger,
          "message": msg, "raw": raw_text, "fields": fields}
    if logger:
        enrich_logger_only(ev)
    exc, _ = find_exception(raw_text)
    if exc and "exception" not in fields:
        fields["exception"] = exc
    return ev


def enrich_logger_only(ev):
    parts = ev["logger"].split(".")
    ev["fields"].setdefault("class", parts[-1])
    if parts[0] == "sailpoint" and len(parts) > 2:
        ev["fields"].setdefault("component", parts[1])


def parse_json_text(text):
    """Parse a whole JSON / JSON-lines document."""
    stripped = text.lstrip("\ufeff \t\r\n")
    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
            for rec in data if isinstance(data, list) else [data]:
                yield event_from_record(rec)
            return
        except ValueError:
            pass
    ok = bad = 0
    pending = []
    for line in stripped.splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            rec = json.loads(s)
            ok += 1
            yield event_from_record(rec, s)
        except ValueError:
            bad += 1
            pending.append(line)
    if ok == 0 and bad:
        # Pretty printed single object, maybe {"events": [...]} style
        try:
            data = json.loads(stripped)
        except ValueError:
            tp = TextParser()
            for ev in tp.feed(stripped.splitlines()):
                yield ev
            last = tp.flush()
            if last:
                yield last
            return
        if isinstance(data, dict):
            lists = [v for v in data.values() if isinstance(v, list) and v and isinstance(v[0], dict)]
            if lists:
                for rec in lists[0]:
                    yield event_from_record(rec)
                return
        yield event_from_record(data)


def parse_jsonl_lines(lines):
    """Incremental JSON lines parser (used when following a file)."""
    for line in lines:
        s = line.strip()
        if not s:
            continue
        try:
            yield event_from_record(json.loads(s), s)
        except ValueError:
            ev = {"ts": None, "level": "", "thread": "", "logger": "", "message": s,
                  "raw": s, "fields": {}}
            yield enrich(ev)


def parse_csv_text(text):
    text = text.lstrip("\ufeff")
    sample = text[:20000]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    for row in reader:
        row = {(k or "").strip(): v for k, v in row.items() if k is not None}
        raw = " ".join('%s="%s"' % (k, v) for k, v in row.items() if v not in (None, ""))
        yield event_from_record(row, raw)


def sniff_kind(path, head_bytes):
    """Guess the source type from file name + first bytes."""
    lower = path.lower()
    head = head_bytes.decode("utf-8", "replace").lstrip("\ufeff \t\r\n")
    if lower.endswith(".csv"):
        return "csv"
    if lower.endswith((".json", ".jsonl", ".ndjson")) or head.startswith(("{", "[")):
        if head.startswith("[") or lower.endswith(".json") and not head.startswith("{\""):
            return "json"
        # JSON lines if the first line is a full object
        first = head.split("\n", 1)[0].strip()
        try:
            json.loads(first)
            return "jsonl"
        except ValueError:
            return "json"
    return "text"


def guess_sourcetype(path, kind):
    lower = path.replace("\\", "/").lower()
    name = lower.rsplit("/", 1)[-1]
    if kind in ("json", "jsonl"):
        return "sailpoint:json"
    if kind == "csv":
        return "sailpoint:csv"
    if lower.startswith("docker://"):
        return "docker"
    if "access" in name:
        return "tomcat:access"
    if "catalina" in name:
        return "tomcat:catalina"
    if name.startswith(("localhost", "manager", "host-manager")):
        return "tomcat:" + name.split(".")[0]
    if "iqservice" in name or "iqs" in name:
        return "sailpoint:iqservice"
    if "sailpoint" in name or "iiq" in name or "identityiq" in lower:
        return "sailpoint:iiq"
    if "tomcat" in lower:
        return "tomcat:log"
    if "ccg" in name or "va" == name.split(".")[0]:
        return "sailpoint:ccg"
    return "log"
