"""A small Splunk-like search language.

    error sailpoint.task                      -> events containing both words
    "Exception during aggregation"            -> exact phrase
    level=ERROR component=connector           -> field filters (case-insensitive, * wildcard)
    level!=DEBUG   line>400   NOT timeout     -> negation / numeric compare
    (error OR fatal) source=*catalina*        -> boolean logic

Pipe commands (run on the matching events):
    | stats count by level, logger            | stats count, dc(thread), avg(line) by component
    | top 10 exception      | rare logger     | timechart span=5m count by level
    | table _time level logger message        | sort -_time | head 50 | tail 20 | reverse
    | dedup exception       | rex "Identity (?<identity>\\S+)"  | rex field=message "app=(?<app>\\w+)"
    | search identity=jdoe  | where line > 100 | fields level message | eval x=...(not supported)
"""

import json
import math
import re
import time
from collections import Counter, OrderedDict, defaultdict

from . import parsers

MAX_PIPE_ROWS = 300000
FIELD_SAMPLE = 5000

CORE_SQL = {
    "level": "e.level",
    "thread": "e.thread",
    "logger": "e.logger",
    "message": "e.message",
    "_raw": "e.raw",
    "raw": "e.raw",
    "source": "s.path",
    "sourcetype": "s.sourcetype",
    "_time": "e.ts",
}
OPS = ("!=", ">=", "<=", "=", ">", "<")


class SearchError(Exception):
    pass


# ---------------------------------------------------------------- tokenizer

TOKEN_RE = re.compile(r"""
    \s*(?:
      (?P<lp>\() | (?P<rp>\)) |
      (?P<field>[A-Za-z_][\w.\-:@]*)\s*(?P<op>!=|>=|<=|=|>|<)\s*
          (?P<val>"(?:[^"\\]|\\.)*"|[^\s()]*) |
      (?P<phrase>"(?:[^"\\]|\\.)*") |
      (?P<word>[^\s()"]+)
    )""", re.X)


def unquote(s):
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1].replace('\\"', '"')
    return s


def tokenize(text):
    pos = 0
    out = []
    text = text.strip()
    while pos < len(text):
        m = TOKEN_RE.match(text, pos)
        if not m or m.end() == pos:
            if text[pos:].strip() == "":
                break
            raise SearchError("Cannot read the search near: %s" % text[pos:pos + 20])
        pos = m.end()
        if m.group("lp"):
            out.append(("(", None))
        elif m.group("rp"):
            out.append((")", None))
        elif m.group("field"):
            out.append(("cmp", (m.group("field"), m.group("op"), unquote(m.group("val")))))
        elif m.group("phrase"):
            out.append(("term", unquote(m.group("phrase"))))
        else:
            w = m.group("word")
            if w in ("AND", "OR", "NOT"):
                out.append((w, None))
            else:
                out.append(("term", w))
    return out


# ------------------------------------------------------------------- parser

class Parser:
    def __init__(self, tokens):
        self.t = tokens
        self.i = 0

    def peek(self):
        return self.t[self.i][0] if self.i < len(self.t) else None

    def take(self):
        tok = self.t[self.i]
        self.i += 1
        return tok

    def parse(self):
        if not self.t:
            return None
        node = self.or_expr()
        if self.i < len(self.t):
            raise SearchError("Unexpected '%s' in search" % (self.t[self.i][1] or self.t[self.i][0]))
        return node

    def or_expr(self):
        nodes = [self.and_expr()]
        while self.peek() == "OR":
            self.take()
            nodes.append(self.and_expr())
        return nodes[0] if len(nodes) == 1 else ("or", nodes)

    def and_expr(self):
        nodes = []
        while self.peek() not in (None, ")", "OR"):
            if self.peek() == "AND":
                self.take()
                continue
            nodes.append(self.not_expr())
        if not nodes:
            raise SearchError("Empty expression in search")
        return nodes[0] if len(nodes) == 1 else ("and", nodes)

    def not_expr(self):
        if self.peek() == "NOT":
            self.take()
            return ("not", self.not_expr())
        return self.atom()

    def atom(self):
        kind, val = self.take()
        if kind == "(":
            node = self.or_expr()
            if self.peek() != ")":
                raise SearchError("Missing ')' in search")
            self.take()
            return node
        if kind == "term":
            return ("term", val)
        if kind == "cmp":
            field, op, value = val
            if field in ("index", "search"):
                return ("true",)
            if field.lower() == "level":
                value = parsers.normalize_level(value) if "*" not in value else value
            return ("cmp", field, op, value)
        raise SearchError("Unexpected '%s' in search" % kind)


def parse_search(text):
    text = text.strip()
    if text.lower().startswith("search "):
        text = text[7:]
    if text in ("", "*"):
        return None
    return Parser(tokenize(text)).parse()


# --------------------------------------------------------- SQL compilation

def like_pattern(value, contains=False):
    esc = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_").replace("*", "%")
    return "%" + esc + "%" if contains else esc


def is_number(v):
    try:
        float(v)
        return True
    except (TypeError, ValueError):
        return False


def field_sql(field, params):
    if field in CORE_SQL:
        return CORE_SQL[field]
    params.append('$."%s"' % field.replace('"', ''))
    return "json_extract(e.fields, ?)"


def to_sql(node, params):
    if node is None:
        return "1"
    kind = node[0]
    if kind == "true":
        return "1"
    if kind == "and":
        return "(" + " AND ".join(to_sql(n, params) for n in node[1]) + ")"
    if kind == "or":
        return "(" + " OR ".join(to_sql(n, params) for n in node[1]) + ")"
    if kind == "not":
        return "(NOT COALESCE(" + to_sql(node[1], params) + ", 0))"
    if kind == "term":
        if node[1] == "*":
            return "1"
        params.append(like_pattern(node[1], contains=True))
        return "(e.raw LIKE ? ESCAPE '\\')"
    if kind == "cmp":
        _, field, op, value = node
        if field == "_time":
            ts = parsers.parse_iso_any(value) if not is_number(value) else float(value)
            if ts is None:
                raise SearchError("Cannot read time value '%s'" % value)
            params.append(ts)
            return "(e.ts %s ?)" % ("=" if op == "=" else op)
        expr_params = []
        expr = field_sql(field, expr_params)
        if op in (">", "<", ">=", "<="):
            if not is_number(value):
                params.extend(expr_params)
                params.append(value)
                return "(CAST(%s AS TEXT) %s ?)" % (expr, op)
            params.extend(expr_params)
            params.append(float(value))
            return "(CAST(%s AS REAL) %s ?)" % (expr, op)
        if value == "*":
            params.extend(expr_params * 2)
            cond = "(%s IS NOT NULL AND CAST(%s AS TEXT) != '')" % (expr, expr)
            return cond if op == "=" else "(NOT %s)" % cond
        cond = "(CAST(%s AS TEXT) LIKE ? ESCAPE '\\')" % expr
        if op == "=":
            params.extend(expr_params)
            params.append(like_pattern(value))
            return cond
        # != : field must exist and not match (same as Splunk)
        params.extend(expr_params)
        params.extend(expr_params)
        params.append(like_pattern(value))
        return "(%s IS NOT NULL AND NOT %s)" % (expr, cond)
    raise SearchError("Bad search node %r" % (kind,))


# ------------------------------------------------------- python evaluation

def wildcard_regex(value, contains=False):
    parts = [re.escape(p) for p in value.split("*")]
    body = ".*".join(parts)
    return re.compile(body if contains else "^" + body + "$", re.I | re.S)


def get_field(row, field):
    if field == "raw":
        field = "_raw"
    return row.get(field)


def eval_node(node, row):
    if node is None:
        return True
    kind = node[0]
    if kind == "true":
        return True
    if kind == "and":
        return all(eval_node(n, row) for n in node[1])
    if kind == "or":
        return any(eval_node(n, row) for n in node[1])
    if kind == "not":
        return not eval_node(node[1], row)
    if kind == "term":
        if node[1] == "*":
            return True
        return bool(wildcard_regex(node[1], True).search(row.get("_raw") or ""))
    _, field, op, value = node
    v = get_field(row, field)
    if op in (">", "<", ">=", "<="):
        a, b = to_num(v), to_num(value)
        if a is None or b is None:
            if v is None:
                return False
            a, b = str(v), value
        return {">": a > b, "<": a < b, ">=": a >= b, "<=": a <= b}[op]
    if v is None or v == "":
        return False
    hit = value == "*" or bool(wildcard_regex(value).match(str(v)))
    return hit if op == "=" else not hit


# ------------------------------------------------------------------- pipes

def split_pipes(q):
    """Split on | that are not inside quotes."""
    parts, buf, quote, esc = [], [], False, False
    for ch in q:
        if esc:
            buf.append(ch)
            esc = False
            continue
        if ch == "\\":
            buf.append(ch)
            esc = True
            continue
        if ch == '"':
            quote = not quote
        if ch == "|" and not quote:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf).strip())
    return parts[0], [p for p in parts[1:] if p]


def parse_span(s):
    m = re.fullmatch(r"(\d+)\s*(s|sec|m|min|h|hr|d|day|w)s?", s.strip().lower())
    if not m:
        raise SearchError("Cannot read span '%s' (use e.g. 30s, 5m, 1h, 1d)" % s)
    mult = {"s": 1, "sec": 1, "m": 60, "min": 60, "h": 3600, "hr": 3600,
            "d": 86400, "day": 86400, "w": 604800}[m.group(2)]
    return int(m.group(1)) * mult


def fmt_time(ts):
    if ts is None:
        return ""
    t = time.gmtime(ts)
    return time.strftime("%Y-%m-%d %H:%M:%S", t) + (".%03d" % int(round((ts % 1) * 1000) % 1000))


NUM_PREFIX = re.compile(r"^\s*(-?\d+(?:\.\d+)?)(?:\s*(?:ms|s|sec|kb|mb|gb|%))?\s*$", re.I)


def to_num(v):
    """Numbers, also with a unit suffix such as 1500ms or 30%."""
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, (int, float)):
        return None if isinstance(v, float) and math.isnan(v) else float(v)
    m = NUM_PREFIX.match(str(v))
    return float(m.group(1)) if m else None


def sort_key(v):
    n = to_num(v)
    if n is not None:
        return (0, n, "")
    if v is None:
        return (2, 0, "")
    return (1, 0, str(v).lower())


AGG_RE = re.compile(r"^(count|dc|distinct_count|avg|mean|sum|min|max|values|latest|earliest|first|last|"
                    r"median|range)(?:\(([^)]*)\))?(?:\s+as\s+(\S+))?$", re.I)


def parse_aggs(text):
    """'count, dc(x) as users, avg(line)' -> list of (func, field, label)."""
    aggs = []
    for part in re.split(r",\s*|\s+(?=(?:count|dc|distinct_count|avg|mean|sum|min|max|values|latest|earliest|"
                         r"first|last|median|range)\b)", text.strip()):
        part = part.strip()
        if not part:
            continue
        m = AGG_RE.match(part)
        if not m:
            raise SearchError("Unknown stats function '%s'" % part)
        func = m.group(1).lower()
        func = {"distinct_count": "dc", "mean": "avg"}.get(func, func)
        field = (m.group(2) or "").strip()
        label = m.group(3) or (func if not field else "%s(%s)" % (func, field))
        aggs.append((func, field, label))
    return aggs


def aggregate(func, field, rows):
    if func == "count":
        if field:
            return sum(1 for r in rows if get_field(r, field) not in (None, ""))
        return len(rows)
    vals = [get_field(r, field) for r in rows]
    vals = [v for v in vals if v not in (None, "")]
    if func == "dc":
        return len(set(map(str, vals)))
    if func == "values":
        return ", ".join(sorted(set(map(str, vals)))[:50])
    if func in ("latest", "first"):
        best = max(rows, key=lambda r: r.get("_time") or 0, default=None) if func == "latest" else \
            (rows[0] if rows else None)
        return get_field(best, field) if best else None
    if func in ("earliest", "last"):
        best = min(rows, key=lambda r: r.get("_time") or 0, default=None) if func == "earliest" else \
            (rows[-1] if rows else None)
        return get_field(best, field) if best else None
    nums = [n for n in (to_num(v) for v in vals) if n is not None]
    if not nums:
        return None
    if func == "avg":
        return round(sum(nums) / len(nums), 4)
    if func == "sum":
        return round(sum(nums), 4)
    if func == "min":
        return min(nums)
    if func == "max":
        return max(nums)
    if func == "range":
        return max(nums) - min(nums)
    if func == "median":
        nums.sort()
        mid = len(nums) // 2
        return nums[mid] if len(nums) % 2 else (nums[mid - 1] + nums[mid]) / 2
    return None


def split_by(text):
    """'count by a, b' -> ('count', ['a','b'])"""
    m = re.search(r"\s+by\s+(.+)$", " " + text, re.I)
    if not m:
        return text, []
    head = (" " + text)[:m.start()].strip()
    by = [b for b in re.split(r"[,\s]+", m.group(1).strip()) if b]
    return head, by


def args_split(text):
    return [unquote(a) for a in re.findall(r'"(?:[^"\\]|\\.)*"|\S+', text)]


def run_pipeline(rows, commands, earliest=None, latest=None):
    """Apply pipe commands. Returns dict(type='events'|'table', ...)."""
    result_type = "events"
    columns = None
    chart = None
    for cmd_text in commands:
        m = re.match(r"^(\w+)\s*(.*)$", cmd_text, re.S)
        if not m:
            raise SearchError("Cannot read command '%s'" % cmd_text)
        cmd, arg = m.group(1).lower(), m.group(2).strip()

        if cmd in ("head", "tail"):
            n = 10
            mm = re.search(r"(?:limit=)?(\d+)", arg)
            if mm:
                n = int(mm.group(1))
            rows = rows[:n] if cmd == "head" else rows[-n:]
        elif cmd == "reverse":
            rows = list(reversed(rows))
        elif cmd == "sort":
            fields = [f for f in re.split(r"[,\s]+", arg) if f]
            limit = None
            if fields and fields[0].isdigit():
                limit = int(fields.pop(0))
            for f in reversed(fields):
                desc = f.startswith("-")
                name = f.lstrip("+-")
                if name.startswith("num(") or name.startswith("str("):
                    name = name[4:-1]
                rows.sort(key=lambda r, n=name: sort_key(get_field(r, n)), reverse=desc)
            if limit:
                rows = rows[:limit]
        elif cmd == "dedup":
            fields = [f for f in re.split(r"[,\s]+", arg) if f and not f.isdigit()]
            if not fields:
                raise SearchError("dedup needs at least one field")
            seen = set()
            out = []
            for r in rows:
                key = tuple(str(get_field(r, f)) for f in fields)
                if key in seen:
                    continue
                seen.add(key)
                out.append(r)
            rows = out
        elif cmd == "rex":
            field = "_raw"
            mm = re.match(r"field=(\S+)\s+(.*)$", arg, re.S)
            if mm:
                field, arg = mm.group(1), mm.group(2).strip()
            pattern = unquote(arg)
            pattern = re.sub(r"\(\?<([A-Za-z_]\w*)>", r"(?P<\1>", pattern)
            try:
                rx = re.compile(pattern)
            except re.error as e:
                raise SearchError("rex: bad regular expression: %s" % e)
            if not rx.groupindex:
                raise SearchError('rex needs a named group, e.g. rex "user=(?<user>\\w+)"')
            for r in rows:
                v = get_field(r, field)
                if v is None:
                    continue
                mt = rx.search(str(v))
                if mt:
                    for k, val in mt.groupdict().items():
                        if val is not None:
                            r[k] = val
        elif cmd in ("search", "where"):
            node = parse_search(arg.replace("==", "="))
            rows = [r for r in rows if eval_node(node, r)]
        elif cmd in ("table", "fields"):
            names = [f for f in re.split(r"[,\s]+", arg) if f]
            if names and names[0] == "-":
                drop = set(names[1:])
                all_cols = columns_of(rows)
                names = [c for c in all_cols if c not in drop]
            expanded = []
            sample = columns_of(rows[:2000])
            for n in names:
                if "*" in n:
                    rx = wildcard_regex(n)
                    expanded.extend(c for c in sample if rx.match(c) and c not in expanded)
                elif n not in expanded:
                    expanded.append(n)
            columns = expanded
            rows = [OrderedDict((c, display_value(r, c)) for c in columns) for r in rows]
            result_type = "table"
        elif cmd in ("stats", "chart"):
            head, by = split_by(arg)
            aggs = parse_aggs(head or "count")
            groups = OrderedDict()
            for r in rows:
                key = tuple(str(get_field(r, b)) if get_field(r, b) not in (None, "") else None for b in by)
                if any(k is None for k in key):
                    continue
                groups.setdefault(key, []).append(r)
            if not by:
                groups = OrderedDict([((), rows)])
            out = []
            for key, grp in groups.items():
                rec = OrderedDict(zip(by, key))
                for func, field, label in aggs:
                    rec[label] = aggregate(func, field, grp)
                out.append(rec)
            if by:
                out.sort(key=lambda rr: tuple(sort_key(rr[b]) for b in by))
            columns = list(by) + [a[2] for a in aggs]
            rows = out
            result_type = "table"
            chart = "bar" if len(by) == 1 and len(aggs) >= 1 else None
        elif cmd in ("top", "rare"):
            parts = args_split(arg)
            limit = 10
            fields = []
            by = []
            in_by = False
            for p in parts:
                if p.lower().startswith("limit="):
                    limit = int(p.split("=", 1)[1])
                elif p.isdigit() and not fields:
                    limit = int(p)
                elif p.lower() == "by":
                    in_by = True
                elif "=" in p:
                    continue
                else:
                    (by if in_by else fields).extend(x for x in p.split(",") if x)
            if not fields:
                raise SearchError("%s needs a field, e.g. | %s exception" % (cmd, cmd))
            counter = Counter()
            totals = Counter()
            for r in rows:
                key = tuple(get_field(r, f) for f in fields)
                if any(k in (None, "") for k in key):
                    continue
                bkey = tuple(str(get_field(r, b)) for b in by)
                counter[bkey + tuple(map(str, key))] += 1
                totals[bkey] += 1
            per_group = defaultdict(list)
            for k, cnt in counter.items():
                per_group[k[:len(by)]].append((k, cnt))
            out = []
            for g, items in per_group.items():
                items.sort(key=lambda kv: (-kv[1], kv[0]) if cmd == "top" else (kv[1], kv[0]))
                for k, cnt in items[:limit]:
                    rec = OrderedDict(zip(by + fields, k))
                    rec["count"] = cnt
                    rec["percent"] = round(100.0 * cnt / totals[g], 2) if totals[g] else 0
                    out.append(rec)
            columns = by + fields + ["count", "percent"]
            rows = out
            result_type = "table"
            chart = "bar" if len(fields) == 1 and not by else None
        elif cmd == "timechart":
            span = None
            mm = re.search(r"span=(\S+)", arg)
            if mm:
                span = parse_span(mm.group(1))
                arg = (arg[:mm.start()] + arg[mm.end():]).strip()
            limit = 10
            mm = re.search(r"limit=(\d+)", arg)
            if mm:
                limit = int(mm.group(1))
                arg = (arg[:mm.start()] + arg[mm.end():]).strip()
            head, by = split_by(arg)
            aggs = parse_aggs(head or "count")
            func, field, label = aggs[0]
            times = [r["_time"] for r in rows if r.get("_time") is not None]
            if not times:
                rows, columns, result_type = [], ["_time"], "table"
                continue
            lo, hi = min(times), max(times)
            if earliest is not None:
                lo = max(lo, earliest) if lo < earliest else lo
            if span is None:
                span = pick_span(hi - lo)
            start = math.floor(lo / span) * span
            nb = int((hi - start) // span) + 1
            if nb > 5000:
                raise SearchError("timechart would have %d buckets; use a bigger span=" % nb)
            buckets = defaultdict(lambda: defaultdict(list))
            series_count = Counter()
            for r in rows:
                t = r.get("_time")
                if t is None:
                    continue
                b = int((t - start) // span)
                s = str(get_field(r, by[0])) if by and get_field(r, by[0]) not in (None, "") else (
                    "NULL" if by else label)
                buckets[b][s].append(r)
                series_count[s] += 1
            series = [s for s, _ in series_count.most_common()]
            other = False
            if by and len(series) > limit:
                keep = set(series[:limit])
                other = True
                series = series[:limit]
            out = []
            for b in range(nb):
                rec = OrderedDict([("_time", fmt_time(start + b * span))])
                cols = buckets.get(b, {})
                other_rows = []
                for s, grp in cols.items():
                    if other and s not in keep:
                        other_rows.extend(grp)
                for s in series:
                    grp = cols.get(s, [])
                    rec[s] = aggregate(func, field, grp) if grp else 0
                if other:
                    rec["OTHER"] = aggregate(func, field, other_rows) if other_rows else 0
                out.append(rec)
            columns = ["_time"] + series + (["OTHER"] if other else [])
            rows = out
            result_type = "table"
            chart = "timechart"
        elif cmd == "eval":
            raise SearchError("eval is not supported; use rex to extract values")
        else:
            raise SearchError("Unknown command '%s'. Supported: stats, top, rare, timechart, table, "
                              "fields, sort, head, tail, dedup, rex, search, where, reverse" % cmd)
    if result_type == "table":
        return {"type": "table", "columns": columns or [], "rows": [list(r.values()) for r in rows],
                "chart": chart}
    return {"type": "events", "rows": rows}


def display_value(row, col):
    v = get_field(row, col)
    if col == "_time":
        return fmt_time(v)
    return v


def columns_of(rows):
    seen = OrderedDict()
    for r in rows:
        for k in r.keys():
            if not k.startswith("__"):
                seen[k] = True
    return list(seen.keys())


SPANS = [1, 5, 10, 30, 60, 300, 600, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400,
         7 * 86400, 30 * 86400, 365 * 86400]


def pick_span(width, target=100):
    for s in SPANS:
        if width / s <= target:
            return s
    return SPANS[-1]


def span_label(s):
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= n and s % n == 0:
            return "%d%s" % (s // n, unit)
    return "%ds" % s


# ------------------------------------------------------------- main entry

def row_to_dict(r):
    d = json.loads(r["fields"] or "{}")
    d.update({
        "_id": r["id"],
        "_time": r["ts"],
        "_raw": r["raw"],
        "level": r["level"],
        "thread": r["thread"],
        "logger": r["logger"],
        "message": r["message"],
        "source": r["path"],
        "sourcetype": r["sourcetype"],
    })
    return d


def event_json(d):
    fields = {k: v for k, v in d.items()
              if k not in ("_raw", "_id", "_time") and v not in (None, "")}
    return {"id": d.get("_id"), "ts": d.get("_time"), "time": fmt_time(d.get("_time")),
            "level": d.get("level") or "", "source": d.get("source") or "",
            "sourcetype": d.get("sourcetype") or "", "message": d.get("message") or "",
            "raw": d.get("_raw") or "", "fields": fields}


def field_summary(rows):
    counts = Counter()
    values = defaultdict(Counter)
    for d in rows:
        for k, v in d.items():
            if k in ("_raw", "_id", "_time", "message") or v in (None, ""):
                continue
            counts[k] += 1
            sv = str(v)
            if len(sv) > 200:
                sv = sv[:200]
            vc = values[k]
            if len(vc) < 2000 or sv in vc:
                vc[sv] += 1
    n = len(rows) or 1
    priority = ["level", "component", "logger", "class", "exception", "root_cause", "thread",
                "sourcetype", "source"]
    out = []
    for k, c in counts.items():
        vc = values[k]
        out.append({
            "name": k,
            "count": c,
            "coverage": round(100.0 * c / n, 1),
            "distinct": len(vc),
            "distinct_capped": len(vc) >= 2000,
            "top": [[v, cnt] for v, cnt in vc.most_common(10)],
            "numeric": all(to_num(v) is not None for v, _ in vc.most_common(20)),
        })
    out.sort(key=lambda f: (priority.index(f["name"]) if f["name"] in priority else 99, -f["count"], f["name"]))
    return {"sample": len(rows), "fields": out}


def run_search(conn, q, earliest=None, latest=None, offset=0, limit=100, want_fields=True):
    t0 = time.time()
    base, commands = split_pipes(q or "")
    node = parse_search(base)
    params = []
    where = to_sql(node, params)
    if earliest is not None:
        where += " AND e.ts >= ?"
        params.append(float(earliest))
    if latest is not None:
        where += " AND e.ts < ?"
        params.append(float(latest))
    frm = "FROM events e JOIN sources s ON s.id = e.source_id WHERE " + where
    cols = "e.id, e.ts, e.level, e.thread, e.logger, e.message, e.raw, e.fields, s.path, s.sourcetype"
    order = " ORDER BY e.ts DESC, e.id DESC"

    agg = conn.execute("SELECT count(*), min(e.ts), max(e.ts) " + frm, params).fetchone()
    matched, lo, hi = agg[0], agg[1], agg[2]
    histogram = build_histogram(conn, frm, params, lo, hi, earliest, latest)

    out = {"matched": matched, "histogram": histogram}
    if not commands:
        rows = conn.execute("SELECT " + cols + " " + frm + order + " LIMIT ? OFFSET ?",
                            params + [int(limit), int(offset)]).fetchall()
        out["type"] = "events"
        out["total"] = matched
        out["events"] = [event_json(row_to_dict(r)) for r in rows]
        if want_fields:
            sample = conn.execute("SELECT " + cols + " " + frm + order + " LIMIT ?",
                                  params + [FIELD_SAMPLE]).fetchall()
            out["fields"] = field_summary([row_to_dict(r) for r in sample])
    else:
        rows = conn.execute("SELECT " + cols + " " + frm + order + " LIMIT ?",
                            params + [MAX_PIPE_ROWS]).fetchall()
        dicts = [row_to_dict(r) for r in rows]
        out["truncated"] = matched > MAX_PIPE_ROWS
        if want_fields:
            out["fields"] = field_summary(dicts[:FIELD_SAMPLE])
        res = run_pipeline(dicts, commands, earliest, latest)
        if res["type"] == "events":
            all_rows = res["rows"]
            out["type"] = "events"
            out["total"] = len(all_rows)
            out["events"] = [event_json(d) for d in all_rows[int(offset):int(offset) + int(limit)]]
            if want_fields:
                out["fields"] = field_summary(all_rows[:FIELD_SAMPLE])
        else:
            out.update(res)
            out["total"] = len(res["rows"])
    out["elapsed"] = round(time.time() - t0, 3)
    return out


def build_histogram(conn, frm, params, lo, hi, earliest, latest):
    if lo is None:
        return {"span": 0, "start": 0, "buckets": []}
    a = earliest if earliest is not None and earliest > lo - 86400 * 365 else lo
    b = latest if latest is not None and latest < hi + 86400 * 365 else hi
    a, b = min(a, lo), max(b, hi)
    span = pick_span(max(b - a, 1))
    start = math.floor(a / span) * span
    sql = ("SELECT CAST((e.ts - ?) / ? AS INTEGER) AS bk, count(*), "
           "sum(e.level IN ('ERROR','FATAL')), sum(e.level = 'WARN') " + frm +
           " AND e.ts IS NOT NULL GROUP BY bk ORDER BY bk")
    rows = conn.execute(sql, [start, span] + params).fetchall()
    nb = int((b - start) // span) + 1
    return {"span": span, "span_label": span_label(span), "start": start, "count": nb,
            "buckets": [[r[0], r[1], r[2] or 0, r[3] or 0] for r in rows]}
