#!/usr/bin/env python3
"""Read-only AVM event polling with a durable, loopback-only webhook outbox."""
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "5.0.0"
PUBLIC = "https://shellnet.ackinacki.org/graphql"
HEX = re.compile(r"[0-9a-f]{64}")
LABEL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}")
ORDER = re.compile(r"[0-9a-f]{1,256}")
MAX_SECONDS = 86400
PAGE_SIZE = 50
MAX_PAGES = 20
MAX_BODY = 2 * 1024 * 1024
MAX_EVENT = 128 * 1024
MAX_WINDOW_PAYLOAD = 16 * 1024 * 1024
QUERY = """query($dapp:String,$account:String,$name:String,$after:String) {
 blockchain { avm_events(src_dapp_id:$dapp,src_account:$account,event_name:$name,
  first:%d,after:$after,time_from:%d,time_to:%d) {
   pageInfo { hasNextPage endCursor }
   edges { node { chain_order block_id tx_hash time kind event_name event_class
      src_dapp_id src_account topics fields {name type value} } }
 } } }"""
SELECTED = {"chain_order", "block_id", "tx_hash", "time", "kind", "event_name", "event_class",
            "src_dapp_id", "src_account", "topics", "fields"}


class Refused(ValueError):
    pass


class HttpFailure(RuntimeError):
    pass


def require(ok, message):
    if not ok:
        raise Refused(message)


def strict_pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def decode(raw):
    def invalid(_):
        raise Refused("nonfinite JSON value")
    return json.loads(raw, object_pairs_hook=strict_pairs, parse_constant=invalid)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def token(value, pattern, label):
    require(isinstance(value, str) and pattern.fullmatch(value), f"invalid {label}")
    return value


def int_range(value, lo, hi, label):
    require(type(value) is int and lo <= value <= hi, f"invalid {label}")
    return value


def address(raw):
    m = re.fullmatch(r"([0-9a-f]{64}):([0-9a-f]{64})", raw)
    require(m, "full lowercase AVM address required")
    return m.groups()


def loopback(url):
    require(isinstance(url, str) and len(url) <= 512 and url.isascii()
            and all(32 < ord(c) < 127 for c in url), "invalid loopback URL")
    u = urllib.parse.urlsplit(url)
    require(u.scheme == "http" and u.hostname and u.port and u.path.startswith("/")
            and not u.username and u.password is None and not u.query and not u.fragment,
            "require an HTTP loopback literal, explicit port and path; no credentials")
    try:
        ip = ipaddress.ip_address(u.hostname)
    except ValueError as exc:
        raise Refused("loopback targets must use a literal IP") from exc
    require(ip.is_loopback, "only loopback destinations are allowed")
    return url


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
PUBLIC_HTTP = urllib.request.build_opener(NoRedirect())


def post(url, raw, extra=None, response=True):
    hdrs = {"Content-Type": "application/json", **(extra or {})}
    req = urllib.request.Request(url, data=raw, headers=hdrs, method="POST")
    try:
        opener = PUBLIC_HTTP if response and url == PUBLIC else HTTP
        with opener.open(req, timeout=8) as result:
            status = result.status
            if not 200 <= status < 300:
                raise HttpFailure(f"HTTP {status}")
            if response:
                body = result.read(MAX_BODY+1)
                require(len(body) <= MAX_BODY, "GraphQL response exceeded size limit")
                return decode(body)
    except urllib.error.HTTPError as error:
        raise HttpFailure(f"HTTP {error.code}") from error
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise HttpFailure("HTTP connection failed or timed out") from error


def config(source, sink, target, event, start, overlap):
    if source != PUBLIC:
        loopback(source)
    loopback(sink)
    dapp, account = address(target)
    return {"source": source, "sink": sink, "chain": "shellnet" if source == PUBLIC else "local-fixture",
            "src_dapp_id": dapp, "src_account": account, "event_name": token(event, LABEL, "event name"),
            "start": int_range(start, 0, 4294967295, "start"),
            "overlap": int_range(overlap, 1, 3600, "overlap")}


def scan(plan, lo, hi, get=post):
    require(0 <= lo <= hi and hi - lo < MAX_SECONDS, "invalid or excessively broad scan window")
    rows = []
    payload_size = 0
    after = None
    for _ in range(MAX_PAGES):
        vars = {"dapp": plan["src_dapp_id"], "account": plan["src_account"],
                "name": plan["event_name"], "after": after}
        request = {"query": QUERY % (PAGE_SIZE, lo, hi), "variables": vars}
        data = get(plan["source"], canonical(request).encode())
        require(isinstance(data, dict) and not data.get("errors"), "GraphQL returned errors; checkpoint unchanged")
        page = data["data"]["blockchain"]["avm_events"]
        info = page["pageInfo"]
        require(type(info["hasNextPage"]) is bool and isinstance(page["edges"], list)
                and len(page["edges"]) <= PAGE_SIZE, "invalid page response")
        for edge in page["edges"]:
            node = edge["node"]
            require(isinstance(node, dict) and set(node) == SELECTED, "unexpected event shape")
            order = token(node["chain_order"], ORDER, "chain order")
            require(after is None or order > after, "GraphQL cursor or event order did not advance")
            after = order
            for key in ("block_id", "tx_hash"):
                token(node[key], HEX, key)
            require(all(node[k] == plan[k] for k in ("src_dapp_id", "src_account", "event_name")),
                    "received event from a different source or scope")
            require(node["kind"] in ("EXTERNAL", "INTERNAL"), "unknown event kind")
            int_range(node["time"], lo, hi, "event time")
            require(isinstance(node["topics"], list) and isinstance(node["fields"], list),
                    "invalid event payload shape")
            identity = hashlib.sha256(canonical([plan["chain"], node["block_id"], node["tx_hash"],
                order, node["src_dapp_id"], node["src_account"]]).encode()).hexdigest()
            payload = canonical({"schema": 1, "id": identity, "chain": plan["chain"], "event": node})
            require(len(payload) <= MAX_EVENT, "event exceeds payload limit")
            payload_size += len(payload)
            require(payload_size <= MAX_WINDOW_PAYLOAD, "window payload exceeds limit; reduce scan interval")
            rows.append((identity, payload))
        prior = vars["after"]
        if not info["hasNextPage"]:
            return rows
        require(after != prior and after == info["endCursor"], "GraphQL pagination did not advance")
    raise Refused("page limit reached; reduce scan window; nothing staged")


class Store:
    def __init__(self, path, create=False, read_only=False):
        if not create:
            require(path.is_file(), "database not initialized")
        database = path.resolve().as_uri() + "?mode=ro" if read_only else path
        self.db = sqlite3.connect(database, uri=read_only, isolation_level=None, timeout=12)
        self.db.row_factory = sqlite3.Row
        if create:
            self.db.executescript("""
            CREATE TABLE IF NOT EXISTS stream (
              id INTEGER PRIMARY KEY CHECK(id=1), plan TEXT NOT NULL, through INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS outbox (
              ordinal INTEGER PRIMARY KEY, event_id TEXT UNIQUE NOT NULL, payload TEXT NOT NULL,
              delivered INTEGER NOT NULL DEFAULT 0 CHECK(delivered IN (0,1))
            );
            """)
        if not read_only:
            self.db.execute("PRAGMA synchronous=FULL")

    def initialize(self, plan):
        self.db.execute("INSERT INTO stream VALUES(1,?,?)", (canonical(plan), plan["start"]-1))

    def current(self):
        row = self.db.execute("SELECT plan, through FROM stream WHERE id=1").fetchone()
        require(row is not None, "database not initialized")
        return decode(row["plan"]), row["through"]

    def stage(self, rows, expected_mark, through=None):
        self.db.execute("BEGIN IMMEDIATE")
        count = 0
        try:
            require(self.current()[1] == expected_mark, "checkpoint moved concurrently; rescan")
            for key, blob in rows:
                old = self.db.execute("SELECT payload FROM outbox WHERE event_id=?", (key,)).fetchone()
                if old is None:
                    self.db.execute("INSERT INTO outbox(event_id,payload) VALUES(?,?)", (key, blob))
                    count += 1
                else:
                    require(old["payload"] == blob, "same event ID has changed payload; checkpoint unchanged")
            if through is not None:
                self.db.execute("UPDATE stream SET through=? WHERE id=1", (through,))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return count

    def poll(self, through, backfill=None):
        plan, mark = self.current()
        int_range(through, plan["start"], 4294967295, "through")
        if backfill is None:
            require(through >= mark, "poll cannot move checkpoint backward; use backfill")
            lo = max(plan["start"], mark - plan["overlap"] + 1)
        else:
            lo = int_range(backfill, plan["start"], mark, "backfill start")
            require(through <= mark, "backfill must end in previously scanned time")
        rows = scan(plan, lo, through)
        return {"staged": self.stage(rows, mark, through if backfill is None else None),
                "scanned": len(rows), "window": [lo, through], "through": self.current()[1],
                "coverage": "bounded rescan, not proof of completeness"}

    def drain(self, limit, after_http=None):
        plan, _ = self.current()
        sink = loopback(plan["sink"])
        count = 0
        while count < limit:
            # One writer claims the oldest item until commit. The timeout
            # bounds how long another process can be blocked.
            self.db.execute("BEGIN IMMEDIATE")
            try:
                item = self.db.execute("SELECT ordinal,event_id,payload FROM outbox "
                    "WHERE delivered=0 ORDER BY ordinal LIMIT 1").fetchone()
                if item is None:
                    self.db.execute("COMMIT")
                    break
                try:
                    post(sink, item["payload"].encode(), {"Idempotency-Key": item["event_id"]}, response=False)
                except HttpFailure as error:
                    self.record_http_failure(item["event_id"], error)
                    self.db.execute("COMMIT")
                    raise
                if after_http:
                    after_http()
                self.db.execute("UPDATE outbox SET delivered=1 WHERE ordinal=?", (item["ordinal"],))
                self.db.execute("COMMIT")
            except BaseException:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise
            count += 1
        return {"delivered_now": count, **self.status()}

    def record_http_failure(self, event_id, error):
        # Created lazily; existing v0.1.0 databases remain usable without
        # an upfront schema migration. No response payload is recorded.
        self.db.execute("""CREATE TABLE IF NOT EXISTS observed_delivery_failures (
            event_id TEXT PRIMARY KEY, occurrences INTEGER NOT NULL,
            last_reason TEXT NOT NULL, last_seen_unix INTEGER NOT NULL
        )""")
        self.db.execute("""INSERT INTO observed_delivery_failures VALUES (?, 1, ?, ?)
            ON CONFLICT(event_id) DO UPDATE SET occurrences=occurrences+1,
            last_reason=excluded.last_reason, last_seen_unix=excluded.last_seen_unix""",
            (event_id, str(error), int(time.time())))

    def inspect(self, limit):
        # A single read transaction ties queue data to its checkpoint.
        self.db.execute("BEGIN")
        try:
            plan, _ = self.current()
            status = self.status()
            table = self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='observed_delivery_failures'").fetchone()
            failure_columns = ("f.occurrences, f.last_reason, f.last_seen_unix" if table
                               else "NULL AS occurrences, NULL AS last_reason, NULL AS last_seen_unix")
            failures_join = ("LEFT JOIN observed_delivery_failures f ON f.event_id=o.event_id " if table else "")
            rows = self.db.execute(f"SELECT o.event_id, {failure_columns} FROM outbox o "
                f"{failures_join}WHERE o.delivered=0 ORDER BY o.ordinal LIMIT ?", (limit,))
            pending = [{"event_id": row["event_id"], "recorded_http_failures": row["occurrences"] or 0,
                        "last_failure": ({"reason": row["last_reason"], "unix_time": row["last_seen_unix"]}
                                         if row["occurrences"] else None)} for row in rows]
            return {"schema": 1, **status, "source_kind": plan["chain"],
                    "next_delivery": pending[0]["event_id"] if pending else None,
                    "pending_sample": pending, "sample_truncated": status["pending"] > len(pending),
                    "coverage": "local outbox only; no network, finality or completeness check",
                    "failure_coverage": "only caught HTTP failures recorded by v1.21.0 or later"}
        finally:
            self.db.execute("ROLLBACK")

    def gate(self, max_pending, max_failed, max_pending_bytes=None):
        max_pending = int_range(max_pending, 0, 2**31-1, "pending budget")
        if max_failed is not None:
            max_failed = int_range(max_failed, 0, 2**31-1, "failed pending budget")
        if max_pending_bytes is not None:
            max_pending_bytes = int_range(max_pending_bytes, 0, 2**63-1, "pending byte budget")
        self.db.execute("BEGIN")
        try:
            status = self.status()
            table = self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='observed_delivery_failures'").fetchone()
            failed = self.db.execute("""SELECT count(*) FROM outbox o
                JOIN observed_delivery_failures f ON f.event_id=o.event_id
                WHERE o.delivered=0 AND f.occurrences>0""").fetchone()[0] if table else 0
            breached = []
            if status["pending"] > max_pending:
                breached.append("max_pending")
            if max_failed is not None and failed > max_failed:
                breached.append("max_failed_pending")
            sized = {}
            limits = {"max_pending": max_pending, "max_failed_pending": max_failed}
            if max_pending_bytes is not None:
                size = self.db.execute(
                    "SELECT COALESCE(SUM(length(CAST(payload AS BLOB))),0) FROM outbox WHERE delivered=0"
                ).fetchone()[0]
                sized["pending_payload_bytes"] = size
                limits["max_pending_bytes"] = max_pending_bytes
                if size > max_pending_bytes:
                    breached.append("max_pending_bytes")
            return {"schema":1, **status, **sized, "pending_with_recorded_http_failures":failed,
                    "limits":limits,
                    "status":"over_budget" if breached else "within_budget",
                    "breached":breached,
                    "scope":"local outbox only; unrecorded attempts and receiver state unknown"}
        finally:
            self.db.execute("ROLLBACK")

    def status(self):
        _, mark = self.current()
        counts = dict(self.db.execute("SELECT delivered,count(*) FROM outbox GROUP BY delivered"))
        return {"through": mark, "pending": counts.get(0, 0), "delivered": counts.get(1, 0)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("database", type=Path)
    sub = parser.add_subparsers(dest="action", required=True)
    i = sub.add_parser("init")
    for option in ("source", "sink", "address", "event"):
        i.add_argument("--"+option, required=True)
    i.add_argument("--from", dest="start", type=int, required=True)
    i.add_argument("--overlap", type=int, default=120)
    for action in ("poll", "backfill"):
        s = sub.add_parser(action)
        s.add_argument("--through", type=int, required=True)
        if action == "backfill":
            s.add_argument("--from", dest="backfill", type=int, required=True)
    d = sub.add_parser("drain")
    d.add_argument("--limit", type=int, default=20)
    sub.add_parser("status")
    inspect = sub.add_parser("inspect", help="read-only backlog and observed HTTP failures")
    inspect.add_argument("--limit", type=int, default=20)
    gate = sub.add_parser("gate", help="evaluate an explicit local backlog budget without sending events")
    gate.add_argument("--max-pending", type=int, required=True)
    gate.add_argument("--max-failed-pending", type=int)
    gate.add_argument("--max-pending-bytes", type=int)
    args = parser.parse_args()
    db = None
    try:
        if args.action == "init":
            plan = config(args.source, args.sink, args.address, args.event, args.start, args.overlap)
            require(not args.database.exists(), "init needs a new database path")
            db = Store(args.database, create=True)
            db.initialize(plan)
            result = db.status()
        else:
            db = Store(args.database, read_only=args.action in ("status", "inspect", "gate"))
            if args.action in ("poll", "backfill"):
                result = db.poll(args.through, getattr(args, "backfill", None))
            elif args.action == "drain":
                result = db.drain(int_range(args.limit, 1, 100, "drain limit"))
            elif args.action == "inspect":
                result = db.inspect(int_range(args.limit, 1, 100, "inspect limit"))
            elif args.action == "gate":
                result = db.gate(args.max_pending, args.max_failed_pending, args.max_pending_bytes)
            else:
                result = db.status()
        print(json.dumps(result, indent=2, sort_keys=True))
    except (ValueError, KeyError, TypeError, OSError, HttpFailure, sqlite3.Error) as error:
        print(f"relay stopped: {error}", file=sys.stderr)
        return 2
    finally:
        if db is not None:
            db.db.close()
    return 1 if args.action == "gate" and result["status"] == "over_budget" else 0


if __name__ == "__main__":
    sys.exit(main())
