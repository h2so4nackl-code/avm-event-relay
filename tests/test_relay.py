import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

from relay import Refused, config, loopback

ROOT = Path(__file__).resolve().parents[1]
A, D = "a"*64, "d"*64
NAME = "wallet.callback"


def event(index, t):
    return {"chain_order": f"{index:04x}", "block_id": "b"*64, "tx_hash": f"{index:064x}",
            "time": t, "kind": "EXTERNAL", "event_name": NAME, "event_class": "123",
            "src_dapp_id": D, "src_account": A, "topics": [], "fields": []}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send(self, code, document=None, location=None):
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.end_headers()
        if document is not None:
            self.wfile.write(json.dumps(document).encode())

    def do_POST(self):
        server = self.server
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/graphql":
            vars = body["variables"]
            lo, hi = map(int, re.search(r"time_from:(\d+),time_to:(\d+)", body["query"]).groups())
            server.windows.append([lo, hi])
            if server.inject_error and vars["after"]:
                self.send(200, {"errors": [{"message": "test disconnect"}]})
                return
            rows = sorted([x for x in server.events if lo <= x["time"] <= hi
                           and (not vars["after"] or x["chain_order"] > vars["after"])],
                          key=lambda x: x["chain_order"])
            page = rows[:1]
            response = {"data": {"blockchain": {"avm_events": {
                "pageInfo": {"hasNextPage": len(rows) > 1, "endCursor":
                    ("bad" if server.bad_cursor else page[-1]["chain_order"]) if page else None},
                "edges": [{"node": x} for x in page]}}}}
            self.send(200, response)
            return
        if self.path == "/redirect":
            self.send(307, location=server.origin+"/sink")
            return
        if self.path != "/sink":
            self.send(404)
            return
        header = self.headers["Idempotency-Key"]
        server.requests.append((header, body))
        if server.failures:
            server.failures -= 1
            self.send(503)
            return
        if header == body["id"]:
            server.accepted.add(header)
            self.send(204)
        else:
            self.send(422)


class EndToEnd(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.db = Path(t.name) / "relay.db"
        h = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        h.origin = f"http://127.0.0.1:{h.server_port}"
        self.h = h
        h.events, h.requests, h.windows, h.accepted = [], [], [], set()
        h.failures = 0
        h.inject_error = False
        h.bad_cursor = False
        thread = threading.Thread(target=h.serve_forever, kwargs={"poll_interval": .03}, daemon=True)
        thread.start()
        self.addCleanup(h.server_close)
        self.addCleanup(h.shutdown)

    def cli(self, *args, status=0):
        proc = subprocess.run([sys.executable, str(ROOT/"relay.py"), str(self.db), *args],
                              capture_output=True, timeout=15, text=True)
        self.assertEqual(proc.returncode, status, proc.stderr)
        return json.loads(proc.stdout) if status == 0 else proc.stderr

    def start(self, sink="/sink"):
        return self.cli("init", "--source", self.h.origin+"/graphql", "--sink", self.h.origin+sink,
                        "--address", D+":"+A, "--event", NAME, "--from", "100", "--overlap", "15")

    def test_gate_counts_only_pending_and_never_touches_receiver(self):
        self.start()
        self.h.events=[event(1,105),event(2,106)]
        self.cli("poll","--through","110")
        opts=["gate","--max-pending","2","--max-failed-pending","0"]
        self.assertEqual(self.cli(*opts)["status"],"within_budget")
        self.h.failures=1
        self.cli("drain",status=2)
        before=self.db.read_bytes()
        windows,requests=self.h.windows.copy(),self.h.requests.copy()
        p=subprocess.run([sys.executable,str(ROOT/"relay.py"),str(self.db),*opts],
                         capture_output=True,text=True,timeout=15)
        self.assertEqual(p.returncode,1,p.stderr)
        self.assertEqual(json.loads(p.stdout)["breached"],["max_failed_pending"])
        self.assertEqual(self.db.read_bytes(),before)
        self.assertEqual((self.h.windows,self.h.requests),(windows,requests))
        self.cli("drain","--limit","1")
        self.assertEqual(self.cli(*opts)["pending_with_recorded_http_failures"],0)
        self.assertIn("invalid pending budget",self.cli("gate","--max-pending","-1",status=2))

    def test_gate_payload_byte_budget_is_optional_and_excludes_delivered(self):
        self.start()
        self.h.events=[event(1,105)]
        self.cli("poll","--through","110")
        opts=["gate","--max-pending","1"]
        self.assertNotIn("pending_payload_bytes", self.cli(*opts))
        self.assertGreater(self.cli(*opts,"--max-pending-bytes","100000")["pending_payload_bytes"],0)
        p=subprocess.run([sys.executable,str(ROOT/"relay.py"),str(self.db),*opts,
                          "--max-pending-bytes","0"],capture_output=True,text=True,timeout=15)
        self.assertEqual(p.returncode,1,p.stderr)
        self.assertEqual(json.loads(p.stdout)["breached"],["max_pending_bytes"])
        self.cli("drain")
        self.assertEqual(self.cli(*opts,"--max-pending-bytes","0")["pending_payload_bytes"],0)

    def test_inspect_bounds_redacts_and_does_not_connect_or_write(self):
        self.start()
        self.h.events = [event(1,105), event(2,106)]
        self.cli("poll","--through","110")
        before = self.db.read_bytes()
        windows_before = self.h.windows.copy()
        observed = self.cli("inspect","--limit","1")
        self.assertEqual(observed["source_kind"],"local-fixture")
        self.assertEqual((observed["through"], observed["pending"]), (110,2))
        self.assertTrue(observed["sample_truncated"])
        head, = observed["pending_sample"]
        self.assertEqual(observed["next_delivery"],head["event_id"])
        self.assertEqual(head["recorded_http_failures"],0)
        self.assertIsNone(head["last_failure"])
        self.assertNotIn(self.h.origin, json.dumps(observed))
        self.assertNotIn("fields", json.dumps(observed))
        self.assertEqual(self.h.windows,windows_before)
        self.assertFalse(self.h.requests)
        self.assertEqual(before,self.db.read_bytes())
        self.assertIn("invalid inspect limit",self.cli("inspect","--limit","101",status=2))
        self.assertIn("invalid inspect limit",self.cli("inspect","--limit","0",status=2))

    def test_inspect_failure_count_survives_restart_and_moves_head_on_ack(self):
        self.start()
        self.h.events = [event(1,105), event(2,106)]
        self.cli("poll","--through","110")
        self.h.failures = 2
        for expected in (1, 2):
            self.assertIn("HTTP 503",self.cli("drain",status=2))
            observed = self.cli("inspect")
            head, untouched = observed["pending_sample"]
            self.assertEqual(head["recorded_http_failures"],expected)
            self.assertEqual(head["last_failure"]["reason"],"HTTP 503")
            self.assertGreater(head["last_failure"]["unix_time"],0)
            self.assertEqual(untouched["recorded_http_failures"],0)
        self.assertEqual(self.cli("drain","--limit","1")["delivered"],1)
        self.assertEqual(self.cli("inspect")["next_delivery"],untouched["event_id"])
        self.assertEqual(self.h.requests[0],self.h.requests[1])
        self.assertEqual(self.h.requests[1],self.h.requests[2])

    def test_inspect_readonly_empty_and_missing(self):
        self.assertIn("not initialized",self.cli("inspect",status=2))
        self.assertFalse(self.db.exists())
        self.start()
        result = self.cli("inspect")
        self.assertIsNone(result["next_delivery"])
        self.assertEqual(result["pending_sample"],[])
        self.assertFalse(result["sample_truncated"])

    def test_inspect_marks_public_source_configuration_without_polling(self):
        self.cli("init", "--source", "https://shellnet.ackinacki.org/graphql",
                 "--sink", self.h.origin+"/sink", "--address", D+":"+A,
                 "--event", NAME, "--from", "100")
        self.assertEqual(self.cli("inspect")["source_kind"],"shellnet")
        self.assertEqual(self.h.windows,[])
        self.assertFalse(self.h.requests)

    def test_graphql_pagination_late_lookup_and_dedup(self):
        self.start()
        self.h.events = [event(1,105), event(3,119)]
        self.assertEqual(self.cli("poll","--through","120")["staged"], 2)
        self.assertEqual(self.cli("drain")["delivered_now"], 2)
        self.h.events.append(event(2, 110))
        result = self.cli("poll","--through","122")
        self.assertEqual(result["window"], [106,122])
        self.assertEqual(result["staged"], 1)
        self.assertEqual(self.cli("drain")["delivered"], 3)
        self.assertEqual(self.cli("poll","--through","122")["staged"], 0)
        self.assertEqual(len(self.h.accepted), 3)

    def test_backfill_beyond_overlap_does_not_move_checkpoint(self):
        self.start()
        self.cli("poll","--through","200")
        self.h.events = [event(1,105)]
        self.assertEqual(self.cli("poll","--through","205")["staged"], 0)
        restored = self.cli("backfill","--from","100","--through","110")
        self.assertEqual((restored["staged"], restored["through"]), (1,205))

    def test_partial_read_does_not_advance(self):
        self.start()
        self.h.events = [event(1,105),event(2,110)]
        self.h.inject_error = True
        self.assertIn("GraphQL returned errors", self.cli("poll","--through","120",status=2))
        self.assertEqual(self.cli("status"), {"pending":0,"delivered":0,"through":99})

    def test_bad_cursor_refused(self):
        self.start()
        self.h.events = [event(1,105),event(2,110)]
        self.h.bad_cursor = True
        self.assertIn("pagination did not advance", self.cli("poll","--through","120",status=2))
        self.assertEqual(self.cli("status")["through"],99)

    def test_wrong_address_refused(self):
        self.start()
        self.h.events = [event(1,105) | {"src_account":"f"*64}]
        self.assertIn("different source", self.cli("poll","--through","120",status=2))

    def test_same_id_changed_payload_is_refused(self):
        self.start()
        self.h.events = [event(1,105)]
        self.cli("poll","--through","110")
        self.h.events[0]["fields"] = [{"name":"x","type":"u64","value":"1"}]
        self.assertIn("changed payload", self.cli("poll","--through","111",status=2))
        self.assertEqual(self.cli("status"), {"pending":1,"delivered":0,"through":110})

    def test_failed_delivery_then_restart_keeps_same_id(self):
        self.start()
        self.h.events = [event(1,105)]
        self.cli("poll","--through","110")
        self.h.failures = 1
        self.assertIn("HTTP 503", self.cli("drain",status=2))
        self.assertEqual(self.cli("status")["pending"],1)
        self.assertEqual(self.cli("drain")["delivered"],1)
        self.assertEqual(self.h.requests[0],self.h.requests[1])

    def test_hard_exit_after_ack_replays_identical_body_and_id(self):
        self.start()
        self.h.events = [event(2,105)]
        self.cli("poll","--through","110")
        proc = subprocess.run([sys.executable,"-c",
              "import sys,os; from pathlib import Path; from relay import Store;"
              "Store(Path(sys.argv[1])).drain(1,lambda: os._exit(79))",str(self.db)],
              cwd=ROOT, timeout=12, capture_output=True)
        self.assertEqual(proc.returncode,79,proc.stderr)
        self.assertEqual(self.cli("inspect")["pending_sample"][0]["recorded_http_failures"],0)
        self.assertEqual(self.cli("status")["pending"],1)
        self.assertEqual(self.cli("drain")["delivered"],1)
        self.assertEqual(self.h.requests[0],self.h.requests[1])
        self.assertEqual(len(self.h.accepted),1)
        self.assertEqual(self.cli("drain")["delivered_now"],0)

    def test_only_head_item_retried_on_refusal(self):
        self.start()
        self.h.events = [event(1,105), event(2,110)]
        self.cli("poll","--through","110")
        self.h.failures=1
        self.cli("drain",status=2)
        self.assertEqual(len(self.h.requests),1)
        self.assertEqual(self.cli("status")["pending"],2)

    def test_no_redirect_followed(self):
        self.start("/redirect")
        self.h.events = [event(1,105)]
        self.cli("poll","--through","110")
        self.assertIn("HTTP 307", self.cli("drain",status=2))
        self.assertEqual(self.h.requests,[])
        self.assertEqual(self.cli("status")["pending"],1)


class Policy(unittest.TestCase):
    def test_loopback_only_and_no_credentials(self):
        for url in ("http://example.org:8080/a","http://localhost:9000/a",
                    "http://127.0.0.1/a","http://user@127.0.0.1:8000/a",
                    "http://127.0.0.1:8000/a?future=1","https://127.0.0.1:8000/a"):
            with self.subTest(url=url), self.assertRaises((Refused,ValueError)):
                loopback(url)
        self.assertEqual(loopback("http://[::1]:8000/a"), "http://[::1]:8000/a")

    def test_public_source_only_shellnet(self):
        with self.assertRaises(Refused):
            config("https://example.org/graphql","http://127.0.0.1:9000/a",D+":"+A,NAME,0,10)
