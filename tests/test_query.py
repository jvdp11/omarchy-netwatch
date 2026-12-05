import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


BIN = Path(__file__).resolve().parents[1] / "bin"
HOST = "api.example.test"
IP = "2001:db8::1"
ORG = r"Example\%_Org"


class LogQueryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="netwatch test #")
        self.addCleanup(tmp.cleanup)
        self.env = {**os.environ, "HOME": tmp.name}
        self.path = Path(tmp.name) / ".local/state/omarchy-netwatch/netwatch.db"
        self.now = time.time() - 2

    def create_db(self):
        # Use the shipped collector's schema, without starting a collector.
        with patch.dict(os.environ, self.env):
            self.db = runpy.run_path(str(BIN / "netwatch-collect"))["Log"](self.path).db
        self.addCleanup(self.db.close)

    def flow(self, id_, app, domain, org, ip=IP, age=0):
        self.db.execute(
            "INSERT INTO flows(id,app,domain,site,org,ip,asn,port,proto,first,last,rx,tx)"
            " VALUES(?,?,?,?,?,?,64500,'443','tcp',?,?,10,20)",
            (id_, app, domain, "example.test" if domain else None, org, ip,
             self.now - age, self.now - age))

    def fixture(self):
        self.create_db()
        with self.db:
            self.flow(9, "client", HOST, ORG)
            self.flow(10, "client", HOST, ORG)
            self.flow(2**53 + 1, "client-extra", HOST, ORG)
            self.flow(11, "client", "cdn.example.test", ORG)
            self.flow(12, "client", HOST, ORG, age=7200)
            self.flow(13, "client", None, ORG)
            self.flow(14, "client", "", ORG)
            self.flow(15, "client", None, r"Example\ZZOrg")
            self.flow(16, "client", "", None)
            self.flow(17, "client", None, "")
            self.flow(18, "client", None, None, "2001:db8::10")
            self.db.execute("INSERT INTO pairs(app,dest,domain,org,first,last) VALUES(?,?,?,?,?,?)",
                            ("client", "example.test", "cdn.example.test", ORG, self.now, self.now))

    def cli(self, *args, stdin=None):
        return subprocess.run([sys.executable, "-B", str(BIN / "netwatch-query"), *args],
                              input=stdin, text=True, capture_output=True, env=self.env, timeout=10)

    def query(self, *args, status=0, stdin=None):
        p = self.cli(*args, stdin=stdin)
        self.assertEqual(p.returncode, status, (p.stderr, p.stdout))
        return json.loads(p.stdout)

    def scope(self, kind, value, *args):
        result = self.query("--since", "3600", "--destination-kind", kind, "--destination=" + value, *args)
        self.assertTrue(result["ok"])
        self.assertEqual(result["new"], [])
        return result

    def test_exact_host_app_and_window(self):
        self.fixture()
        version = self.db.execute("PRAGMA data_version").fetchone()
        r = self.scope("domain", HOST)
        self.assertEqual([x["id"] for x in r["recent"]], [str(2**53 + 1), "10", "9"])
        self.assertEqual({x["asn"] for x in r["recent"]}, {64500})
        self.assertEqual({x["app"]: (x["flows"], x["dests"]) for x in r["apps"]},
                         {"client": (2, 1), "client-extra": (1, 1)})
        (d,) = r["dests"]
        self.assertEqual((d["dest"], d["flows"], d["rx"], d["tx"]), (HOST, 3, 30, 60))
        app = self.scope("domain", HOST, "--app=client", "--limit", "1")
        self.assertEqual([x["id"] for x in app["recent"]], ["10"])
        self.assertEqual(app["apps"], [{"app": "client", "rx": 20, "tx": 40, "flows": 2, "dests": 1}])
        self.assertEqual(app["dests"][0]["flows"], 2)
        self.assertEqual(app["logFlows"], 11)  # Existing global database metadata.
        self.assertEqual(self.db.execute("PRAGMA data_version").fetchone(), version)

    def test_org_ip_precedence_and_literal_labels(self):
        self.fixture()
        for kind, value, ids in (("org", ORG, ["14", "13"]), ("ip", IP, ["17", "16"])):
            with self.subTest(kind=kind):
                r = self.scope(kind, value)
                self.assertEqual([x["id"] for x in r["recent"]], ids)
                self.assertEqual([d["dest"] for d in r["dests"]], [value])
                self.assertEqual(r["apps"][0]["flows"], len(ids))
        for kind, value in (("domain", "example.test"), ("domain", HOST.upper()), ("org", "%_"), ("ip", "::1")):
            with self.subTest(value=value):
                r = self.scope(kind, value)
                self.assertEqual([r[k] for k in ("apps", "dests", "recent")], [[], [], []])

    def test_unscoped_site_history_and_literal_substring_search(self):
        self.fixture()
        q = self.query("--since", "3600", "--app=client", "--search", r"\%_oRg")
        self.assertEqual({r["id"] for r in q["recent"]}, {"9", "10", "11", "13", "14"})
        self.assertEqual([r["dest"] for r in q["new"]], ["example.test"])
        self.assertEqual({r["dest"]: r["flows"] for r in q["dests"]}, {"example.test": 3, ORG: 2})
        self.assertEqual(self.scope("org", ORG, "--search=443")["dests"][0]["flows"], 2)
        self.assertEqual(self.scope("org", ORG, "--search=cdn")["recent"], [])

    def test_missing_empty_and_corrupt_history(self):
        missing = self.query()
        self.assertEqual((missing["ok"], missing["code"]), (False, "missing"))
        self.assertFalse(self.path.exists())
        self.path.parent.mkdir(parents=True)
        self.path.write_bytes(b"not a sqlite database")
        failed = self.query(status=1)
        self.assertEqual((failed["ok"], failed["code"]), (False, "query_failed"))
        self.assertLessEqual(len(failed["error"]), 256)
        self.path.unlink()
        self.create_db()
        empty = self.scope("ip", IP)
        self.assertEqual((empty["logFlows"], empty["apps"], empty["recent"]), (0, [], []))
        with self.db:
            self.db.execute("UPDATE meta SET v='invalid' WHERE k='learn_until'")
        self.assertEqual(self.query(status=1)["code"], "query_failed")

    def test_invalid_args(self):
        for args in (["--destination=x"], ["--destination-kind=ip"],
                     ["--destination-kind=org", "--destination="],
                     ["--destination-kind=site", "--destination=x"],
                     ["--destination-kind=domain", "--destination=" + "x" * 1025],
                     ["--destination-kind=domain", "--destination=x", "--blocked"]):
            with self.subTest(args=args):
                self.assertEqual(self.cli(*args).returncode, 2)
        self.assertFalse(self.path.exists())

    def test_stdin_filters(self):
        self.create_db()
        app, org = "-\u7de8\u96c6", "-Caf\u00e9\\%_\u6771\u4eac"
        with self.db:
            self.flow(1, app, None, org)
            self.flow(2, app, None, org.replace("%_", "ZZ"))
            self.flow(3, "other", None, org)
        fields = {"app": app, "search": r"\%_", "kind": "org", "value": org}
        line = json.dumps(fields, ensure_ascii=False) + "\n"
        q = self.query("--since=3600", "--filters-stdin", "--limit=1", stdin=line)
        self.assertTrue(q["ok"])
        self.assertEqual([x["id"] for x in q["recent"]], ["1"])
        self.assertEqual([d["dest"] for d in q["dests"]], [org])
        self.assertEqual(q["new"], [])
        fields["kind"] = fields["value"] = ""
        q = self.query("--filters-stdin", stdin=json.dumps(fields) + "\n")
        self.assertEqual([x["id"] for x in q["recent"]], ["1"])
        line = json.dumps(dict.fromkeys(fields, "")) + "\n"
        self.assertEqual(len(self.query("--filters-stdin", stdin=line)["recent"]), 3)

    def test_reject_bad_stdin_without_echoing_input(self):
        marker = "private-marker"
        fields = {"app": marker, "search": "", "kind": "", "value": ""}
        line = json.dumps(fields) + "\n"
        bad_lines = {
            "malformed": marker + "\n", "unterminated": line[:-1], "two lines": line * 2,
            "oversize": " " * 32768 + line, "array": json.dumps([fields]) + "\n",
            "duplicate key": '{"search":"ignored",' + line[1:],
            "missing key": json.dumps({"app": marker, "kind": "", "value": ""}) + "\n",
        }
        for label, change in (
            ("unknown key", {"extra": 0}), ("non-string", {"search": False}),
            ("unknown kind", {"kind": "site", "value": "test"}), ("missing kind", {"value": "test"}),
            ("missing value", {"kind": "ip"}), ("field too long", {"search": "x" * 1025}),
            ("invalid Unicode", {"search": "\ud800"}), ("embedded NUL", {"app": "a\0b"}),
        ):
            bad_lines[label] = json.dumps({**fields, **change}) + "\n"
        for name, body in bad_lines.items():
            with self.subTest(name=name):
                p = self.cli("--filters-stdin", stdin=body)
                self.assertEqual((p.returncode, p.stdout), (2, ""))
                self.assertIn("invalid stdin filters", p.stderr)
                self.assertNotIn(marker, p.stderr)
        for flag in ("--app=", "--search=x", "--destination-kind=ip", "--destination=x", "--domain=x", "--blocked"):
            with self.subTest(mixed=flag):
                self.assertEqual(self.cli("--filters-stdin", flag, stdin=line).returncode, 2)
        self.assertFalse(self.path.exists())

    def test_incomplete_stdin_times_out(self):
        ns = runpy.run_path(str(BIN / "netwatch-query"))
        read_filters = ns["read_filters"]
        r, w = os.pipe()
        with os.fdopen(r, "rb") as reader, os.fdopen(w, "wb", buffering=0) as writer, \
                patch.object(sys, "stdin", reader), patch.dict(read_filters.__globals__, QUERY_SECONDS=0):
            writer.write(b'{"app":"unfinished')
            with self.assertRaises(ValueError):
                read_filters()

    def test_blocked_contract(self):
        self.create_db()
        with self.db:
            self.db.executemany("INSERT INTO blocked(t,domain,port,app,pid) VALUES(?,?,443,'client',123)",
                                [(self.now, HOST), (self.now - 1, HOST), (self.now, "other.test")])
        r = self.query("--blocked", "--domain=" + HOST, "--limit=1")
        self.assertTrue(r["ok"])
        self.assertEqual(r["domain"], HOST)
        self.assertEqual({d: x["attempts"] for d, x in r["domains"].items()}, {HOST: 2, "other.test": 1})
        self.assertEqual(r["apps"][0]["n"], 2)
        self.assertEqual(r["recent"], [{"t": self.now, "domain": HOST, "port": 443, "app": "client", "pid": 123}])
        self.assertEqual(self.query("--blocked")["domain"], "")
        with self.db:
            self.db.execute("DROP TABLE blocked")
        self.assertEqual(self.query("--blocked"), {"ok": True, "domains": {}, "recent": [], "apps": []})

    def test_scan_deadline(self):
        self.create_db()
        with self.db:
            for i in range(500):
                self.flow(i, "client", HOST, ORG)
        with patch.dict(os.environ, self.env):
            main = runpy.run_path(str(BIN / "netwatch-query"))["main"]
        output = io.StringIO()
        with patch.dict(main.__globals__, QUERY_SECONDS=0), patch.object(sys, "argv", ["netwatch-query"]), \
                contextlib.redirect_stdout(output):
            self.assertEqual(main(), 1)
        self.assertEqual(json.loads(output.getvalue())["code"], "query_failed")


if __name__ == "__main__":
    unittest.main()
