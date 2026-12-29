import io
import json
import os
import pathlib
import runpy
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
from unittest.mock import Mock, patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))


class FeedAndBackendTests(unittest.TestCase):
    def test_feed_sources_and_object_contract(self):
        cv = runpy.run_path(str(ROOT / "bin/netwatch-cve"))
        self.assertEqual(cv["source_host"](cv["NVD_URL"]), "services.nvd.nist.gov")
        for url in ("http://www.cisa.gov/feed", "https://example.invalid/feed", "https://www.cisa.gov:8443/feed"):
            with self.assertRaises(urllib.error.URLError):
                cv["source_host"](url)
        with self.assertRaises(ValueError):
            cv["decode_feed"](b'{"vulnerabilities": null}')
        result = cv["decode_feed"](b'{"vulnerabilities":[null,{"cve":{"id":"CVE-2000-0001","metrics":null}}]}')
        (row,) = cv["nvd_records"](result)
        self.assertEqual(cv["nvd_normalize"](row)["id"], "CVE-2000-0001")
        self.assertIsNone(cv["nvd_normalize"](row)["score"])

    def test_conditional_configs_are_inconclusive(self):
        cv = runpy.run_path(str(ROOT / "bin/netwatch-cve"))
        row = {"vulnerable": True, "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*", "versionEndExcluding": "2"}
        sample = {"configurations": [{"operator": "AND", "nodes": [{"operator": "OR", "cpeMatch": [row]}]}]}
        self.assertEqual(cv["verdict_for"](sample, "product", "1.0")["verdict"], "unknown")
        sample["configurations"][0]["operator"] = "OR"
        self.assertEqual(cv["verdict_for"](sample, "product", "1.0")["verdict"], "affected")

    def test_ollama_transport_and_inference_only_contract(self):
        import netwatch_ai as ai
        redirect = next(h for h in ai.LOCAL_OPENER.handlers if isinstance(h, ai._NoRedirect))
        self.assertIsNone(redirect.redirect_request(None, None, 302, "", {}, "https://example.invalid"))
        with patch.object(ai, "MAX_OLLAMA_BYTES", 2), patch.object(ai.LOCAL_OPENER, "open", return_value=io.BytesIO(b"{}\n")) as op:
            with self.assertRaisesRegex(ai.BackendError, "response too large"):
                ai.ollama_api("/api/tags")
            self.assertEqual(op.call_args.args[0].full_url, "http://127.0.0.1:11434/api/tags")
        with self.assertRaisesRegex(ai.BackendError, "inference-only"):
            ai.resolve("auto", safe_only=False)

    def test_settings_reports_the_same_backend_as_review_resolution(self):
        import netwatch_ai as ai
        cases = [
            ("codex", {"ollama", "claude"}, "claude", "claude"),
            ("codex", {"ollama"}, "ollama", "ollama"),
            ("ollama", {"claude"}, None, "claude"),
            ("ollama", {"ollama", "claude"}, "ollama", "claude"),
            ("", set(), None, None),
        ]
        for configured, tools, automatic, fallback in cases:
            with self.subTest(configured=configured, tools=tools), \
                    patch.object(ai, "omarchy_agent", return_value=configured), \
                    patch.object(ai.shutil, "which", side_effect=lambda name: name if name in tools else None):
                self.assertEqual(ai.backends_info()["effective"], {"omarchy": automatic, "auto": fallback})


class FlowStateTests(unittest.TestCase):
    def setUp(self):
        self.collect = runpy.run_path(str(ROOT / "bin/netwatch-collect"))
        self.tmp = tempfile.TemporaryDirectory()
        self.state = pathlib.Path(self.tmp.name)
        globals_ = self.collect["Log"].__init__.__globals__
        state = patch.dict(globals_, {"STATE_DIR": self.state})
        state.start()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(state.stop)

    def open_log(self):
        log = self.collect["Log"](self.state / "netwatch.db")
        self.addCleanup(log.db.close)
        return log

    def flow(self, id="one", app="test", rx=100, tx=200):
        return {"local": False, "id": id, "first": 100.0, "app": app, "proto": "tcp", "ip": "192.0.2.1",
                "port": "443", "domain": "one.example", "site": "one.example", "org": None, "asn": None,
                "cc": None, "city": None, "country": None, "rx": rx, "tx": tx}

    def test_restart_counts_only_new_bytes(self):
        self.open_log().record([self.flow()], 101.0, force=True)
        log = self.open_log()
        log.record([self.flow(rx=130, tx=240)], 111.0, force=True)
        self.assertEqual(log.db.execute("SELECT flows, rx, tx FROM pairs").fetchone(), (1, 130, 240))

    def test_failed_flush_resumes_without_partial_pairs(self):
        log = self.open_log()
        log.db.execute("CREATE TRIGGER reject_test BEFORE INSERT ON flows WHEN NEW.app='later' "
                       "BEGIN SELECT RAISE(ABORT, 'test rejection'); END")
        with self.assertRaises(sqlite3.Error):
            log.record([self.flow(), self.flow(id="two", app="later")], 101.0, force=True)
        self.assertEqual(log.db.execute("SELECT count(*) FROM flows").fetchone(), (0,))
        self.assertEqual(log.db.execute("SELECT count(*) FROM pairs").fetchone(), (0,))
        self.assertEqual(log.last_flush, 0)
        log.db.execute("DROP TRIGGER reject_test")
        log.record([], 102.0, force=True)
        self.assertEqual(log.db.execute("SELECT count(*) FROM flows").fetchone(), (2,))
        self.assertEqual(log.db.execute("SELECT sum(flows), sum(rx), sum(tx) FROM pairs").fetchone(), (2, 200, 400))

    def test_short_flow_survives_batching_with_original_last_observed_time(self):
        log = self.open_log()
        log.record([], 100.0)
        log.record([self.flow()], 102.0)
        log.record([dict(self.flow(rx=130, tx=250), domain=None, site=None)], 104.0)
        log.record([], 106.0)
        self.assertEqual(log.db.execute("SELECT count(*) FROM flows").fetchone(), (0,))
        log.record([], 110.0)
        self.assertEqual(log.db.execute("SELECT first, last, rx, tx, domain FROM flows").fetchone(),
                         (100.0, 104.0, 130, 250, "one.example"))
        self.assertEqual(log.db.execute("SELECT flows, rx, tx FROM pairs").fetchone(), (1, 130, 250))

    def test_pending_observations_are_bounded(self):
        log = self.open_log()
        with patch.dict(log.record.__globals__, {"LOG_PENDING_LIMIT": 2}):
            log.record([self.flow(id="one"), self.flow(id="two"), self.flow(id="three")], 101.0)
        self.assertEqual(log.db.execute("SELECT key FROM flows ORDER BY key").fetchall(), [("three",), ("two",)])

    def test_failed_socket_scan_preserves_flow_but_empty_scan_ends_it(self):
        baseline = {"proto": "tcp", "lip": "10.0.0.2", "lport": "40000", "rip": "93.184.216.34",
                    "rport": "443", "comm": "test", "pid": None, "sent": 100, "recv": 0}
        snapshots = [[baseline], None, [dict(baseline, sent=140)], [], [dict(baseline, sent=10)], []]
        ticks = iter([100, 102, 104, 106, 108, 110, 116])
        now = next(ticks)

        def advance(_):
            nonlocal now
            now = next(ticks)

        clock = Mock(wraps=time, time=lambda: now, monotonic=lambda: now, sleep=advance)
        main = self.collect["main"]
        log = self.open_log()
        enrich = Mock(dns_status="missing")
        enrich.domain.return_value = ("one.example", "fixture")
        enrich.lookup.return_value = {}
        enrich.db_status.return_value = "missing"
        apps = Mock()
        apps.name.return_value = "test"
        apps.exe.return_value = "/usr/bin/test"
        mocks = {"time": clock, "Enricher": lambda: enrich, "Log": lambda _: log,
                 "Sink": lambda: Mock(drain=lambda: []), "Blocklist": Mock(),
                 "CommandReader": lambda: Mock(poll=lambda: []), "Apps": lambda: apps,
                 "read_sockets": Mock(side_effect=snapshots), "physical_interfaces": lambda: [],
                 "read_counters": lambda _: (0, 0)}
        with patch.dict(main.__globals__, mocks), patch("os.umask"), patch.object(sys, "argv", ["netwatch-collect"]), \
                patch("sys.stdout", new_callable=io.StringIO) as stdout, self.assertRaises(StopIteration):
            main()
        samples = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual([sample["socketScanOk"] for sample in samples], [True, False, True, True, True, True])
        self.assertEqual([samples[i]["conns"][0]["first"] for i in (0, 2, 4)], [102, 102, 110])
        self.assertEqual(samples[2]["conns"][0]["txRate"], 10)
        self.assertEqual(log.db.execute("SELECT first, last, tx FROM flows ORDER BY first").fetchall(),
                         [(102, 106, 140), (110, 110, 10)])

    def test_nonfinite_history_does_not_break_sampling(self):
        (self.state / "history.json").write_text('{"minute": Infinity, "today_rx": NaN}')
        h = self.collect["History"]()
        self.assertEqual(h.today_rx, 0)
        self.assertEqual(len(h.min_rx), self.collect["MINUTES"])

    def test_application_labels_omit_url_userinfo_and_interpreter_code(self):
        self.assertEqual(self.collect["app_host"](
            "chrome --user-data-dir=/x --app=https://sample:placeholder@web.example.invalid:443/page?q=private"), "example.invalid")
        # Shares its process with the browser's other windows: not that site's traffic alone.
        self.assertIsNone(self.collect["app_host"]("chrome --app=https://web.example.invalid/"))
        for exe, cmd in (("python3", ["python3", "-c", "print('private')"]),
                         ("node", ["node", "--eval", "'private'"]),
                         ("node", ["node", "-", "private"])):
            self.assertIsNone(self.collect["script_arg"](exe, cmd))
        self.assertEqual(self.collect["script_arg"]("python3", ["python3", "-u", "tool.py"]), "tool.py")


class DisplayAndAnalysisTests(unittest.TestCase):
    def test_log_notification_sends_one_complete_request(self):
        helper = ROOT / "bin/netwatch-open"
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "omarchy-shell"
            path.write_text("#!/bin/sh\nprintf '%s\\0' \"$@\" >> \"$IPC_CAPTURE\"\n")
            path.chmod(0o700)
            calls = path.with_suffix(".calls")
            for dest, app in [("-edge.example", "App B"), ("", "")]:
                with self.subTest(dest=dest, app=app):
                    calls.write_bytes(b"")
                    subprocess.run([str(helper), "log", dest, app],
                                   env={"PATH": tmp + ":/usr/bin", "IPC_CAPTURE": str(calls)},
                                   check=True, timeout=5)
                    self.assertEqual(calls.read_bytes().decode().split("\0"),
                                     ["jvdp.netwatch", "openLog", dest, app, "jvdp.netwatch.panel", "open", ""])

    def test_nonfinite_coordinates_are_rejected_before_rendering(self):
        import re
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        script = (ROOT / "Service.qml").read_text()
        func = re.search(r"^  function homePoint\(.*?^  \}", script, re.M | re.S).group(0)
        expr = '\nprocess.stdout.write(JSON.stringify([homePoint("home", Infinity, 42), homePoint("home", 5, 6)]));'
        output = subprocess.check_output([node, "-e", func + expr], text=True)
        self.assertEqual(json.loads(output), [None, {"name": "home", "lat": 5, "lon": 6}])

    def test_notification_separates_display_text_from_action_argv(self):
        source = (ROOT / "Service.qml").read_text()
        self.assertIn("UiText.notificationHeadline(n.headline), UiText.notificationBody(n.body)]", source)
        self.assertNotIn('"--body-text"', source)
        self.assertIn("UiText.sharedText(actions[i][0])", source)
        self.assertIn('cmd.concat(["--with"], (n.subject', source)
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        script = (ROOT / "UiText.js").read_text()
        result = subprocess.check_output([node, "-e", script + '\nprocess.stdout.write(sharedText("<b>text</b> & x"));'], text=True)
        self.assertEqual(result, "\u2039b\u203atext\u2039/b\u203a & x")

    def notification_command(self, notification):
        import re
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        ui = (ROOT / "UiText.js").read_text()
        func = re.search(r"^  function notify\(n\).*?^  \}", (ROOT / "Service.qml").read_text(), re.M | re.S).group(0)
        script = (ui + "\nvar UiText = { sharedText, notificationHeadline, notificationBody }, sent, root = { binDir: '/plugin/bin' }"
                  "\nvar notifyComponent = { createObject: function(_, p) { sent = p.command; return {} } }\n" + func
                  + "\nnotify(JSON.parse(process.argv[1])); process.stdout.write(JSON.stringify(sent))")
        return json.loads(subprocess.check_output([node, "-e", script, json.dumps(notification)], text=True))

    def test_notification_text_stays_literal(self):
        for body, expected in [
            ("one.example\n192.0.2.1:443", "one.example\n192.0.2.1:443"),
            ("--exec", "\u2060--exec"),
            ('<a href="https://x.example">y</a>', '\u2039a href="https://x.example"\u203ay\u2039/a\u203a'),
            ("&lt;b&#62; &amp;lt; R&D", "&\u2060lt;b&\u2060#62; &\u2060amp;lt; R&D"),
            ("", ""),
        ]:
            with self.subTest(body=body):
                cmd = self.notification_command({"glyph": "g", "headline": "-u\nx", "body": body})
                self.assertEqual(cmd[-2:], ["\u2060-u x", expected])
        self.assertEqual(len(self.notification_command({"glyph": "g", "headline": "h", "body": "x" * 2000})[-1]), 1000)

    def test_installed_sender_accepts_the_notification(self):
        sender = shutil.which("omarchy-notification-send")
        if not sender or not shutil.which("jq"):
            self.skipTest("omarchy-notification-send or jq is not installed")
        cmd = self.notification_command({"glyph": "g", "headline": "app \u2192 one.example", "body": "--sticky",
                                         "actions": [["Show in log", "log"]], "subject": ["one.example", "app", ""]})
        with tempfile.TemporaryDirectory() as tmp:
            capture = pathlib.Path(tmp) / "calls"
            stub = pathlib.Path(tmp) / "busctl"
            stub.write_text('#!/bin/sh\nprintf \'%s\\0\' "$@" > "$CAPTURE"\n')
            stub.chmod(0o755)
            env = {**os.environ, "PATH": tmp + os.pathsep + os.environ["PATH"], "CAPTURE": str(capture)}
            result = subprocess.run([sender] + cmd[1:], env=env, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            sent = capture.read_text().split("\0")
        self.assertIn("app \u2192 one.example", sent)
        self.assertEqual(sent[sent.index("app \u2192 one.example") + 1], "\u2060--sticky")
        self.assertIn('["/plugin/bin/netwatch-open","log","one.example","app",""]', sent)

    def test_accepted_domain_matching_has_token_boundaries(self):
        analysis = runpy.run_path(str(ROOT / "bin/netwatch-analyze"))
        pair = {"app": "browser", "dest": "one.example", "domains": [], "org": None}
        self.assertTrue(analysis["accepted_match"](pair, {"app": "browser", "dest": "one.example, others"}))
        self.assertFalse(analysis["accepted_match"](pair, {"app": "browser", "dest": "another-one.example"}))
        self.assertFalse(analysis["accepted_match"](pair, {"app": [], "dest": "one.example"}))
        self.assertNotEqual(analysis["pair_key"]({"app": "a|b", "dest": "c"}), analysis["pair_key"]({"app": "a", "dest": "b|c"}))

    def test_world_map_input_contract(self):
        world = runpy.run_path(str(ROOT / "tools/make-worldmap.py"))
        doc = {"type": "FeatureCollection", "features": [{"geometry": {"type": "Polygon",
               "coordinates": [[[0, 0], [1, 0], [0, 1], [0, 0]]]}}]}
        collection = world["load_geojson"](io.BytesIO(json.dumps(doc).encode()))
        self.assertEqual(len(list(world["rings"](collection))), 1)
        with self.assertRaises(ValueError):
            world["load_geojson"](io.BytesIO(b"[]"))

    def test_settings_model_is_valid_utf8(self):
        text = (ROOT / "SettingsModel.js").read_bytes().decode("utf-8")
        self.assertNotIn("\ufffd", text)

    def test_cve_strict_score_and_single_nvd_fetch_on_analyze(self):
        cv = runpy.run_path(str(ROOT / "bin/netwatch-cve"))
        sample = {"vulnerabilities": [
            {"cve": {"id": "CVE-2026-0001", "published": "2026-12-01",
                     "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.0, "baseSeverity": "CRITICAL"}}]}}},
            {"cve": {"id": "CVE-2026-0002", "published": "2026-12-02",
                     "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}},
        ]}
        with patch.dict(cv["search"].__globals__, {"fetch": lambda _url: sample}):
            strict = cv["search"](">9")
            inclusive = cv["search"](">=9")
        self.assertEqual([i["id"] for i in strict["items"]], ["CVE-2026-0002"])
        self.assertEqual([i["id"] for i in inclusive["items"]], ["CVE-2026-0002", "CVE-2026-0001"])

        fetches = []
        def one_fetch(url):
            fetches.append(url)
            return {"vulnerabilities": [{"cve": {"id": "CVE-2026-0002", "published": "2026-12-02",
                                                 "descriptions": [{"lang": "en", "value": "test"}]}}]}
        import netwatch_ai as ai
        with patch.dict(cv["analyze"].__globals__, {"fetch": one_fetch, "kev_catalog": lambda: {"vulnerabilities": []}}), \
             patch.object(ai, "ask", return_value={"summary": "s", "risk": "low", "affectedHere": "no", "recommendation": "r"}):
            res = cv["analyze"]("CVE-2026-0002")
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(fetches), 1)

    def test_analyze_rejects_nonfinite_since_and_oversized_advise(self):
        an = runpy.run_path(str(ROOT / "bin/netwatch-analyze"))
        with patch.object(sys, "argv", ["netwatch-analyze", "--since", "nan"]), patch("sys.stderr"):
            self.assertEqual(an["main"](), 2)
        out = io.StringIO()
        with patch.object(sys, "argv", ["netwatch-analyze", "--advise"]), \
             patch("sys.stdin", io.StringIO("x" * (an["MAX_ADVISE_BYTES"] + 10))), \
             patch("sys.stdout", out):
            self.assertEqual(an["main"](), 1)
        self.assertIn("too large", json.loads(out.getvalue())["error"])
