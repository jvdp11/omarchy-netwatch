import pathlib
import re
import runpy
import unittest
import json
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))  # netwatch_ai
ns = runpy.run_path(str(ROOT / "bin/netwatch-analyze"))

class SecurityTests(unittest.TestCase):
    def test_qml_has_no_duplicate_property_bindings(self):
        lint = shutil.which("qmllint") or "/usr/lib/qt6/bin/qmllint"
        if not pathlib.Path(lint).is_file():
            self.skipTest("Qt qmllint is not installed")
        result = subprocess.run([lint, "--ignore-settings", "--json", "-"] +
                                [str(p) for p in ROOT.glob("*.qml")],
                                capture_output=True, text=True)
        for file in json.loads(result.stdout)["files"]:
            duplicates = [w for w in file["warnings"] if w["id"] == "duplicate-property-binding"]
            self.assertEqual(duplicates, [], file["filename"])

    def test_tool_capable_backends_fail_closed(self):
        for backend in ("codex", "gemini", "opencode", "cursor-agent", "copilot"):
            with patch.dict(ns["resolve"].__globals__, {"omarchy_agent": lambda: backend}), patch("shutil.which", return_value="/fake"):
                with self.assertRaisesRegex(ns["BackendError"], "inference-only"):
                    ns["resolve"](backend)
                self.assertIn(ns["resolve"]("omarchy"), ("claude", "ollama"))

    def test_claude_has_no_tools_or_local_customizations(self):
        calls = []
        def run(cmd, **kwargs):
            calls.append(cmd)
            return '{"structured_output":{"verdict":"normal"}}'
        ask_claude = ns["BACKENDS"]["claude"][3]
        with patch.dict(ask_claude.__globals__, {"run": run}):
            ask_claude("", "system", '<img src="https://example.invalid">', {"type": "object"})
        cmd = calls[0]
        self.assertEqual(cmd[cmd.index("--tools") + 1], "")
        self.assertEqual(cmd[cmd.index("--setting-sources") + 1], "")
        self.assertIn("--strict-mcp-config", cmd)
        self.assertIn("--safe-mode", cmd)
        self.assertIn("--restricted", cmd)

    def test_analysis_passes_the_schema_to_the_backend(self):
        calls = []
        def stub(model, system, user, schema):
            calls.append(schema)
            return {"verdict": "normal", "summary": "ok", "findings": []}
        backends = dict(ns["BACKENDS"], claude=("claude", "Claude", False, stub))
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            db = tmp / "netwatch.db"
            db.write_text("")
            g = ns["main"].__globals__
            patches = {"BACKENDS": backends, "resolve": lambda b: "claude", "DB": db,
                       "REPORT": tmp / "analysis.json", "save_baseline": lambda pairs, since: None,
                       "build_context": lambda since: ({"pairs": [], "totals": {}}, []),
                       "stage": lambda name: None}
            with patch.dict(g, patches), patch.object(sys, "argv", ["netwatch-analyze"]), \
                    patch("sys.stdout"):
                self.assertEqual(ns["main"](), 0)
            self.assertEqual(calls, [ns["SCHEMA"]])
            self.assertTrue(json.loads((tmp / "analysis.json").read_text())["ok"])

            def broken(model, system, user, schema):
                raise KeyError("structured_output")
            patches["BACKENDS"] = dict(ns["BACKENDS"], claude=("claude", "Claude", False, broken))
            with patch.dict(g, patches), patch.object(sys, "argv", ["netwatch-analyze"]), \
                    patch("sys.stderr"):
                self.assertEqual(ns["main"](), 1)
            self.assertFalse(json.loads((tmp / "analysis.json").read_text())["ok"])

    def test_network_and_ai_ui_is_plain_text(self):
        for path in ROOT.glob("*.qml"):
            for body in re.split(r"\b(?:Text|TextEdit)\s*\{", path.read_text())[1:]:
                self.assertRegex(body, r"^\s*textFormat:\s*Text.PlainText", path.name)


class CveVersionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.machinery, importlib.util
        loader = importlib.machinery.SourceFileLoader("netwatch_cve", str(ROOT / "bin/netwatch-cve"))
        spec = importlib.util.spec_from_loader("netwatch_cve", loader)
        cls.cve = importlib.util.module_from_spec(spec)
        loader.exec_module(cls.cve)

    def installed(self, line):
        out = subprocess.CompletedProcess([], 0, stdout=line + "\n")
        with patch.object(self.cve.shutil, "which", return_value="/usr/bin/pacman"), \
                patch.object(self.cve.subprocess, "run", return_value=out):
            return self.cve.local_version("x")["version"]

    def test_suffixed_versions_compare_as_releases(self):
        cmp = runpy.run_path(str(ROOT / "bin/netwatch-cve"))["cmp_versions"]
        self.assertEqual(cmp("1.1.1k", "1.1.1"), 1)     # OpenSSL letters are later releases
        self.assertEqual(cmp("1.1.1k", "1.1.1n"), -1)
        self.assertEqual(cmp("9.8p1", "9.8"), 1)        # a patched OpenSSH is not below 9.8
        self.assertEqual(cmp("1.0rc1", "1.0"), -1)
        self.assertEqual(cmp("3.0.0-beta2", "3.0.0"), -1)
        self.assertEqual(cmp("2.0", "2.0.0"), 0)

    def test_epoch_and_arch_suffixes_are_stripped(self):
        self.assertEqual(self.installed("cups 2:2.4.20-1"), "2.4.20")
        self.assertEqual(self.installed("linux 6.12.4.arch1-1"), "6.12.4")
        self.assertEqual(self.installed("foo 1.2.3+r5+gabc123-2"), "1.2.3")
        # 2.4.20 is not older than the fixed 2.4.20, and the kernel is not "below" 6.12.4.
        self.assertEqual(self.cve.cmp_versions(self.installed("cups 2:2.4.20-1"), "2.4.20"), 0)
        self.assertEqual(self.cve.cmp_versions(self.installed("linux 6.12.4.arch1-1"), "6.12.4"), 0)

    def test_stale_kev_cache_is_used_when_the_fetch_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = pathlib.Path(tmp) / "kev.json"
            cache.write_text(json.dumps({"_fetched": 0, "vulnerabilities": [{"cveID": "CVE-2024-0001"}]}))
            def down(url):
                raise OSError("offline")
            with patch.object(self.cve, "KEV_CACHE", cache), patch.object(self.cve, "fetch", down):
                self.assertEqual(self.cve.kev_catalog()["vulnerabilities"][0]["cveID"], "CVE-2024-0001")
                cache.unlink()
                with self.assertRaises(OSError):
                    self.cve.kev_catalog()


class DefensiveScopeTests(unittest.TestCase):
    """The CVE tab compares versions and explains; it never writes or runs test or exploit code."""

    def test_no_script_generation_or_runner_ships(self):
        self.assertFalse((ROOT / "bin/netwatch-poc").exists())
        for path in [*ROOT.glob("*.qml"), *ROOT.glob("*.js"), *(ROOT / "bin").iterdir(), ROOT / "README.md"]:
            if not path.is_file():
                continue
            body = path.read_text(errors="replace").lower()
            for term in ("netwatch-poc", "bwrap", "write a poc", "run exploit", "--mode=exploit"):
                self.assertNotIn(term, body, f"{path.name}: {term}")

    def test_cve_helper_only_runs_pacman_query(self):
        src = (ROOT / "bin/netwatch-cve").read_text()
        self.assertEqual(re.findall(r"subprocess\.(?:run|Popen|call|check_\w+)\((.{0,26})", src), ['["pacman", "-Q", "--", pkg'])
        self.assertNotIn("os.system", src)


class NameTrustTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.collect = runpy.run_path(str(ROOT / "bin/netwatch-collect"))

    def test_hex_letter_domains_are_names_not_addresses(self):
        site_of = self.collect["site_of"]
        self.assertEqual(site_of("cafe.de"), "cafe.de")
        self.assertEqual(site_of("api.dead.beef.cc"), "beef.cc")
        for addr in ("93.184.216.34", "2a00:1450::200e", "::1"):
            self.assertIsNone(site_of(addr))

    def test_reverse_name_needs_forward_confirmation(self):
        reverse = self.collect["Enricher"]._reverse
        sock = self.collect["socket"]

        def forward(answers):
            return lambda name, *a, **kw: [(sock.AF_INET, sock.SOCK_STREAM, 6, "", (ip, 0)) for ip in answers]

        with patch.object(sock, "gethostbyaddr", return_value=("lb-1.github.com", [], [])):
            with patch.object(sock, "getaddrinfo", forward(["140.82.112.3"])):
                self.assertIsNone(reverse("203.0.113.9"))          # the PTR is a claim, nothing more
            with patch.object(sock, "getaddrinfo", forward(["140.82.112.3", "203.0.113.9"])):
                self.assertEqual(reverse("203.0.113.9"), "lb-1.github.com")
            with patch.object(sock, "getaddrinfo", side_effect=OSError("no such name")):
                self.assertIsNone(reverse("203.0.113.9"))


class ReviewBaselineTests(unittest.TestCase):
    def test_each_period_keeps_its_own_baseline(self):
        ns = runpy.run_path(str(ROOT / "bin/netwatch-analyze"))
        g = ns["save_baseline"].__globals__
        pair = {"app": "Spotify", "dest": "spotify.com", "country": "SE", "mb_received": 5.0, "mb_sent": 0.0}
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(g, {"BASELINE": pathlib.Path(tmp) / "review-baseline.json"}):
                ns["save_baseline"]([pair], 3600)
                key = ns["pair_key"](pair)
                self.assertEqual(ns["load_baseline"](3600)[key]["mb"], 5.0)
                self.assertEqual(ns["load_baseline"](86400), {})    # an hour says nothing about a day
                ns["save_baseline"]([dict(pair, mb_received=120.0)], 86400)
                self.assertEqual(ns["load_baseline"](3600)[key]["mb"], 5.0)
                self.assertEqual(ns["load_baseline"](86400)[key]["mb"], 120.0)


class AdditionalHardeningTests(unittest.TestCase):
    def test_socket_owner_defeats_comm_spoofing(self):
        collect = runpy.run_path(str(ROOT / "bin/netwatch-collect"))
        socket_owner = collect["socket_owner"]
        # Simulate a process whose real comm in /proc/9999/comm contains a forged pid/fd.
        forged_comm = 'x",pid=999,fd=1)'
        line = f'tcp ESTAB 0 0 10.0.0.2:1 1.1.1.1:443 users:(("{forged_comm}",pid=9999,fd=5))'
        fake_proc = {9999: forged_comm}

        def fake_open(path, mode="r", *a, **kw):
            m = re.fullmatch(r"/proc/(\d+)/comm", str(path))
            if m and int(m.group(1)) in fake_proc:
                import io
                return io.BytesIO((fake_proc[int(m.group(1))] + "\n").encode())
            raise FileNotFoundError(path)

        with patch("builtins.open", side_effect=fake_open):
            self.assertEqual(socket_owner(line), (forged_comm, 9999))

        # Shared socket with two real processes resolves the first verified one.
        shared = 'tcp ESTAB 0 0 10.0.0.2:1 1.1.1.1:443 users:(("nginx",pid=100,fd=5),("nginx",pid=101,fd=5))'
        fake_proc.update({100: "nginx", 101: "nginx"})
        with patch("builtins.open", side_effect=fake_open):
            self.assertEqual(socket_owner(shared), ("nginx", 100))

    def test_cve_links_and_https_enforcement(self):
        import importlib.machinery, importlib.util, urllib.error
        loader = importlib.machinery.SourceFileLoader("netwatch_cve_sec", str(ROOT / "bin/netwatch-cve"))
        spec = importlib.util.spec_from_loader("netwatch_cve_sec", loader)
        cve = importlib.util.module_from_spec(spec)
        loader.exec_module(cve)
        self.assertEqual(cve.nvd_link("CVE-2024-3094"), "https://nvd.nist.gov/vuln/detail/CVE-2024-3094")
        self.assertEqual(cve.nvd_link("javascript:alert(1)"), "")
        self.assertEqual(cve.nvd_link("CVE-2024-3094/../../evil"), "")
        with self.assertRaises(urllib.error.URLError):
            cve.fetch("http://example.invalid/test")
        self.assertFalse(cve.detect("not-a-cve")["ok"])

    def test_ai_model_validation_and_claude_empty_cwd(self):
        import netwatch_ai
        with self.assertRaises(netwatch_ai.BackendError):
            netwatch_ai.validate_model("--dangerously-skip-permissions")
        cwds = []

        def fake_run(cmd, **kwargs):
            cwds.append(kwargs.get("cwd"))
            return '{"structured_output":{"ok":true}}'

        with patch.object(netwatch_ai, "run", fake_run):
            netwatch_ai.ask_claude("claude-sonnet-4-6", "sys", "usr", {"type": "object"})
        self.assertTrue(cwds[0] and "netwatch-ai-" in cwds[0])

    def test_advise_cannot_overwrite_ok_field(self):
        def stub(model, system, user, schema):
            return {"ok": False, "backendLabel": "evil", "recommendation": "accept",
                    "headline": "ok", "reasoning": "r", "impact": "i", "steps": [], "alternatives": []}
        backends = dict(ns["BACKENDS"], claude=("claude", "Claude", False, stub))
        out = []
        import io
        with patch.dict(ns["main"].__globals__, {"BACKENDS": backends, "resolve": lambda b: "claude",
                                                 "advice_context": lambda s: {}}), \
             patch.object(sys, "argv", ["netwatch-analyze", "--advise"]), \
             patch("sys.stdin", new=io.StringIO('{"dest":"a.example"}')), \
             patch("builtins.print", side_effect=lambda s, **kw: out.append(s)):
            self.assertEqual(ns["main"](), 0)
        reply = json.loads(out[-1])
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["backendLabel"], "Claude")

    def test_dns_helper_filters_loopback_and_control_chars(self):
        dns = runpy.run_path(str(ROOT / "bin/netwatch-dns-helper"))
        for addr in ("127.0.0.1", "127.77.0.1", "::1", "::", "100::1", "0.0.0.0", "::ffff:127.77.0.1"):
            self.assertTrue(dns["blocked_addr"](addr), addr)
        self.assertIsNone(dns["to_ip"]([True, False, 1, 2]))
        self.assertFalse(dns["blocked_addr"]("93.184.216.34"))
        self.assertEqual(dns["question_name"]({"question": [{"name": "Api.\x00Example.COM."}]}), "api.example.com")

    def test_service_passes_backend_and_model_to_cve(self):
        src = (ROOT / "Service.qml").read_text()
        self.assertIn('"/netwatch-cve", "analyze",\n                              "--backend=" + aiBackend, "--model=" + aiModel', src)
