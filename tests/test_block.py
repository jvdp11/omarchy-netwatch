"""The root block helper, run against a temporary /etc/hosts and state folder."""
import io
import json
import os
import pathlib
import runpy
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]


class BlockHelperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = pathlib.Path(self.tmp.name)
        self.hosts = d / "hosts"
        self.hosts.write_bytes(b"127.0.0.1 localhost\n# caf\xe9 stays as it is\n")
        self.state = d / "state"
        self.nft = []
        self.ns = runpy.run_path(str(ROOT / "bin/netwatch-block"))
        g = self.ns["main"].__globals__
        g.update(HOSTS=str(self.hosts), STATE_DIR=str(self.state), STATE=str(self.state / "blocklist.json"),
                 OWNER=str(self.state / "owner"), LOCK=str(self.state / ".lock"))

    def tearDown(self):
        self.tmp.cleanup()

    def run_helper(self, *argv, nft_fails=False, uid="1000"):
        def fake_run(cmd, **kw):
            if os.path.basename(cmd[0]) == "nft":
                if nft_fails:
                    raise FileNotFoundError("nft")
                self.nft.append(kw.get("input", ""))
            return None
        out = io.StringIO()
        code = 0
        env = {"PKEXEC_UID": uid} if uid else {}
        with patch("sys.argv", ["netwatch-block", *argv]), patch("os.geteuid", return_value=0), \
             patch("os.chown"), patch("subprocess.run", fake_run), patch.dict(os.environ, env, clear=True), \
             redirect_stdout(out):
            try:
                code = self.ns["run"]() or 0
            except SystemExit as e:
                code = e.code
        reply = json.loads(out.getvalue()) if out.getvalue().strip() else {}
        return code, reply

    def blocklist(self):
        return json.loads((self.state / "blocklist.json").read_text())["domains"]

    def test_names_are_plain_hostnames(self):
        valid = self.ns["valid"]
        for bad in ("a.com\n.", "a.com\n", "a.com #x", "a.com 1.2.3.4", "-a.com", "a..com", "com",
                    "a.com/", "a.com\u2028", "\uff41.com", "--note", "1.2.3.4", "a" * 64 + ".com", ""):
            self.assertIsNone(valid(bad), repr(bad))
        self.assertEqual(valid(" Tracker.Example.COM. "), "tracker.example.com")
        code, reply = self.run_helper("block", "login.example.com\n.")
        self.assertEqual(code, 2)
        self.assertFalse(reply["ok"])
        self.assertFalse((self.state / "blocklist.json").exists())

    def test_block_writes_only_its_section_and_keeps_other_bytes(self):
        code, reply = self.run_helper("block", "tracker.example", "a.tracker.example", "--note", "from a test")
        self.assertEqual(code, 0, reply)
        raw = self.hosts.read_bytes()
        self.assertTrue(raw.startswith(b"127.0.0.1 localhost\n# caf\xe9 stays as it is\n"))
        text = raw.decode("utf-8", "surrogateescape")
        self.assertIn("127.77.0.1      tracker.example", text)
        self.assertIn("127.77.0.1      a.tracker.example", text)
        code, _ = self.run_helper("unblock", "tracker.example")
        self.assertEqual(code, 0)
        self.assertEqual(self.hosts.read_bytes(), b"127.0.0.1 localhost\n# caf\xe9 stays as it is\n")

    def test_bad_extra_host_is_skipped_not_fatal(self):
        code, reply = self.run_helper("block", "tracker.example", "a$b.tracker.example", "x.other.example",
                                      "ok.tracker.example")
        self.assertEqual(code, 0, reply)
        self.assertEqual(self.blocklist()["tracker.example"]["hosts"], ["ok.tracker.example"])

    def test_protected_names_and_everything_under_them(self):
        for name in ("github.com", "api.github.com", "geo.mirror.pkgbuild.com", "foo.localhost", "printer.local"):
            code, reply = self.run_helper("block", name)
            self.assertEqual(code, 2, name)
            self.assertIn("protected", reply["error"])

    def test_several_domains_in_one_call(self):
        code, reply = self.run_helper("block", "one.example", "a.one.example", "--also", "two.example", "--note", "n")
        self.assertEqual(code, 0, reply)
        self.assertEqual(reply["all"], ["one.example", "two.example"])
        self.assertEqual(sorted(self.blocklist()), ["one.example", "two.example"])

    def test_failure_reports_an_error_and_leaves_the_list_alone(self):
        code, reply = self.run_helper("block", "tracker.example", nft_fails=True)
        self.assertEqual(code, 3)
        self.assertFalse(reply["ok"])
        self.assertIn("FileNotFoundError", reply["error"])
        self.assertFalse((self.state / "blocklist.json").exists())
        self.assertNotIn(b"tracker.example", self.hosts.read_bytes())
        self.assertEqual([p.name for p in self.hosts.parent.iterdir() if "netwatch" in p.name], [])

    def test_broken_list_is_treated_as_empty(self):
        self.state.mkdir()
        for content in ("[]", "null", '{"domains": []}', '{"domains": {"a.com\\n": {"sink": "127.77.0.1"}}}', "{"):
            (self.state / "blocklist.json").write_text(content)
            self.assertEqual(self.ns["load"]()["domains"], {}, content)

    def test_only_the_owner_is_sent_to_the_sinkhole(self):
        self.run_helper("block", "tracker.example", uid="1000")
        rules = self.nft[-1]
        self.assertIn("meta skuid 1000 counter redirect to :47777", rules)
        self.assertIn("meta l4proto tcp counter reject with tcp reset", rules)
        self.assertEqual(rules.count("redirect to"), 1)
        self.state.joinpath("owner").write_text("1234\n")
        self.run_helper("apply", uid="")
        self.assertIn("meta skuid 1234 ", self.nft[-1])
        self.state.joinpath("owner").unlink()
        self.run_helper("apply", uid="")
        self.assertNotIn("redirect to", self.nft[-1])
        self.assertIn("counter reject", self.nft[-1])

    def test_clear_removes_everything(self):
        self.run_helper("block", "one.example", "--also", "two.example")
        code, _ = self.run_helper("clear")
        self.assertEqual(code, 0)
        self.assertEqual(self.blocklist(), {})
        self.assertNotIn(b"omarchy-netwatch", self.hosts.read_bytes())
        self.assertIn("delete table inet omarchy_netwatch", self.nft[-1])
        self.assertNotIn("chain", self.nft[-1])

    def test_invalid_or_duplicate_sinks_are_reassigned(self):
        self.state.mkdir()
        (self.state / "blocklist.json").write_text(json.dumps({
            "domains": {
                "a.example": {"sink": "127.77.999.1", "hosts": ["github.com", "sub.a.example"]},
                "b.example": {"sink": "127.77.0.1", "hosts": []},
                "c.example": {"sink": "127.77.0.1", "hosts": []},
            }
        }))
        code, reply = self.run_helper("block", "a.example", "ok.a.example")
        self.assertEqual(code, 0, reply)
        bl = self.blocklist()
        sinks = [bl[d]["sink"] for d in ("a.example", "b.example", "c.example")]
        self.assertEqual(len(set(sinks)), 3)
        self.assertNotIn("127.77.999.1", sinks)
        self.assertNotIn("github.com", bl["a.example"]["hosts"])
        self.assertIn("ok.a.example", bl["a.example"]["hosts"])

    def test_clear_cleans_hosts_before_dropping_firewall(self):
        self.run_helper("block", "one.example")
        nft_before = len(self.nft)
        with patch.dict(self.ns["apply"].__globals__, {"write_hosts": lambda data: (_ for _ in ()).throw(OSError("ro"))}):
            code, reply = self.run_helper("clear")
        self.assertEqual(code, 3)
        self.assertFalse(reply["ok"])
        self.assertEqual(len(self.nft), nft_before, "firewall must stay up if /etc/hosts cleanup fails")

    def test_clear_rolls_back_hosts_if_firewall_fails(self):
        self.run_helper("block", "one.example")
        previous = self.hosts.read_bytes()
        code, reply = self.run_helper("clear", nft_fails=True)
        self.assertNotEqual(code, 0)
        self.assertFalse(reply["ok"])
        self.assertEqual(self.hosts.read_bytes(), previous)
        self.assertIn("one.example", self.blocklist())

    def test_failed_save_restores_hosts_and_previous_firewall(self):
        previous = self.hosts.read_bytes()
        with patch.dict(self.ns["apply"].__globals__, {"save": lambda _: (_ for _ in ()).throw(OSError("disk full"))}):
            code, reply = self.run_helper("block", "one.example")
        self.assertNotEqual(code, 0)
        self.assertFalse(reply["ok"])
        self.assertEqual(self.hosts.read_bytes(), previous)
        self.assertEqual(len(self.nft), 2)
        self.assertNotIn("chain sink_filter", self.nft[-1])

    def test_unmanaged_crlf_bytes_and_blank_lines_roundtrip(self):
        prior = b"127.0.0.1 localhost\r\n# caf\xe9\r\n\r\n"
        self.hosts.write_bytes(prior)
        self.assertEqual(self.run_helper("block", "one.example")[0], 0)
        self.assertEqual(self.run_helper("clear")[0], 0)
        self.assertEqual(self.hosts.read_bytes(), prior)

    def test_incomplete_managed_section_is_left_intact(self):
        prior = self.hosts.read_bytes() + (self.ns["BEGIN"] + "\n").encode() + b"192.0.2.1 custom\n"
        self.hosts.write_bytes(prior)
        self.assertNotEqual(self.run_helper("clear")[0], 0)
        self.assertEqual(self.hosts.read_bytes(), prior)

    def test_nested_blocks_use_the_most_specific_sink(self):
        code, reply = self.run_helper("block", "one.example", "a.one.example", "--also", "a.one.example")
        self.assertEqual(code, 0, reply)
        matches = [line.split()[0] for line in self.hosts.read_text(errors="surrogateescape").splitlines()
                   if line.endswith(" a.one.example")]
        self.assertEqual(matches, [self.blocklist()["a.one.example"]["sink"], "100::1"])

    def test_ipv6_uses_discard_address_and_nft_rejects_it(self):
        code, reply = self.run_helper("block", "tracker.example")
        self.assertEqual(code, 0, reply)
        hosts = self.hosts.read_text(errors="surrogateescape")
        self.assertIn("100::1          tracker.example", hosts)
        self.assertNotIn("::              tracker.example", hosts)
        rules = self.nft[-1]
        self.assertIn("ip6 daddr 100::1 meta l4proto tcp counter reject with tcp reset", rules)
        self.assertIn("ip6 daddr 100::1 counter reject", rules)
        self.assertTrue(os.path.isabs(self.ns["_tool"]("nft")))
        self.assertTrue(os.path.isabs(self.ns["_tool"]("resolvectl")))


if __name__ == "__main__":
    unittest.main()
