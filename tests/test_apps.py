"""Per-app blocking: rules, the kernel table and the DNS follow-up, without root."""
import json
import os
import pathlib
import runpy
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
NOW = 1_800_000_000


class FakeKernel:
    def __init__(self):
        self.table, self.hits = {}, {}

    def put(self, key, slot): self.table[key] = slot
    def drop(self, key): del self.table[key]
    def count(self, slot): return self.hits.get(slot, 0)
    def reset(self, slot): self.hits[slot] = 0


class AppsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = pathlib.Path(self.tmp.name)
        self.ns = runpy.run_path(str(ROOT / "bin/netwatch-apps"))
        self.g = self.ns["main"].__globals__
        self.told = []
        self.g.update(STATE_DIR=str(d), STATE=str(d / "apps.json"), LOCK=str(d / ".lock"),
                      tell_service=self.told.append)
        self.app = d / "app"
        self.app.write_text("")
        self.app.chmod(0o755)
        self.app = os.path.realpath(self.app)

    def change(self, *args):
        return self.ns["change"](args[0], list(args[1:]))

    def rules(self):
        return self.ns["load"]()

    def test_block_and_unblock(self):
        self.change("block", self.app, "all")
        self.change("block", self.app, "domain", "Example.COM.", "192.0.2.1", "127.0.0.1", "junk")
        reply = self.change("block", self.app, "domain", "example.com", "192.0.2.2")
        rules = self.rules()
        self.assertEqual([r["kind"] for r in rules], ["all", "domain"])
        self.assertEqual(rules[1]["ips"], ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(self.told[-1], rules)
        self.change("unblock", reply["id"])
        self.assertEqual([r["kind"] for r in self.rules()], ["all"])

    def test_bad_requests_change_nothing(self):
        refused = self.ns["Refused"]
        for args in ((), (self.app,), (self.app, "domain"), (self.app, "domain", "--x"), (self.app, "ips", "x"),
                     (self.app, "ips", "x", "::1"), ("app", "all"), ("/nope/app", "all"), (self.tmp.name, "all"),
                     (self.app, "other"), ("/usr/lib/systemd/systemd-resolved", "all")):
            with self.assertRaises(refused, msg=args):
                self.change("block", *args)
        with self.assertRaises(refused):
            self.change("unblock", "nope")
        self.assertEqual(self.rules(), [])

    def test_damaged_file_is_kept(self):
        path = pathlib.Path(self.g["STATE"])
        for text in ("{", '{"rules": [{"id": "x"}]}', "[]"):
            path.write_text(text)
            with self.assertRaises(self.ns["Refused"]):
                self.change("block", self.app, "all")
            self.assertEqual(path.read_text(), text)

    def test_block_is_undone_when_the_service_fails(self):
        def fail(_rules):
            raise RuntimeError("no service")
        self.g["tell_service"] = fail
        run = self.g["subprocess"].run
        self.g["subprocess"].run = lambda *a, **k: None
        try:
            with self.assertRaises(RuntimeError):
                self.change("block", self.app, "all")
        finally:
            self.g["subprocess"].run = run
        self.assertEqual(self.rules(), [])

    def test_match_uses_the_filesystem_path(self):
        info = pathlib.Path(self.tmp.name) / "mountinfo"
        info.write_text("34 2 0:31 /@ / rw - btrfs x rw\n65 34 0:31 /@home /home rw - btrfs x rw\n"
                        "70 34 0:40 / /mnt/my\\040disk rw - ext4 x rw\n")
        match = lambda p: self.ns["match_of"](p, str(info))
        self.assertEqual(match("/usr/lib/chromium/chromium"), ["chromium", "chromium", "lib"])
        self.assertEqual(match("/home/tool"), ["tool", "@home"])
        self.assertEqual(match("/homes/a/tool"), ["tool", "a", "homes"])
        self.assertEqual(match("/mnt/my disk/tool"), ["tool"])

    def test_key_layout(self):
        key = self.ns["map_key"](["a" * 80, "b"], "192.0.2.1")
        self.assertEqual(len(key), 208)
        self.assertEqual(key[:64], b"a" * 63 + b"\0")
        self.assertEqual(key[192:], b"\0" * 10 + b"\xff\xff\xc0\x00\x02\x01")
        self.assertEqual(self.ns["map_key"](["a"], None)[192:], bytes(16))

    def test_domain_follows_dns_and_expires(self):
        kernel = FakeKernel()
        enforcer = self.ns["Enforcer"](kernel)
        self.change("block", self.app, "domain", "example.com", "192.0.2.1")
        rules = self.rules()
        rules[0]["added"] = NOW
        enforcer.set_rules(rules, {"192.0.2.2": {"name": "cdn.example.com", "ts": NOW},
                                   "192.0.2.3": {"name": "notexample.com", "ts": NOW}}, NOW)
        key = lambda ip: self.ns["map_key"](rules[0]["match"], ip)
        self.assertEqual(set(kernel.table), {key("192.0.2.1"), key("192.0.2.2")})
        self.assertTrue(enforcer.learn("2001:db8::1", "a.b.example.com", NOW + 80000))
        self.assertFalse(enforcer.learn("2001:db8::1", "a.b.example.com", NOW + 80001))
        enforcer.sync(NOW + 90000)
        self.assertEqual(set(kernel.table), {key("2001:db8::1")})
        self.assertTrue(enforcer.covered(rules[0]["match"], "2001:db8::1"))
        self.assertFalse(enforcer.covered(["other"], "2001:db8::1"))
        enforcer.set_rules([], {}, NOW)
        self.assertEqual(kernel.table, {})

    def test_open_connections_of_the_program_are_closed(self):
        me, calls = os.getpid(), []
        listing = (f'udp ESTAB 0 0 10.0.0.1%wlan0:5000 192.0.2.1:443 users:(("x",pid={me},fd=3))\n'
                   f'tcp ESTAB 0 0 [2001:db8::5]:5001 [2001:db8::1]:443 users:(("x",pid=1,fd=3),("y",pid={me},fd=4))\n'
                   f'tcp ESTAB 0 0 127.0.0.1:5002 127.0.0.1:443 users:(("x",pid={me},fd=5))\n'
                   f'tcp ESTAB 0 0 10.0.0.1:5003 192.0.2.9:443 users:(("x",pid={me},fd=6))\n'
                   'tcp TIME-WAIT 0 0 10.0.0.1:5004 192.0.2.1:443\n')

        def fake(cmd, **_kw):
            calls.append(cmd[1:])
            return type("Result", (), {"stdout": listing})
        run = self.g["subprocess"].run
        self.g["subprocess"].run = fake
        try:
            self.ns["close_open"](lambda _match, ip: ip in ("192.0.2.1", "2001:db8::1"))
        finally:
            self.g["subprocess"].run = run
        self.assertEqual(calls[1:], [
            ["-K", "-H", "-u", "sport", "=", ":5000", "and", "dst", "192.0.2.1:443"],
            ["-K", "-H", "-t", "sport", "=", ":5001", "and", "dst", "[2001:db8::1]:443"]])

    def test_counts_survive_reload_and_restart(self):
        kernel = FakeKernel()
        enforcer = self.ns["Enforcer"](kernel)
        rid = self.change("block", self.app, "all")["id"]
        enforcer.set_rules(self.rules(), {}, NOW)
        kernel.hits[enforcer.slots[rid]] = 3
        self.assertTrue(enforcer.count(NOW))
        self.assertFalse(enforcer.count(NOW + 1))
        enforcer.set_rules(self.rules(), {}, NOW)
        again = self.ns["Enforcer"](FakeKernel(), {"rules": json.loads(json.dumps(enforcer.stats))})
        again.set_rules(self.rules(), {}, NOW)
        self.assertEqual(again.stats[rid], {"attempts": 3, "last": NOW})


if __name__ == "__main__":
    unittest.main()
