"""Blocklists: the switches, the matching and the resolved hook protocol, without root."""
import json
import os
import pathlib
import runpy
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HOOK = "io.systemd.Resolve.Hook."


def question(*names):
    return {"method": HOOK + "ResolveRecord",
            "parameters": {"question": [{"key": {"class": 1, "type": t, "name": n}} for n in names for t in (1, 28)]}}


class ListsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        self.ns = runpy.run_path(str(ROOT / "bin/netwatch-lists"))
        self.applied = []
        self.paths = dict(STATE_DIR=tmp.name, STATE=tmp.name + "/lists.json", LOCK=tmp.name + "/.lock",
                          DATA=tmp.name, STATUS=tmp.name + "/status.json")
        self.ns["main"].__globals__.update(self.paths, apply=self.applied.append)
        (self.dir / "ads.txt").write_text("ads.example\ntrack.shop.example\ngithub.com\n")
        (self.dir / "malware.txt").write_text("bad.example\n")

    def change(self, *args):
        return self.ns["change"](args[0], list(args[1:]))

    def test_switches(self):
        self.change("on", "malware")
        self.change("on", "ads")
        self.change("allow", "Shop.Example.")
        self.assertEqual(self.ns["load"](), {"enabled": ["ads", "malware"], "allow": ["shop.example"]})
        self.change("off", "ads")
        self.change("disallow", "shop.example")
        self.assertEqual(self.ns["load"](), {"enabled": ["malware"], "allow": []})
        for bad in (("on",), ("on", "../x"), ("allow", "--x"), ("allow", "com"), ("allow", "a.com\nb.com")):
            with self.assertRaises(self.ns["Refused"], msg=bad):
                self.change(*bad)
        self.assertEqual(self.applied[-1], self.ns["load"]())

    def test_failed_switch_is_undone(self):
        def fail(config):
            self.applied.append(config)
            if config["enabled"]:
                raise RuntimeError("no network")
        self.ns["main"].__globals__["apply"] = fail
        with self.assertRaisesRegex(RuntimeError, "no network"):
            self.change("on", "ads")
        self.assertEqual(self.ns["load"]()["enabled"], [])
        self.assertEqual(self.applied[-1]["enabled"], [])

    def test_damaged_config_is_kept(self):
        (self.dir / "lists.json").write_text("{")
        with self.assertRaises(self.ns["Refused"]):
            self.change("on", "ads")
        self.assertEqual((self.dir / "lists.json").read_text(), "{")

    def test_matching(self):
        f = self.ns["Filter"]()
        f.load({"enabled": ["ads", "malware"], "allow": []})
        self.assertEqual(f.match("ads.example"), "ads")
        self.assertEqual(f.match("x.y.ads.example"), "ads")
        self.assertEqual(f.match("bad.example"), "malware")
        for fine in ("example", "notads.example", "shop.example", "api.github.com"):
            self.assertIsNone(f.match(fine), fine)
        self.assertTrue(f.blocks("a.track.shop.example", 5))
        self.assertTrue(f.blocks("a.track.shop.example", 6))
        self.assertEqual(f.recent["a.track.shop.example"], {"n": 2, "last": 6, "list": "ads"})
        f.load({"enabled": ["ads"], "allow": ["shop.example"]})
        self.assertIsNone(f.match("a.track.shop.example"))
        self.assertEqual((f.recent, f.info["ads"]["blocked"]), ({}, 2))

    def test_recent_is_bounded(self):
        f = self.ns["Filter"]()
        f.load({"enabled": ["ads"], "allow": []})
        for i in range(300):
            f.blocks(f"n{i}.ads.example", i)
        self.assertEqual((len(f.recent), next(iter(f.recent))), (200, "n100.ads.example"))

    def test_names_in_download(self):
        self.assertEqual(self.ns["names_in"]("# x\n\nGood.example\n<html>\n1.2.3.4\nevil\n0.0.0.0 a.b\n"), {"good.example"})

    def test_hook_over_a_socket(self):
        """The real service loop, started the way systemd starts it."""
        (self.dir / "lists.json").write_text(json.dumps({"enabled": ["ads"], "allow": []}))
        path = str(self.dir / "hook")
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        listener.bind(path)
        listener.listen()
        code = ("import os,runpy,sys\nos.environ.update(LISTEN_PID=str(os.getpid()),LISTEN_FDS='1')\n"
                f"ns=runpy.run_path({str(ROOT / 'bin/netwatch-lists')!r})\n"
                f"ns['main'].__globals__.update({self.paths!r})\nns['serve']()\n")
        proc = subprocess.Popen([sys.executable, "-B", "-c", code], preexec_fn=lambda: os.dup2(listener.fileno(), 3),
                                pass_fds=(3,))
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        s = socket.socket(socket.AF_UNIX)
        self.addCleanup(s.close)
        s.settimeout(10)
        s.connect(path)

        def call(*messages):
            s.sendall(b"".join(json.dumps(m).encode() + b"\0" for m in messages))
            got = b""
            while got.count(b"\0") < len(messages):
                got += s.recv(4096)
            return [json.loads(m) for m in got.split(b"\0")[:-1]]
        self.assertEqual(call({"method": HOOK + "QueryFilter", "more": True}),
                         [{"parameters": {"filterLabelsMin": 2}, "continues": True}])
        self.assertEqual(call(question("X.Ads.Example"), question("fine.example"), {"method": "nope"}), [
            {"parameters": {"rcode": 3}}, {"parameters": {}},
            {"error": "org.varlink.service.MethodNotFound", "parameters": {"method": "nope"}}])
        bad = socket.socket(socket.AF_UNIX)
        self.addCleanup(bad.close)
        bad.settimeout(10)
        bad.connect(path)
        bad.sendall(b'{"method": "' + HOOK.encode() + b'ResolveRecord", "parameters": {"question": [1]}}\0')
        self.assertEqual(bad.recv(10), b"")
        self.assertEqual(call(question("fine.example")), [{"parameters": {}}])
        until = time.monotonic() + 5
        while time.monotonic() < until:
            recent = json.loads((self.dir / "status.json").read_text())["recent"]
            if recent:
                break
            time.sleep(0.1)
        self.assertEqual(recent[0]["name"], "x.ads.example")


if __name__ == "__main__":
    unittest.main()
