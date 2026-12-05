import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


FIXTURE = Path(__file__).resolve().parent / "qml/log-query/shell.qml"
COMPONENT = Path(__file__).resolve().parents[1] / "LogQuery.qml"


class LogQueryQmlTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("quickshell"), "Quickshell not installed")
    def test_latest_request_and_per_panel_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "shell.qml"
            shutil.copyfile(FIXTURE, config)
            shutil.copyfile(COMPONENT, config.with_name(COMPONENT.name))
            program = Path(tmp) / "query-fixture"
            program.write_text(f"#!{sys.executable}\n" + """\
import json
import sys
import time

payload = sys.stdin.read()
assert payload.endswith("\\n") and payload.count("\\n") == 1
filters = json.loads(payload)
search = filters["search"]
assert sys.argv[1:] == ["--since", "604800" if search == "latest" else "3600", "--filters-stdin"]
if search == "slow":
    time.sleep(0.25)
if search == "timeout":
    time.sleep(1.5)
if search == "oversized":
    print(" " * (3 * 1024 * 1024), flush=True)
    time.sleep(8)
if search == "empty":
    sys.exit(0)
if search == "missing":
    print(json.dumps({"ok": False, "code": "missing"}))
elif search == "malformed":
    print("not JSON")
else:
    if search == "latest":
        assert filters == {"app": "-app", "search": "latest", "kind": "domain", "value": "-host"}
    print(json.dumps({"ok": True, "apps": [], "dests": [], "new": [], "recent": [{"id": search}]}))
""")
            program.chmod(0o700)
            env = dict(os.environ, HOME=tmp, XDG_CONFIG_HOME=tmp, XDG_RUNTIME_DIR=tmp,
                       XDG_STATE_HOME=tmp, XDG_CACHE_HOME=tmp,
                       QT_QPA_PLATFORM="offscreen", NETWATCH_TEST_PROGRAM=str(program))
            env.pop("WAYLAND_DISPLAY", None)
            result = subprocess.run(
                ["quickshell", "--no-color", "-p", str(config)],
                env=env, text=True, capture_output=True, timeout=15,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
