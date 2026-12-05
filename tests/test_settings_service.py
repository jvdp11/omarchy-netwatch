import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class SettingsServiceTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("quickshell"), "Quickshell not installed")
    def test_failed_backend_refresh_and_stalled_first_sample(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("Service.qml", "SettingsModel.js", "UiText.js"):
                shutil.copyfile(ROOT / name, root / name)
            (root / "bin").mkdir()
            programs = {
                "netwatch-collect": "exec sleep 12",
                "netwatch-analyze": """
if test -f "$HOME/discovered"; then
    printf '%s\\n' 'invalid report'
else
    touch "$HOME/discovered"
    printf '%s\\n' '{"effective":{"omarchy":"ollama"},"backends":[{"id":"ollama","safe":true,"installed":true}]}'
fi
""",
            }
            for name, script in programs.items():
                program = root / "bin" / name
                program.write_text("#!/bin/sh\n" + script + "\n")
                program.chmod(0o700)

            (root / "shell.qml").write_text("""
import QtQuick
import Quickshell

ShellRoot {
  Service { id: service }
  Timer {
    interval: 50
    running: true
    repeat: true
    onTriggered: {
      if (!service.aiChecked || !service.running) return
      stop()
      if (!service.settingsAi.available || service.settingsOverview[0].status !== "Starting") {
        console.error("Unexpected initial discovery or collector state")
        Qt.exit(1)
        return
      }
      service.collectorStartedAt = Date.now() / 1000 - 60
      service.refreshSettingsStatus()
      completed.start()
    }
  }
  Timer {
    id: completed
    interval: 50
    repeat: true
    onTriggered: {
      if (!service.aiChecked || service.settingsOverview[0].status !== "Needs attention") return
      stop()
      if (service.settingsAi.available || service.aiInfo.backends.length !== 0) {
        console.error("Failed discovery did not clear the backend")
        Qt.exit(1)
        return
      }
      console.info("SETTINGS_SERVICE_VERIFIED")
      Qt.exit(0)
    }
  }
  Timer {
    interval: 10000
    running: true
    onTriggered: { console.error("Settings verification timed out"); Qt.exit(1) }
  }
}
""")
            env = dict(os.environ, HOME=directory, XDG_RUNTIME_DIR=directory,
                       XDG_CONFIG_HOME=directory, XDG_STATE_HOME=directory,
                       XDG_CACHE_HOME=directory, QT_QPA_PLATFORM="offscreen")
            for key in ("WAYLAND_DISPLAY", "DISPLAY", "DBUS_SESSION_BUS_ADDRESS"):
                env.pop(key, None)
            result = subprocess.run(["quickshell", "--no-color", "-p", directory],
                                    env=env, text=True, capture_output=True, timeout=12)
            output = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0, output)
            self.assertIn("SETTINGS_SERVICE_VERIFIED", output)
