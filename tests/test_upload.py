import io
import json
import pathlib
import runpy
import subprocess
import tempfile
import unittest
import unittest.mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
ns = runpy.run_path(str(ROOT / "bin/netwatch-collect"))
UploadWatch = ns["UploadWatch"]
DAY = 86400
MB = 1_000_000


class UploadWatchTests(unittest.TestCase):
    def watch(self, limit_mb=100, peaks=None, path=None):
        w = UploadWatch(limit_mb * MB, path, now=0)
        w.peaks = dict(peaks or {})
        return w

    def test_alerts_once_past_the_limit_and_names_the_biggest_destination(self):
        w = self.watch()
        now = 2 * DAY
        self.assertEqual(w.add(now, {"rclone": {"a.example": 60 * MB}}), [])
        events = w.add(now + 2, {"rclone": {"a.example": 10 * MB, "b.example": 50 * MB}})
        self.assertEqual(len(events), 1)
        e = events[0]
        self.assertEqual((e["type"], e["app"], e["dest"]), ("upload", "rclone", "a.example"))
        self.assertEqual((e["bytes"], e["destBytes"], e["peak"]), (120 * MB, 70 * MB, 0))
        # More of the same upload stays quiet for the cooldown.
        self.assertEqual(w.add(now + 4, {"rclone": {"a.example": 900 * MB}}), [])

    def test_an_app_that_always_uploads_this_much_stays_quiet(self):
        w = self.watch(peaks={"syncthing": 400 * MB})
        now = 2 * DAY
        self.assertEqual(w.add(now, {"syncthing": {"nas.example": 900 * MB}}), [])
        self.assertEqual(len(w.add(now + 2, {"syncthing": {"nas.example": 400 * MB}})), 1)

    def test_first_day_only_learns(self):
        w = self.watch()
        self.assertEqual(w.add(3600, {"rclone": {"a.example": 500 * MB}}), [])
        # Ten idle minutes later the burst is the app's record.
        self.assertEqual(w.add(3600 + 601, {}), [])
        self.assertEqual(w.peaks["rclone"], 500 * MB)

    def test_old_samples_leave_the_window(self):
        w = self.watch()
        now = 2 * DAY
        self.assertEqual(w.add(now, {"curl": {"a.example": 60 * MB}}), [])
        self.assertEqual(w.add(now + 601, {"curl": {"a.example": 60 * MB}}), [])

    def test_off_never_alerts(self):
        w = self.watch(limit_mb=0)
        self.assertEqual(w.add(2 * DAY, {"rclone": {"a.example": 5000 * MB}}), [])

    def test_records_survive_a_restart_and_a_broken_file_is_replaced(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "upload-peaks.json"
            path.write_text("not json")
            w = UploadWatch(100 * MB, path, now=0)
            w.add(2 * DAY, {"rclone": {"a.example": 300 * MB}})
            saved = json.loads(path.read_text())
            self.assertEqual(saved["peaks"], {"rclone": 300 * MB})
            again = UploadWatch(100 * MB, path, now=5 * DAY)
            self.assertEqual((again.since, again.peaks), (0, {"rclone": 300 * MB}))


if __name__ == "__main__":
    unittest.main()


class ReadSocketsTests(unittest.TestCase):
    SS = (
        "tcp ESTAB 0 0 10.0.0.2:40000 93.184.216.34:443 users:((\"rclone\",pid=10,fd=5))\n"
        "\t cubic wscale:7,7 bytes_sent:5000 segs_out:9\n"
        "tcp ESTAB 0 0 10.0.0.2:40001 93.184.216.35:443 users:((\"curl\",pid=11,fd=5))\n"
        "\t cubic wscale:7,7 bytes_received:7000 segs_in:9\n"
        "udp ESTAB 0 0 10.0.0.2:40002 93.184.216.36:53\n"
    )

    def test_one_way_tcp_sockets_get_a_zero_for_the_missing_counter(self):
        fake = type("R", (), {"stdout": self.SS})()
        with unittest.mock.patch.object(ns["subprocess"], "run", return_value=fake):
            socks = ns["read_sockets"]()
        self.assertEqual([(s["sent"], s["recv"]) for s in socks], [(5000, 0), (0, 7000), (None, None)])

    def test_nonzero_ss_exit_is_not_an_empty_snapshot(self):
        error = subprocess.CalledProcessError(1, ["ss"])
        with unittest.mock.patch.object(ns["subprocess"], "run", side_effect=error) as run, \
                unittest.mock.patch("sys.stderr", new_callable=io.StringIO):
            self.assertIsNone(ns["read_sockets"]())
        self.assertTrue(run.call_args.kwargs["check"])
