"""CPU monitor: per-app grouping, streaks, notifications after cpu_alert_hours, sleep gaps, settings, routes."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import macguard as mg  # noqa: E402
import macguard_mcp as mcp  # noqa: E402
import test_macguard  # noqa: E402
from test_macguard import TempHome  # noqa: E402

SIM = "/Users/me/Library/Developer/CoreSimulator/Devices/D1/data/Containers/Bundle/Application/A1/Mantra-iOS.app/Mantra-iOS"
ME = os.getuid()


def proc(pid, cpu, exe, uid=ME):
    return dict(pid=pid, ppid=1, uid=uid, cpu=cpu, mem=1, elapsed="1:00", exe=exe)


HOG = [proc(9001, 30.0, "/Applications/Hog.app/Contents/MacOS/Hog"),
       proc(9002, 25.0, "/Applications/Hog.app/Contents/Frameworks/Hog Helper.app/Contents/MacOS/Hog Helper"),
       proc(9003, 5.0, "/Applications/Quiet.app/Contents/MacOS/Quiet")]
SETTINGS = {"cpu_alert_percent": 50, "cpu_alert_hours": 1.0}


class TestGrouping(unittest.TestCase):
    def test_groups(self):
        self.assertEqual(mg.cpu_group(SIM), "Mantra-iOS (Simulator)")
        self.assertEqual(mg.cpu_group("/Library/Developer/PrivateFrameworks/CoreSimulator.framework/x/SimMetalHost"),
                         "iOS Simulator")
        self.assertEqual(mg.cpu_group("/Applications/Hog.app/Contents/Frameworks/Hog Helper.app/Contents/MacOS/Hog Helper"),
                         "Hog")
        self.assertEqual(mg.cpu_group("/opt/homebrew/bin/node"), "node")


class TestSampling(TempHome):
    def setUp(self):
        super().setUp()
        self.notes = []
        p = mock.patch.object(mg, "notify", lambda t, m: self.notes.append(m))
        p.start()
        self.addCleanup(p.stop)

    def sample(self, t, procs=HOG):
        return mg.cpumon_sample(procs, now=t, settings=SETTINGS)

    def test_alert_after_hours_then_again_after_another_period(self):
        t0 = 1_000_000
        for i in range(12):  # 55 minutes
            self.assertEqual(self.sample(t0 + i * 300), [])
        a = self.sample(t0 + 12 * 300)  # 60 minutes
        self.assertEqual([x["name"] for x in a], ["Hog"])
        self.assertEqual(a[0]["avg"], 55)
        self.assertIn("Quit it", a[0]["message"])
        self.assertEqual(len(self.notes), 1)
        self.assertEqual(self.sample(t0 + 13 * 300), [])  # no repeat straight away
        for i in range(14, 24):
            self.sample(t0 + i * 300)
        self.assertEqual(len(self.sample(t0 + 24 * 300)), 1)  # again an hour later
        st = mg.load_cpumon()
        self.assertEqual(len(st["alerts"]), 2)
        self.assertNotIn("Quiet", st["groups"])

    def test_drop_below_limit_resets(self):
        t0 = 1_000_000
        for i in range(10):
            self.sample(t0 + i * 300)
        self.sample(t0 + 10 * 300, procs=[proc(9001, 10.0, HOG[0]["exe"])])
        for i in range(11, 23):
            self.assertEqual(self.sample(t0 + i * 300), [])
        self.assertEqual(len(self.sample(t0 + 23 * 300)), 1)

    def test_sleep_gap_resets(self):
        t0 = 1_000_000
        for i in range(11):
            self.sample(t0 + i * 300)
        self.assertEqual(self.sample(t0 + 11 * 300 + 3600), [])  # Mac slept an hour: streak restarts
        self.assertEqual(mg.load_cpumon()["groups"]["Hog"]["samples"], 1)

    def test_system_and_own_processes(self):
        procs = [proc(os.getpid(), 99.0, "/usr/bin/python3"),
                 proc(9100, 80.0, "/System/Library/CoreServices/WindowServer", uid=88)]
        t0 = 1_000_000
        for i in range(12):
            self.sample(t0 + i * 300, procs)
        a = self.sample(t0 + 12 * 300, procs)
        self.assertEqual([x["name"] for x in a], ["WindowServer"])
        self.assertTrue(a[0]["system"])
        self.assertIn("part of macOS", a[0]["message"])

    def test_status_and_stale(self):
        self.sample(1_000_000)
        with mock.patch.object(mg, "cpumon_agent_running", return_value=False):
            st = mg.cpumon_status(now=1_000_100)
            self.assertEqual([b["name"] for b in st["busy"]], ["Hog"])
            self.assertEqual(mg.cpumon_status(now=1_000_000 + 7200)["busy"], [])

    def test_once_needs_setting(self):
        with mock.patch.object(mg, "remove_cpumon_agent") as rm, mock.patch.object(mg, "cpumon_sample") as smp:
            mg.cmd_cpumon(mock.Mock(once=True, json=False))
            rm.assert_called_once()
            smp.assert_not_called()

    def test_settings_command(self):
        with mock.patch.object(mg, "install_cpumon_agent", return_value=(True, "")) as inst, \
                mock.patch("builtins.print"):
            mg.cmd_settings(mock.Mock(key="cpu_alert_hours", value="0.5"))
            mg.cmd_settings(mock.Mock(key="cpu_monitor", value="on"))
        self.assertEqual(mg.load_settings()["cpu_alert_hours"], 0.5)
        self.assertTrue(mg.load_settings()["cpu_monitor"])
        inst.assert_called_once()

    def test_mcp_tool(self):
        with mock.patch.object(mg, "cpumon_agent_running", return_value=False):
            r = mcp.t_cpu_monitor({})
        self.assertFalse(r["enabled"])
        self.assertIn("cpu_monitor", [t[0] for t in mcp.TOOLS])


class TestCpumonRoutes(test_macguard.TestWebUI):
    def test_routes(self):
        with mock.patch.object(mg, "cpumon_agent_running", return_value=True), \
                mock.patch.object(mg, "install_cpumon_agent", return_value=(True, "")) as inst, \
                mock.patch.object(mg, "remove_cpumon_agent") as rm:
            r = json.loads(self.req("/api/cpumon")[1])
            self.assertFalse(r["enabled"])
            s = json.loads(self.req("/api/settings", body={"cpu_monitor": True, "cpu_alert_hours": 3,
                                                           "cpu_alert_percent": 5000})[1])
            self.assertEqual((s["cpu_monitor"], s["cpu_alert_hours"], s["cpu_alert_percent"]), (True, 3.0, 1600))
            inst.assert_called_once()
            self.assertEqual(self.req("/api/settings", body={"cpu_alert_hours": "x"})[0], 400)
            json.loads(self.req("/api/settings", body={"cpu_monitor": False})[1])
            rm.assert_called_once()


if __name__ == "__main__":
    unittest.main()
