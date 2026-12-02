"""Usage monitor: per-app grouping, CPU/memory/GPU streaks, notifications after cpu_alert_hours, sleep gaps,
history, parsers, settings, routes."""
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
SETTINGS = {"cpu_alert_percent": 50, "cpu_alert_hours": 1.0, "mem_alert_mb": 4096, "gpu_alert_percent": 60}
GB = 2 ** 30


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

    def sample(self, t, procs=HOG, mem=None, gpu=None, gpu_total=None):
        return mg.cpumon_sample(procs, now=t, settings=SETTINGS, mem=mem or {}, gpu=gpu or {}, gpu_total=gpu_total)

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


class TestMemGpu(TestSampling):
    def test_memory_alert_uses_footprint_and_adds_helpers(self):
        t0, mem = 1_000_000, {9001: 3 * GB, 9002: 2 * GB}  # 5 GB together, over 4096 MB
        for i in range(12):
            self.assertEqual(self.sample(t0 + i * 300, mem=mem), [])
        a = [x for x in self.sample(t0 + 12 * 300, mem=mem) if x["kind"] == "mem"]
        self.assertEqual([x["name"] for x in a], ["Hog"])
        self.assertIn("5.0 GB of memory for 1.0 h", a[0]["message"])

    def test_gpu_share_from_counters(self):
        t0 = 1_000_000
        quiet = [proc(9001, 1.0, HOG[0]["exe"])]
        self.sample(t0, quiet, gpu={9001: 0})
        self.sample(t0 + 300, quiet, gpu={9001: int(270e9)}, gpu_total=92)  # 270 s of GPU in 300 s = 90%
        st = mg.load_cpumon()
        self.assertEqual(st["gpu_groups"]["Hog"]["gpu"], 90.0)
        self.assertEqual(st["history"][-1]["gpu"], 92)
        alerts = []
        for i in range(2, 14):
            alerts += self.sample(t0 + i * 300, quiet, gpu={9001: int(270e9 * i)}, gpu_total=92)
        self.assertEqual([(a["kind"], a["name"]) for a in alerts], [("gpu", "Hog")])
        self.assertIn("heats the Mac", alerts[0]["message"])

    def test_no_gpu_share_after_sleep(self):
        self.sample(1_000_000, gpu={9001: 0})
        self.sample(1_000_000 + 7200, gpu={9001: int(1e12)})
        self.assertEqual(mg.load_cpumon()["gpu_groups"], {})

    def test_history_and_status(self):
        t0 = 1_000_000
        procs = HOG + [proc(9200, 2.0, "/opt/homebrew/bin/python3.12")]
        procs[-1]["elapsed"] = "1-02:00:00"
        for i in range(6):
            self.sample(t0 + i * 300, procs, mem={9200: 2 * GB, 9001: GB // 2}, gpu={9001: int(210e9 * i)})
        h = mg.usage_history(24, now=t0 + 1800)
        self.assertEqual(h["by_memory"][0]["name"], "python3.12")
        self.assertEqual(h["by_memory"][0]["peak_mem"], 2048)
        self.assertEqual(h["by_memory"][0]["running_hours"], 26.0)
        self.assertEqual(h["by_memory"][0]["hours"], 0.5)
        self.assertEqual(h["by_gpu"][0]["name"], "Hog")
        self.assertEqual(mg.usage_history(24, now=t0 + 40 * 3600)["samples"], 0)
        with mock.patch.object(mg, "cpumon_agent_running", return_value=True):
            st = mg.cpumon_status(now=t0 + 1600)
        self.assertEqual([b["name"] for b in st["gpu"]], ["Hog"])
        self.assertEqual(st["history"]["samples"], 6)

    def test_history_is_trimmed(self):
        for i in range(3):
            self.sample(1_000_000 + i * 20 * 3600)
        self.assertEqual(len(mg.load_cpumon()["history"]), 2)

    def test_cli_output(self):
        self.sample(1_000_000, mem={9001: 5 * GB}, gpu_total=80)
        with mock.patch.object(mg, "cpumon_agent_running", return_value=True), \
                mock.patch.object(mg.time, "time", return_value=1_000_100), \
                mock.patch("builtins.print") as pr:
            mg.cmd_cpumon(mock.Mock(once=False, json=False, hours=24))
        out = "\n".join(str(c.args[0]) if c.args else "" for c in pr.call_args_list)
        self.assertIn("Holding a lot of memory now", out)
        self.assertIn("80% busy", out)
        self.assertIn("Last 24 h", out)


class TestParsers(unittest.TestCase):
    def test_sizes_and_elapsed(self):
        self.assertEqual(mg.parse_size("2449M"), 2449 * 2 ** 20)
        self.assertEqual(mg.parse_size("970M-"), 970 * 2 ** 20)
        self.assertEqual(mg.parse_size("1.5G+"), int(1.5 * 2 ** 30))
        self.assertEqual(mg.parse_size("12K"), 12288)
        self.assertEqual(mg.parse_size("x"), 0)
        self.assertEqual(mg.parse_elapsed("05:10"), 310)
        self.assertEqual(mg.parse_elapsed("06:53:22"), 6 * 3600 + 53 * 60 + 22)
        self.assertEqual(mg.parse_elapsed("2-01:00:00"), 2 * 86400 + 3600)
        self.assertEqual(mg.parse_elapsed(""), 0)

    def test_readers(self):
        top = "Processes: 600 total\n\nPID    MEM\n8561   2449M\n893    1018M-\n"
        io = ('  "IOUserClientCreator" = "pid 416, WindowServer"\n'
              '  "AppUsage" = ({"API"="Metal","accumulatedGPUTime"=100},{"API"="Metal","accumulatedGPUTime"=5})\n'
              '  "IOUserClientCreator" = "pid 75603, draw-things-cli"\n'
              '  "AppUsage" = ({"API"="Metal","accumulatedGPUTime"=900})\n')
        with mock.patch.object(mg, "run", return_value=(0, top, "")):
            self.assertEqual(mg.memory_footprints(), {8561: 2449 * 2 ** 20, 893: 1018 * 2 ** 20})
        with mock.patch.object(mg, "run", return_value=(0, io, "")):
            self.assertEqual(mg.gpu_times(), {416: 105, 75603: 900})
        with mock.patch.object(mg, "run", return_value=(0, '"Device Utilization %"=94', "")):
            self.assertEqual(mg.gpu_utilization(), 94)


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
            s = json.loads(self.req("/api/settings", body={"mem_alert_mb": 100, "gpu_alert_percent": 70})[1])
            self.assertEqual((s["mem_alert_mb"], s["gpu_alert_percent"]), (256, 70))
            r = json.loads(self.req("/api/cpumon")[1])
            self.assertIn("history", r)
            self.assertIn("gpu", r)


if __name__ == "__main__":
    unittest.main()
