"""Game development readiness: parsers, project discovery, competitors, Spotlight markers, and the check verdict."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import macguard_gamedev as gd  # noqa: E402
from test_macguard import TempHome  # noqa: E402

DEVICES = """Name                                Hostname   Identifier                                    State                Model                                      Fidelity
---------------------------------   --------   -------------------------------------------   ------------------   ----------------------------------------   ---------
Pratik\u2019s  iPhone                               00008130-001659E10AF2001C (UDID)              available (paired)   iPhone 15 Pro Max (iPhone16,2)             physical
Pratik\u2019s Apple Watch                           00008310-000252AA22E0E01E (UDID)              available (paired)   Apple Watch SE 3 (Watch7,16)               physical
AcousticSpace iPhone                           2E5DEEF5-5F78-4AEF-B53A-701A536D0176 (UDID)   shutdown             iPhone 17 (iPhone18,3)                     simulated
"""
RUNTIMES = """== Disk Images ==
-- iOS --
iOS 26.5 (23F77) - 1FB10C80-4385-47EE-98F9-C5B087BA1511 (Ready)
-- watchOS --
watchOS 26.5 (23T570) - 947896D4-417C-4833-8851-A0BD9AFFD8D1 (Ready)
"""
BOOTED = """== Devices ==
-- iOS 26.5 --
    iPhone 17 Pro (232C6D1B-7E31-44CB-9334-615428501FE9) (Booted)
"""
PS = ["73841 /Applications/Ollama.app/Contents/Resources/ollama serve",
      "75029 /Applications/Ollama.app/Contents/Resources/ollama runner --model gemma4",
      "81000 /usr/bin/java -cp x org.gradle.launcher.daemon.bootstrap.GradleDaemon 8.9",
      "81001 /Applications/Unity/Hub/Editor/6000.3.28f1/Unity.app/Contents/MacOS/Unity -batchmode -projectPath /p",
      "81002 /Applications/Unity Hub.app/Contents/MacOS/Unity Hub",
      "81003 /Applications/Claude.app/Contents/Frameworks/Claude Helper.app/x ffmpeg ollama serve",
      "81004 /opt/homebrew/bin/ffmpeg -i a.mov b.mp4"]


class Parsers(unittest.TestCase):
    def test_memory_and_swap(self):
        self.assertEqual(gd.parse_mem_free("System-wide memory free percentage: 11%"), 11)
        self.assertIsNone(gd.parse_mem_free(""))
        self.assertEqual(gd.parse_swap("total = 12288.00M  used = 11018.88M  free = 1269.12M  (encrypted)"),
                         (11018.88, 12288.0))

    def test_heat(self):
        self.assertFalse(gd.parse_heat("Note: No thermal warning level has been recorded\n"))
        self.assertTrue(gd.parse_heat("Thermal warning level set to 2.\n"))

    def test_runtimes_booted_devices(self):
        self.assertEqual(gd.parse_runtimes(RUNTIMES), ["iOS 26.5", "watchOS 26.5"])
        self.assertEqual(gd.parse_booted(BOOTED), [("iPhone 17 Pro", "232C6D1B-7E31-44CB-9334-615428501FE9")])
        self.assertEqual(gd.parse_physical(DEVICES), [("Pratik\u2019s iPhone", "iPhone 15 Pro Max")])

    def test_competitors(self):
        found = {c["id"]: c["pids"] for c in gd.find_competitors(PS)}
        self.assertEqual(found, {"ollama": [73841, 75029], "gradle": [81000], "unity-batch": [81001],
                                 "ffmpeg": [81004]})


class Projects(TempHome):
    def make(self, *parts, version="6000.3.28f1"):
        p = os.path.join(self.tmp, "repo", *parts)
        os.makedirs(os.path.join(p, "Assets"))
        os.makedirs(os.path.join(p, "ProjectSettings"))
        os.makedirs(os.path.join(p, "Library"))
        with open(os.path.join(p, "ProjectSettings", "ProjectVersion.txt"), "w") as f:
            f.write(f"m_EditorVersion: {version}\nm_EditorVersionWithRevision: {version} (abc)\n")
        return p

    def test_finds_every_project_and_version(self):
        a = self.make("apps", "game", "unity")
        b = self.make("apps", "sky", version="6000.4.1f1")
        self.assertEqual(gd.find_unity_projects(os.path.join(self.tmp, "repo")), sorted([a, b]))
        self.assertEqual(gd.project_version(b), "6000.4.1f1")

    def test_spotlight_marks_only_existing_folders(self):
        a = self.make("unity")
        repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(repo, "media"))
        targets = gd.spotlight_targets(repo, [a])
        self.assertEqual(targets, [os.path.join(a, "Library"), os.path.join(repo, "media")])  # no Builds yet
        gd.apply_fix(targets + [os.path.join(a, "Builds")])
        self.assertTrue(os.path.exists(os.path.join(a, "Library", ".metadata_never_index")))
        self.assertTrue(os.path.exists(os.path.join(repo, "media", ".metadata_never_index")))
        self.assertFalse(os.path.exists(os.path.join(a, "Builds")))  # never creates folders

    def test_check_verdict(self):
        a = self.make("unity", version="6000.9.0f1")
        editors = os.path.join(self.tmp, "Editors")
        os.makedirs(os.path.join(editors, "6000.3.28f1", "PlaybackEngines", "AndroidPlayer"))
        outputs = {"memory_pressure": "System-wide memory free percentage: 60%",
                   "sysctl": "total = 8192.00M  used = 1024.00M  free = 7168.00M",
                   "pmset": "Note: No thermal warning level has been recorded",
                   "xcode-select": "/Applications/Xcode.app/Contents/Developer",
                   "xcodebuild": "Xcode 27.3\nBuild version 27C47",
                   "ps": "\n".join(PS[:2])}

        def fake_run(cmd, timeout=60):
            if cmd[:3] == ["xcrun", "simctl", "runtime"]:
                return 0, RUNTIMES, ""
            if cmd[:2] == ["xcrun", "devicectl"]:
                return 0, DEVICES, ""
            if cmd[:3] == ["xcrun", "simctl", "list"]:
                return 0, BOOTED, ""
            return 0, outputs.get(os.path.basename(cmd[0]), "10.0.403"), ""

        with mock.patch.object(gd, "UNITY_EDITORS", editors), mock.patch.object(gd.mg, "run", fake_run):
            rep = gd.check(os.path.join(self.tmp, "repo"))
        titles = [t for _, t, _ in rep["findings"]]
        self.assertFalse(rep["ok"])  # the project's Editor isn't installed, and that Editor has no iOS module
        self.assertIn("unity needs Unity 6000.9.0f1", titles)
        self.assertIn("Unity 6000.3.28f1 has no iOS module", titles)
        self.assertIn("Ollama (local LLM) is running", titles)
        self.assertTrue(any(t.startswith("Booted simulator: iPhone 17 Pro") for t in titles))
        self.assertEqual(rep["facts"]["devices"], ["Pratik\u2019s iPhone (iPhone 15 Pro Max)"])
        self.assertEqual(rep["fix"], [os.path.join(a, "Library")])


class Guard(TempHome):
    HW16 = dict(chip="Apple M1 Pro", ram_gb=16, p_cores=8, e_cores=2, gpu_cores=16)

    def test_rules_scale_with_ram(self):
        r = gd.guard_rules(self.HW16)
        self.assertEqual((r["max_parallel_heavy"], r["heavy_jobs_with_unity"], r["unity_import_workers"]), (1, 0, 6))
        self.assertIn("Unity is the only heavy job", r["summary"])
        self.assertEqual(gd.guard_rules(dict(self.HW16, ram_gb=64))["max_parallel_heavy"], 3)

    def test_on_off_writes_guard_and_restores_devmode(self):
        guard = os.path.join(self.home, ".macguard", "gamedev-guard.json")
        with mock.patch.object(gd, "GUARD_FILE", guard), mock.patch.object(gd, "hardware", return_value=self.HW16), \
                mock.patch.object(gd.mg, "load_devmode", side_effect=[None, {"on": 1}]), \
                mock.patch.object(gd.mg, "devmode_plan", return_value={}) as plan, \
                mock.patch.object(gd.mg, "devmode_on") as on, mock.patch.object(gd.mg, "devmode_off") as off:
            g = gd.guard_on(2)
            self.assertTrue(g["devmode"])
            plan.assert_called_once_with(("pause",))  # never pauses other apps (other sessions keep running)
            on.assert_called_once()
            self.assertEqual(gd.guard_status()["rules"]["max_parallel_heavy"], 1)
            gd.guard_off()
            off.assert_called_once()
            self.assertFalse(os.path.exists(guard))
            self.assertIsNone(gd.guard_status())


if __name__ == "__main__":
    unittest.main()
