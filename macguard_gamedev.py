"""Game development readiness (docs/GAMEDEV.md): is this Mac ready for Unity work and iPhone builds?

`macguard gamedev [PROJECT]` checks disk, memory, swap, heat, Unity Hub/Editor and its modules, Xcode, the iOS
Simulator runtime, a paired iPhone, dotnet, Spotlight on the project's Library/Builds/media, and leftovers that
compete with the Editor (Ollama, booted simulators, Gradle daemons, a batchmode Unity, ffmpeg, Blender).
`--fix` does only the safe part: it adds .metadata_never_index to existing Library, Builds and media folders. It never stops,
deletes or installs anything; it names what to stop and the command to do it.
"""
import os
import re
import shutil
import subprocess

import macguard as mg

MIN_FREE_GB = 30        # Library growth, imported assets, an Xcode project + archive (3-5 GB) and a build
MIN_RAM_FREE_PCT = 20   # memory_pressure "free percentage"
MAX_SWAP_PCT = 70
UNITY_EDITORS = "/Applications/Unity/Hub/Editor"
SPOTLIGHT_DIRS = ("Library", "Builds")  # relative to the Unity project; media/ is relative to the repo
MODULES = {"iOSSupport": "iOS", "AndroidPlayer": "Android", "WindowsStandaloneSupport": "Windows",
           "MacStandaloneSupport": "macOS (Mono/IL2CPP)", "WebGLSupport": "Web"}

# leftovers that compete with the Editor for CPU and memory: (id, regex on the command line, name, how to stop)
COMPETITORS = [
    ("ollama", r"Ollama\.app/|/ollama (serve|runner)", "Ollama (local LLM)", "quit Ollama from its menu bar icon"),
    ("gradle", r"GradleDaemon", "Gradle daemon", "gradle --stop (or ./gradlew --stop in the Android project)"),
    ("unity-batch", r"Unity\.app/Contents/MacOS/Unity .*-batchmode", "Unity batchmode job",
     "let it finish; it holds the project lock"),
    ("ffmpeg", r"(^|/)ffmpeg ", "ffmpeg", "wait for the render, or stop it from the app that started it"),
    ("blender", r"Blender\.app/Contents/MacOS/Blender", "Blender", "save and quit Blender"),
    ("qemu", r"qemu-system", "Android emulator", "close the emulator window"),
]


GUARD_FILE = os.path.join(mg.STATE_DIR, "gamedev-guard.json")
GUARD_HOURS = 8


def hardware():
    """This Mac: chip, RAM, performance/efficiency cores, GPU cores."""
    def sysctl(k):
        return mg.run(["sysctl", "-n", k], timeout=10)[1].strip()
    ram = int(sysctl("hw.memsize") or 0) // 2 ** 30
    _, sp, _ = mg.run(["system_profiler", "SPDisplaysDataType"], timeout=60)
    gpu = re.search(r"Total Number of Cores:\s*(\d+)", sp or "")
    return dict(chip=sysctl("machdep.cpu.brand_string") or "?", ram_gb=ram,
                p_cores=int(sysctl("hw.perflevel0.physicalcpu") or 0), e_cores=int(sysctl("hw.perflevel1.physicalcpu") or 0),
                gpu_cores=int(gpu.group(1)) if gpu else 0)


def guard_rules(hw):
    """What this Mac can carry next to the Unity Editor. 16 GB or less: one heavy job at a time."""
    ram = hw.get("ram_gb") or 0
    heavy = 1 if ram <= 16 else 2 if ram <= 32 else 3
    return dict(
        heavy_jobs_with_unity=heavy - 1,
        max_parallel_heavy=heavy,
        min_free_gb=MIN_FREE_GB,
        gpu_minutes_then_cooldown=[45, 15],
        unity_import_workers=max(2, (hw.get("p_cores") or 4) - 2),
        no_while_unity=["video renders (creator-studio, Remotion, ffmpeg)", "Blender renders", "Ollama models",
                        "a second Unity batchmode job", "Android emulator + Gradle build at the same time"],
        summary=(f"{hw.get('chip')} with {ram} GB: "
                 + ("Unity is the only heavy job; " if heavy == 1 else f"Unity plus {heavy - 1} other heavy job(s); ")
                 + 
                 f"no renders, Blender or Ollama while the Editor imports or builds; keep {MIN_FREE_GB} GB free; "
                 "45 min of GPU, then 15 min to cool down."))


def guard_status():
    try:
        import json
        with open(GUARD_FILE) as f:
            g = json.load(f)
        return g if g.get("until", 0) > __import__("time").time() else None
    except (OSError, ValueError):
        return None


def guard_on(hours=GUARD_HOURS, use_devmode=True):
    """Game mode: write the guard (other sessions read ~/.macguard/gamedev-guard.json before heavy work) and turn on
    developer mode (stop booted simulators, animations off, stay awake). Returns the guard dict."""
    import json
    import time
    hw = hardware()
    g = dict(since=time.time(), until=time.time() + hours * 3600, hardware=hw, rules=guard_rules(hw), devmode=False)
    if use_devmode and not mg.load_devmode():
        mg.devmode_on(mg.devmode_plan(("pause",)), hours, source="gamedev")
        g["devmode"] = True
    os.makedirs(mg.STATE_DIR, exist_ok=True)
    with open(GUARD_FILE, "w") as f:
        json.dump(g, f, indent=2)
    mg.log_event("gamedev", "game guard on: " + g["rules"]["summary"])
    return g


def guard_off():
    g = guard_status()
    try:
        os.remove(GUARD_FILE)
    except OSError:
        pass
    if g and g.get("devmode") and mg.load_devmode():
        mg.devmode_off("gamedev off")
    mg.log_event("gamedev", "game guard off")
    return g


def parse_mem_free(text):
    m = re.search(r"free percentage:\s*(\d+)%", text or "")
    return int(m.group(1)) if m else None


def parse_swap(text):
    """'total = 12288.00M  used = 11018.88M ...' -> (used_mb, total_mb)"""
    t = re.search(r"total = ([\d.]+)M", text or "")
    u = re.search(r"used = ([\d.]+)M", text or "")
    return (float(u.group(1)), float(t.group(1))) if t and u else (0.0, 0.0)


def parse_heat(text):
    """pmset -g therm: True when a thermal warning level is recorded."""
    t = text or ""
    return "warning level" in t and "No thermal warning level" not in t


def parse_booted(text):
    """simctl list devices booted -> [(name, udid)]"""
    return re.findall(r"^\s+(.+?) \(([0-9A-F-]{36})\) \(Booted\)", text or "", re.M)


def parse_runtimes(text):
    """simctl runtime list -> ['iOS 26.5', ...] of the Ready ones"""
    return re.findall(r"^((?:iOS|watchOS|visionOS|tvOS) [\d.]+) \(.*\(Ready\)", text or "", re.M)


def parse_physical(text):
    """devicectl list devices -> [(name, model)] for paired physical iPhones/iPads"""
    out = []
    for line in (text or "").splitlines():
        if "physical" in line and re.search(r"\((iPhone|iPad)\d", line) and "available" in line:
            udid = re.search(r"[0-9A-F]{8}-?[0-9A-F-]{8,}", line)
            name = " ".join(line[:udid.start()].split()) if udid else line.split()[0]
            model = re.search(r"((?:iPhone|iPad)[^()]*)\((?:iPhone|iPad)\d", line)
            out.append((name, model.group(1).strip() if model else ""))
    return out


def find_competitors(ps_lines):
    """ps 'pid command' lines -> [dict(id, name, pids, stop)]"""
    found = {}
    for line in ps_lines:
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or not parts[0].isdigit() or "Claude Helper" in parts[1]:
            continue
        for cid, rx, name, stop in COMPETITORS:
            if re.search(rx, parts[1]):
                found.setdefault(cid, dict(id=cid, name=name, pids=[], stop=stop))["pids"].append(int(parts[0]))
                break
    return list(found.values())


def find_unity_projects(path):
    """Every Unity project under path (folders holding Assets/ and ProjectSettings/)."""
    path, found = os.path.abspath(os.path.expanduser(path)), []
    for root, dirs, _ in os.walk(path):
        if "Assets" in dirs and "ProjectSettings" in dirs:
            found.append(root)
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("node_modules", "Library", "Builds", "media",
                                                                           "Temp", "Logs", "venv", ".venv")]
        if root.count(os.sep) - path.count(os.sep) >= 4:
            dirs[:] = []
    return sorted(found)


def project_version(project):
    try:
        with open(os.path.join(project, "ProjectSettings", "ProjectVersion.txt")) as f:
            m = re.search(r"m_EditorVersion:\s*(\S+)", f.read())
            return m.group(1) if m else None
    except OSError:
        return None


def spotlight_targets(repo, projects):
    out = [os.path.join(p, d) for p in projects for d in SPOTLIGHT_DIRS if os.path.isdir(os.path.join(p, d))]
    media = os.path.join(repo, "media")
    if os.path.isdir(media):
        out.append(media)
    return out


def check(repo=None):
    """dict(ok, findings=[(level, title, detail)], facts={...}, fix=[paths to mark], competitors=[...])"""
    F, facts = [], {}
    st = shutil.disk_usage("/")
    free_gb = st.free / 2 ** 30
    facts["free_gb"] = round(free_gb, 1)
    if free_gb < MIN_FREE_GB:
        F.append(("high", f"Only {free_gb:.0f} GB free", f"keep {MIN_FREE_GB} GB+ for the Library, assets and builds"))
    _, mp, _ = mg.run(["memory_pressure"], timeout=20)
    mem = parse_mem_free(mp)
    facts["mem_free_pct"] = mem
    if mem is not None and mem < MIN_RAM_FREE_PCT:
        F.append(("medium", f"Memory {mem}% free", "close idle apps or sessions before opening the Editor"))
    _, sw, _ = mg.run(["sysctl", "-n", "vm.swapusage"], timeout=10)
    used, total = parse_swap(sw)
    facts["swap_gb"] = [round(used / 1024, 1), round(total / 1024, 1)]
    if total and used / total * 100 > MAX_SWAP_PCT:
        F.append(("medium", f"Swap {used / 1024:.1f} of {total / 1024:.0f} GB",
                  "a restart clears it; heavy imports and builds slow down while swap is full"))
    _, th, _ = mg.run(["pmset", "-g", "therm"], timeout=10)
    facts["heat_warning"] = parse_heat(th)
    if facts["heat_warning"]:
        F.append(("medium", "The Mac reports a heat warning", "let it cool before a long import or build"))

    # Unity
    editors = sorted(os.listdir(UNITY_EDITORS)) if os.path.isdir(UNITY_EDITORS) else []
    facts["unity_editors"] = editors
    facts["unity_hub"] = os.path.isdir("/Applications/Unity Hub.app")
    if not facts["unity_hub"]:
        F.append(("medium", "Unity Hub is not installed", "install it from unity.com/download"))
    projects = find_unity_projects(repo) if repo else []
    wants = {p: project_version(p) for p in projects}
    facts["projects"] = {p.replace(mg.HOME, "~"): v for p, v in wants.items()}
    for p, v in wants.items():
        if v and v not in editors:
            F.append(("high", f"{os.path.basename(p)} needs Unity {v}", "install that Editor from Unity Hub"))
    if not editors:
        F.append(("high", "No Unity Editor installed", "install one from Unity Hub"))
    for ed in sorted({v for v in wants.values() if v in editors} or set(editors[-1:])):
        pe = os.path.join(UNITY_EDITORS, ed, "PlaybackEngines")
        mods = [MODULES[m] for m in sorted(os.listdir(pe)) if m in MODULES] if os.path.isdir(pe) else []
        facts.setdefault("unity_modules", {})[ed] = mods
        if "iOS" not in mods:
            F.append(("high", f"Unity {ed} has no iOS module", "Unity Hub > Installs > Add modules > iOS Build Support"))

    # Apple toolchain
    rc, xp, _ = mg.run(["xcode-select", "-p"], timeout=10)
    _, xv, _ = mg.run(["xcodebuild", "-version"], timeout=30)
    facts["xcode"] = (xv.splitlines() or ["?"])[0] if rc == 0 else None
    if rc != 0 or "Xcode.app" not in xp:
        F.append(("high", "Xcode is not selected", "sudo xcode-select -s /Applications/Xcode.app"))
    _, rt, _ = mg.run(["xcrun", "simctl", "runtime", "list"], timeout=30)
    runtimes = parse_runtimes(rt)
    facts["ios_runtimes"] = runtimes
    if not any(r.startswith("iOS") for r in runtimes):
        F.append(("medium", "No iOS Simulator runtime", "xcodebuild -downloadPlatform iOS"))
    _, dv, _ = mg.run(["xcrun", "devicectl", "list", "devices"], timeout=30)
    phones = parse_physical(dv)
    facts["devices"] = [f"{n} ({m})" if m else n for n, m in phones]
    if not phones:
        F.append(("info", "No iPhone paired right now", "connect it by cable once; Xcode fetches its device files on the first run"))
    dn = shutil.which("dotnet")
    facts["dotnet"] = mg.run([dn, "--version"], timeout=30)[1].strip() if dn else None
    if not dn:
        F.append(("info", "dotnet is not installed", "only needed for command-line C# tools; Unity brings its own"))

    # leftovers
    _, ps, _ = mg.run(["ps", "-axo", "pid=,command="], timeout=20)
    comp = find_competitors(ps.splitlines())
    _, bt, _ = mg.run(["xcrun", "simctl", "list", "devices", "booted"], timeout=30)
    booted = parse_booted(bt)
    if booted:
        comp.append(dict(id="simulator", name="Booted simulator: " + ", ".join(n for n, _ in booted), pids=[],
                         stop="xcrun simctl shutdown all (if no test is running)"))
    for c in comp:
        F.append(("medium", f"{c['name']} is running", c["stop"]))

    # Spotlight
    fix = [p for p in spotlight_targets(repo, projects) if not os.path.exists(os.path.join(p, ".metadata_never_index"))] \
        if repo else []
    if fix:
        F.append(("low", f"Spotlight indexes {len(fix)} generated folder(s)",
                  "macguard gamedev --fix adds .metadata_never_index to " + ", ".join(p.replace(mg.HOME, "~") for p in fix)))
    return dict(ok=not any(f[0] == "high" for f in F), findings=F, facts=facts, fix=fix, competitors=comp)


def apply_fix(paths):
    done = []
    for p in paths:
        if not os.path.isdir(p):
            continue
        open(os.path.join(p, ".metadata_never_index"), "a").close()
        done.append(p)
    if done:
        mg.log_event("gamedev", "Spotlight markers: " + ", ".join(p.replace(mg.HOME, "~") for p in done))
    return done


def cmd(args):
    C = mg.C
    if args.action == "off":
        print("Game guard off; developer mode settings restored." if guard_off() else "The game guard was not on.")
        return
    if args.action == "on":
        g = guard_status() or guard_on(args.hours)
        r = g["rules"]
        print(f"{C['g']}Game guard on{C['x']} until {__import__('datetime').datetime.fromtimestamp(g['until']):%H:%M}"
              f"{' (developer mode on: simulators stopped, animations off, staying awake)' if g['devmode'] else ''}")
        print(f"  {r['summary']}")
        print(f"  not while Unity works: {', '.join(r['no_while_unity'])}")
        print(f"  Unity: Project Settings > Editor > Parallel Import on (about {r['unity_import_workers']} workers)")
        print(f"  other sessions read {GUARD_FILE.replace(mg.HOME, '~')}; off: {C['B']}macguard gamedev off{C['x']}")
        return
    rep = check(args.project)
    f = rep["facts"]
    hw = hardware()
    g = guard_status()
    print(f"{C['B']}Game development readiness{C['x']}  {C['d']}Unity + iPhone builds{C['x']}")
    print(f"  mac       {hw['chip']}, {hw['ram_gb']} GB, {hw['p_cores']}P+{hw['e_cores']}E cores, {hw['gpu_cores']}-core GPU; "
          f"guard {'on' if g else 'off'}")
    print(f"  rule      {guard_rules(hw)['summary']}")
    print(f"  disk      {f['free_gb']} GB free (keep {MIN_FREE_GB}+)")
    print(f"  memory    {f['mem_free_pct']}% free, swap {f['swap_gb'][0]} of {f['swap_gb'][1]} GB, "
          f"{'heat warning' if f['heat_warning'] else 'no heat warning'}")
    print(f"  unity     Hub {'yes' if f['unity_hub'] else 'no'}; editors {', '.join(f['unity_editors']) or '-'}"
          + "".join(f"; {e}: {', '.join(m) or 'no modules'}" for e, m in (f.get("unity_modules") or {}).items()))
    for p, v in (f.get("projects") or {}).items():
        print(f"  project   {p} (Unity {v or '?'})")
    print(f"  apple     {f['xcode'] or 'no Xcode'}; simulators {', '.join(f['ios_runtimes']) or '-'}; "
          f"devices {', '.join(f['devices']) or '-'}")
    print(f"  dotnet    {f['dotnet'] or '-'}")
    colour = {"high": C["r"], "medium": C["y"], "low": C["b"], "info": C["d"]}
    for lvl, title, detail in rep["findings"]:
        print(f"  {colour[lvl]}{lvl:<6}{C['x']} {title} - {detail}")
    if args.fix and rep["fix"]:
        for p in apply_fix(rep["fix"]):
            print(f"  {C['g']}marked{C['x']} {p.replace(mg.HOME, '~')} (Spotlight skips it)")
    print(f"\n{C['g']}Ready for game development.{C['x']}" if rep["ok"] else f"\n{C['y']}Fix the high items first.{C['x']}")
    if rep["fix"] and not args.fix:
        print(f"Skip Spotlight on generated folders: {C['B']}macguard gamedev check {args.project or ''} --fix{C['x']}".replace("  ", " "))
