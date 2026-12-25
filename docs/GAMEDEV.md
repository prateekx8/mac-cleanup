# Game development readiness

`macguard gamedev [REPO]` checks whether this Mac is ready for Unity game work and iPhone builds. It is read-only
unless you pass `--fix`.

```bash
macguard gamedev check ~/Workspace/DEV/game-studio-akshara
macguard gamedev check ~/Workspace/DEV/game-studio-akshara --fix
macguard gamedev on
macguard gamedev off
```

## What it checks

| Area | Check | Why |
|---|---|---|
| Disk | 30 GB+ free | The Library grows with every imported asset. An Xcode project plus archive is 3-5 GB, and builds need room too. |
| Memory | 20%+ free, swap under 70%, no heat warning | Imports and IL2CPP builds slow down badly when the Mac swaps or throttles. A restart clears swap. |
| Unity | Hub installed; the Editor each project's `ProjectVersion.txt` asks for; iOS module in it | Every Unity project in the repo is found (the folders holding `Assets/` and `ProjectSettings/`). |
| Apple | Xcode selected, an iOS Simulator runtime, a paired iPhone | IL2CPP iOS builds need Xcode. Xcode fetches device-support files for a phone on its first run. |
| dotnet | `dotnet --version` | Optional, for command-line C# tools. Unity brings its own compiler. |
| Leftovers | Ollama, Gradle daemons, a batchmode Unity, ffmpeg, Blender, Android emulators, booted simulators | They compete with the Editor for CPU and memory. The report names each one and how to stop it. It never stops anything itself. |
| Spotlight | `.metadata_never_index` in each project's `Library/` and `Builds/` and the repo's `media/` | Spotlight re-indexes generated files on every import and build. |

## Game guard: `macguard gamedev on` / `off`

`on` sizes the rules to this Mac's hardware, writes them to `~/.macguard/gamedev-guard.json` for other sessions to read
before heavy work, and turns on developer mode without pausing any app: booted simulators stop, animations go off and
the Mac stays awake. It lasts 8 hours (`--hours`). `off` removes the guard and restores every developer mode setting.

| RAM | Heavy jobs at once | Next to the Unity Editor |
|---|---|---|
| 16 GB or less | 1 | nothing else heavy |
| 17-32 GB | 2 | one more |
| more than 32 GB | 3 | two more |

Heavy jobs are video renders, Blender renders, Ollama models, a second Unity batchmode job, and an Android emulator
running alongside a Gradle build. The 45 minutes of GPU then 15 minutes of cool-down rule applies on top. Unity's
Parallel Import gets performance cores minus two workers.

On the M1 Pro with 16 GB (8 performance + 2 efficiency cores, 16-core GPU), Unity is the only heavy job.

## `--fix`

It only adds `.metadata_never_index` to the `Library`, `Builds` and `media` folders that already exist. It never
creates folders, deletes, stops processes or installs anything. These folders are git-ignored in Unity projects, so
the markers don't show up in git.

## Inside Unity (by hand)

From Unity's documentation:

- Project Settings > Editor > Asset Pipeline: tick **Parallel Import**.
- During development, texture compression on import can wait until build time (Preferences > Asset Pipeline).
- Unity 6.3+: Preferences > Search > Indexing can turn off indexing at Editor start-up.
- Delete `Library/` only while the project is closed.
- On Apple silicon, the deprecated Progressive CPU lightmapper and Realtime GI need Rosetta 2. Use the Unity
  Compute Light Baker instead.

Sources: [Unity 6.3 system requirements](https://docs.unity.com/en-us/engine/6000.3/manual/get-started/install-and-upgrade/getting-started-installing-unity/system-requirements),
[macOS requirements](https://docs.unity3d.com/Manual/macos-requirements-and-compatibility.html),
[Asset Pipeline preferences](https://docs.unity3d.com/Manual/preferences-asset-pipeline.html),
[Apple: exclude folders from Spotlight](https://support.apple.com/guide/mac-help/mchl1bb43b84/mac).
