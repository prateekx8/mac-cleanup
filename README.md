# Mac Cleanup

**Clean, monitor and secure a macOS development machine. Native app, web UI or CLI.**

Dev Macs pile up gigabytes of rebuildable junk: Xcode DerivedData, orphaned iOS simulators, old IDE versions, and npm, Gradle, Cargo and pip caches, plus stale `node_modules`. They also tend to have services quietly open to the network. Mac Cleanup (CLI name `macguard`) finds both, explains what it found, and fixes it only when you ask.

- **Disk cleanup**: sizes up junk by category (Docker split into build cache, dangling images, stopped containers, unused images and volumes). Each category is marked **safe** (caches that regenerate) or **review** (your call). It deletes nothing without confirmation, and only inside your home folder.
- **Space insights**: a low-disk warning (also in the watcher), what grew since the last scan, and big data that only its own app should remove (Claude Cowork image, Docker's virtual disk, simulator runtimes, Ollama models, iPhone backups), with how to remove each.
- **Security audit**: firewall and stealth mode, SIP, Gatekeeper, FileVault, Screen Sharing and SSH, launch agents and daemons (unsigned or orphaned), and private keys left in Downloads, Desktop or Documents.
- **Apps and traffic**: flags installed apps with broken or missing signatures, outdated, end-of-life or remote-access apps and orphaned root helpers, and samples live traffic per process to spot heavy uploads, scanning or odd destinations.
- **Full uninstall and app reset**: removes an app plus its scattered data (Application Support, Caches, Preferences, Containers, saved state, cookies, launch agents and system launch daemons) by exact bundle ID or name, and finds leftovers from apps you've already deleted. Everything goes to the **Trash**, so it's recoverable. Apple apps and running apps are refused.
- **Performance for dev work**: finds what is hogging CPU, memory and heat, grouped by app: Docker Desktop and its VM, Ollama, Remotion/headless-Chrome renders and ffmpeg, Spotlight indexing, booted iOS simulators, Gradle and Kotlin daemons, Unity, Android emulators, Node dev servers, and leftover processes whose parent has exited. Shows thermal throttling, load, memory pressure and swap. Each item is **safe** to stop or **review**, and stopping one always tells you how to start it again. `--before heavy` checks you're ready for a Unity, Xcode or Android build or a video render. **Dev focus** (`--focus`) pauses background apps that aren't dev tools, so only development work runs, and resumes them exactly where they were.
- **Usage monitor (CPU, memory, GPU)**: `macguard settings cpu_monitor on` (or the **⏱️ Usage monitor** switch in the app) checks every 5 minutes. It sends a notification when one app keeps using high CPU (default over 50% of one core), holds a lot of memory (default 4096 MB) or keeps the graphics processor busy (default 60%, the usual cause of a hot Mac) for `cpu_alert_hours` (default 2). Change the limits with `cpu_alert_percent`, `mem_alert_mb` and `gpu_alert_percent`. Memory is the real footprint Activity Monitor shows; GPU use per app comes from the GPU driver's counters. An app's helper processes count together, and simulator apps show by name, such as "Mantra-iOS (Simulator)". It repeats the notification every period the app keeps going, and if the Mac sleeps the count starts again. `macguard cpumon` shows what is over a limit now, how long each process has been up, the GPU load, the last 24 h per app (peak and average memory, CPU, GPU, how long and since when; `--hours N` for another window) and the recent alerts.
- **Developer mode**: one switch (`macguard devmode on`, or **⚡ Developer mode** in the app) that stops idle dev services, pauses apps that aren't dev tools, turns off animations and motion (Reduce Motion and Transparency, window, Dock and Finder animations), and keeps the Mac awake for long builds. `devmode off` puts every setting back and restarts what it stopped. It turns itself off after `focus_hours`.
- **Game development readiness**: `macguard gamedev check REPO` checks disk, memory, swap and heat, Unity Hub and the Editor each project needs (with its iOS module), Xcode, the iOS Simulator runtime, a paired iPhone and dotnet. It also names leftovers that compete with the Editor (Ollama, Gradle, a batchmode Unity, ffmpeg, Blender, booted simulators). `--fix` only marks `Library`, `Builds` and `media` so Spotlight skips them. `macguard gamedev on` turns on a game guard sized to the Mac's RAM and cores (one heavy job at a time on 16 GB) plus developer mode; `off` restores everything. See [docs/GAMEDEV.md](docs/GAMEDEV.md).
- **Ready for shutdown**: one report before you turn the Mac off. It shows caches to clean, idle services to stop, work still running that a shutdown would cut off (a video render, dev servers, Docker), and git work that exists only on this Mac: uncommitted changes, unpushed commits and branches never pushed. **Prepare** does the safe part. Use `macguard ready`, the **⏻ Ready for shutdown** button, or **Mac Cleanup > Ready for Shutdown…** in the app menu.
- **Network analysis**: every listening port with its owning binary and code signature, connections by process, gateway, DNS and ARP. Flags exposed services, known-bad ports, unsigned programs, inbound scans and ARP spoofing.
- **Network monitor**: records every connection (program → IP:port, bytes) into a day-by-day history, names the IPs by reverse DNS, and warns about risky traffic: suspicious ports, unsigned or temp-folder programs online, inbound connections, unencrypted protocols, new destinations.
- **Dev session security**: start a session while you run local LLMs (Ollama, Hugging Face), AI agents (Claude Code) and Node projects, and see what they actually do: outbound connections per process with DNS names and bytes, shells, downloaders, `osascript` or `launchctl` spawned under node/npm/python/claude, programs left running, new launch agents, crontab and shell-config changes, edits to `~/.ssh`, `~/.aws` and `.env` files, npm packages with install scripts or known vulnerabilities, and LuLu allow rules that are too broad or past their time. One Markdown/JSON report at the end.
- **Tools › Recover files**: get back deleted files from the Trash, editor history (VS Code, Cursor, Windsurf, Antigravity), lost git commits and staged files, and Time Machine, always as a copy. For memory cards: an honest chance of recovery, then image the card (read-only) and get deleted photos and files back, with their names on FAT and exFAT.
- **Tools › AI image and voice check**: drop in a picture or voice clip to see whether it carries Content Credentials, AI metadata or image-generator settings, with how strong each sign is. It never claims a file is "real".
- **Tools › Photo sorter**: index a folder or card with Apple's on-device Vision (date, camera, what's in each photo), then sort into events, months or kinds. Duplicates and screenshots are set aside; copy by default, moves can be undone.
- **Heavy processes**: lists what is eating CPU or memory and says which are safe to stop. macOS, root-owned and the session's own processes are never killed.
- **MCP server**: exposes all of it to AI clients such as Claude (`macguard mcp`).
- **Watcher (opt-in)**: alerts on new open ports, gateway MAC changes, DNS or `/etc/hosts` changes. Off by default.
- **Three front ends**: a native **Mac Cleanup.app**, a local **web UI** with a glass design, and the **`macguard` CLI**.

Standard-library Python plus a small Swift wrapper. No root, no telemetry, nothing leaves your Mac.

![Mac Cleanup: scan results with safe items pre-selected](docs/screenshot.png)

## Quick start

**New to Terminal? Follow the [step-by-step install guide](docs/INSTALL.md)**, which also covers every common install problem.

**Two ways to install:**

1. **Download the app** (no Terminal): get `MacCleanup.dmg` from the [latest release](https://github.com/prateekx8/mac-cleanup/releases/latest), drag **Mac Cleanup** to Applications, and open it. The app isn't notarized by Apple, so the first time macOS says it can't check it: open **System Settings › Privacy & Security** and click **Open Anyway**. It needs Apple's Command Line Tools, and offers to install them if they're missing.
2. **Install from source** (adds the `macguard` command, the web UI and the MCP server):

```bash
git clone https://github.com/prateekx8/mac-cleanup.git
cd mac-cleanup
./setup.sh            # a few seconds: checks prerequisites, installs `macguard`, runs a self-check
./setup.sh --app      # optional: also builds the native Mac Cleanup.app into /Applications
```

Then open a **new** Terminal window and run `macguard doctor`. Every ✘ line says how to fix it.

Requirements: macOS 13 or later, plus Apple's Command Line Tools for `/usr/bin/python3` and `swiftc`. If they're missing, `setup.sh` opens Apple's installer for you.

| I want… | Do this |
|---|---|
| The app | Download `MacCleanup.dmg` from [Releases](https://github.com/prateekx8/mac-cleanup/releases/latest), or build it: `./setup.sh --app` |
| One-click setup and the UI | Double-click **`MacCleanup.command`** in Finder |
| The CLI | `./setup.sh`, then open a new terminal and run `macguard --help` |
| Help with an install problem | [docs/INSTALL.md › Troubleshooting](docs/INSTALL.md#troubleshooting), or `macguard doctor` |

`setup.sh` is safe to re-run. It prints numbered steps, and any failure comes with a `fix:` line; the full output is saved to `~/.macguard/setup.log`. `--test` also runs the full test suite. `./setup.sh --uninstall` removes everything.

## CLI

| Command | What it does |
|---|---|
| `macguard deepscan [--clean] [--traffic]` | **Everything at once:** disk, security, network, apps, LuLu firewall rules (grouped by problem) and startup items changed since the `persist` baseline, in one prioritized report (Act now / Recommended / Good to know), each finding with its **fix**. Shows a 0–100 health score and what's **new since the last deep scan**. `--clean` then cleans the safe items. In the UI, use the **Deep scan** button. |
| `macguard scan` | Disk junk analysis, low-disk warning, what grew since the last scan, app-managed storage. Read-only. |
| `macguard clean` | Dry run of the **safe** cleanup. |
| `macguard clean --apply` | Delete safe items after you type `yes`. |
| `macguard clean --only android-avd,project-artifacts --apply` | Clean specific **review** items. |
| `macguard clean --only gradle --apply` | Gradle caches are a **review** item. Removing them makes every Spring Boot and Android build download its dependencies again. The cleanup refuses while a Gradle build runs and stops idle Gradle and Kotlin daemons first, so no daemon is left holding deleted jars. `~/.gradle/daemon` is never touched. |
| `macguard clean --builds --apply` | Optional: also remove build output in **active** projects (`target`, `build`, `dist`, `.next`, `__pycache__`, `cmake-build-*`…). Dependencies such as `node_modules` and `.venv` are never touched, and neither is anything committed to git. |
| `macguard security` | Security posture audit. |
| `macguard net` | Network snapshot and threat findings. |
| `macguard apps [--online] [--list]` | Installed apps: broken or missing signatures, outdated (Homebrew), end-of-life or risky software, Intel-only, orphaned root helpers, system extensions. `--online` also checks Apple for macOS updates. |
| `macguard uninstall <app> [--apply] [--leftovers-only]` | Dry-run by default: lists the app and every leftover. `--apply` moves them to the Trash; `--leftovers-only` resets the app and keeps it. Also in the UI under Applications → Manage apps. |
| `macguard kill <app> [--keep-agents]` | Quit an app **and everything under it**: helpers, XPC services, child processes and root helpers. It unloads the app's launch agents first so it can't relaunch, then sends TERM, then KILL after 5 s. Root processes get a ready `sudo kill` line. In the UI, running apps show a badge and a **Quit** button. `uninstall --quit` stops the app before removing it. |
| `macguard perf` | What's using CPU, memory and heat: dev daemons and leftover processes marked **safe** or **review**, the heaviest apps, thermal state, load, memory pressure and swap. Read-only. In the UI: **Performance**. |
| `macguard perf --apply` | Stop the **safe** items after you type `yes`: idle Docker Desktop and Ollama, idle Gradle daemons (`gradle --stop`), booted simulators (`xcrun simctl shutdown all`), leftover render helpers. Prints what it stopped and how to start each again. Never touches macOS or root processes, never uses `sudo`. |
| `macguard perf --only docker,unity --apply` | Stop specific **review** items (a busy Docker, Unity, an emulator, a running render, dev servers, orphans). |
| `macguard perf --before heavy` | Also checks free space (~30 GB for Unity or Xcode), Low Power Mode and battery, and lists what to close before a heavy build. |
| `macguard perf --focus [--apply]` | **Dev focus:** pause (SIGSTOP) your background apps that aren't development tools, such as browsers, chat, music, cloud sync, updaters and idle Ollama, with their helpers. Never paused: dev tools (Unity, Xcode and simulators, Android Studio/Gradle, VS Code, JetBrains, terminals and shells, node/python/dotnet/git, Docker, Claude), anything that starts a dev process, the app in front, password managers, VPNs, input and window tools, call apps, and macOS or root processes. Dry run without `--apply`; with it you type `yes`. No `sudo`. **Paused apps can show as "Not Responding"** until resumed; nothing is closed or lost. |
| `macguard perf --resume` | Continue (SIGCONT) everything dev focus paused, recorded in `~/.macguard/focus.json`. It also happens by itself after `focus_hours` (default 4) through a small background timer, at the next `macguard` run or watcher check after that, and when you close Mac Cleanup if focus was turned on there. |
| `macguard ready` | Ready-for-shutdown report. Read-only. It gives a verdict ("Ready" or "Check before shutting down"), what Prepare would clean and stop, what is still running and would be cut off (a render gets a **high** warning), and every repo under your project folders with uncommitted changes, unpushed commits or a branch that was never pushed. |
| `macguard ready --apply` | After you type `yes`, it cleans the safe caches, turns developer mode off, resumes apps paused by dev focus, and stops the safe `perf` items. It never commits, pushes, stops running work or shuts the Mac down. |
| `macguard gamedev [check REPO] [--fix] \| on \| off` | Ready for Unity game work and iPhone builds. `check` is read-only. `on`/`off` switch the game guard and developer mode. `--fix` adds `.metadata_never_index` to the existing Library, Builds and media folders, nothing else. |
| `macguard devmode` | Shows what developer mode would do on this Mac right now. Read-only. |
| `macguard devmode on [--skip stop,pause,motion,awake]` | After you type `yes`, it does four things. It **stops** the safe `perf` items (idle Docker and Ollama, simulators, idle Gradle, leftover renders). It **pauses** non-dev apps, like `perf --focus`. It turns off **motion** by saving and then changing user settings: Reduce Motion and Transparency, window open/resize and smooth-scroll animations, Dock launch and minimize animations, Mission Control speed, and Finder animations. The Dock restarts for a second. It keeps the Mac **awake** with `caffeinate`. It also lists what it can't change without admin rights: Low Power Mode, Do Not Disturb, Spotlight exclusions. No `sudo`. If macOS refuses the Reduce Motion setting, it tells you where to switch it in System Settings. |
| `macguard devmode off` | Restores every changed setting to its previous value, resumes paused apps, opens Docker and Ollama again if it stopped them, and ends `caffeinate`. Simulators and Gradle start again by themselves when you next build. It also turns off by itself after `focus_hours` (default 4). |
| `macguard traffic [--seconds 8]` | Samples live traffic per process: heavy uploads, outbound scanning, unsigned or temp-folder programs online, odd ports. |
| `macguard netmon [--interval 5] [--seconds N]` | Record connections into `~/.macguard/netlog.db` until Ctrl-C. |
| `macguard capture [--seconds 30] [--preset all\|local\|plaintext] [--host IP] [--payload]` | Record packets (asks for your admin password) and show every flow: process, bytes, protocol, and what was sent when readable. `--list`, `--show ID`, `--file x.pcap`. |
| `macguard netlog [--days 7] [--proc NAME]` | Network history: connections per day, top programs and destinations (with names, ports, days seen), and risky-traffic findings. |
| `macguard procs [--cpu 30] [--mem-mb 1024]` | Heavy processes, classed **system** (never killed), **app** (quit the app instead) or **background** (safe for macOS to stop). |
| `macguard procs --kill <pid> [--force]` | Stop one non-system process after you type `yes` (SIGTERM, or SIGKILL with `--force`). |
| `macguard session start [--project DIR]` | Start a **dev session**: snapshot persistence, then watch connections, spawned tools and sensitive files in the background (every `session_interval` seconds, default 3). See [Dev session security](#dev-session-security). |
| `macguard session status \| stop \| report \| list` | Live alerts; stop and write the report (`--online` also asks OSV.dev about packages); print the last report (`--format json`); list past sessions. |
| `macguard net --live` | Live outbound connections per process: parent, DNS name, port, bytes, and flags. |
| `macguard procs --tree` | Process trees under node, npm, npx, python, ollama, claude, docker and editors, with risky children flagged. |
| `macguard persist [--diff] [--snapshot]` | Launch agents and daemons, login items, crontab, shell configs, `/etc/hosts`, git config and hooks, `.npmrc`: changes since the saved baseline, with diffs (token values hidden). |
| `macguard scan-deps [PATH] [--online]` | `package-lock.json` (v1–v3): packages with `preinstall`/`install`/`postinstall` scripts; `--online` adds known vulnerabilities from OSV.dev. |
| `macguard lulu [--all] [--tag UUID --hours N]` | Read-only audit of LuLu's allow rules; `--tag` sets a reminder to revoke a temporary permission. |
| `macguard alerts [--min warning]` | The local security alert log. |
| `macguard tools` | The Tools section: what each tool does, and which optional helpers (PhotoRec, ddrescue, Sleuth Kit, c2patool, exiftool) are installed. |
| `macguard recover [--search TEXT] [--source trash,history,git,timemachine]` | Find deleted files you can get back: the Trash, editor local history, lost git commits and staged files (`--repo`, default the current folder), Time Machine versions (`--path`). Lists local snapshots, and where iCloud Drive, Photos and Notes keep deleted items. `--finder` reads a protected Trash through Finder. |
| `macguard recover --search TEXT --restore ID [--to DIR] --apply` | Restore a **copy** (default `~/Downloads/Recovered <date>`). Never moves or overwrites; a lost commit becomes a branch `recovered/<sha>`. Dry run without `--apply`. |
| `macguard recover analyze [diskN]` | Connected memory cards and disks with an honest chance of recovery; with a disk, its filesystems, encryption, SMART status and what to do. |
| `macguard recover image diskN [--to DIR] --apply` | Copy a whole card or USB stick into an image file on the Mac. Read-only on the card, one admin password prompt, unreadable sectors zero-filled and listed. Uses GNU `ddrescue` if installed. Internal and encrypted disks are refused. |
| `macguard recover scan IMAGE [--everything]` | Deleted files in a card image: FAT12/16/32 and exFAT undelete with names and dates, then carving of free space (JPEG, PNG, HEIC/MP4/MOV, TIFF/RAW, PDF, Office/ZIP, WAV/AVI/WebP), each marked intact or damaged. `--save all\|ID,ID [--to DIR]` writes copies. |
| `macguard ai-check FILE... [--json] [-v]` | Signs a picture, voice clip or video was made by AI: Content Credentials (signature verified with `c2patool` when installed), IPTC digital source type, EXIF/XMP, Stable Diffusion/ComfyUI/InvokeAI/NovelAI settings, TTS names in audio tags. Verdict, evidence strength, limits. Never says "real". |
| `macguard photos index FOLDER [--no-vision]` | Photo sorter: index every photo and video (date taken, camera, GPS, Apple Vision labels, faces, text, quality, screenshot/receipt, a fingerprint for similar shots). Re-runs only look at new files. |
| `macguard photos summary\|plan FOLDER [--by event\|month\|kind] [--to DIR] [--gap H] [--trust-file-dates]` | What's there (years, events, kinds, duplicates, bursts), then a plan of folders. Nothing moves. |
| `macguard photos apply [--move\|--tag]` · `photos undo` · `photos find "beach 2024"` | Copy into the plan's folders (default), move (same disk, journalled; `undo` puts everything back) or only add Finder tags. Search the index. |
| `macguard mcp` | MCP server on stdio for AI clients. See below. |
| `macguard cpumon` | Apps over the CPU, memory or GPU limit now, for how long, the GPU load, the last 24 h per app (`--hours N`) and recent alerts (`--json`). Limits: `settings cpu_alert_percent <percent>` (100 = one core), `mem_alert_mb <MB>`, `gpu_alert_percent <percent>`, `cpu_alert_hours <hours>`. |
| `macguard watch` | Monitor in the foreground until Ctrl-C (`--once`, `--reset`). |
| `macguard ui` | Local web UI at `http://127.0.0.1:8787`. |
| `macguard report` | Static HTML report in `~/.macguard/report.html`. |
| `macguard settings [key value]` | `background_watcher on/off` (off by default), `watch_interval <sec>`, `focus_allow 'Spotify,Figma'` (apps dev focus never pauses), `focus_hours <h>` (auto-resume), `session_interval <sec>` (dev session polling), `osv_lookups on/off` (dev session reports ask OSV.dev; off by default). |
| `macguard doctor [--bundle]` | Check prerequisites and optionally write a support file. |

## MCP server

`macguard mcp` (or `macguard_mcp.py`) is a Model Context Protocol server on stdio, so Claude and other MCP clients can run the checks for you. Add it to Claude Code:

```bash
claude mcp add mac-cleanup -- /usr/bin/python3 /path/to/mac-cleanup/macguard.py mcp
```

| Tool | What it does |
|---|---|
| `disk_info`, `scan_junk` | Free space and junk by category. Read-only. |
| `plan_cleanup` | Dry run: the exact paths that would go, plus a `plan_id`. Safe categories by default, review ones only by id. |
| `apply_cleanup` | Deletes only the paths in that plan, needs `confirm: true`, and each plan works once (15 min). |
| `process_check` | Heavy CPU/memory processes with `kind` and `killable`. Read-only. |
| `kill_process` | Stops one non-system process. Needs the `exe` path from `process_check` (guards against pid reuse) and `confirm: true`. |
| `security_audit`, `network_snapshot`, `apps_audit`, `traffic_sample` | The same audits as the CLI. Read-only. |
| `network_history` | Recorded connections over N days: per day, top programs, top destination IPs with names. Read-only. |
| `network_alerts` | Risky traffic found in that history. Read-only. |
| `network_record` | Sample connections now for a few seconds and add them to the history. |
| `network_monitor_status` | Whether the background recorder runs and how many days are recorded. |
| `capture_list`, `capture_analyze` | Saved captures, and one decoded: flows, HTTP requests, MQTT topics and payloads, DNS names, CoAP paths, TLS server names. Read-only. |
| `packet_capture` | Records packets; macOS shows the user the admin password dialog. Needs `confirm: true`. |
| `dev_session` | Start, check, stop a dev session and get its report. Writes only macguard's own state. |
| `live_connections`, `process_tree` | Outbound connections with flags; process trees under dev tools with risky children. Read-only. |
| `persistence_changes`, `lulu_audit`, `security_alerts` | Persistence diff, LuLu allow-rule audit, the alert log. Read-only. |
| `lulu_reminder` | Remind the user to revoke a LuLu rule after N hours. Never edits LuLu. |
| `scan_dependencies` | Install scripts in a `package-lock.json`; `online: true` needs `confirm_online: true` (sends package names and versions to OSV.dev). |
| `tools_list`, `recover_search`, `recover_analyze` | The Tools section, recoverable files, memory card analysis. Read-only. |
| `recover_restore` | Restore a copy of one found item; needs `confirm: true`. |
| `recover_image_card`, `recover_scan_image`, `recover_save_files` | Image a card (admin prompt, `confirm: true`), scan an image (read-only), save chosen files (`confirm: true`). |
| `ai_check` | AI markers in a picture, voice clip or video, with evidence and limits. Read-only. |
| `photos_index`, `photos_summary`, `photos_plan`, `photos_find` | Photo sorter index, overview, plan and search. Only macguard's own index is written. |
| `photos_apply`, `photos_undo` | Copy, move or tag per a plan, and undo a move; need `confirm: true`. Never delete. |
| `doctor`, `recent_events` | Prerequisites, and the event log with settings. |

`apply_cleanup` and `kill_process` are marked destructive, so clients ask before running them. The server is standard-library Python like the rest.

## Network monitor

To keep a history all the time, turn on the background watcher (off by default):

```bash
macguard settings background_watcher on
```

It records the connection table every 10 seconds and keeps 90 days. It reads the kernel's socket table, so it needs no root and sends nothing anywhere. Closed TCP connections stay visible for about 30 seconds (`TIME_WAIT`), so most short requests are caught too. Limits: it sees IP addresses, not the domain names a program asked DNS for, so names come from reverse DNS and many IPs have none. Long IPv6 addresses of root-owned processes stay shortened because netstat cuts them.

## Packet capture

The network monitor shows who talks to whom; packet capture shows what they say. In the app, open **Packet capture**, pick *Local network (IoT devices)* or type a device IP, and press **Capture**. macOS asks for your admin password (tcpdump needs root), then every flow is listed with the process that opened it.

- Readable: HTTP (method, host, path, body), MQTT (client id, PUBLISH topic and payload, SUBSCRIBE), DNS and mDNS names, CoAP paths, SSDP, and any other plaintext as text or hex.
- Encrypted (HTTPS, MQTT over TLS, QUIC): only the server name the program asked for. To decrypt, start the program with `SSLKEYLOGFILE=~/.macguard/sslkeys.log`, capture, then open the saved `.pcap` in Wireshark with that key log.
- Flags credentials sent over plain HTTP, MQTT logins without TLS, and unencrypted IoT protocols to the internet.
- Captures are kept in `~/.macguard/captures` (newest 20, readable only by you); **Save .pcap to Downloads** exports one for Wireshark.

## Dev session security

For machines that run local models, AI agents and `npm install` all day: a session records what those tools do, then gives you one report. No root, no kernel extension, nothing sent anywhere (except OSV lookups you turn on).

```bash
macguard session start --project ~/code/my-app   # snapshot + background monitor
# ... npm install, ollama run, claude ...
macguard session status                          # alerts so far
macguard session stop                            # report: Markdown + JSON in ~/.macguard/devsec/sessions/<id>/
```

In the app or web UI, the **Dev session security** panel has the same Start/Stop plus live views: **Alerts**, **Connections**, **Process tree**, **Persistence**, **LuLu**, **Packages** and **Last report** (download as Markdown or JSON). Alerts have **Kill…** (with confirmation; macOS, root and the app's own processes are refused), **Copy** and **Show** (in Finder).

| Monitor | How | Flags |
|---|---|---|
| Network | `netstat -anv` (every process's sockets and byte counts, no root) plus `ps` for parents; reverse DNS cached for 24 h | IPs with no DNS name; Discord/Telegram webhooks, ngrok and other tunnels, pastebin, file-transfer and webhook-catcher sites; known-bad and uncommon ports; uploads over 50 MB. **Per-project baselines:** a project's first session learns its destinations (npm, GitHub, PyPI and Hugging Face are always fine), later sessions warn about new ones. **Ollama** listening beyond `127.0.0.1`, or connecting anywhere but its model registries. |
| Processes | `ps` every few seconds, trees under node, npm, npx, pnpm, yarn, bun, deno, python, ollama, claude, docker and editors (VS Code, Cursor, Windsurf, Zed, Antigravity) | `curl`, `wget`, `base64` (warning); `osascript`, `nc`, `launchctl`, `crontab` (critical); anything run from `/tmp` or `~/Downloads`; `curl … \| sh` and `base64 -d` command lines; processes **left running** after their tool exited. Shells are logged as info: npm scripts and agents use them all the time. |
| Persistence | Snapshot at start, diff at stop (also `macguard persist`) | Added or changed launch agents and daemons (binary plists shown as JSON), login items, crontab, `.zshrc`/`.zprofile`/`.bashrc`/`.bash_profile` and friends, `/etc/hosts`, `~/.gitconfig` and git hooks (global and per project), `.npmrc`, `~/.ssh/config` and `authorized_keys`. Token and password values are replaced with `***` before anything is stored or shown. |
| Sensitive files | FSEvents (through CoreServices, polling if it can't start) | Changes in `~/.ssh`, `~/.aws`, `~/.config`, `~/.kube`, `~/.gnupg`, `.netrc`, Docker config, keychains, browser credential stores (Login Data, Cookies, logins.json…), and `.env` files in the session's projects. **FSEvents sees changes, not reads**: a program that only reads your keys leaves no trace here. |
| LuLu | Reads `/Library/Objective-See/LuLu/rules.plist` (read-only) | Interpreters (node, python, java, curl…) allowed to connect anywhere, unsigned programs, programs in temp or Downloads folders, rules for programs that no longer exist, rules over 180 days old. Tag a temporary permission (`lulu --tag`) and the report and alerts remind you to revoke it in LuLu. If the file isn't readable, you get guidance instead. |
| Packages | `package-lock.json` v1–v3 and installed `package.json` files | Install scripts. With `--online` (or `osv_lookups on`), known vulnerabilities from OSV.dev; only package names and versions are sent. Advice: `npm install --ignore-scripts`, `npm audit`, `ignore-scripts=true` in `.npmrc`. |

Every alert has a severity (**info**, **warning**, **critical**), is written to the session's `events.jsonl` and to a rotating local log (`~/.macguard/devsec/alerts.jsonl`, 1 MB × 5), and critical ones also show a macOS notification.

**Phase 2 (needs Apple entitlements, not built):** an Endpoint Security system extension for real-time exec and file-open/read events, and a Network Extension content filter for live blocking and time-limited allow rules that revoke themselves. Both need an Apple Developer Program membership and Apple's approval for the Endpoint Security entitlement. Everything above keeps working without them.

## Tools

A **Tools** section for one-off jobs, all on your Mac ([design](docs/TOOLS.md)). In the app it's the **Tools** panel.

- **Recover files**: search the Trash, editor history, lost git work and Time Machine, and restore a copy. For
  memory cards and USB sticks: an honest verdict, then **Image this card** (one password prompt, read-only) and a
  scan of the image: FAT and exFAT undelete keeps names and dates, and carving finds photos, videos and documents by
  their contents. A gallery shows what came back and whether each file looks intact
  ([design](docs/RECOVERY.md)). Files deleted from the Mac's internal SSD after emptying the Trash can't be found by
  scanning, and the tool says so.
- **AI image check** and **AI voice check**: drop in a picture or a voice clip and see whether it carries Content
  Credentials, AI metadata or generator settings, with how strong each sign is. The file is checked on the Mac and
  the uploaded copy deleted. It never claims a file is "real" ([design](docs/AI-DETECTION.md)).
- **Photo sorter**: point it at a folder or a memory card. It indexes every photo first (date taken, camera, and
  what Apple's on-device Vision sees: scenes, faces, text, screenshots, receipts), then proposes folders by event,
  month or kind, with duplicates and undated files set aside and bursts grouped. It copies by default; moves can be
  undone, Finder tags are an option, and nothing is deleted. The Photos library itself is never touched
  ([design](docs/PHOTO-SORT.md)).

## Development

```bash
/usr/bin/python3 -m unittest discover -s tests -v   # 337 tests
./build_app.sh                                      # dist/Mac Cleanup.app + dist/MacCleanup.dmg
```

Unit tests run against temporary directories and mocked system commands. They never touch your real caches, settings or launch agents. The `LiveSystem` tests make read-only calls to macOS.

## Docs

- [Install guide and troubleshooting](docs/INSTALL.md)
- [Tools: design](docs/TOOLS.md): the Tools section, with
  - [Recover files](docs/RECOVERY.md): Trash, backups, snapshots and memory cards
  - [AI image and voice check](docs/AI-DETECTION.md): signs that a picture or voice was made by AI
  - [Photo sorter](docs/PHOTO-SORT.md): index photos with Apple Vision, then sort them by event, month or kind
- [Architecture](docs/ARCHITECTURE.md): components, data flow, UI security model, app process model, with a [diagram](docs/architecture.png)
- [Support and troubleshooting](docs/SUPPORT.md)

## Notes

- It always runs under Apple's `/usr/bin/python3`. On recent macOS other interpreters, and the children of ad-hoc signed apps, can't see other processes' sockets. The app runs its engine as a short-lived launchd job for the same reason.
- Network detection uses heuristics over the kernel's socket table, not packet inspection. For per-app outbound blocking, pair it with a firewall such as LuLu.
- The app is ad-hoc signed for local use. To distribute it more widely, sign it with a Developer ID and notarize it.

## License

[MIT](LICENSE). The narration in the demo videos uses Kokoro-82M (Apache-2.0). The videos show demo data only.
