# Auto-update — design

## Why
Users stay current. Today an update only happens if the user notices a new release and
reruns the MSI or install script; most won't, so old copies (with known bugs) keep running.

## Goals
- On start, check GitHub for a newer release. If there is one, download it in the
  background, verify it, then ask the user before installing.
- Works for every way the app is installed: MSI (Windows, Program Files), `install.ps1`
  (Windows, `%LOCALAPPDATA%\Programs\VPNKillSwitch`), `install.sh` (Linux, `~/.local/bin`),
  and portable copies on both. Portable copies update in place too (user's call: the goal
  is that everyone stays current).
- A setting turns automatic checking off. A "Check for updates" button in Settings works
  whether or not the setting is on.

## Non-goals / anti-goals
- Never installs without asking. Never installs a file whose SHA-256 doesn't match the
  release's `.sha256`.
- A failed check or download must never bother the user (no dialogs, no red status):
  it is logged to the log panel and retried next time.
- Never touches the user's settings file beyond the new field.
- No prereleases, no downgrades, no release channels, no delta updates.
- No telemetry: the check sends nothing but a normal HTTP GET.

## Approaches considered
1. **Hand-rolled with what the app already uses (chosen).** `ureq` + `serde_json` for the
   GitHub API and downloads, `sha2` (new, small) for the checksum, our own file swap and
   MSI launch. ~200 lines; fits the MSI and the running-exe rename, which nothing
   off-the-shelf handles.
2. `self_update` crate. Rejected: built for CLI tools in zip/tar archives, brings its own
   HTTP stack next to `ureq`, no MSI support, so the hard parts stay ours anyway.
3. Run the existing `install.ps1` / `install.sh`. Rejected: covers neither portable nor
   MSI, and `install.ps1` refuses to run while the app is running.

## How it works

### Setting
`Config.auto_update: bool`, **default true** (hand-written `Default`, like `protection`;
old config files without the field get true via `#[serde(default)]`). Settings page gets
a switch "Check for updates automatically" and a "Check for updates" button with a status
line next to it ("Up to date (v0.2.0)", "Checking…", "Downloading v0.3.0…",
"Check failed: …").

### When it checks (my call)
On start (a few seconds after launch, on its own thread), then every 24 hours while the
app runs: it is a tray app that can run for weeks, and "check only at start" would leave
those copies behind. Only when `auto_update` is on. The button checks immediately,
regardless of the setting.

### Check
- `GET https://api.github.com/repos/YofaGh/vpn-killswitch/releases/latest` (excludes
  prereleases and drafts), through `proxy::system_proxy()` like the IP checks, with a
  timeout. Read `tag_name` and the `assets` list (`name`, `browser_download_url`).
- Compare `tag_name` (strip leading `v`, parse `MAJOR.MINOR.PATCH`) with
  `env!("CARGO_PKG_VERSION")`. Newer only if strictly greater. Unparseable tag → treat as
  "no update" and log it.

### Official builds only install (user's call)
Only copies built by `release.yml` install updates. That job sets an env var (e.g.
`VKS_OFFICIAL=1`) for `cargo build --release`, read with `option_env!("VKS_OFFICIAL")`.
Self-built copies (no marker) still check, but only show a notice: "v0.3.0 is available"
with a link to the releases page; they never download or replace anything.

### Which file
- Windows, MSI install → `VPNKillSwitch.msi` + `.msi.sha256`.
- Windows, anything else → `VPNKillSwitch.exe` + `.exe.sha256`.
- Linux → `VPNKillSwitch` + `VPNKillSwitch.sha256`.
- MSI install = the running exe's folder is under `%ProgramFiles%` (the MSI always installs
  to `Program Files\VPN Kill Switch`). Everything else is treated as replace-in-place.
- If the asset is missing from the release, log it and stop.

### Download
- Into `<config dir>/vpn-killswitch/update/` (same folder family as settings), as
  `<asset>.part`, renamed to the asset name once complete and verified. Stream to disk;
  note `ureq` 3's default body limit (10 MB on `read_to_vec`) — stream with a reader
  instead.
- Verify SHA-256 against the first token of the `.sha256` file (same format the install
  scripts read). Mismatch → delete, log, stop.
- Remember which version the downloaded file is (e.g. a small `update/version` file or the
  version in the filename). If the next start finds a verified download for the version
  that is still latest, skip re-downloading and ask right away. Older leftovers are deleted.

### Asking
When a verified download is ready: show the window (it may be hidden in the tray) with a
banner, same style as the existing "Trust current DNS" confirm bar:

> Version 0.3.0 is ready. VPN Kill Switch will close for a few seconds while it updates,
> so your programs aren't protected during that time. **Install now** · **Later**

- **Later** (my call): banner goes away, download is kept, asked again at the next
  24-hour check or the next start, whichever comes first, or when the button is used.
- **Install now**: see below.

### Installing

**Replace in place (script installs and portable, Windows and Linux):**
1. Windows: rename the running exe to `<exe>.old` (allowed while running), move the new
   exe to the original path. Linux: `chmod 755` the new file, then rename it over the
   current exe (the running process keeps its old inode). The new file must be on the same
   volume for rename; if `update/` is on another volume, copy next to the exe first as a
   temp name, then rename.
2. Start the new exe with an argument `--updated` and quit the current process normally.
3. Single instance: the new copy would otherwise see the old one and exit. With
   `--updated`, the new copy waits (up to ~30 s) for the old copy's instance name to be
   free before claiming it — e.g. retry `instance::claim()` until it returns `First`.
4. On every start, delete a leftover `<exe>.old` if present (Windows).
5. If any step fails (e.g. folder not writable, or the new exe can't be spawned):
   put the old exe back if it was moved,
   tell the user in the banner "Couldn't update: … Download it from the releases page"
   with a link to `https://github.com/YofaGh/vpn-killswitch/releases/latest`.

**MSI install (Windows):**
- Start, hidden,
  `cmd /c start "" /wait msiexec /i "<msi>" /passive /norestart & if errorlevel 1 (start "" "<exe>" --update-later) else (start "" "<exe>")`
  (`if errorlevel` reads msiexec's exit code; `&&`/`||` after `start` would only see that
  `start` launched it, so a declined UAC would restart without `--update-later`)
  and quit. `/passive` shows only a progress bar and the UAC prompt; either way the app
  starts again. `MajorUpgrade` in the WiX file already replaces the old version.
- If the user declines UAC or the install fails, the old version starts with
  `--update-later` and treats it as **Later** (my call: no banner right after a decline,
  so it can't loop).

### Log and README
- Log lines: "Update v0.3.0 found, downloading", "Update v0.3.0 ready", "Update check
  failed: …". The log panel already exists.
- README: the "only network calls are the IP checks" sentence changes to mention the
  update check to GitHub (and that it can be turned off in Settings).

- No rollback after the old copy has quit (my call): if the new copy starts and then
  crashes, nothing notices. Releases are tested in CI before publishing; a "started OK"
  handshake isn't worth the complexity.
- Only x86-64 copies update (my call): releases are x86-64 only, so other architectures
  skip the check (`cfg(target_arch = "x86_64")`).

## Known trade-offs
- Protection gap: from quit to restart nothing is killed (about a second for replace in
  place; for the MSI, as long as UAC + install take). The banner says so; the user picks
  when.
- The MSI path needs admin once per update (UAC). That is how per-machine installs work.

## Left to the builder
- Module layout (likely `src/update.rs` with pure, tested pieces: version compare, asset
  choice, checksum parse, install-kind detection).
- Exact UI layout of the switch, button and banner within the existing settings page.
- Timeouts, how the 24-hour timer is run (own thread with sleep is fine).
- Tests: version compare, asset choice per platform/kind, `.sha256` parsing, Program
  Files detection, config default for old files. The file swap and MSI launch are checked
  by hand.
