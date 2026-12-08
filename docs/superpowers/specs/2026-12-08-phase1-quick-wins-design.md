# Phase 1: quick wins — design

## Context: the four phases
The user's 13-item wishlist is split into phases, each designed and built on its own:
1. **Quick wins (this doc):** kill all and exit, GitHub button, copy log, switch whitelist IPs on/off, tray click.
2. **Checking:** country/city for the IP, configurable timeouts and intervals (covers the ipleak.net timeout).
3. **Windows integration:** auto-start, tray icon out of the overflow, pick a program's exe instead of typing its name.
4. **Admin rights and blocking:** apps that need admin to kill, block an app's internet instead of killing it.

## Why
Small conveniences the user wants now. Each is a short change in the UI or the tray that
reuses code the app already has.

## Goals
- **Kill all and exit:** one action that kills every *enabled* program, then quits.
- **GitHub button** in Settings that opens the repo page.
- **Copy log:** copy the whole log to the clipboard in one click.
- **Whitelist on/off:** switch a whitelist IP off without deleting it.

## Non-goals
- No change to the tray click: a single left-click already opens the window (`build_tray`).
  Revisit only if the user reports it doesn't work.
- No new dependencies.

## Anti-goals
- Disabled programs must never be killed by "Kill all and exit".
- Old config files must load without losing whitelist entries.

## Approaches
- **Whitelist storage.** Chosen: each entry becomes `{ "ip": "...", "enabled": bool }`,
  with an untagged serde fallback that reads the old plain-string form as enabled
  (the same pattern `Program` already uses). Rejected: a separate `disabled_ips` list,
  because it can drift out of sync with the whitelist on remove.
- **Clipboard.** Chosen: Slint's built-in copy through an invisible `TextInput`
  (set text, `select-all()`, `copy()`). Rejected unless the chosen way fails: adding
  `arboard`. Verify early that the copy works without focus; if it doesn't, fall back to
  `arboard` and say so.

## Design
### Kill all and exit
- Tray menu: new item "Kill all and exit", above "Quit (stops protection)".
- App: a button at the bottom of Settings with the same label.
- Both take a fresh `kill::snapshot` and call `kill::kill_matching` with the current
  programs (it already skips disabled ones), then quit the event loop. It runs whether
  protection is on or off: the user asked for it on purpose. No confirmation dialog.

### GitHub button
- A `TextButton` "GitHub" in Settings, opening the `repository` URL from `Cargo.toml`
  (`env!("CARGO_PKG_REPOSITORY")`) with the same opener `update::open_releases_page` uses.

### Copy log
- An `IconButton` next to the "Log" section label. Copies all lines, newest first as
  shown, joined with newlines. Log a line or show a message only if the copy fails.

### Whitelist on/off
- `Config.whitelist` becomes `Vec<WhitelistEntry { ip: String, enabled: bool }>`;
  old string entries load as enabled. Saving writes the new form.
- Each whitelist row gets a toggle like the program rows; flipping it saves the config
  and logs "Enabled/Disabled <ip>".
- Only enabled entries count: `decide::parse_whitelist`, the DNS/IPv6 watcher's
  "watching" check (`leak_watch`), and duplicate detection in `add_whitelist`
  (duplicates are checked against all entries, enabled or not).
- **All entries disabled behaves like an empty whitelist** (user's choice): no checks,
  no kills, idle status. The status text says "All IPs are switched off" instead of
  "Add an IP to start watching" when the list is non-empty.

## Left to the builder
- Exact icon glyph for copy, and where in the Settings layout the two new buttons sit.
- Tests: config migration (old string form loads as enabled; round-trip), disabled IPs
  ignored by `parse_whitelist`, all-disabled gives `Verdict::Idle`.
