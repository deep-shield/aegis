# Aegis Browser

Aegis is a local browser built with Python, PyQt6, and QtWebEngine, with a Tor mode.
The project does not require an exe build and does not modify WDAC or SAC.

## Features

- Official Tor Expert Bundle for Windows with automatic startup.
- Web traffic through SOCKS5 `127.0.0.1:9050`.
- Tracker, advertisement, and dangerous-domain blocking.
- **Check site** dialog for local phishing-blocklist results, with explicit
  warnings that page content and reputation are not analyzed.
- Safe file downloads through HTTPS/Tor with a 512 MB limit, no overwrite,
  partial-file cleanup, and no automatic execution.
- Optional SHA-256 hash-only VirusTotal API v3 lookup. The file is never
  uploaded by Aegis; an API key is required for an automatic VT verdict.
- Manual blocklist updates through HTTPS/Tor, with atomic replacement of the live list.
  Automatic updates are disabled by default and require a pinned SHA-256;
  a configured pin is also checked for manual updates. OpenPhish does not sign its feed.
- Manual GitHub release checks with Tor-routed traffic when Tor mode is enabled.
  Asset downloads require an independent SHA-256 pin; updates are never installed automatically.
- QtWebEngine hardening for mixed content, clipboard access, local file access,
  hyperlink auditing, and DNS prefetch in Tor mode.
- Host normalization for blocklist matching, including trailing-dot and IDNA handling.
- Partial fingerprinting mitigations for webdriver and WebGL vendor/renderer values.
  These do not make the browser indistinguishable from other browsers.
- HTTPS-only mode and strict security mode.
- WebRTC, geolocation, camera, microphone, and notification blocking
  in strict mode.
- A large search bar on the home page powered by DuckDuckGo.
- Translation through Google Translate (text is sent to Google).
- Tabs, cookies, cache, and history are destroyed on close
  when `wipe_on_close` is enabled.
- Premium home interface with an avatar.
- Application icon and avatar, plus a splash screen with Tor progress.
- Fast mode and a local HTTP cache up to 50 MB.
- Lightweight session sandbox using a Windows Job Object.
- Private tabs and an off-the-record profile.
- Local AI through Ollama. Remote AI is disabled in Tor mode.

## Requirements

- Windows 10 or 11, x64.
- Python with the `PyQt6` and `PyQt6-WebEngine` packages.
- The official Tor Expert Bundle for Windows.
- `curl` for blocklist and update downloads; update traffic uses Tor when Tor mode is enabled.

## Getting started

1. Place the official Tor Expert Bundle in the `tor/` directory with this structure:

   ```text
   tor/
     tor/
       tor.exe
     data/
       geoip
       geoip6
   ```

2. Run `START.bat`, or:

   ```bash
   python main.py
   ```

3. Settings are stored in `config.ini`. See `config.example.ini` for a template.

Tor starts automatically and waits for `Bootstrapped 100%`.
If Tor does not start, the browser does not fall back to a direct IP connection.
An occupied SOCKS port is not treated as proof of Tor: Aegis selects a free
fallback port and starts a separate bundled instance with its own data directory.
Web, update, and blocklist requests remain blocked until bootstrap completes,
and an unexpected Tor exit closes that gate again. Tor-enabled network APIs
also require explicit readiness; they do not default to allowing a request.

## Strict security mode

Strict mode enables:

- HTTPS-only;
- WebRTC blocking;
- geolocation, camera, microphone, and notification blocking;
- DNS leak protection when Tor is enabled.

The separate `strict_js` mode disables JavaScript completely.
Some websites may not work afterward. HTTPS-only leaves loopback HTTP URLs
unchanged for local services; other HTTP URLs are upgraded, and an explicit
port 80 is changed to the HTTPS default port.

## Fast mode

Fast mode disables automatic loading of images, icons, and plugins,
and uses a memory HTTP cache to reduce disk I/O.
Private tabs do not use this cache.

## Updates and blocklist integrity

- The **Updates** button manually checks GitHub release metadata through Tor
  when Tor mode is enabled. Release pages open in an Aegis tab, not the system browser.
- The updater and blocklist downloader use curl with HTTPS-only redirect rules,
  hard streaming byte limits, temporary files, and atomic renaming. Tor requests
  ignore curlrc files and proxy-bypass environment variables. Actual downloads require an independently supplied
  SHA-256 pin; a digest from the same release metadata is not sufficient.
  Updates are never installed automatically.
- Automatic blocklist updates require both `auto_blocklist = 1` and a valid
  `blocklist_sha256`. Manual updates also use that pin when configured; without
  a pin they are explicitly unverified. Failed downloads preserve the old list.

## Safe downloads and VirusTotal

Downloads require HTTPS and, when Tor mode is enabled, a ready Tor connection.
The destination is chosen with a save dialog; existing files are not overwritten.
Completed files are hashed locally. If `virustotal.api_key` is configured, Aegis
performs a hash-only VT API v3 lookup through the same HTTPS/Tor protections.
The SHA-256 hash is sent to VirusTotal; the file itself is not uploaded.
Missing API keys, request failures, and empty
VT responses are shown as unavailable checks, never as proof of safety.

## Performance

- The home HTML, avatar and link tiles are cached; each security-status state
  has its own cache entry.
- The main window and local home page are preloaded while Tor bootstraps.
  Web traffic remains proxied and fails closed until Tor is ready.
- Host normalization is cached up to 4096 entries, and request matching reuses
  the normalized host instead of repeating IDNA work.
- Private browser profiles are created lazily only when a private tab is opened.
- Tor, strict, and fast modes use a memory HTTP cache instead of disk cache.
  Other profiles keep the disk cache up to 50 MB; memory caching trades disk
  I/O for additional RAM use.

## In-memory profile and wipe

With `wipe_on_close = 1`, the regular profile runs in off-the-record
mode with a memory cache. A persistent profile and disk cache are not created.
A Job Object does not limit disk writes; Tor and Windows may also create
their own temporary data. Cache cleanup uses an independent Windows cleanup
process so a packaged executable does not recursively launch itself.

## Lightweight session sandbox

An additional layer using a Windows Job Object:

- limits the number of active processes;
- limits process memory and total session memory;
- shows a separate `Sandbox` status in the bottom bar.

This is not complete file, registry, or network isolation,
and it is not a guarantee of 100% protection against exploits.

## Tests

```bash
python -m py_compile main.py ui_home.py ui_theme.py ui_updates.py ui_phishing.py ui_downloads.py file_downloads.py updater.py test_aegis.py tor_ip_test.py
AEGIS_NO_TOR=1 python test_aegis.py
```

Expected result: `ALL TESTS PASSED`.

An additional network smoke test for Tor:

```bash
QT_QPA_PLATFORM=offscreen python tor_ip_test.py
```

The test opens `api.ipify.org` and checks the Tor IP and WebRTC blocking.
Offscreen GPU/Skia messages on Windows may appear,
but they are not Python errors.

## Windows executable build

The PyInstaller spec bundles the English UI, application icon, and avatars.
Build from the repository root:

```bat
python -m pip install pyinstaller
python -m PyInstaller --noconfirm --clean Aegis.spec
```

The result is `dist/Aegis/Aegis.exe` plus its required DLL and data files.
Keep the whole `dist/Aegis` directory together; this is not a one-file executable.

To use the bundled Tor, copy the official Tor Expert Bundle into
`dist/Aegis/tor/` before launching. The executable does not embed Tor.

For a trusted release, sign the executable with a certificate approved by
your Windows Device Guard/Application Control policy. A local or self-signed
certificate may still be blocked; do not disable SAC/WDAC to work around it.

## Limitations

- Tor does not provide absolute anonymity.
- Fingerprinting protection is partial: canvas, screen, timezone, and other
  browser fingerprints can still identify or distinguish a device.
- A browser cannot completely hide the CPU, GPU, RAM, and network adapter.
- The provider can see that Tor is being used.
- QtWebEngine uses a significant amount of RAM.
- Settings apply after the browser is restarted.
- `config.ini` contains local settings and possible API keys;
  it is excluded by `.gitignore`.

## Project structure

```text
main.py              browser, TorManager, and SessionSandbox
ui_home.py           premium home page
ui_theme.py          shared application theme
ui_updates.py        update-check dialog
ui_phishing.py       local site-safety check dialog
ui_downloads.py      download result and no-auto-run warning
file_downloads.py    safe filenames, SHA-256, and VT hash-only helpers
updater.py           release metadata and verified download helpers
test_aegis.py        unit tests
tor_ip_test.py       Tor network smoke test
START.bat            Windows launcher
Aegis.spec           PyInstaller build configuration
avatar.png           splash-screen avatar
avatar-home.png      smaller home-page avatar
aegis.ico            application icon
config.example.ini   settings template
blocklist.txt        local blocklist
cache/               local HTTP cache, excluded from git
session-data/        local browser storage, excluded from git
tor/                 official Tor Expert Bundle, excluded from git
```
