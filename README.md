# Aegis Browser

Aegis is a local browser built with Python, PyQt6, and QtWebEngine, with a Tor mode.
The project does not require an exe build and does not modify WDAC or SAC.

## Features

- Official Tor Expert Bundle for Windows with automatic startup.
- Web traffic through SOCKS5 `127.0.0.1:9050`.
- Tracker, advertisement, and dangerous-domain blocking.
- Manual blocklist updates through HTTPS/Tor.
  Automatic updates are disabled by default: OpenPhish does not sign its feed,
  so cryptographic integrity of the source is not guaranteed.
- QtWebEngine hardening for mixed content, clipboard access, local file access,
  hyperlink auditing, and DNS prefetch in Tor mode.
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
- `curl` for blocklist updates through Tor.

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

## Strict security mode

Strict mode enables:

- HTTPS-only;
- WebRTC blocking;
- geolocation, camera, microphone, and notification blocking;
- DNS leak protection when Tor is enabled.

The separate `strict_js` mode disables JavaScript completely.
Some websites may not work afterward.

## Fast mode

Fast mode disables automatic loading of images, icons, and plugins,
and enables a local disk cache up to 50 MB.
Private tabs do not use this cache.

## In-memory profile and wipe

With `wipe_on_close = 1`, the regular profile runs in off-the-record
mode with a memory cache. A persistent profile and disk cache are not created.
A Job Object does not limit disk writes; Tor and Windows may also create
their own temporary data.

## Lightweight session sandbox

An additional layer using a Windows Job Object:

- limits the number of active processes;
- limits process memory and total session memory;
- shows a separate `Sandbox` status in the bottom bar.

This is not complete file, registry, or network isolation,
and it is not a guarantee of 100% protection against exploits.

## Tests

```bash
python -m py_compile main.py ui_home.py test_aegis.py tor_ip_test.py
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
