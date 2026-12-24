# -*- coding: utf-8 -*-
"""Aegis — your own secure browser. Python + PyQt6 + QtWebEngine.
No exe required. Protection: trackers, malicious/phishing sites, HTTPS-only,
strict mode without JavaScript. AI assistant: local Ollama or Gemini/DeepSeek API.
"""
import os
import sys
import json
import configparser
import threading
import urllib.request
import urllib.parse
import subprocess
import socket
import time
import shutil
import ctypes

BASE = os.path.dirname(os.path.abspath(__file__))
CFG = configparser.ConfigParser()
CFG.read(os.path.join(BASE, "config.ini"), encoding="utf-8")

def cfg_get(section, key, fallback=""):
    try:
        return CFG.get(section, key, fallback=fallback)
    except Exception:
        return fallback

PROXY_HOST = cfg_get("proxy", "host", "")
PROXY_PORT = cfg_get("proxy", "port", "")
PROXY_TYPE = cfg_get("proxy", "type", "http")
SPOOF_UA = cfg_get("privacy", "spoof_ua", "0") == "1"
STRICT_SECURITY = cfg_get("security", "strict_mode", "0") == "1"
TOR_PROTECT = cfg_get("privacy", "tor_protect", "1") == "1" or STRICT_SECURITY
WIPE_ON_CLOSE = cfg_get("privacy", "wipe_on_close", "0") == "1" and not os.environ.get("AEGIS_NO_WIPE")
HTTPS_ONLY = cfg_get("security", "https_only", "0") == "1" or STRICT_SECURITY
STRICT_JS = cfg_get("security", "strict_js", "0") == "1"
FAST_MODE = cfg_get("performance", "fast_mode", "0") == "1"
SANDBOX_ENABLED = cfg_get("sandbox", "enabled", "0") == "1"
AUTO_BLOCKLIST = cfg_get("security", "auto_blocklist", "0") == "1"
TOR_ENABLED = cfg_get("tor", "enabled", "0") == "1" and not os.environ.get("AEGIS_NO_TOR")
TOR_SOCKS_PORT = (cfg_get("tor", "socks_port", "9050").strip() or "9050")
AI_PROVIDER = cfg_get("ai", "provider", "ollama")
AI_MODEL = cfg_get("ai", "model", "qwen2.5:1.5b")
AI_API_KEY = cfg_get("ai", "api_key", "")
AI_GEMINI_MODEL = cfg_get("ai", "gemini_model", "gemini-1.5-flash")
AI_DEEPSEEK_MODEL = cfg_get("ai", "deepseek_model", "deepseek-chat")

TOR_LEAK_JS = r"""
(function () {
  try {
    Object.defineProperty(window, 'RTCPeerConnection', {value: undefined, configurable: true});
    Object.defineProperty(window, 'webkitRTCPeerConnection', {value: undefined, configurable: true});
  } catch (e) {}
})();
"""

STRICT_PERMISSIONS_JS = r"""
(function () {
  try {
    Object.defineProperty(navigator, 'geolocation', {value: undefined, configurable: true});
    if (navigator.mediaDevices) {
      navigator.mediaDevices.getUserMedia = function () {
        return Promise.reject(new DOMException('Permission denied', 'NotAllowedError'));
      };
      navigator.mediaDevices.enumerateDevices = function () { return Promise.resolve([]); };
    }
    Object.defineProperty(window, 'Notification', {value: undefined, configurable: true});
    if (navigator.permissions && navigator.permissions.query) {
      const originalQuery = navigator.permissions.query.bind(navigator.permissions);
      navigator.permissions.query = function (parameter) {
        const name = parameter && parameter.name;
        if (['geolocation', 'camera', 'microphone', 'notifications'].indexOf(name) !== -1) {
          return Promise.resolve({state: 'denied', onchange: null,
                                  addEventListener: function () {}, removeEventListener: function () {}});
        }
        return originalQuery(parameter);
      };
    }
  } catch (e) {}
})();
"""


def find_tor_exe():
    candidates = []
    if os.environ.get("AEGIS_TOR_EXE"):
        candidates.append(os.environ["AEGIS_TOR_EXE"])
    found = shutil.which("tor") or shutil.which("tor.exe")
    if found:
        candidates.append(found)
    candidates.extend([
        os.path.join(BASE, "tor", "tor", "tor.exe"),
        os.path.join(BASE, "tor.exe"),
        os.path.join(os.path.expanduser("~"), "Desktop", "Tor Browser", "Tor", "tor.exe"),
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Tor", "tor.exe"),
    ])
    for path in candidates:
        if path and os.path.isfile(path):
            return os.path.abspath(path)
    return ""


def tor_port_open(port=None):
    try:
        port = int(port or TOR_SOCKS_PORT)
    except (TypeError, ValueError):
        return False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.4):
            return True
    except OSError:
        return False


def build_chromium_flags():
    features = ["Translate", "MediaRouter"]
    flags = [
        "--disable-features=" + ",".join(features),
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-component-update",
        "--metrics-recording-only",
        "--no-pings",
    ]
    if TOR_ENABLED:
        flags.append("--proxy-server=socks5://127.0.0.1:%s" % TOR_SOCKS_PORT)
        if TOR_PROTECT:
            flags.append('--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"')
    elif PROXY_HOST and PROXY_PORT:
        scheme = "socks5://" if PROXY_TYPE == "socks5" else ""
        flags.append("--proxy-server=%s%s:%s" % (scheme, PROXY_HOST, PROXY_PORT))
    return " ".join(flags)


def configure_chromium_flags():
    os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = build_chromium_flags()


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32),
                ("dwHighDateTime", ctypes.c_uint32)]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", _FILETIME),
        ("PerJobUserTimeLimit", _FILETIME),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class SessionSandbox:
    """Lightweight additional layer: Job Object with process and memory limits."""
    def __init__(self, max_processes=64, process_memory_mb=2048, job_memory_mb=4096):
        self.handle = None
        self.active = False
        self.error = ""
        self.max_processes = max_processes
        self.process_memory_mb = process_memory_mb
        self.job_memory_mb = job_memory_mb

    def start(self):
        if self.active:
            return True
        if os.name != "nt":
            self.error = "Job Object is available only on Windows"
            return False
        kernel32 = None
        handle = None
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
            kernel32.CreateJobObjectW.restype = ctypes.c_void_p
            kernel32.SetInformationJobObject.argtypes = [
                ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32]
            kernel32.SetInformationJobObject.restype = ctypes.c_int
            kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            kernel32.AssignProcessToJobObject.restype = ctypes.c_int
            kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle.restype = ctypes.c_int

            handle = kernel32.CreateJobObjectW(None, None)
            if not handle:
                raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")
            info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = 0x00000008 | 0x00000100 | 0x00000200
            info.BasicLimitInformation.ActiveProcessLimit = self.max_processes
            info.ProcessMemoryLimit = self.process_memory_mb * 1024 * 1024
            info.JobMemoryLimit = self.job_memory_mb * 1024 * 1024
            if not kernel32.SetInformationJobObject(
                    handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
                raise OSError(ctypes.get_last_error(), "SetInformationJobObject failed")
            if not kernel32.AssignProcessToJobObject(handle, kernel32.GetCurrentProcess()):
                raise OSError(ctypes.get_last_error(), "AssignProcessToJobObject failed")
            self.handle = handle
            self.active = True
            return True
        except Exception as exc:
            self.error = str(exc)
            if kernel32 and handle:
                kernel32.CloseHandle(handle)
            return False

    def stop(self):
        if self.handle:
            try:
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
                kernel32.CloseHandle(self.handle)
            except Exception:
                pass
            self.handle = None
        self.active = False


class TorManager:
    """Starts the bundled tor.exe and waits for Bootstrap 100%."""
    def __init__(self, port=None):
        self.port = str(port or TOR_SOCKS_PORT)
        self.process = None
        self.ready = False
        self.status = "off"
        self.progress = 0
        self.error = ""
        self._ready = threading.Event()
        self._lines = []
        self._started_by_us = False

    def start(self):
        if tor_port_open(self.port):
            self.ready = True
            self.status = "already running"
            self._ready.set()
            return True
        exe = find_tor_exe()
        if not exe:
            self.error = "tor.exe not found"
            self.status = "not found"
            return False
        data_dir = os.path.join(BASE, "tor-data")
        os.makedirs(data_dir, exist_ok=True)
        geo_dir = os.path.join(BASE, "tor", "data")
        args = [exe, "--SocksPort", "127.0.0.1:" + self.port,
                "--DataDirectory", data_dir]
        if os.path.isfile(os.path.join(geo_dir, "geoip")):
            args += ["--GeoIPFile", os.path.join(geo_dir, "geoip"),
                     "--GeoIPv6File", os.path.join(geo_dir, "geoip6")]
        args += ["--Log", "notice stdout"]
        creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        try:
            self.process = subprocess.Popen(
                args, cwd=BASE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace", bufsize=1,
                creationflags=creationflags)
        except Exception as exc:
            self.error = str(exc)
            self.status = "startup error"
            return False
        self._started_by_us = True
        self.status = "starting"
        threading.Thread(target=self._read_output, daemon=True).start()
        return True

    def _read_output(self):
        try:
            for line in self.process.stdout:
                line = line.strip()
                if not line:
                    continue
                self._lines.append(line)
                if "Bootstrapped " in line:
                    try:
                        percent = line.split("Bootstrapped ", 1)[1].split("%", 1)[0]
                        self.progress = int(percent)
                    except (ValueError, IndexError):
                        pass
                    self.status = "loading %d%%" % self.progress
                    if "Bootstrapped 100%" in line:
                        self.progress = 100
                        self.ready = True
                        self.status = "ready"
                        self._ready.set()
        except Exception:
            pass
        finally:
            if self.process and self.process.poll() is not None and not self.ready:
                self.error = "Tor exited with code %s" % self.process.returncode
                self.status = "error"
                self._ready.set()

    def wait_ready(self, timeout=90):
        if self.ready:
            return True
        if not self.process and not tor_port_open(self.port):
            return False
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.ready:
                return True
            if self.process and self.process.poll() is not None:
                return False
            time.sleep(0.2)
        return False

    def stop(self):
        self.ready = False
        if self.process and self.process.poll() is None:
            try:
                self.process.kill()
                self.process.wait(timeout=5)
            except Exception:
                pass
        self.status = "off"

from PyQt6.QtCore import Qt, QUrl, QTimer, pyqtSignal
from PyQt6.QtGui import QFont, QIcon, QPixmap, QColor
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
                             QTabWidget, QLineEdit, QPushButton, QLabel, QDialog,
                             QFormLayout, QComboBox, QCheckBox, QDialogButtonBox,
                             QTextEdit, QSplashScreen)
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWebEngineCore import (QWebEngineProfile, QWebEnginePage,
                                   QWebEngineUrlRequestInterceptor, QWebEngineSettings,
                                   QWebEngineScript)

# ---------------- BLOCKLISTS ----------------
TRACKER_HOSTS = {
    "doubleclick.net", "googlesyndication.com", "googleadservices.com",
    "google-analytics.com", "googletagmanager.com", "scorecardresearch.com",
    "hotjar.com", "mixpanel.com", "segment.io", "criteo.com", "taboola.com",
    "outbrain.com", "mc.yandex.ru", "ad.mail.ru", "top-fwz1.mail.ru",
    "amplitude.com", "appsflyer.com", "sentry.io", "newrelic.com",
    "pubmatic.com", "rubiconproject.com", "openx.net", "adnxs.com",
    "adsrvr.org", "zedo.com", "smartadserver.com", "teads.tv",
    "revcontent.com", "mgid.com", "onesignal.com", "pushwoosh.com",
    "crashlytics.com", "flurry.com", "branch.io", "moatads.com",
}

SEARCH_URL = "https://duckduckgo.com/?q=%s"
HOME_TITLE = "New Tab"

FAVORITES = [
    ("VirusTotal", "https://www.virustotal.com/", "🔍"),
    ("MalwareBazaar", "https://bazaar.abuse.ch/", "🦠"),
    ("TryHackMe", "https://tryhackme.com/", "🛡"),
    ("HackTheBox", "https://www.hackthebox.com/", "🎯"),
    ("GitHub", "https://github.com/", "🐙"),
    ("Discord", "https://discord.com/app", "💬"),
    ("YouTube", "https://www.youtube.com/", "▶"),
    ("DuckDuckGo", "https://duckduckgo.com/", "🦆"),
]

DANGEROUS = set()

SOURCES = [
    ("OpenPhish", "https://openphish.com/feed.txt"),
]


def parse_list_text(text: str, allow_bare_urls: bool = False) -> set:
    found = set()

    def valid_domain(candidate):
        candidate = candidate.strip().strip(".,;)")
        if not candidate or " " in candidate or "://" in candidate:
            return False
        if "/" in candidate:
            candidate = candidate.split("/", 1)[0]
        if not candidate or candidate.startswith(".") or candidate.endswith("."):
            return False
        if "." not in candidate or candidate.replace(".", "").isdigit():
            return False
        if any(char in candidate for char in "[]{}<>\"'"):
            return False
        return candidate

    for raw_line in text.splitlines():
        line = raw_line.strip().lower()
        if not line or line.startswith("#"):
            continue
        is_pipe = "|" in line
        candidates = line.split("|") if is_pipe else line.split()
        for candidate in candidates:
            candidate = candidate.strip()
            if not candidate:
                continue
            if candidate.startswith(("http://", "https://")):
                if not is_pipe and not allow_bare_urls:
                    continue
                try:
                    host = urllib.parse.urlparse(candidate).hostname
                except Exception:
                    host = None
                if host:
                    found.add(host.lower().rstrip("."))
            else:
                domain = valid_domain(candidate)
                if domain:
                    found.add(domain)
    return found


def load_blocklist():
    global DANGEROUS
    DANGEROUS = set()
    path = os.path.join(BASE, "blocklist.txt")
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        DANGEROUS.update(parse_list_text(f.read()))


def match_host(host: str, patterns) -> bool:
    if host in patterns:
        return True
    parts = host.split(".")
    for index in range(1, len(parts)):
        if ".".join(parts[index:]) in patterns:
            return True
    return False


def is_tracked(url: QUrl) -> bool:
    return match_host(host_of(url), TRACKER_HOSTS)


def is_dangerous(url: QUrl) -> bool:
    return match_host(host_of(url), DANGEROUS)


def host_of(url: QUrl) -> str:
    return url.host().lower()


def https_url(url: QUrl, enabled: bool) -> QUrl:
    if enabled and url.scheme() == "http":
        u = QUrl(url)
        u.setScheme("https")
        return u
    return url


class Blocker(QWebEngineUrlRequestInterceptor):
    def interceptRequest(self, info):
        url = info.requestUrl()
        if is_tracked(url) or is_dangerous(url):
            info.block(True)
            return
        if HTTPS_ONLY and url.scheme() == "http":
            info.redirect(https_url(url, True))


# ---------------- AI ASSISTANT ----------------
def ask_ai(question: str) -> str:
    provider = AI_PROVIDER
    if TOR_ENABLED and provider != "ollama":
        return ("In Tor mode, remote AI is disabled to avoid exposing your IP. "
                "Use local Ollama or temporarily disable Tor in Settings.")
    try:
        if provider == "ollama":
            body = json.dumps({"model": AI_MODEL, "stream": False,
                               "messages": [{"role": "user", "content": question}]}).encode("utf-8")
            req = urllib.request.Request("http://127.0.0.1:11434/api/chat", data=body,
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.loads(r.read().decode("utf-8"))["message"]["content"]
        if provider == "gemini":
            if not AI_API_KEY:
                return "Gemini API key is not set in config.ini [ai] api_key"
            url = ("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent?key=%s"
                   % (AI_GEMINI_MODEL, AI_API_KEY))
            body = json.dumps({"contents": [{"parts": [{"text": question}]}]}).encode("utf-8")
            req = urllib.request.Request(url, data=body,
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=60) as r:
                data = json.loads(r.read().decode("utf-8"))
            return data["candidates"][0]["content"]["parts"][0]["text"]
        if provider == "deepseek":
            if not AI_API_KEY:
                return "DeepSeek API key is not set in config.ini [ai] api_key"
            body = json.dumps({"model": AI_DEEPSEEK_MODEL,
                               "messages": [{"role": "user", "content": question}]}).encode("utf-8")
            req = urllib.request.Request("https://api.deepseek.com/chat/completions", data=body,
                                         headers={"Content-Type": "application/json",
                                                  "Authorization": "Bearer " + AI_API_KEY})
            with urllib.request.urlopen(req, timeout=60) as r:
                data = json.loads(r.read().decode("utf-8"))
            return data["choices"][0]["message"]["content"]
        return "Unknown AI provider: %s" % provider
    except Exception as e:
        return "AI error: %s" % e


def google_translate_url(text: str, target_lang: str = "ru") -> str:
    """URL of the official Google Translate page with prefilled text."""
    return ("https://translate.google.com/?sl=auto&tl=%s&text=%s&op=translate"
            % (target_lang, urllib.parse.quote(text)))


# ---------------- PAGES ----------------
from ui_home import home_html


def dangerous_html(url: str) -> str:
    return """<!DOCTYPE html><html><head><meta charset="utf-8"><style>
    body { background:#1A0F0F; color:#F0D8D8; font-family:'Segoe UI',sans-serif;
           min-height:100vh; display:flex; flex-direction:column; align-items:center;
           justify-content:center; text-align:center; }
    h1 { color:#FF7B72; font-size:34px; }
    p { color:#C8A8A8; max-width:560px; line-height:1.6; }
    code { color:#E6C46B; }
    </style></head><body>
    <h1>Aegis: site blocked</h1>
    <p>Address: <code>%s</code></p>
    <p>This domain is listed as malicious or phishing.
       Aegis blocked the load to protect you.</p>
    </body></html>""" % url


# ---------------- TABS ----------------
class Tab(QWebEngineView):
    def __init__(self, profile, private=False, parent=None):
        super().__init__(parent)
        self.private = private
        self.wpage = QWebEnginePage(profile, self)
        self.setPage(self.wpage)
        self._privacy_script_installed = False
        if STRICT_JS:
            self.settings().setAttribute(QWebEngineSettings.WebAttribute.JavascriptEnabled, False)
        if FAST_MODE:
            self.settings().setAttribute(QWebEngineSettings.WebAttribute.AutoLoadImages, False)
            self.settings().setAttribute(QWebEngineSettings.WebAttribute.AutoLoadIconsForPage, False)
            self.settings().setAttribute(QWebEngineSettings.WebAttribute.PluginsEnabled, False)
            self.settings().setAttribute(QWebEngineSettings.WebAttribute.PlaybackRequiresUserGesture, True)
        try:
            settings = self.settings()
            settings.setAttribute(QWebEngineSettings.WebAttribute.AllowRunningInsecureContent, False)
            settings.setAttribute(QWebEngineSettings.WebAttribute.AllowGeolocationOnInsecureOrigins, False)
            settings.setAttribute(QWebEngineSettings.WebAttribute.JavascriptCanAccessClipboard, False)
            settings.setAttribute(QWebEngineSettings.WebAttribute.JavascriptCanPaste, False)
            settings.setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessFileUrls, False)
            settings.setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls, False)
            settings.setAttribute(QWebEngineSettings.WebAttribute.HyperlinkAuditingEnabled, False)
            settings.setAttribute(QWebEngineSettings.WebAttribute.PlaybackRequiresUserGesture, True)
            if TOR_ENABLED and TOR_PROTECT:
                settings.setAttribute(QWebEngineSettings.WebAttribute.DnsPrefetchEnabled, False)
            if STRICT_SECURITY:
                settings.setAttribute(QWebEngineSettings.WebAttribute.ScreenCaptureEnabled, False)
        except Exception:
            pass

    def _install_privacy_script(self):
        if self._privacy_script_installed:
            return
        if not ((TOR_ENABLED and TOR_PROTECT) or STRICT_SECURITY):
            return
        source = TOR_LEAK_JS
        if STRICT_SECURITY:
            source += STRICT_PERMISSIONS_JS
        if not source:
            return
        script = QWebEngineScript()
        script.setName("Aegis privacy protection")
        script.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentCreation)
        script.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
        script.setSourceCode(source)
        script.setRunsOnSubFrames(True)
        self.wpage.scripts().insert(script)
        self._privacy_script_installed = True

    def load(self, url):
        self._install_privacy_script()
        super().load(url)


# ---------------- AI DIALOG ----------------
class AiDialog(QDialog):
    answer_ready = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Aegis AI Assistant")
        self.resize(520, 420)
        lay = QVBoxLayout(self)
        if AI_PROVIDER == "ollama":
            note = "Local Ollama (%s) — questions stay on your PC" % AI_MODEL
        else:
            note = "Warning: questions are sent to %s servers" % AI_PROVIDER
        lay.addWidget(QLabel(note))
        self.log = QTextEdit()
        self.log.setReadOnly(True)
        lay.addWidget(self.log, 1)
        row = QHBoxLayout()
        self.input = QLineEdit()
        self.input.setPlaceholderText("Ask the AI a question…")
        self.input.returnPressed.connect(self.send)
        row.addWidget(self.input, 1)
        self.send_b = QPushButton("Send")
        self.send_b.clicked.connect(self.send)
        row.addWidget(self.send_b)
        lay.addLayout(row)
        self.answer_ready.connect(self._append_answer)

    def _append(self, who, text):
        self.log.append("<b>%s:</b> %s" % (who, text.replace("\n", "<br>")))

    def send(self):
        q = self.input.text().strip()
        if not q:
            return
        self.input.clear()
        self._append("You", q)
        self.send_b.setEnabled(False)

        def work():
            answer = ask_ai(q)
            self.answer_ready.emit(answer)

        threading.Thread(target=work, daemon=True).start()

    def _append_answer(self, answer):
        self._append("Aegis AI", answer)
        self.send_b.setEnabled(True)


class TranslatorDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Google Translate")
        self.resize(560, 360)
        lay = QVBoxLayout(self)
        note = QLabel("The text will open in the official Google Translate. "
                      "When Tor is enabled, the request goes through Tor.")
        note.setWordWrap(True)
        lay.addWidget(note)
        self.source = QTextEdit()
        self.source.setPlaceholderText("Paste text to translate…")
        lay.addWidget(self.source, 1)
        row = QHBoxLayout()
        row.addWidget(QLabel("Language:"))
        self.target = QComboBox()
        for label, code in (("Russian", "ru"), ("English", "en"),
                            ("German", "de"), ("French", "fr"),
                            ("Spanish", "es"), ("Ukrainian", "uk")):
            self.target.addItem(label, code)
        row.addWidget(self.target)
        self.translate_b = QPushButton("Open Google Translate")
        self.translate_b.clicked.connect(self.translate)
        row.addWidget(self.translate_b)
        lay.addLayout(row)
        hint = QLabel("Google Translate will open in a new Aegis tab.")
        hint.setWordWrap(True)
        lay.addWidget(hint)

    def translate(self):
        text = self.source.toPlainText().strip()
        if not text:
            return
        lang = self.target.currentData() or "ru"
        url = QUrl(google_translate_url(text, lang))
        parent = self.parent()
        if isinstance(parent, Browser):
            parent.new_tab(url)
        else:
            from PyQt6.QtGui import QDesktopServices
            QDesktopServices.openUrl(url)
        self.close()


# ---------------- SETTINGS ----------------
class SettingsDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Aegis Settings")
        self.setFixedWidth(460)
        lay = QFormLayout(self)

        self.proxy_type = QComboBox()
        self.proxy_type.addItems(["none", "http", "socks5"])
        self.proxy_type.setCurrentText(PROXY_TYPE if PROXY_HOST else "none")
        self.proxy_host = QLineEdit(PROXY_HOST)
        self.proxy_host.setPlaceholderText("127.0.0.1")
        self.proxy_port = QLineEdit(PROXY_PORT)
        self.proxy_port.setPlaceholderText("9050 (Tor) / 8080")
        self.spoof = QCheckBox("User-Agent spoofing (partial fingerprint protection)")
        self.spoof.setChecked(SPOOF_UA)
        self.strict_mode = QCheckBox("Strict security: HTTPS-only, WebRTC, geolocation, camera, microphone, notifications")
        self.strict_mode.setChecked(STRICT_SECURITY)
        self.https_only = QCheckBox("HTTPS-only: enforce TLS for all traffic")
        self.https_only.setChecked(HTTPS_ONLY)
        self.strict_js = QCheckBox("Strict mode: block JavaScript (drive-by protection)")
        self.strict_js.setChecked(STRICT_JS)
        self.auto_blocklist = QCheckBox("Automatic blocklist updates (no source signature — at your own risk)")
        self.auto_blocklist.setChecked(AUTO_BLOCKLIST)
        self.tor_enabled = QCheckBox("Tor mode: automatically start Tor and hide your IP")
        self.tor_enabled.setChecked(TOR_ENABLED)
        self.tor_protect = QCheckBox("Tor: block DNS and WebRTC leaks")
        self.tor_protect.setChecked(TOR_PROTECT)
        self.wipe_on_close = QCheckBox("On close, delete tabs, cookies, cache, and history")
        self.wipe_on_close.setChecked(WIPE_ON_CLOSE)
        self.fast_mode = QCheckBox("Fast mode: do not load images, icons, or plugins")
        self.fast_mode.setChecked(FAST_MODE)
        self.sandbox_enabled = QCheckBox("Lightweight session sandbox: process and memory limits")
        self.sandbox_enabled.setChecked(SANDBOX_ENABLED)
        self.strict_mode.toggled.connect(self._sync_strict_mode)
        self._sync_strict_mode(self.strict_mode.isChecked())

        self.ai_provider = QComboBox()
        self.ai_provider.addItems(["ollama", "gemini", "deepseek"])
        self.ai_provider.setCurrentText(AI_PROVIDER)
        self.ai_key = QLineEdit(AI_API_KEY)
        self.ai_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.ai_key.setPlaceholderText("API key (Gemini/DeepSeek only)")
        self.ai_model = QLineEdit(AI_MODEL)
        self.ai_model.setPlaceholderText("Ollama model, for example qwen2.5:1.5b")

        lay.addRow("Proxy/Tor:", self.proxy_type)
        lay.addRow("Host:", self.proxy_host)
        lay.addRow("Port:", self.proxy_port)
        lay.addRow("", self.spoof)
        lay.addRow("", self.strict_mode)
        lay.addRow("", self.https_only)
        lay.addRow("", self.strict_js)
        lay.addRow("", self.auto_blocklist)
        lay.addRow("", self.tor_enabled)
        lay.addRow("", self.tor_protect)
        lay.addRow("", self.wipe_on_close)
        lay.addRow("", self.fast_mode)
        lay.addRow("", self.sandbox_enabled)
        lay.addRow("AI provider:", self.ai_provider)
        lay.addRow("AI API key:", self.ai_key)
        lay.addRow("Ollama model:", self.ai_model)
        note = QLabel("Tor: bundled tor.exe, SOCKS5 127.0.0.1:9050. Settings apply after restart.\n"
                      "With Tor enabled, web traffic goes through Tor; remote AI is disabled to protect your IP.\n"
                      "Fast mode uses a local cache up to 50 MB and disables unnecessary images.\n"
                      "Sandbox: Job Object limits processes and memory, but does not fully isolate files, registry, or network.\n"
                      "Strict security enables HTTPS-only and blocks WebRTC, geolocation, camera, microphone, and notifications.\n"
                      "A browser cannot hide all hardware. The API key is stored locally in config.ini.")
        note.setWordWrap(True)
        lay.addRow(note)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok |
                                   QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        lay.addRow(buttons)

    def _sync_strict_mode(self, checked):
        if checked:
            self.https_only.setChecked(True)
            self.tor_protect.setChecked(True)
        self.https_only.setEnabled(not checked)
        self.tor_protect.setEnabled(not checked)

    def values(self):
        return {
            "proxy_type": self.proxy_type.currentText(),
            "proxy_host": self.proxy_host.text().strip(),
            "proxy_port": self.proxy_port.text().strip(),
            "spoof_ua": self.spoof.isChecked(),
            "tor_enabled": self.tor_enabled.isChecked(),
            "tor_protect": self.tor_protect.isChecked() or self.strict_mode.isChecked(),
            "wipe_on_close": self.wipe_on_close.isChecked(),
            "https_only": self.https_only.isChecked() or self.strict_mode.isChecked(),
            "strict_js": self.strict_js.isChecked(),
            "auto_blocklist": self.auto_blocklist.isChecked(),
            "strict_mode": self.strict_mode.isChecked(),
            "fast_mode": self.fast_mode.isChecked(),
            "sandbox_enabled": self.sandbox_enabled.isChecked(),
            "ai_provider": self.ai_provider.currentText(),
            "ai_key": self.ai_key.text().strip(),
            "ai_model": self.ai_model.text().strip(),
        }


# ---------------- MAIN WINDOW ----------------
class Browser(QMainWindow):
    blocklist_updated = pyqtSignal(str)
    tor_ready = pyqtSignal(str)

    def __init__(self, sandbox=None):
        super().__init__()
        self.sandbox = sandbox
        self._wipe_done = False
        self.setWindowTitle("Aegis Browser")
        icon_path = os.path.join(BASE, "aegis.ico")
        if os.path.isfile(icon_path):
            self.setWindowIcon(QIcon(icon_path))
        self.resize(1200, 800)
        self.setStyleSheet("""
            QMainWindow, QWidget { background:#0f1115; color:#d7dce2; }
            QTabWidget::pane { border:0; }
            QTabBar::tab { background:#181c22; color:#9aa3af; border-top-left-radius:10px;
                           border-top-right-radius:10px; padding:6px 14px; margin:3px 2px 0;
                           font-size:12px; }
            QTabBar::tab:selected { background:#242a33; color:#ffffff; border-top:2px solid #8ab4f8; }
            QLineEdit#addr { background:#181c22; color:#e6e8eb; border:1px solid #39414d;
                             border-radius:12px; padding:5px 14px; font-size:13px; }
            QLineEdit#addr:focus { border-color:#8ab4f8; }
            QPushButton { background:transparent; color:#c7ccd4; border:0;
                          font-size:13px; padding:3px 7px; border-radius:6px; }
            QPushButton:hover { background:#242a33; }
        """)

        self.blocker = Blocker(self)
        if WIPE_ON_CLOSE:
            self.profile = QWebEngineProfile(self)
            self.profile.setHttpCacheType(QWebEngineProfile.HttpCacheType.MemoryHttpCache)
        else:
            self.profile = QWebEngineProfile("aegis", self)
            cache_dir = os.path.join(BASE, "cache")
            session_dir = os.path.join(BASE, "session-data")
            os.makedirs(cache_dir, exist_ok=True)
            os.makedirs(session_dir, exist_ok=True)
            self.profile.setCachePath(cache_dir)
            self.profile.setPersistentStoragePath(session_dir)
            self.profile.setHttpCacheType(QWebEngineProfile.HttpCacheType.DiskHttpCache)
            self.profile.setHttpCacheMaximumSize(50 * 1024 * 1024)
        self.profile.setUrlRequestInterceptor(self.blocker)
        if SPOOF_UA:
            self.profile.setHttpUserAgent(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/131.0.0.0 Safari/537.36")
        self.private_profile = QWebEngineProfile(self)
        self.private_profile.setHttpCacheType(QWebEngineProfile.HttpCacheType.NoCache)
        self.private_profile.setUrlRequestInterceptor(self.blocker)

        load_blocklist()
        self._blocklist_auto_update_done = False
        if AUTO_BLOCKLIST and not TOR_ENABLED:
            QTimer.singleShot(5000, self.update_blocklist)

        central = QWidget()
        vbox = QVBoxLayout(central)
        vbox.setContentsMargins(0, 0, 0, 0)
        vbox.setSpacing(0)

        bar = QWidget()
        bar.setFixedHeight(46)
        bar.setStyleSheet("background:qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #1b2230, stop:1 #141922); border-bottom:1px solid #0b0d10;")
        h = QHBoxLayout(bar)
        h.setContentsMargins(12, 6, 12, 6)
        h.setSpacing(6)

        for color, tip, fn in (("#FF5F57", "Close", self.close),
                               ("#FEBC2E", "Minimize", self.showMinimized),
                               ("#28C840", "Maximize", self._zoom)):
            b = QPushButton()
            b.setFixedSize(14, 14)
            b.setToolTip(tip)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setStyleSheet("background:%s; border-radius:7px; padding:0;" % color)
            b.clicked.connect(fn)
            h.addWidget(b)
        h.addSpacing(10)

        self.back_b = QPushButton("‹")
        self.fwd_b = QPushButton("›")
        self.reload_b = QPushButton("⟳")
        for b, fn in ((self.back_b, lambda: self.current().back()),
                      (self.fwd_b, lambda: self.current().forward()),
                      (self.reload_b, lambda: self.current().reload())):
            b.clicked.connect(fn)
            h.addWidget(b)

        self.addr = QLineEdit()
        self.addr.setObjectName("addr")
        self.addr.setPlaceholderText("Search DuckDuckGo or enter a site address")
        self.addr.returnPressed.connect(self._go)
        self.addr.setFont(QFont("Segoe UI", 10))
        h.addWidget(self.addr, 1)

        new_b = QPushButton("＋")
        new_b.setToolTip("New Tab (Ctrl+T)")
        new_b.clicked.connect(lambda: self.new_tab())
        h.addWidget(new_b)

        ai_b = QPushButton("AI")
        ai_b.setToolTip("AI Assistant")
        ai_b.clicked.connect(self.open_ai)
        h.addWidget(ai_b)

        translator_b = QPushButton("Translate")
        translator_b.setToolTip("Google Translate")
        translator_b.clicked.connect(self.open_translator)
        h.addWidget(translator_b)

        tor_b = QPushButton("Tor")
        tor_b.setToolTip("Tor mode: %s. Click to open settings" % ("on" if TOR_ENABLED else "off"))
        tor_b.clicked.connect(self.open_settings)
        h.addWidget(tor_b)

        set_b = QPushButton("Settings")
        set_b.setToolTip("Proxy/Tor/security/AI settings")
        set_b.clicked.connect(self.open_settings)
        h.addWidget(set_b)

        upd_b = QPushButton("Blocklists")
        upd_b.setToolTip("Update malicious/phishing site blocklist")
        upd_b.clicked.connect(self.update_blocklist)
        h.addWidget(upd_b)
        vbox.addWidget(bar)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.setMovable(True)
        self.tabs.setTabsClosable(True)
        self.tabs.tabCloseRequested.connect(self.close_tab)
        self.tabs.currentChanged.connect(self._tab_changed)
        vbox.addWidget(self.tabs, 1)

        tor_text = "off"
        if TOR_ENABLED:
            tor_text = "connecting..."
        if self.sandbox:
            sandbox_text = "on" if self.sandbox.active else "error"
        else:
            sandbox_text = "off"
        self.status = QLabel("Tor: %s | trackers: on | HTTPS-only: %s | JS: %s | Strict: %s | Fast: %s | Sandbox: %s" % (
            tor_text,
            "on" if HTTPS_ONLY else "off",
            "blocked" if STRICT_JS else "allowed",
            "on" if STRICT_SECURITY else "off",
            "on" if FAST_MODE else "off",
            sandbox_text))
        self.status.setStyleSheet("color:#9aa3af; padding:4px 12px; font-size:11px;")
        vbox.addWidget(self.status)
        self.setCentralWidget(central)

        self.tor = TorManager() if TOR_ENABLED else None
        self._tor_stopped = False
        if self.tor:
            self.tor_ready.connect(self._on_tor_ready)

        self.new_tab(QUrl("aegis://home"))
        self._bind_shortcuts()
        self.blocklist_updated.connect(self._on_blocklist_updated)

    def start_tor(self):
        if not self.tor:
            return
        self.tor.start()
        threading.Thread(target=self._wait_for_tor, daemon=True).start()

    def _wait_for_tor(self):
        ok = self.tor.wait_ready(90)
        if ok:
            if self.sandbox:
                sandbox_text = "on" if self.sandbox.active else "error"
            else:
                sandbox_text = "off"
            self.tor_ready.emit("Tor: ready | trackers: on | HTTPS-only: %s | Strict: %s | Fast: %s | Sandbox: %s" % (
                "on" if HTTPS_ONLY else "off",
                "on" if STRICT_SECURITY else "off",
                "on" if FAST_MODE else "off",
                sandbox_text))
        else:
            self.tor_ready.emit("Tor: not started. Direct connection is blocked; see Settings")

    def _on_tor_ready(self, message):
        self.status.setText(message)
        if (AUTO_BLOCKLIST and not self._blocklist_auto_update_done
                and self.tor and self.tor.ready):
            self._blocklist_auto_update_done = True
            self.update_blocklist()

    def shutdown(self):
        if self._tor_stopped:
            return
        self._tor_stopped = True
        if hasattr(self, "tabs"):
            for index in range(self.tabs.count() - 1, -1, -1):
                widget = self.tabs.widget(index)
                self.tabs.removeTab(index)
                widget.deleteLater()
        if self.tor:
            self.tor.stop()

    def wipe_session_data(self):
        if self._wipe_done:
            return
        self._wipe_done = True
        for profile in (self.profile, self.private_profile):
            try:
                profile.cookieStore().deleteAllCookies()
            except Exception:
                pass
            try:
                profile.clearHttpCache()
            except Exception:
                pass
            try:
                profile.clearAllVisitedLinks()
            except Exception:
                pass
        cleanup = (
            "import os,shutil,sys,time; time.sleep(3); base=sys.argv[1]; "
            "[shutil.rmtree(os.path.join(base,name), ignore_errors=True) "
            "for name in ('cache','session-data')]"
        )
        creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) if os.name == "nt" else 0
        try:
            subprocess.Popen([sys.executable, "-c", cleanup, BASE],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, creationflags=creationflags)
        except Exception:
            for name in ("cache", "session-data"):
                path = os.path.join(BASE, name)
                if os.path.isdir(path):
                    shutil.rmtree(path, ignore_errors=True)

    def closeEvent(self, event):
        self.shutdown()
        super().closeEvent(event)

    def current(self) -> Tab:
        return self.tabs.currentWidget()

    def new_tab(self, url=None, private=False):
        profile = self.private_profile if private else self.profile
        tab = Tab(profile, private=private)
        i = self.tabs.addTab(tab, HOME_TITLE)
        self.tabs.setCurrentIndex(i)
        tab.urlChanged.connect(lambda u, t=tab: self._url_changed(t, u))
        tab.titleChanged.connect(lambda t_, tb=tab: self._title_changed(tb, t_))
        tab.loadStarted.connect(lambda t=tab: self._loading(t))
        if url is None or (isinstance(url, QUrl) and url.toString().startswith("aegis://")):
            tab.setHtml(home_html())
        else:
            self._load_tab(tab, url)
        self.addr.setFocus()
        return tab

    def _load_tab(self, tab, url):
        if not isinstance(url, QUrl):
            url = QUrl(url)
        if is_dangerous(url):
            tab.setHtml(dangerous_html(url.toString()))
        else:
            tab.load(url)

    def close_tab(self, i):
        if self.tabs.count() == 1:
            self.close()
            return
        w = self.tabs.widget(i)
        self.tabs.removeTab(i)
        w.deleteLater()

    def _go(self):
        text = self.addr.text().strip()
        if not text:
            return
        if text.startswith("http://") or text.startswith("https://") or "://" in text:
            url = QUrl(text)
        elif "." in text and " " not in text:
            url = QUrl("https://" + text)
        else:
            url = QUrl(SEARCH_URL % text.replace(" ", "+"))
        self._load_tab(self.current(), url)
        self.current().setFocus()

    def _url_changed(self, tab, url):
        if tab is self.current():
            self.addr.setText(url.toString() if url.scheme() != "aegis" else "")

    def _title_changed(self, tab, title):
        i = self.tabs.indexOf(tab)
        if i >= 0:
            self.tabs.setTabText(i, ("[private] " if tab.private else "") + (title[:22] or HOME_TITLE))

    def _loading(self, tab):
        i = self.tabs.indexOf(tab)
        if i >= 0:
            self.tabs.setTabText(i, "Loading: " + (tab.title()[:20] or "..."))

    def _tab_changed(self, i):
        tab = self.current()
        if tab:
            self._url_changed(tab, tab.url())

    def _zoom(self):
        self.showNormal() if self.isMaximized() else self.showMaximized()

    def open_ai(self):
        if not hasattr(self, "ai_dlg") or not self.ai_dlg.isVisible():
            self.ai_dlg = AiDialog(self)
        self.ai_dlg.show()
        self.ai_dlg.raise_()

    def open_translator(self):
        if not hasattr(self, "translator_dlg") or not self.translator_dlg.isVisible():
            self.translator_dlg = TranslatorDialog(self)
        self.translator_dlg.show()
        self.translator_dlg.raise_()

    def open_settings(self):
        dlg = SettingsDialog(self)
        if dlg.exec():
            v = dlg.values()
            cfg = configparser.ConfigParser()
            cfg["proxy"] = {"type": v["proxy_type"] if v["proxy_host"] and v["proxy_port"] else "none",
                            "host": v["proxy_host"], "port": v["proxy_port"]}
            cfg["privacy"] = {"spoof_ua": "1" if v["spoof_ua"] else "0",
                              "tor_protect": "1" if v["tor_protect"] else "0",
                              "wipe_on_close": "1" if v["wipe_on_close"] else "0"}
            cfg["tor"] = {"enabled": "1" if v["tor_enabled"] else "0",
                          "socks_port": TOR_SOCKS_PORT}
            cfg["security"] = {"https_only": "1" if v["https_only"] else "0",
                               "strict_js": "1" if v["strict_js"] else "0",
                               "strict_mode": "1" if v["strict_mode"] else "0",
                               "auto_blocklist": "1" if v["auto_blocklist"] else "0"}
            cfg["performance"] = {"fast_mode": "1" if v["fast_mode"] else "0"}
            cfg["sandbox"] = {"enabled": "1" if v["sandbox_enabled"] else "0"}
            cfg["ai"] = {"provider": v["ai_provider"], "api_key": v["ai_key"],
                         "model": v["ai_model"], "gemini_model": AI_GEMINI_MODEL,
                         "deepseek_model": AI_DEEPSEEK_MODEL}
            with open(os.path.join(BASE, "config.ini"), "w", encoding="utf-8") as f:
                cfg.write(f)
            self.status.setText(" ⚙ Settings saved — restart Aegis to apply")

    def update_blocklist(self):
        self.status.setText(" ⏳ Downloading malicious/phishing site blocklist…")

        def work():
            total = set()
            for name, url in SOURCES:
                try:
                    total |= fetch_list(url)
                except Exception:
                    pass
            if total:
                with open(os.path.join(BASE, "blocklist.txt"), "w", encoding="utf-8") as f:
                    f.write("# Aegis blocklist — automatically updated\n")
                    for d in sorted(total):
                        f.write(d + "\n")
                load_blocklist()
                self.blocklist_updated.emit(" 🛡 Updated: %d dangerous domains" % len(DANGEROUS))
            else:
                self.blocklist_updated.emit(" ⚠ Blocklist not downloaded — check your internet connection or update blocklist.txt")

        threading.Thread(target=work, daemon=True).start()

    def _on_blocklist_updated(self, msg):
        self.status.setText(msg)

    def _bind_shortcuts(self):
        from PyQt6.QtGui import QShortcut, QKeySequence
        QShortcut(QKeySequence("Ctrl+T"), self, lambda: self.new_tab())
        QShortcut(QKeySequence("Ctrl+Shift+P"), self, lambda: self.new_tab(private=True))
        QShortcut(QKeySequence("Ctrl+W"), self, lambda: self.close_tab(self.tabs.currentIndex()))
        QShortcut(QKeySequence("Ctrl+L"), self, lambda: (self.addr.setFocus(), self.addr.selectAll()))
        QShortcut(QKeySequence("F5"), self, lambda: self.current().reload())
        QShortcut(QKeySequence("Ctrl+Tab"), self, lambda: self.tabs.setCurrentIndex(
            (self.tabs.currentIndex() + 1) % self.tabs.count()))


# ---------------- LIST DOWNLOAD ----------------
def fetch_list(url: str, timeout=25) -> set:
    if TOR_ENABLED:
        cmd = ["curl", "-sS", "--socks5-hostname", "127.0.0.1:" + TOR_SOCKS_PORT,
               "--max-time", str(timeout), url]
        try:
            result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=timeout + 5)
        except FileNotFoundError:
            raise RuntimeError("curl not found; blocklist updates through Tor are unavailable")
        if result.returncode != 0:
            raise RuntimeError(result.stderr.decode("utf-8", errors="replace"))
        text = result.stdout.decode("utf-8", errors="replace")
    else:
        req = urllib.request.Request(url, headers={"User-Agent": "AegisBrowser/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            text = r.read().decode("utf-8", errors="replace")
    return parse_list_text(text, allow_bare_urls="openphish.com" in url)


def main():
    splash_test = bool(os.environ.get("AEGIS_SPLASH_TEST"))
    configure_chromium_flags()
    app = QApplication(sys.argv)
    app.setApplicationName("Aegis")
    icon_path = os.path.join(BASE, "aegis.ico")
    if os.path.isfile(icon_path):
        app.setWindowIcon(QIcon(icon_path))

    splash = None
    if TOR_ENABLED and (not os.environ.get("AEGIS_TEST") or splash_test):
        avatar_path = os.path.join(BASE, "avatar.png")
        if os.path.isfile(avatar_path):
            pixmap = QPixmap(avatar_path)
            if not pixmap.isNull():
                pixmap = pixmap.scaled(256, 256, Qt.AspectRatioMode.KeepAspectRatio,
                                       Qt.TransformationMode.SmoothTransformation)
                splash = QSplashScreen(pixmap)
                splash.setWindowTitle("Aegis Browser")
                splash.show()
                app.processEvents()

    sandbox = SessionSandbox() if SANDBOX_ENABLED else None
    if sandbox:
        sandbox.start()
    win = Browser(sandbox=sandbox)
    app.aboutToQuit.connect(win.shutdown)
    if sandbox:
        app.aboutToQuit.connect(sandbox.stop)
    if os.environ.get("AEGIS_TEST"):
        QTimer.singleShot(15000 if splash_test else 4000, app.quit)

    if not TOR_ENABLED:
        if splash:
            splash.hide()
        win.show()
    else:
        def show_browser(_message):
            if splash:
                splash.hide()
            win.show()

        win.tor_ready.connect(show_browser)
        win.start_tor()

        def update_splash():
            if not splash or not win.tor or win.tor.ready or win.tor.error:
                return
            splash.showMessage("Aegis Browser — Tor: %d%%" % win.tor.progress,
                               Qt.AlignmentFlag.AlignBottom | Qt.AlignmentFlag.AlignCenter,
                               QColor("#e6e8eb"))
            QTimer.singleShot(500, update_splash)

        update_splash()
    code = app.exec()
    if WIPE_ON_CLOSE:
        time.sleep(1)
        QApplication.processEvents()
        win.wipe_session_data()
    sys.exit(code)


if __name__ == "__main__":
    main()
