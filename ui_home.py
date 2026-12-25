# -*- coding: utf-8 -*-
"""Premium home page for Aegis."""
import base64
import html
import os

BASE = os.path.dirname(os.path.abspath(__file__))

HOME_LINKS = [
    ("VirusTotal", "https://www.virustotal.com/"),
    ("MalwareBazaar", "https://bazaar.abuse.ch/"),
    ("TryHackMe", "https://tryhackme.com/"),
    ("HackTheBox", "https://www.hackthebox.com/"),
    ("GitHub", "https://github.com/"),
    ("Discord", "https://discord.com/app"),
    ("YouTube", "https://www.youtube.com/"),
    ("DuckDuckGo", "https://duckduckgo.com/"),
]

_STATUS_LABELS = (
    ("tor", "Tor"),
    ("https", "HTTPS"),
    ("strict", "Strict"),
    ("sandbox", "Sandbox"),
    ("wipe", "Wipe"),
)

_TILES_HTML = "".join(
    '<a class="tile" href="%s">%s<span class="tile-arrow">&#8599;</span></a>'
    % (html.escape(url, quote=True), html.escape(name))
    for name, url in HOME_LINKS
)
_AVATAR_HTML_CACHE = None
_HOME_HTML_CACHE = {}


def _avatar_html():
    global _AVATAR_HTML_CACHE
    if _AVATAR_HTML_CACHE is not None:
        return _AVATAR_HTML_CACHE
    path = os.path.join(BASE, "avatar-home.png")
    if not os.path.isfile(path):
        path = os.path.join(BASE, "avatar.png")
    if not os.path.isfile(path):
        _AVATAR_HTML_CACHE = ""
        return _AVATAR_HTML_CACHE
    with open(path, "rb") as handle:
        encoded = base64.b64encode(handle.read()).decode("ascii")
    _AVATAR_HTML_CACHE = '<img class="avatar" src="data:image/png;base64,%s" alt="Aegis">' % encoded
    return _AVATAR_HTML_CACHE


def _status_state(value):
    normalized = str(value).strip().lower()
    if normalized in {"on", "ready", "active", "enabled"}:
        return "on"
    if normalized in {"off", "error", "blocked"}:
        return "off"
    return "pending"


def _status_cards(status):
    cards = []
    for key, label in _STATUS_LABELS:
        value = str(status.get(key, "Unknown"))
        cards.append(
            '<div class="status-card %s"><span class="status-label">%s</span><strong>%s</strong></div>'
            % (_status_state(value), html.escape(label), html.escape(value))
        )
    return "".join(cards)


_HOME_HTML_TEMPLATE = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
    * { box-sizing:border-box; }
    body { margin:0; min-height:100vh; color:#e6e8eb; font-family:'Segoe UI',sans-serif;
           background:radial-gradient(circle at 12%% 0%%, #24344d 0%%, #101216 52%%, #0b0d10 100%%); }
    main { max-width:1080px; margin:0 auto; padding:52px 24px; }
    .hero { display:flex; align-items:center; gap:22px; border-bottom:1px solid rgba(255,255,255,.08);
            padding-bottom:28px; margin-bottom:26px; }
    .avatar { width:84px; height:84px; border-radius:24px; border:1px solid rgba(255,255,255,.18);
              box-shadow:0 16px 38px rgba(0,0,0,.38); }
    .eyebrow { color:#8ab4f8; font-size:11px; letter-spacing:1.4px; text-transform:uppercase; }
    h1 { margin:6px 0 0; font-size:38px; letter-spacing:-.7px; }
    h1 span { background:linear-gradient(90deg,#8ab4f8,#c58af9); -webkit-background-clip:text;
              background-clip:text; color:transparent; }
    .sub { color:#9aa3af; margin-top:8px; font-size:15px; }
    form { display:flex; gap:10px; margin:26px 0 20px; padding:10px;
           background:rgba(255,255,255,.045); border:1px solid rgba(255,255,255,.10); border-radius:16px;
           box-shadow:0 12px 30px rgba(0,0,0,.18); }
    input { flex:1; min-width:0; padding:13px 14px; font-size:16px; color:#e6e8eb;
            background:transparent; border:0; outline:none; }
    input:focus { box-shadow:0 0 0 2px rgba(138,180,248,.18); border-radius:8px; }
    button { padding:0 24px; font-size:15px; color:#101216;
             background:linear-gradient(135deg,#8ab4f8,#c58af9); border:0; border-radius:11px;
             cursor:pointer; font-weight:600; box-shadow:0 8px 20px rgba(138,180,248,.22); }
    button:hover { filter:brightness(1.08); }
    .status-grid { display:grid; grid-template-columns:repeat(5,1fr); gap:10px; margin-bottom:26px; }
    .status-card { padding:14px; background:rgba(255,255,255,.04);
                   border:1px solid rgba(255,255,255,.08); border-radius:12px; }
    .status-label { display:block; color:#7f8894; font-size:11px; margin-bottom:6px; }
    .status-card strong { font-size:14px; }
    .status-card.on strong { color:#7ee2a8; }
    .status-card.off strong { color:#ff9b9b; }
    .status-card.pending strong { color:#e6c46b; }
    .grid { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; }
    .tile { display:flex; align-items:center; justify-content:space-between; padding:16px;
            background:rgba(255,255,255,.04); border:1px solid rgba(255,255,255,.08);
            border-radius:12px; color:#d7dce2; text-decoration:none; font-size:14px;
            transition:transform .15s,border-color .15s,background .15s; }
    .tile:hover { transform:translateY(-2px); border-color:#8ab4f8; color:#fff; background:rgba(138,180,248,.08); }
    .tile-arrow { color:#8ab4f8; font-size:17px; }
    .note { color:#7f8894; font-size:12px; margin-top:24px; line-height:1.5; }
    .footer { color:#596372; font-size:11px; margin-top:34px; letter-spacing:.4px; }
    @media(max-width:800px) { .status-grid { grid-template-columns:repeat(2,1fr); }
                              .grid { grid-template-columns:repeat(2,1fr); }
                              form { flex-direction:column; } button { padding:12px; }
                              .hero { align-items:flex-start; } h1 { font-size:32px; } }
    </style></head><body><main>
    <header class="hero">%s<div class="hero-text">
      <div class="eyebrow">Private local browser</div>
      <h1>Aegis <span>Browser</span></h1>
      <div class="sub">Tor, sandbox and privacy controls in one place.</div>
    </div></header>
    <form action="https://duckduckgo.com/" method="get" id="searchForm">
      <input type="search" name="q" id="searchInput" placeholder="Search or enter a site address"
             aria-label="Search or enter a site address" required>
      <button type="submit">Open</button>
    </form>
    <div class="status-grid">%s</div>
    <div class="grid">%s</div>
    <p class="note">Search with DuckDuckGo. Translation is available via the Translate button.</p>
    <div class="footer">Aegis &middot; local-first privacy</div>
    </main>
    <script>
    (function () {
      const form = document.getElementById('searchForm');
      const input = document.getElementById('searchInput');
      form.addEventListener('submit', function (event) {
        const q = input.value.trim();
        if (!q) return;
        if (/^https?:\/\//i.test(q) || /^[^\s]+\.[^\s]+$/.test(q)) {
          event.preventDefault();
          window.location.href = /^https?:\/\//i.test(q) ? q : 'https://' + q;
        }
      });
    })();
    </script>
    </body></html>"""


def home_html(status=None):
    """Render the home page and cache each distinct security-status state."""
    status = status or {}
    cache_key = tuple(str(status.get(key, "Unknown")) for key, _ in _STATUS_LABELS)
    if cache_key in _HOME_HTML_CACHE:
        return _HOME_HTML_CACHE[cache_key]
    rendered = _HOME_HTML_TEMPLATE % (_avatar_html(), _status_cards(status), _TILES_HTML)
    if len(_HOME_HTML_CACHE) >= 32:
        _HOME_HTML_CACHE.clear()
    _HOME_HTML_CACHE[cache_key] = rendered
    return rendered
