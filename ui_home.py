# -*- coding: utf-8 -*-
"""Premium home page for Aegis."""
import base64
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


def _avatar_html():
    path = os.path.join(BASE, "avatar-home.png")
    if not os.path.isfile(path):
        path = os.path.join(BASE, "avatar.png")
    if not os.path.isfile(path):
        return ""
    with open(path, "rb") as handle:
        encoded = base64.b64encode(handle.read()).decode("ascii")
    return '<img class="avatar" src="data:image/png;base64,%s" alt="Aegis">' % encoded


_HOME_HTML_CACHE = None


def home_html():
    global _HOME_HTML_CACHE
    if _HOME_HTML_CACHE is not None:
        return _HOME_HTML_CACHE
    tiles = "".join(
        '<a class="tile" href="%s">%s</a>' % (url, name)
        for name, url in HOME_LINKS)
    avatar = _avatar_html()
    _HOME_HTML_CACHE = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
    * { box-sizing:border-box; }
    body { margin:0; min-height:100vh; color:#e6e8eb; font-family:'Segoe UI',sans-serif;
           background:radial-gradient(circle at 15%% 0%%, #1d2a3a 0%%, #101216 55%%, #0b0d10 100%%); }
    main { max-width:960px; margin:0 auto; padding:56px 24px; }
    .hero { display:flex; align-items:center; gap:20px; border-bottom:1px solid rgba(255,255,255,.08);
            padding-bottom:28px; margin-bottom:32px; }
    .avatar { width:76px; height:76px; border-radius:20px; border:1px solid rgba(255,255,255,.16);
              box-shadow:0 12px 30px rgba(0,0,0,.35); }
    h1 { margin:0; font-size:36px; letter-spacing:-.5px; }
    h1 span { background:linear-gradient(90deg,#8ab4f8,#c58af9); -webkit-background-clip:text;
              background-clip:text; color:transparent; }
    .sub { color:#9aa3af; margin-top:8px; }
    form { display:flex; gap:10px; margin:28px 0 36px; padding:10px;
           background:rgba(255,255,255,.04); border:1px solid rgba(255,255,255,.09); border-radius:14px; }
    input { flex:1; min-width:0; padding:12px 14px; font-size:16px; color:#e6e8eb;
            background:transparent; border:0; outline:none; }
    input:focus { box-shadow:0 0 0 2px rgba(138,180,248,.18); border-radius:8px; }
    button { padding:0 22px; font-size:15px; color:#101216;
             background:linear-gradient(135deg,#8ab4f8,#c58af9); border:0; border-radius:10px;
             cursor:pointer; font-weight:600; box-shadow:0 8px 20px rgba(138,180,248,.25); }
    button:hover { filter:brightness(1.08); }
    .grid { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; }
    .tile { display:block; padding:16px; background:rgba(255,255,255,.04);
            border:1px solid rgba(255,255,255,.08); border-radius:12px; color:#d7dce2;
            text-decoration:none; font-size:14px; transition:transform .15s,border-color .15s; }
    .tile:hover { transform:translateY(-2px); border-color:#8ab4f8; color:#fff; }
    .note { color:#7f8894; font-size:12px; margin-top:24px; }
    @media(max-width:700px) { .grid { grid-template-columns:repeat(2,1fr); }
                              form { flex-direction:column; } button { padding:12px; }
                              .hero { align-items:flex-start; } }
    </style></head><body><main>
    <header class="hero">%s<div class="hero-text">
      <h1>Aegis <span>Browser</span></h1>
      <div class="sub">A private browser with Tor and additional protection.</div></div></header>
    <form action="https://duckduckgo.com/" method="get" id="searchForm">
      <input type="search" name="q" id="searchInput" placeholder="Search or enter a site address"
             aria-label="Search or enter a site address" required>
      <button type="submit">Open</button>
    </form>
    <div class="grid">%s</div>
    <p class="note">Search with DuckDuckGo. Translation is available via the Translate button.</p>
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
    </body></html>""" % (avatar, tiles)
    return _HOME_HTML_CACHE
