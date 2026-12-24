# -*- coding: utf-8 -*-
"""Безопасные юнит-тесты Aegis: блокировка, HTTPS, парсинг листов.
Тесты используют только выдуманные домены (.test) — никаких реальных malicious сайтов."""
import main
from PyQt6.QtCore import QUrl


def test_parse():
    text = ("0.0.0.0 evil.test\n# comment\nphish.test\nnot a domain\n\n"
            "2026-01-01 | https://evil2.test/path | offline\n"
            "https://contact.abuse.ch/api/\n")
    s = main.parse_list_text(text)
    assert "evil.test" in s
    assert "phish.test" in s
    assert "evil2.test" in s
    assert "domain" not in s
    assert "contact.abuse.ch" not in s
    bare = main.parse_list_text("https://evil3.test/path\n", allow_bare_urls=True)
    assert "evil3.test" in bare


def test_block():
    main.DANGEROUS = {"evil.test"}
    assert main.is_dangerous(QUrl("http://evil.test/"))
    assert main.is_dangerous(QUrl("http://sub.evil.test/"))
    assert not main.is_dangerous(QUrl("http://example.com/"))
    main.TRACKER_HOSTS.add("tracker.test")
    assert main.is_tracked(QUrl("https://tracker.test/x"))
    assert main.is_tracked(QUrl("https://sub.tracker.test/x"))
    assert not main.is_tracked(QUrl("https://example.com/"))


def test_https():
    u = QUrl("http://example.com/a?b=1")
    up = main.https_url(u, True)
    assert up.scheme() == "https"
    assert up.host() == "example.com"
    assert up.path() == "/a"
    assert up.query() == "b=1"
    assert main.https_url(u, False).scheme() == "http"
    assert main.https_url(QUrl("https://example.com/"), True).scheme() == "https"


def test_dangerous_html():
    html = main.dangerous_html("http://evil.test/")
    assert "evil.test" in html
    assert "заблокирован" in html


def test_home_search():
    html = main.home_html()
    assert 'id="searchForm"' in html
    assert 'name="q"' in html
    assert 'https://duckduckgo.com/' in html
    assert '🛡' not in html and '🧅' not in html


def test_strict_security():
    assert 'RTCPeerConnection' in main.TOR_LEAK_JS
    assert 'geolocation' in main.STRICT_PERMISSIONS_JS
    assert 'getUserMedia' in main.STRICT_PERMISSIONS_JS
    assert 'Notification' in main.STRICT_PERMISSIONS_JS


def test_translator():
    url = main.google_translate_url("Hello world", "ru")
    assert url.startswith("https://translate.google.com/")
    assert "tl=ru" in url
    assert "Hello%20world" in url


def test_tor_flags():
    old = (main.TOR_ENABLED, main.TOR_PROTECT, main.TOR_SOCKS_PORT)
    try:
        main.TOR_ENABLED = True
        main.TOR_PROTECT = True
        main.TOR_SOCKS_PORT = "9050"
        flags = main.build_chromium_flags()
        assert "--proxy-server=socks5://127.0.0.1:9050" in flags
        assert "MAP * ~NOTFOUND, EXCLUDE 127.0.0.1" in flags
        assert "RTCPeerConnection" in main.TOR_LEAK_JS
    finally:
        main.TOR_ENABLED, main.TOR_PROTECT, main.TOR_SOCKS_PORT = old


if __name__ == "__main__":
    test_parse()
    test_block()
    test_https()
    test_dangerous_html()
    test_home_search()
    test_strict_security()
    test_tor_flags()
    print("ALL TESTS PASSED")
