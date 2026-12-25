# -*- coding: utf-8 -*-
"""Safe Aegis unit tests: blocking, HTTPS, and blocklist parsing.
Tests use only fictional .test domains — no real malicious sites."""
import hashlib
import io
import json
import os
import socket
import tempfile

import main
import updater
import file_downloads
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
    explicit_port = main.https_url(QUrl("http://example.com:80/a"), True)
    assert explicit_port.scheme() == "https"
    assert explicit_port.port() in (-1, 443)
    assert ":80" not in explicit_port.toString()
    loopback = main.https_url(QUrl("http://127.0.0.1:8080/"), True)
    assert loopback.scheme() == "http"
    assert loopback.port() == 8080
    assert main.https_url(QUrl("http://localhost:8080/"), True).scheme() == "http"


def test_dangerous_html():
    html = main.dangerous_html("http://evil.test/")
    assert "evil.test" in html
    assert "Hostname:" in html
    assert "blocked" in html
    unsafe = main.dangerous_html("http://evil.test/<script>alert(1)</script>")
    assert "<script>" not in unsafe
    assert "&lt;script&gt;" in unsafe


def test_url_safety():
    old = main.DANGEROUS
    try:
        main.DANGEROUS = {"evil.test"}
        listed = main.url_safety(QUrl("https://sub.evil.test./path"))
        assert listed["valid"] is True
        assert listed["listed"] is True
        assert listed["host"] == "sub.evil.test"
        unlisted = main.url_safety(QUrl("https://example.test/"))
        assert unlisted["valid"] is True
        assert unlisted["listed"] is False
        local = main.url_safety(QUrl("aegis://home"))
        assert local["valid"] is False
        assert local["listed"] is False
    finally:
        main.DANGEROUS = old


def test_home_search():
    html = main.home_html()
    assert 'id="searchForm"' in html
    assert 'name="q"' in html
    assert 'https://duckduckgo.com/' in html
    assert '🛡' not in html and '🧅' not in html


def test_home_status_cache():
    status = {"tor": "Ready", "https": "On", "strict": "On", "sandbox": "On", "wipe": "On"}
    first = main.home_html(status)
    assert "Ready" in first and "status-grid" in first
    assert main.home_html(status) is first
    changed = dict(status, tor="Off")
    second = main.home_html(changed)
    assert second is not first and "Off" in second


def test_host_normalization():
    assert main.normalize_host("ExAmPlE.TEST.") == "example.test"
    assert main.normalize_host("bücher.de") == "xn--bcher-kva.de"
    old = main.DANGEROUS
    try:
        main.DANGEROUS = {"evil.test"}
        assert main.is_dangerous(QUrl("http://evil.test./"))
        assert main.is_dangerous(QUrl("http://sub.evil.test/"))
    finally:
        main.DANGEROUS = old


def test_host_normalization_cache():
    main.normalize_host.cache_clear()
    assert main.normalize_host("ExAmPlE.TEST.") == "example.test"
    main.normalize_host("ExAmPlE.TEST.")
    assert main.normalize_host.cache_info().hits >= 1


def test_blocklist_verification():
    raw = b"evil.test\n"
    digest = hashlib.sha256(raw).hexdigest()
    assert main.verify_blocklist_bytes(raw, digest) == digest
    try:
        main.verify_blocklist_bytes(raw, "0" * 64)
    except RuntimeError:
        pass
    else:
        raise AssertionError("Mismatched blocklist hash was accepted")
    try:
        main.verify_blocklist_bytes(raw, "")
    except ValueError:
        pass
    else:
        raise AssertionError("Missing blocklist hash was accepted")


def test_atomic_blocklist_write():
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "blocklist.txt")
        main.write_blocklist_atomic(path, {"b.test", "a.test"})
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        assert lines[-2:] == ["a.test", "b.test"]
        assert not [name for name in os.listdir(directory) if name.startswith(".aegis-blocklist-")]
        with open(path, "rb") as handle:
            previous = handle.read()
        original_replace = main.os.replace
        def fail_replace(source, destination):
            raise OSError("simulated rename failure")
        main.os.replace = fail_replace
        try:
            try:
                main.write_blocklist_atomic(path, {"new.test"})
            except OSError:
                pass
            else:
                raise AssertionError("Simulated rename failure was not reported")
        finally:
            main.os.replace = original_replace
        with open(path, "rb") as handle:
            assert handle.read() == previous
        assert not [name for name in os.listdir(directory) if name.startswith(".aegis-blocklist-")]


def test_tor_readiness():
    old_ready = main.TOR_NETWORK_READY
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    manager = main.TorManager(port=str(port))
    try:
        assert manager.start() is False
        assert manager.ready is False
        assert main.TOR_NETWORK_READY is False
    finally:
        listener.close()
        manager.stop()
        main.TOR_NETWORK_READY = old_ready

    class ExitedProcess:
        stdout = []
        returncode = 1

        def poll(self):
            return self.returncode

    manager = main.TorManager(port="19999")
    manager.process = ExitedProcess()
    manager.ready = True
    main.TOR_NETWORK_READY = True
    try:
        assert manager.wait_ready(0) is False
        assert manager.ready is False
        manager._read_output()
        assert manager.ready is False
        assert main.TOR_NETWORK_READY is False
    finally:
        main.TOR_NETWORK_READY = old_ready


def test_tor_port_selection():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = str(listener.getsockname()[1])
    old = (main.TOR_ENABLED, main.TOR_CONFIG_PORT, main.TOR_SOCKS_PORT, main.TOR_NETWORK_READY)
    try:
        main.TOR_ENABLED = True
        main.TOR_CONFIG_PORT = port
        main.TOR_SOCKS_PORT = port
        selected = main.choose_tor_port()
        assert selected != port
        assert selected.isdigit()
    finally:
        listener.close()
        (
            main.TOR_ENABLED, main.TOR_CONFIG_PORT, main.TOR_SOCKS_PORT,
            main.TOR_NETWORK_READY,
        ) = old


def test_tor_port_exhaustion():
    old = (
        main.TOR_ENABLED, main.TOR_CONFIG_PORT, main.TOR_SOCKS_PORT,
        main.TOR_NETWORK_READY, main.tor_port_open,
    )
    try:
        main.TOR_ENABLED = True
        main.TOR_CONFIG_PORT = "9050"
        main.TOR_SOCKS_PORT = "9050"
        main.TOR_NETWORK_READY = True
        main.tor_port_open = lambda port: True
        assert main.choose_tor_port() is None
        assert main.TOR_SOCKS_PORT == ""
        assert main.TOR_NETWORK_READY is False
        assert "127.0.0.1:0" in main.build_chromium_flags()
        manager = main.TorManager()
        assert manager.start() is False
        assert manager.ready is False
    finally:
        (
            main.TOR_ENABLED, main.TOR_CONFIG_PORT, main.TOR_SOCKS_PORT,
            main.TOR_NETWORK_READY, main.tor_port_open,
        ) = old


def test_network_gate():
    class Info:
        def __init__(self):
            self.blocked = False

        def requestUrl(self):
            return QUrl("https://example.test/")

        def block(self, value):
            self.blocked = value

        def redirect(self, url):
            raise AssertionError("A gated request must not be redirected")

    old = (main.TOR_ENABLED, main.TOR_NETWORK_READY)
    try:
        main.TOR_ENABLED = True
        main.TOR_NETWORK_READY = False
        info = Info()
        main.Blocker.interceptRequest(object(), info)
        assert info.blocked is True
        try:
            main.fetch_list("https://example.test/feed.txt")
        except RuntimeError:
            pass
        else:
            raise AssertionError("Blocklist request ran while Tor was not ready")
    finally:
        main.TOR_ENABLED, main.TOR_NETWORK_READY = old


def test_loopback_interceptor():
    class Info:
        def __init__(self):
            self.redirected = False

        def requestUrl(self):
            return QUrl("http://127.0.0.1:8080/")

        def block(self, value):
            raise AssertionError("Loopback request should not be blocked")

        def redirect(self, url):
            self.redirected = True

    old = (main.TOR_ENABLED, main.HTTPS_ONLY, main.DANGEROUS)
    try:
        main.TOR_ENABLED = False
        main.HTTPS_ONLY = True
        main.DANGEROUS = set()
        info = Info()
        main.Blocker.interceptRequest(object(), info)
        assert info.redirected is False
    finally:
        main.TOR_ENABLED, main.HTTPS_ONLY, main.DANGEROUS = old


def test_strict_security():
    assert 'RTCPeerConnection' in main.TOR_LEAK_JS
    assert 'webdriver' in main.FINGERPRINT_JS
    assert 'WebGLRenderingContext' in main.FINGERPRINT_JS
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


def test_file_download_helpers():
    assert file_downloads.sanitize_filename("../evil.exe") == "evil.exe"
    assert file_downloads.sanitize_filename("CON") == "_CON"
    with tempfile.TemporaryDirectory() as directory:
        path = file_downloads.destination_path(directory, "nested/report.txt")
        assert os.path.dirname(path) == os.path.abspath(directory)
        assert os.path.basename(path) == "report.txt"
        with open(path, "wb") as handle:
            handle.write(b"abc")
        assert file_downloads.sha256_file(path) == hashlib.sha256(b"abc").hexdigest()

    detected = file_downloads.parse_vt_payload({
        "data": {"attributes": {"last_analysis_stats": {"malicious": 2, "suspicious": 1}}},
    })
    assert detected["status"] == "detected"
    clean = file_downloads.parse_vt_payload({
        "data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0}}},
    })
    assert clean["status"] == "no_detections"
    unavailable = file_downloads.parse_vt_payload({"data": {"attributes": {}}})
    assert unavailable["status"] == "unavailable"


def test_virustotal_hash_only():
    digest = hashlib.sha256(b"abc").hexdigest()
    calls = {}
    def fake_fetch(url, **kwargs):
        calls["url"] = url
        calls.update(kwargs)
        return json.dumps({
            "data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0}}},
        }).encode("utf-8")

    result = file_downloads.check_virustotal_sha256(
        digest, "secret-key", tor_enabled=True, tor_port="19050", tor_ready=True,
        fetcher=fake_fetch,
    )
    assert result["status"] == "no_detections"
    assert calls["url"].endswith(digest)
    assert "secret-key" not in calls["url"]
    assert calls["headers"]["x-apikey"] == "secret-key"
    assert calls["tor_enabled"] is True
    assert calls["tor_port"] == "19050"
    try:
        file_downloads.check_virustotal_sha256(digest, "", fetcher=fake_fetch)
    except ValueError:
        pass
    else:
        raise AssertionError("Missing VT API key was accepted")


def test_download_policy():
    class Status:
        def setText(self, text):
            self.text = text

    class Dummy:
        def __init__(self):
            self.status = Status()

    class Request:
        def __init__(self, url):
            self._url = QUrl(url)
            self.cancelled = False

        def url(self):
            return self._url

        def cancel(self):
            self.cancelled = True

    old = (main.TOR_ENABLED, main.TOR_NETWORK_READY, main.DANGEROUS)
    try:
        main.DANGEROUS = set()
        main.TOR_ENABLED = False
        request = Request("http://example.test/file")
        main.Browser._on_download_requested(Dummy(), request)
        assert request.cancelled

        main.TOR_ENABLED = True
        main.TOR_NETWORK_READY = False
        request = Request("https://example.test/file")
        main.Browser._on_download_requested(Dummy(), request)
        assert request.cancelled

        main.TOR_ENABLED = False
        main.DANGEROUS = {"evil.test"}
        request = Request("https://evil.test/file")
        main.Browser._on_download_requested(Dummy(), request)
        assert request.cancelled
    finally:
        main.TOR_ENABLED, main.TOR_NETWORK_READY, main.DANGEROUS = old


def test_download_final_security():
    class Request:
        def url(self):
            return QUrl("http://example.test/file")

    class Dummy:
        def __init__(self):
            self.discarded = False
            self.result = None

        def _discard_download(self, record):
            self.discarded = True

        def _show_download_result(self, result):
            self.result = result

    old = (main.TOR_ENABLED, main.DANGEROUS)
    try:
        main.TOR_ENABLED = False
        main.DANGEROUS = set()
        dummy = Dummy()
        main.Browser._finish_download(dummy, {
            "request": Request(), "filename": "file.txt", "directory": "/tmp",
        })
        assert dummy.discarded
        assert "security check" in dummy.result["error"]
    finally:
        main.TOR_ENABLED, main.DANGEROUS = old


def test_shutdown_download_cleanup():
    class Request:
        def __init__(self, state):
            self._state = state
            self.cancelled = False

        def state(self):
            return self._state

        def cancel(self):
            self.cancelled = True

    class Dummy:
        def __init__(self):
            self._tor_stopped = False
            self.tor = None
            self.discarded = []
            complete = Request(main.QWebEngineDownloadRequest.DownloadState.DownloadCompleted)
            partial = Request(main.QWebEngineDownloadRequest.DownloadState.DownloadInProgress)
            self._downloads = {1: {"request": complete}, 2: {"request": partial}}
            self.partial = partial

        def _discard_download(self, record):
            self.discarded.append(record["request"])

    dummy = Dummy()
    main.Browser.shutdown(dummy)
    assert dummy.discarded == [dummy.partial]
    assert dummy.partial.cancelled is True
    assert dummy._downloads == {}


def test_updater():
    digest = hashlib.sha256(b"abc").hexdigest()
    payload = [
        {"tag_name": "v1.0.0", "html_url": "https://example.test/v1", "assets": []},
        {"tag_name": "v1.1.0-unsigned", "prerelease": True,
         "html_url": "https://example.test/v2", "assets": [{
             "name": "Aegis.exe",
             "browser_download_url": "https://example.test/Aegis.exe",
             "digest": "sha256:" + digest,
             "size": 3,
         }]},
    ]

    def opener(request, timeout):
        return io.BytesIO(json.dumps(payload).encode("utf-8"))

    result = updater.check_for_updates("1.0.0", opener=opener)
    assert result["update_available"] is True
    assert result["latest"]["tag"] == "v1.1.0-unsigned"
    assert updater.check_for_updates("1.1.0", opener=opener)["update_available"] is False
    asset = result["latest"]["assets"][0]
    with tempfile.TemporaryDirectory() as directory:
        path, actual = updater.download_verified_asset(
            asset, directory, expected_sha256=digest,
            opener=lambda request, timeout: io.BytesIO(b"abc")
        )
        assert open(path, "rb").read() == b"abc"
        assert actual == digest
        try:
            updater.download_verified_asset(
                asset, directory, expected_sha256="0" * 64,
                opener=lambda request, timeout: io.BytesIO(b"abc")
            )
        except ValueError:
            pass
        else:
            raise AssertionError("Mismatched SHA-256 was accepted")
    with tempfile.TemporaryDirectory() as directory:
        try:
            updater.download_verified_asset(
                asset, directory, opener=lambda request, timeout: io.BytesIO(b"abc")
            )
        except ValueError:
            pass
        else:
            raise AssertionError("Metadata-only digest was accepted as an independent pin")
    command = updater._curl_command(
        "https://example.test/Aegis.exe", 5, True, "19050", max_bytes=3,
    )
    assert "--socks5-hostname" in command
    assert command[command.index("--socks5-hostname") + 1] == "127.0.0.1:19050"
    assert command[command.index("--proto-redir") + 1] == "=https"
    assert command[command.index("--noproxy") + 1] == ""
    header_command = updater._curl_command(
        "https://example.test/Aegis.exe", 5, True, "19050",
        headers={"x-apikey": "secret-key"},
    )
    assert "secret-key" not in header_command
    assert header_command[-3:-1] == ["--config", "-"]
    assert b"secret-key" in updater._header_config({"x-apikey": "secret-key"})

    original_fetch = updater._curl_fetch
    def fake_fetch(url, timeout, max_bytes, tor_enabled, tor_port):
        assert tor_enabled is True
        assert tor_port == "19050"
        return json.dumps(payload).encode("utf-8")

    updater._curl_fetch = fake_fetch
    try:
        routed = updater.check_for_updates(
            "1.0.0", tor_enabled=True, tor_port="19050", tor_ready=True,
        )
        assert routed["update_available"] is True
    finally:
        updater._curl_fetch = original_fetch
    try:
        updater.check_for_updates("1.0.0", tor_enabled=True, opener=opener)
    except RuntimeError:
        pass
    else:
        raise AssertionError("Tor-enabled update check defaulted to ready")
    called = []
    try:
        updater.check_for_updates(
            "1.0.0", tor_enabled=True, tor_ready=False,
            opener=lambda request, timeout: called.append(request.full_url),
        )
    except RuntimeError:
        pass
    else:
        raise AssertionError("Update request ran while Tor was not ready")
    assert not called
    assert updater.verify_sha256(b"abc", digest) == digest


if __name__ == "__main__":
    test_parse()
    test_block()
    test_https()
    test_dangerous_html()
    test_url_safety()
    test_home_search()
    test_home_status_cache()
    test_host_normalization()
    test_host_normalization_cache()
    test_blocklist_verification()
    test_atomic_blocklist_write()
    test_tor_readiness()
    test_tor_port_selection()
    test_tor_port_exhaustion()
    test_network_gate()
    test_loopback_interceptor()
    test_strict_security()
    test_tor_flags()
    test_file_download_helpers()
    test_virustotal_hash_only()
    test_download_policy()
    test_download_final_security()
    test_shutdown_download_cleanup()
    test_updater()
    print("ALL TESTS PASSED")
