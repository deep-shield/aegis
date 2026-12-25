# -*- coding: utf-8 -*-
"""Release checking and verified downloads for Aegis.

This module never installs an update automatically. Default network access uses
curl with HTTPS-only redirect rules; Tor mode routes those requests through the
local Tor SOCKS port. Tests can inject an opener and never need network access.
"""
import hashlib
import hmac
import io
import json
import os
import re
import subprocess
import tempfile
import threading
import urllib.parse
import urllib.request


DEFAULT_REPO = "deep-shield/aegis"
DEFAULT_RELEASES_URL = "https://api.github.com/repos/%s/releases?per_page=10" % DEFAULT_REPO
_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(.*)$")
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


def normalize_sha256(value):
    """Return a bare SHA-256 hex digest, or an empty string if unavailable."""
    value = str(value or "").strip().lower()
    if value.startswith("sha256:"):
        value = value.split(":", 1)[1]
    return value if _SHA256_RE.match(value) else ""


def version_key(tag):
    """Return a comparable numeric version key; stable releases outrank prereleases."""
    match = _VERSION_RE.match(str(tag or "").strip())
    if not match:
        return None
    major, minor, patch = (int(match.group(index)) for index in (1, 2, 3))
    suffix = match.group(4).strip()
    stable = not suffix or suffix.lower() in {".stable", "-stable"}
    return (major, minor, patch, 1 if stable else 0)


def is_newer_version(candidate, current):
    candidate_key = version_key(candidate)
    current_key = version_key(current)
    if candidate_key is None or current_key is None:
        return False
    return candidate_key > current_key


def _asset_info(asset):
    if not isinstance(asset, dict):
        return None
    name = str(asset.get("name", ""))
    url = str(asset.get("browser_download_url", ""))
    if not name or not url:
        return None
    return {
        "name": name,
        "url": url,
        # Informational only. Downloads require an independent expected pin.
        "sha256": normalize_sha256(asset.get("digest", "")),
        "size": asset.get("size", 0),
    }


def parse_releases(payload):
    """Parse GitHub's release list into a small, safe dictionary structure."""
    if not isinstance(payload, list):
        raise ValueError("Unexpected GitHub releases response")
    releases = []
    for item in payload:
        if not isinstance(item, dict) or item.get("draft"):
            continue
        key = version_key(item.get("tag_name", ""))
        if key is None:
            continue
        assets = []
        for asset in item.get("assets", []) or []:
            info = _asset_info(asset)
            if info:
                assets.append(info)
        releases.append({
            "tag": str(item.get("tag_name", "")),
            "key": key,
            "url": str(item.get("html_url", "")),
            "prerelease": bool(item.get("prerelease", False)),
            "assets": assets,
        })
    releases.sort(key=lambda release: release["key"], reverse=True)
    return releases


def _request(url):
    return urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "Aegis-Updater/1.0",
        },
    )


def _curl_command(url, timeout, tor_enabled, tor_port, max_bytes=None, headers=None):
    if urllib.parse.urlparse(url).scheme.lower() != "https":
        raise ValueError("Only HTTPS update URLs are allowed")
    # -q must be first: ignore user curlrc files and their proxy/redirect settings.
    # An empty --noproxy list prevents NO_PROXY from bypassing the explicit proxy.
    command = [
        "curl", "-q", "-sS", "--fail", "--location", "--noproxy", "",
        "--proto", "=https", "--proto-redir", "=https",
        "--max-time", str(timeout),
    ]
    if tor_enabled:
        command += ["--socks5-hostname", "127.0.0.1:" + str(tor_port)]
    if max_bytes is not None:
        # This is an additional hint; _stream_curl enforces the hard byte cap.
        command += ["--max-filesize", str(int(max_bytes))]
    if headers:
        # Header values are supplied on stdin, never in process arguments.
        command += ["--config", "-"]
    command.append(url)
    return command


def _header_config(headers):
    """Build a curl config without putting secrets in argv or temporary files."""
    if not headers:
        return None
    lines = []
    for name, value in headers.items():
        name = str(name)
        value = str(value)
        if not re.match(r"^[A-Za-z0-9-]+$", name):
            raise ValueError("Invalid HTTP header name")
        if not value or any(char in value for char in "\r\n\""):
            raise ValueError("Invalid HTTP header value")
        lines.append('header = "%s: %s"' % (name, value))
    return ("\n".join(lines) + "\n").encode("utf-8")


def _curl_environment(tor_enabled):
    env = os.environ.copy()
    if tor_enabled:
        for name in (
            "NO_PROXY", "no_proxy", "HTTP_PROXY", "http_proxy",
            "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy",
        ):
            env.pop(name, None)
    return env


def _stream_curl(command, timeout, max_bytes, tor_enabled, destination=None, config_bytes=None):
    """Stream curl output with a hard cap, without buffering an unlimited response."""
    stderr = tempfile.TemporaryFile()
    output = open(destination, "wb") if destination is not None else None
    buffer = io.BytesIO() if destination is None else None
    try:
        process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=stderr,
            stdin=subprocess.PIPE if config_bytes is not None else subprocess.DEVNULL,
            env=_curl_environment(tor_enabled),
        )
        if config_bytes is not None:
            process.stdin.write(config_bytes)
            process.stdin.close()
    except FileNotFoundError:
        if output is not None:
            output.close()
        stderr.close()
        raise RuntimeError("curl not found; update downloads are unavailable")
    except Exception:
        if "process" in locals() and process.poll() is None:
            try:
                process.kill()
                process.wait()
            except OSError:
                pass
        if output is not None:
            output.close()
        stderr.close()
        raise

    timed_out = [False]
    def kill_process():
        timed_out[0] = True
        try:
            process.kill()
        except OSError:
            pass

    timer = threading.Timer(timeout + 5, kill_process)
    timer.daemon = True
    timer.start()
    total = 0
    returncode = None
    detail = ""
    try:
        while True:
            chunk = process.stdout.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("Response is too large")
            if output is not None:
                output.write(chunk)
            else:
                buffer.write(chunk)
        returncode = process.wait()
    finally:
        timer.cancel()
        if process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass
        process.wait()
        process.stdout.close()
        if output is not None:
            output.close()
        stderr.seek(0)
        detail = stderr.read().decode("utf-8", errors="replace").strip()
        stderr.close()
    if timed_out[0]:
        raise RuntimeError("Update request timed out")
    if returncode != 0:
        raise RuntimeError("curl update request failed" + (": " + detail if detail else ""))
    if destination is None:
        return buffer.getvalue()
    return total


def _curl_fetch(url, timeout, max_bytes, tor_enabled, tor_port, headers=None):
    command = _curl_command(url, timeout, tor_enabled, tor_port, max_bytes=max_bytes, headers=headers)
    raw = _stream_curl(
        command, timeout, max_bytes, tor_enabled, config_bytes=_header_config(headers),
    )
    if len(raw) > max_bytes:
        raise ValueError("Update response is too large")
    return raw


def _curl_download(url, destination, timeout, max_bytes, tor_enabled, tor_port, headers=None):
    command = _curl_command(url, timeout, tor_enabled, tor_port, max_bytes=max_bytes, headers=headers)
    total = _stream_curl(
        command, timeout, max_bytes, tor_enabled, destination=destination,
        config_bytes=_header_config(headers),
    )
    if total > max_bytes or os.path.getsize(destination) > max_bytes:
        raise ValueError("Asset is too large")


def _tor_is_ready(tor_enabled, tor_ready):
    if not tor_enabled:
        return True
    return bool(tor_ready() if callable(tor_ready) else tor_ready)


def fetch_https_bytes(url, timeout=25, max_bytes=4 * 1024 * 1024,
                      tor_enabled=False, tor_port="9050", tor_ready=False, headers=None):
    """Fetch an HTTPS resource with status, redirect, proxy, and size protections."""
    if not _tor_is_ready(tor_enabled, tor_ready):
        raise RuntimeError("Tor is not ready; HTTPS request blocked")
    return _curl_fetch(url, timeout, max_bytes, tor_enabled, tor_port, headers=headers)


def _read_json(url, timeout, opener, tor_enabled=False, tor_port="9050",
               max_bytes=4 * 1024 * 1024, tor_ready=False):
    if not _tor_is_ready(tor_enabled, tor_ready):
        raise RuntimeError("Tor is not ready; update request blocked")
    if opener is not None:
        with opener(_request(url), timeout=timeout) as response:
            raw = response.read(max_bytes + 1)
    else:
        raw = _curl_fetch(url, timeout, max_bytes, tor_enabled, tor_port)
    if len(raw) > max_bytes:
        raise ValueError("Update response is too large")
    return json.loads(raw.decode("utf-8"))


def check_for_updates(current_version, repo=DEFAULT_REPO, timeout=15, opener=None,
                      tor_enabled=False, tor_port="9050", tor_ready=False):
    """Return the newest suitable release without downloading any asset."""
    if version_key(current_version) is None:
        raise ValueError("Invalid current version")
    url = "https://api.github.com/repos/%s/releases?per_page=10" % repo
    releases = parse_releases(_read_json(
        url, timeout, opener, tor_enabled=tor_enabled, tor_port=tor_port,
        tor_ready=tor_ready,
    ))
    current_key = version_key(current_version)
    candidates = [release for release in releases if release["key"] > current_key]
    latest = candidates[0] if candidates else (releases[0] if releases else None)
    return {
        "current": current_version,
        "latest": latest,
        "update_available": bool(candidates),
        "error": "",
    }


def verify_sha256(data, expected):
    """Verify bytes against a required SHA-256 digest."""
    expected = normalize_sha256(expected)
    if not expected:
        raise ValueError("A SHA-256 digest is required")
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise ValueError("SHA-256 mismatch")
    return actual


def _safe_asset_name(name):
    name = str(name or "update.bin").replace("\\", "/").split("/")[-1]
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name)
    return name or "update.bin"


def download_verified_asset(asset, destination, expected_sha256=None, opener=None,
                            timeout=30, max_bytes=512 * 1024 * 1024,
                            tor_enabled=False, tor_port="9050", tor_ready=False):
    """Download an HTTPS asset and verify an independently supplied SHA-256 pin.

    The digest embedded in release metadata is deliberately not accepted as the
    sole trust anchor. No file is moved into place until verification succeeds.
    """
    if not isinstance(asset, dict):
        raise ValueError("Invalid asset")
    url = str(asset.get("url", ""))
    if urllib.parse.urlparse(url).scheme.lower() != "https":
        raise ValueError("Only HTTPS asset downloads are allowed")
    expected = normalize_sha256(expected_sha256)
    if not expected:
        raise ValueError("An independent SHA-256 digest is required")
    if not _tor_is_ready(tor_enabled, tor_ready):
        raise RuntimeError("Tor is not ready; asset download blocked")
    os.makedirs(destination, exist_ok=True)
    temporary = tempfile.NamedTemporaryFile(dir=destination, prefix=".aegis-update-", delete=False)
    temporary_path = temporary.name
    digest = hashlib.sha256()
    total = 0
    try:
        if opener is None:
            temporary.close()
            _curl_download(url, temporary_path, timeout, max_bytes, tor_enabled, tor_port)
            with open(temporary_path, "rb") as downloaded:
                while True:
                    chunk = downloaded.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError("Asset is too large")
                    digest.update(chunk)
        else:
            with temporary, opener(_request(url), timeout=timeout) as response:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError("Asset is too large")
                    digest.update(chunk)
                    temporary.write(chunk)
        actual = digest.hexdigest()
        if not hmac.compare_digest(actual, expected):
            raise ValueError("SHA-256 mismatch")
        final_path = os.path.join(destination, _safe_asset_name(asset.get("name", "")))
        os.replace(temporary_path, final_path)
        return final_path, actual
    except Exception:
        try:
            os.unlink(temporary_path)
        except OSError:
            pass
        raise
