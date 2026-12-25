# -*- coding: utf-8 -*-
"""Safe file-download helpers and hash-only VirusTotal checks."""
import hashlib
import json
import os
import re

from updater import fetch_https_bytes, normalize_sha256


MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024
VT_RESPONSE_MAX_BYTES = 1024 * 1024
_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
}


def sanitize_filename(name):
    """Return a single safe filename without path traversal or device names."""
    name = str(name or "download.bin").replace("\\", "/").split("/")[-1]
    name = re.sub(r'[\x00-\x1f<>:"/\\|?*]', "_", name)
    name = name.strip().strip(".")
    if not name:
        name = "download.bin"
    if name.split(".", 1)[0].upper() in _WINDOWS_RESERVED:
        name = "_" + name
    if len(name) > 120:
        root, extension = os.path.splitext(name)
        name = root[:max(1, 120 - len(extension))] + extension
    return name


def destination_path(directory, filename):
    """Join a filename to a directory while preventing path escape."""
    directory = os.path.abspath(directory)
    filename = sanitize_filename(filename)
    candidate = os.path.abspath(os.path.join(directory, filename))
    try:
        contained = os.path.commonpath((directory, candidate)) == directory
    except ValueError:
        contained = False
    if not contained:
        raise ValueError("Download path escapes the selected directory")
    return candidate


def sha256_file(path):
    """Hash a file incrementally without loading it into memory."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def parse_vt_payload(payload):
    """Convert a VT file object into a small, honest verdict dictionary."""
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
        raise ValueError("Unexpected VirusTotal response")
    attributes = payload["data"].get("attributes")
    if not isinstance(attributes, dict):
        raise ValueError("VirusTotal response has no file attributes")
    stats = attributes.get("last_analysis_stats")
    if not isinstance(stats, dict):
        return {
            "status": "unavailable",
            "message": "VirusTotal returned no analysis data",
        }

    def count(name):
        try:
            return max(0, int(stats.get(name, 0) or 0))
        except (TypeError, ValueError):
            return 0

    malicious = count("malicious")
    suspicious = count("suspicious")
    if malicious or suspicious:
        return {
            "status": "detected",
            "malicious": malicious,
            "suspicious": suspicious,
            "message": "VirusTotal detections: %d malicious, %d suspicious" % (
                malicious, suspicious,
            ),
        }
    return {
        "status": "no_detections",
        "malicious": 0,
        "suspicious": 0,
        "message": "VirusTotal reported no detections; this is not a safety guarantee",
    }


def check_virustotal_sha256(digest, api_key, tor_enabled=False, tor_port="9050",
                            tor_ready=False, fetcher=None):
    """Look up only a SHA-256 hash through VT API v3; never upload the file."""
    digest = normalize_sha256(digest)
    if not digest:
        raise ValueError("A valid SHA-256 digest is required")
    api_key = str(api_key or "").strip()
    if not api_key:
        raise ValueError("VirusTotal API key is not configured")
    if len(api_key) > 256 or any(char in api_key for char in "\r\n\""):
        raise ValueError("Invalid VirusTotal API key")
    url = "https://www.virustotal.com/api/v3/files/" + digest
    fetch = fetcher or fetch_https_bytes
    raw = fetch(
        url, timeout=20, max_bytes=VT_RESPONSE_MAX_BYTES,
        tor_enabled=tor_enabled, tor_port=tor_port, tor_ready=tor_ready,
        headers={"x-apikey": api_key},
    )
    return parse_vt_payload(json.loads(raw.decode("utf-8")))
