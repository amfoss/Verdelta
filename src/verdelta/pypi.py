"""Tiny PyPI client: confirm a release exists before spending minutes tracing it (FR-02)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from urllib.parse import quote

from verdelta import __version__

DEFAULT_JSON_API = "https://pypi.org/pypi"


def check_release(name: str, version: str, api: str = DEFAULT_JSON_API, timeout: float = 10):
    """Return (exists, message). ``exists`` is None when PyPI could not be reached."""
    url = f"{api.rstrip('/')}/{quote(name)}/{quote(version)}/json"
    req = urllib.request.Request(url, headers={"User-Agent": f"verdelta/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.load(resp)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return False, f"{name}=={version} not found on PyPI"
        return None, f"PyPI returned HTTP {exc.code}; continuing without the check"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, f"could not reach PyPI ({exc}); continuing without the check"
    if data.get("info", {}).get("yanked"):
        return True, f"{name}=={version} exists but is YANKED"
    return True, f"{name}=={version} found ({len(data.get('urls', []))} files)"
