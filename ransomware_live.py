"""A small, polite client for the Ransomware.live PRO API.

The free v2 API at api.ransomware.live/v2 now returns 404 for every path, so this
client uses the PRO API (https://api-pro.ransomware.live, spec at /docs). It needs a
free PRO key from https://my.ransomware.live, sent as the X-API-KEY header. The key is
read from the RANSOMWARE_LIVE_API_KEY environment variable or a .env file next to this
module; it is never logged or included in error messages.

Ransomware.live's data refreshes about every 30 minutes and a key allows 60 requests a
minute, so responses are cached for 30 minutes and calls are spaced at least a second
apart (a call that comes sooner waits the remainder). See README.md for the usage terms that apply to the data (not to this code).
"""
from __future__ import annotations

import os
import time
from pathlib import Path
from urllib.parse import quote

import requests

BASE_URL = "https://api-pro.ransomware.live"
ATTRIBUTION = "Source: Ransomware.live (https://ransomware.live)."
KEY_ENV = "RANSOMWARE_LIVE_API_KEY"
CACHE_TTL = 1800  # seconds; matches ransomware.live's own ~30 minute refresh
MIN_GAP = 1.0  # seconds between any two calls; the PRO tier allows 60 a minute
USER_AGENT = "ransomware-intel-mcp (personal, non-commercial; see README)"


class RansomwareLiveError(Exception):
    """Something went wrong calling the API."""


class NotFound(RansomwareLiveError):
    """The API returned 404 for this query."""


class RateLimited(RansomwareLiveError):
    """Called too soon, either by us or by the API (HTTP 429)."""


class AuthError(RansomwareLiveError):
    """No API key, or the API rejected it."""


def load_api_key(env_file: Path | None = None) -> str | None:
    """The key from the environment, else from a .env file beside this module."""
    key = os.environ.get(KEY_ENV, "").strip()
    if key:
        return key
    env_file = env_file or Path(__file__).resolve().parent / ".env"
    try:
        for line in env_file.read_text().splitlines():
            name, sep, value = line.partition("=")
            if sep and name.strip() == KEY_ENV:
                return value.strip().strip('"').strip("'") or None
    except OSError:
        pass
    return None


class Client:
    """Talks to api-pro.ransomware.live, with caching and pacing.

    Pass in a `session` with a `.get(url, params=..., headers=..., timeout=...)` method for
    testing. `clock` defaults to `time.monotonic` so tests can supply a fake one.
    """

    def __init__(self, base_url: str = BASE_URL, api_key: str | None = None, session=None,
                 cache_ttl: int = CACHE_TTL, min_gap: float = MIN_GAP, clock=time.monotonic,
                 sleep=time.sleep):
        self.base_url = base_url
        self.api_key = api_key
        self.session = session or _default_session()
        self.cache_ttl = cache_ttl
        self.min_gap = min_gap
        self.clock = clock
        self.sleep = sleep
        self._cache: dict[tuple, tuple[float, object]] = {}
        self._last_call: float | None = None

    def _key(self) -> str:
        if self.api_key is None:
            self.api_key = load_api_key()
        if not self.api_key:
            raise AuthError(
                f"No Ransomware.live API key. Get a free PRO key at https://my.ransomware.live "
                f"and set {KEY_ENV} (in the environment or a .env file next to the server)."
            )
        return self.api_key

    def get(self, path: str, params: dict | None = None):
        params = {k: v for k, v in (params or {}).items() if v not in (None, "")}
        cache_key = (path, tuple(sorted(params.items())))
        now = self.clock()
        cached = self._cache.get(cache_key)
        if cached is not None and now - cached[0] < self.cache_ttl:
            return cached[1]

        if self._last_call is not None and now - self._last_call < self.min_gap:
            self.sleep(self.min_gap - (now - self._last_call))  # at most a second
            now = self.clock()

        headers = {"X-API-KEY": self._key()}
        try:
            response = self.session.get(f"{self.base_url}{path}", params=params or None,
                                        headers=headers, timeout=20)
        except requests.RequestException as e:
            raise RansomwareLiveError(f"network error calling {path}: {type(e).__name__}") from None
        self._last_call = now

        status = response.status_code
        if status in (401, 403):
            raise AuthError(
                f"Ransomware.live rejected the API key (HTTP {status}). Check {KEY_ENV}; "
                f"keys come from https://my.ransomware.live."
            )
        if status == 404:
            raise NotFound(f"Ransomware.live has nothing for {path}.")
        if status == 429:
            raise RateLimited("Ransomware.live rate-limited this request (HTTP 429); wait a minute and retry.")
        if not response.ok:
            raise RansomwareLiveError(f"Ransomware.live returned HTTP {status} for {path}.")
        try:
            data = response.json()
        except ValueError:
            raise RansomwareLiveError(f"Ransomware.live did not return JSON for {path}.") from None

        self._cache[cache_key] = (now, data)
        return data

    # -- PRO endpoints (see https://api-pro.ransomware.live/docs) --

    def recent_victims(self):
        return self.get("/victims/recent")

    def search_victims(self, keyword: str):
        return self.get("/victims/search", {"q": keyword})

    def list_groups(self):
        return self.get("/groups")

    def list_sectors(self):
        return self.get("/listsectors")

    def group_info(self, group: str):
        return self.get(f"/groups/{quote(group, safe='')}")

    def group_victims(self, group: str):
        return self.get("/victims/", {"group": group})

    def country_victims(self, country_code: str):
        return self.get("/victims/", {"country": country_code.upper()})

    def sector_victims(self, sector: str, country_code: str | None = None):
        return self.get("/victims/", {"sector": sector, "country": country_code.upper() if country_code else None})

    def victims_by_month(self, year: int, month: int):
        return self.get("/victims/", {"year": f"{year:04d}", "month": f"{month:02d}"})

    def recent_cyberattacks(self):
        return self.get("/press/recent")

    def country_cyberattacks(self, country_code: str):
        return self.get("/press/recent", {"country": country_code.upper()})

    def national_cert(self, country_code: str):
        return self.get(f"/csirt/{quote(country_code.upper(), safe='')}")

    def group_yara_rules(self, group: str):
        return self.get(f"/yara/{quote(group, safe='')}")


def _default_session() -> requests.Session:
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    return session
