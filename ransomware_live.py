"""A small, polite client for the Ransomware.live v2 API.

https://www.ransomware.live/apidocs documents the contract this follows.
Ransomware.live's own data is refreshed about every 30 minutes and the v2
tier allows roughly one request per minute per endpoint, so this client
caches responses and will not repeat a call too soon. See README.md for
the usage terms that apply to the data (not to this code).
"""
from __future__ import annotations

import time
from urllib.parse import quote

import requests

BASE_URL = "https://api.ransomware.live/v2"
ATTRIBUTION = "Source: Ransomware.live (https://ransomware.live)."
CACHE_TTL = 1800  # seconds; matches ransomware.live's own ~30 minute refresh
MIN_GAP = 61  # seconds between calls to the same endpoint, per their "1/min" limit
USER_AGENT = "ransomware-intel-mcp (personal, non-commercial; see README)"


class RansomwareLiveError(Exception):
    """Something went wrong calling the API."""


class NotFound(RansomwareLiveError):
    """The API returned 404 for this query."""


class RateLimited(RansomwareLiveError):
    """Called too soon, either by us or by the API (HTTP 429)."""


def _endpoint_key(path: str) -> str:
    """The first path segment, used to rate-limit per *endpoint*, not per argument."""
    return path.strip("/").split("/", 1)[0]


class Client:
    """Talks to api.ransomware.live, with caching and per-endpoint pacing.

    Pass in a `session` with a `.get(url, timeout=...)` method for testing.
    `clock` defaults to `time.monotonic` so tests can supply a fake one.
    """

    def __init__(self, base_url: str = BASE_URL, session=None, cache_ttl: int = CACHE_TTL,
                 min_gap: int = MIN_GAP, clock=time.monotonic):
        self.base_url = base_url
        self.session = session or _default_session()
        self.cache_ttl = cache_ttl
        self.min_gap = min_gap
        self.clock = clock
        self._cache: dict[str, tuple[float, object]] = {}
        self._last_call: dict[str, float] = {}

    def get(self, path: str):
        now = self.clock()
        cached = self._cache.get(path)
        if cached is not None and now - cached[0] < self.cache_ttl:
            return cached[1]

        key = _endpoint_key(path)
        last = self._last_call.get(key)
        if last is not None and now - last < self.min_gap:
            wait = self.min_gap - (now - last)
            raise RateLimited(
                f"Called the '{key}' endpoint again only {now - last:.0f}s after the last call; "
                f"wait {wait:.0f}s. Ransomware.live allows about one request per minute per "
                f"endpoint, and caches its own data for 30 minutes, so a faster retry would not "
                f"return anything new."
            )

        url = f"{self.base_url}{path}"
        try:
            response = self.session.get(url, timeout=15)
        except requests.RequestException as e:
            raise RansomwareLiveError(f"network error calling {path}: {e}") from None
        self._last_call[key] = now

        if response.status_code == 404:
            raise NotFound(f"Ransomware.live has nothing for {path}.")
        if response.status_code == 429:
            raise RateLimited("Ransomware.live rate-limited this request (HTTP 429); wait and retry.")
        if not response.ok:
            raise RansomwareLiveError(f"Ransomware.live returned HTTP {response.status_code} for {path}.")
        try:
            data = response.json()
        except ValueError:
            raise RansomwareLiveError(f"Ransomware.live did not return JSON for {path}.") from None

        self._cache[path] = (now, data)
        return data

    # -- documented endpoints (see https://www.ransomware.live/apidocs) --

    def recent_victims(self):
        return self.get("/recentvictims")

    def search_victims(self, keyword: str):
        return self.get(f"/searchvictims/{quote(keyword, safe='')}")

    def list_groups(self):
        return self.get("/groups")

    def group_info(self, group: str):
        return self.get(f"/group/{quote(group, safe='')}")

    def group_victims(self, group: str):
        return self.get(f"/groupvictims/{quote(group, safe='')}")

    def country_victims(self, country_code: str):
        return self.get(f"/countryvictims/{quote(country_code.upper(), safe='')}")

    def sector_victims(self, sector: str, country_code: str | None = None):
        path = f"/sectorvictims/{quote(sector, safe='')}"
        if country_code:
            path += f"/{quote(country_code.upper(), safe='')}"
        return self.get(path)

    def victims_by_month(self, year: int, month: int):
        return self.get(f"/victims/{year:04d}/{month:02d}")

    def recent_cyberattacks(self):
        return self.get("/recentcyberattacks")

    def country_cyberattacks(self, country_code: str):
        return self.get(f"/countrycyberattacks/{quote(country_code.upper(), safe='')}")

    def national_cert(self, country_code: str):
        return self.get(f"/certs/{quote(country_code.upper(), safe='')}")

    def group_yara_rules(self, group: str):
        return self.get(f"/yara/{quote(group, safe='')}")


def _default_session() -> requests.Session:
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    return session
