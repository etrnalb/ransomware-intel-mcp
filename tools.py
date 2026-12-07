"""Tool logic, kept free of any MCP dependency so it is easy to unit test.

server.py registers these functions as MCP tools. Each one returns a plain
dict with "attribution" and either "data" or "error", so a result is always
usable even when the upstream call fails.
"""
from __future__ import annotations

from ransomware_live import ATTRIBUTION, Client, RansomwareLiveError

client = Client()  # tests replace this with a fake Client


def _limit(data, limit: int):
    return data[:limit] if isinstance(data, list) else data


def _clamp(limit: int, maximum: int = 100) -> int:
    return max(1, min(int(limit), maximum))


def _call(fn, *args) -> dict:
    try:
        return {"attribution": ATTRIBUTION, "data": fn(*args)}
    except RansomwareLiveError as e:
        return {"attribution": ATTRIBUTION, "error": str(e)}


def recent_ransomware_victims(limit: int = 20) -> dict:
    """List the most recently disclosed ransomware victims, newest first.

    limit: how many to return (1-100, default 20).
    """
    limit = _clamp(limit)
    result = _call(lambda: _limit(client.recent_victims(), limit))
    return result


def search_ransomware_victims(keyword: str) -> dict:
    """Search disclosed ransomware victims by name or other keyword.

    keyword: text to search for, e.g. a company or domain name.
    """
    return _call(client.search_victims, keyword)


def list_ransomware_groups() -> dict:
    """List all ransomware groups Ransomware.live tracks."""
    return _call(client.list_groups)


def ransomware_group_info(group: str) -> dict:
    """Get details about one ransomware group.

    group: the group's slug or name as used on ransomware.live, e.g. "lockbit3".
    Call list_ransomware_groups first if you don't know the exact slug.
    """
    return _call(client.group_info, group)


def ransomware_group_victims(group: str, limit: int = 20) -> dict:
    """List victims claimed by one ransomware group.

    group: the group's slug, as in ransomware_group_info.
    limit: how many to return (1-100, default 20).
    """
    limit = _clamp(limit)
    return _call(lambda: _limit(client.group_victims(group), limit))


def ransomware_victims_by_country(country_code: str, limit: int = 20) -> dict:
    """List ransomware victims in one country.

    country_code: ISO-2 country code, e.g. "US", "FR".
    limit: how many to return (1-100, default 20).
    """
    limit = _clamp(limit)
    return _call(lambda: _limit(client.country_victims(country_code), limit))


def ransomware_victims_by_sector(sector: str, country_code: str | None = None, limit: int = 20) -> dict:
    """List ransomware victims in one industry sector, optionally narrowed to a country.

    sector: an industry sector as used on ransomware.live, e.g. "healthcare".
    country_code: optional ISO-2 country code to narrow the results.
    limit: how many to return (1-100, default 20).
    """
    limit = _clamp(limit)
    return _call(lambda: _limit(client.sector_victims(sector, country_code), limit))


def ransomware_victims_by_month(year: int, month: int, limit: int = 50) -> dict:
    """List ransomware victims disclosed in a specific year and month.

    year: four-digit year, e.g. 2026.
    month: month number, 1-12.
    limit: how many to return (1-200, default 50).
    """
    limit = _clamp(limit, maximum=200)
    return _call(lambda: _limit(client.victims_by_month(year, month), limit))


def recent_cyberattacks(limit: int = 20) -> dict:
    """List recently disclosed cyberattacks (broader than just ransomware).

    limit: how many to return (1-100, default 20).
    """
    limit = _clamp(limit)
    return _call(lambda: _limit(client.recent_cyberattacks(), limit))


def cyberattacks_by_country(country_code: str, limit: int = 20) -> dict:
    """List disclosed cyberattacks affecting organizations in one country.

    country_code: ISO-2 country code, e.g. "US", "FR".
    limit: how many to return (1-100, default 20).
    """
    limit = _clamp(limit)
    return _call(lambda: _limit(client.country_cyberattacks(country_code), limit))


def national_cert_contact(country_code: str) -> dict:
    """Get the national CERT (Computer Emergency Response Team) contact for a country.

    country_code: ISO-2 country code, e.g. "US", "FR".
    """
    return _call(client.national_cert, country_code)


def ransomware_group_yara_rules(group: str) -> dict:
    """Get YARA detection rules associated with one ransomware group, if any are published.

    group: the group's slug, as in ransomware_group_info.
    """
    return _call(client.group_yara_rules, group)
