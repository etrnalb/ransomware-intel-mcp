# Ransomware Intel MCP Server

An MCP server exposing [Ransomware.live](https://www.ransomware.live)'s threat-intel API as
13 tools: recent ransomware victims, search, groups and their TTPs, victims by group, country,
sector or month, press reports of cyberattacks, national CERT contacts, and a group's YARA rules.

## Status

Working, and tested against the live API in December 2026: every tool returns real data,
and the group, country, sector and month filters each return only matching records.

It uses the **PRO API** (`https://api-pro.ransomware.live`, spec at
[/docs](https://api-pro.ransomware.live/docs)). The free v2 API that Ransomware.live's
[docs page](https://www.ransomware.live/apidocs) still describes (`api.ransomware.live/v2`)
returns HTTP 404 for every path, so the first version of this server, built on it, stopped
working. The PRO key is free; you only need to sign up for one.

## Data usage terms

This is personal data from a third party, not mine, so before you use it, read
[ransomware.live's terms](https://www.ransomware.live/t&c). In short:

* **Non-commercial use only.** The data is free for non-commercial use; using it in a
  commercial product or service needs explicit permission from Ransomware.live.
* **Attribution is required.** Every tool result includes an `attribution` field; keep it
  when you quote the data.
* **Don't redistribute it as an API.** This server is for your own direct use (e.g. from
  Claude Desktop or Claude Code on your own machine). Don't stand it up as a public,
  multi-user service.
* **Data refreshes about every 30 minutes**, and a key allows 60 requests a minute. This
  client caches each call for 30 minutes and spaces calls at least a second apart.
* **One key per person.** The terms forbid using several keys to get around the limits.

None of this applies to the code itself, which is MIT-licensed; it applies to the data you
get back from Ransomware.live.

## Setup

Needs Python 3.10+ and a free PRO API key from [my.ransomware.live](https://my.ransomware.live)
(sign in with your email; a new key can take a few minutes to start working).

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
echo 'RANSOMWARE_LIVE_API_KEY=your-key-here' > .env && chmod 600 .env   # .env is gitignored
python3 server.py   # runs over stdio; Ctrl+C to stop
```

The key can also come from the `RANSOMWARE_LIVE_API_KEY` environment variable. It is only
ever sent to Ransomware.live, and error messages never include it. API responses carry your
account's email in a `client` field; the tools remove it so it doesn't end up in your AI
conversations.

To use it from Claude Desktop or Claude Code, add it to your MCP config:

```json
{
  "mcpServers": {
    "ransomware-intel": {
      "command": "/absolute/path/to/venv/bin/python3",
      "args": ["/absolute/path/to/server.py"]
    }
  }
}
```

## Design

* `ransomware_live.py` - the HTTP client: one method per endpoint, with the API key,
  caching and pacing. No MCP dependency, so it's plain, fast unit tests.
* `tools.py` - the 13 tool functions. Also no MCP dependency; each one calls the client and
  returns `{"attribution": ..., "data": ...}` or `{"attribution": ..., "error": ...}`, so a
  failed call is a normal result, not a crash.
* `server.py` - a thin layer registering `tools.py`'s functions with an MCP server.

```bash
python3 -m unittest discover tests
```
