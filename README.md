# Ransomware Intel MCP Server

An MCP server exposing [Ransomware.live](https://www.ransomware.live)'s public threat-intel
API as 12 tools: recent ransomware victims, a specific group, victims by country, sector or
month, broader cyberattack disclosures, national CERT contacts, and a group's YARA rules.

## Status

Built against the [published API contract](https://www.ransomware.live/apidocs)
(`https://api.ransomware.live/v2`). **At the time of writing, every endpoint I tried
returned HTTP 404**, from two separate networks, for paths taken directly from that page
(for example `GET /v2/recentvictims`, `GET /v2/groups`, `GET /v2/info`):

```
$ curl -i https://api.ransomware.live/v2/recentvictims
HTTP/2 404
server: nginx
content-type: text/html; charset=utf-8
```

This may be a temporary outage, or the docs may be ahead of or behind what's deployed. The
code here follows the documented contract and is tested against mocked responses, so it
isn't blocked on that. Check it against the live API yourself before relying on it, and
open an issue (or just fix it) if the real paths have changed.

## Data usage terms

This is personal data from a third party, not mine, so before you use it, read
[ransomware.live's terms](https://www.ransomware.live/t&c). In short:

* **Non-commercial, personal use only.** The v2 tier is explicitly "not intended for
  corporate or business use."
* **Attribution is required.** Every tool result includes an `attribution` field; keep it
  when you quote the data.
* **Don't redistribute it as an API.** This server is for your own direct use (e.g. from
  Claude Desktop or Claude Code on your own machine). Don't stand it up as a public,
  multi-user service.
* **Data refreshes about every 30 minutes**, and the v2 tier allows roughly one request per
  minute per endpoint. This client caches each call for 30 minutes and will refuse to repeat
  a call to the same endpoint sooner than 61 seconds later, win or lose, to stay comfortably
  inside both limits without you having to think about it.

None of this applies to the code itself, which is MIT-licensed; it applies to the data you
get back from Ransomware.live.

## Setup

Needs Python 3.10+.

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python3 server.py   # runs over stdio; Ctrl+C to stop
```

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

* `ransomware_live.py` - the HTTP client: one method per documented endpoint, with caching
  and pacing. No MCP dependency, so it's plain, fast unit tests.
* `tools.py` - the 12 tool functions. Also no MCP dependency; each one calls the client and
  returns `{"attribution": ..., "data": ...}` or `{"attribution": ..., "error": ...}`, so a
  failed call is a normal result, not a crash.
* `server.py` - a thin layer registering `tools.py`'s functions with an MCP server.

```bash
python3 -m unittest discover tests
```
