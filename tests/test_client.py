import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ransomware_live import AuthError, Client, NotFound, RateLimited, RansomwareLiveError, load_api_key  # noqa: E402

KEY = "test-key"


class FakeResponse:
    def __init__(self, status_code=200, payload=None, json_error=False):
        self.status_code = status_code
        self.ok = status_code < 400
        self._payload = payload
        self._json_error = json_error

    def json(self):
        if self._json_error:
            raise ValueError("not json")
        return self._payload


class FakeSession:
    def __init__(self, response_or_responses):
        self.responses = response_or_responses if isinstance(response_or_responses, list) else None
        self.fixed = None if self.responses is not None else response_or_responses
        self.calls = []

    def get(self, url, params=None, headers=None, timeout=None):
        self.calls.append(url + ("?" + "&".join(f"{k}={v}" for k, v in params.items()) if params else ""))
        self.headers = headers
        if self.responses is not None:
            return self.responses[len(self.calls) - 1]
        return self.fixed


class FakeClock:
    def __init__(self, start=0.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class ClientTests(unittest.TestCase):
    def test_successful_call_returns_json(self):
        session = FakeSession(FakeResponse(200, [{"victim": "Acme"}]))
        client = Client(api_key=KEY, session=session, clock=FakeClock())
        self.assertEqual(client.recent_victims(), [{"victim": "Acme"}])
        self.assertEqual(session.calls, ["https://api-pro.ransomware.live/victims/recent"])
        self.assertEqual(session.headers, {"X-API-KEY": KEY})

    def test_404_raises_not_found(self):
        client = Client(api_key=KEY, session=FakeSession(FakeResponse(404)), clock=FakeClock())
        with self.assertRaises(NotFound):
            client.group_info("not-a-real-group")

    def test_429_raises_rate_limited(self):
        client = Client(api_key=KEY, session=FakeSession(FakeResponse(429)), clock=FakeClock())
        with self.assertRaises(RateLimited):
            client.list_groups()

    def test_other_error_status_raises(self):
        client = Client(api_key=KEY, session=FakeSession(FakeResponse(500)), clock=FakeClock())
        with self.assertRaises(RansomwareLiveError):
            client.list_groups()

    def test_non_json_response_raises(self):
        client = Client(api_key=KEY, session=FakeSession(FakeResponse(200, json_error=True)), clock=FakeClock())
        with self.assertRaises(RansomwareLiveError):
            client.list_groups()

    def test_repeat_call_within_ttl_is_served_from_cache(self):
        session = FakeSession(FakeResponse(200, ["a"]))
        clock = FakeClock()
        client = Client(api_key=KEY, session=session, clock=clock, cache_ttl=1800, min_gap=61)
        client.list_groups()
        clock.advance(1700)
        client.list_groups()
        self.assertEqual(len(session.calls), 1)

    def test_fast_second_call_waits_out_the_gap(self):
        session = FakeSession([FakeResponse(200, ["a"]), FakeResponse(200, ["b"])])
        clock, slept = FakeClock(), []
        def sleep(sec):
            slept.append(sec)
            clock.advance(sec)
        client = Client(api_key=KEY, session=session, clock=clock, sleep=sleep, cache_ttl=0, min_gap=1)
        client.list_groups()
        clock.advance(0.25)
        self.assertEqual(client.group_info("lockbit3"), ["b"])
        self.assertEqual(slept, [0.75])

    def test_no_wait_after_the_gap(self):
        session = FakeSession([FakeResponse(200, ["a"]), FakeResponse(200, ["b"])])
        clock, slept = FakeClock(), []
        client = Client(api_key=KEY, session=session, clock=clock, sleep=slept.append, cache_ttl=0, min_gap=1)
        client.list_groups()
        clock.advance(1.5)
        self.assertEqual(client.list_groups(), ["b"])
        self.assertEqual(slept, [])

    def test_different_params_are_cached_separately(self):
        session = FakeSession([FakeResponse(200, ["us"]), FakeResponse(200, ["fr"])])
        clock = FakeClock()
        client = Client(api_key=KEY, session=session, clock=clock, min_gap=1)
        self.assertEqual(client.country_victims("us"), ["us"])
        clock.advance(2)
        self.assertEqual(client.country_victims("fr"), ["fr"])
        self.assertEqual(client.country_victims("us"), ["us"])  # from cache
        self.assertEqual(len(session.calls), 2)

    def test_query_parameters(self):
        cases = [
            (lambda c: c.search_victims("Acme & Co"), "/victims/search?q=Acme & Co"),
            (lambda c: c.victims_by_month(2026, 3), "/victims/?year=2026&month=03"),
            (lambda c: c.sector_victims("Healthcare"), "/victims/?sector=Healthcare"),
            (lambda c: c.sector_victims("Healthcare", "us"), "/victims/?sector=Healthcare&country=US"),
            (lambda c: c.group_victims("lockbit3"), "/victims/?group=lockbit3"),
            (lambda c: c.country_cyberattacks("fr"), "/press/recent?country=FR"),
        ]
        for call, expected in cases:
            session = FakeSession(FakeResponse(200, []))
            call(Client(api_key=KEY, session=session, clock=FakeClock()))
            self.assertEqual(session.calls[0], "https://api-pro.ransomware.live" + expected)

    def test_path_segments_are_url_encoded(self):
        session = FakeSession(FakeResponse(200, []))
        Client(api_key=KEY, session=session, clock=FakeClock()).group_info("a/b c")
        self.assertTrue(session.calls[0].endswith("/groups/a%2Fb%20c"))

    def test_rejected_key_raises_auth_error_without_the_key(self):
        for status in (401, 403):
            client = Client(api_key="secret-value", session=FakeSession(FakeResponse(status)), clock=FakeClock())
            with self.assertRaises(AuthError) as ctx:
                client.list_groups()
            self.assertNotIn("secret-value", str(ctx.exception))

    def test_missing_key_raises_before_any_request(self):
        import os
        from unittest import mock
        session = FakeSession(FakeResponse(200, []))
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch("ransomware_live.load_api_key", return_value=None):
            with self.assertRaises(AuthError):
                Client(session=session, clock=FakeClock()).list_groups()
        self.assertEqual(session.calls, [])

    def test_key_is_read_from_env_file(self):
        import os, tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / ".env"
            p.write_text('OTHER=x\nRANSOMWARE_LIVE_API_KEY="abc-123"\n')
            with mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(load_api_key(p), "abc-123")
            with mock.patch.dict(os.environ, {"RANSOMWARE_LIVE_API_KEY": "from-env"}):
                self.assertEqual(load_api_key(p), "from-env")

    def test_network_error_is_wrapped(self):
        import requests

        class BrokenSession:
            def get(self, *a, **k):
                raise requests.ConnectionError("boom")

        client = Client(api_key=KEY, session=BrokenSession(), clock=FakeClock())
        with self.assertRaises(RansomwareLiveError):
            client.list_groups()


if __name__ == "__main__":
    unittest.main()
