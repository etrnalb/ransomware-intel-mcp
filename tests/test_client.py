import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ransomware_live import Client, NotFound, RateLimited, RansomwareLiveError  # noqa: E402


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

    def get(self, url, timeout=None):
        self.calls.append(url)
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
        client = Client(session=session, clock=FakeClock())
        self.assertEqual(client.recent_victims(), [{"victim": "Acme"}])
        self.assertEqual(session.calls, ["https://api.ransomware.live/v2/recentvictims"])

    def test_404_raises_not_found(self):
        client = Client(session=FakeSession(FakeResponse(404)), clock=FakeClock())
        with self.assertRaises(NotFound):
            client.group_info("not-a-real-group")

    def test_429_raises_rate_limited(self):
        client = Client(session=FakeSession(FakeResponse(429)), clock=FakeClock())
        with self.assertRaises(RateLimited):
            client.list_groups()

    def test_other_error_status_raises(self):
        client = Client(session=FakeSession(FakeResponse(500)), clock=FakeClock())
        with self.assertRaises(RansomwareLiveError):
            client.list_groups()

    def test_non_json_response_raises(self):
        client = Client(session=FakeSession(FakeResponse(200, json_error=True)), clock=FakeClock())
        with self.assertRaises(RansomwareLiveError):
            client.list_groups()

    def test_repeat_call_within_ttl_is_served_from_cache(self):
        session = FakeSession(FakeResponse(200, ["a"]))
        clock = FakeClock()
        client = Client(session=session, clock=clock, cache_ttl=1800, min_gap=61)
        client.list_groups()
        clock.advance(1700)
        client.list_groups()
        self.assertEqual(len(session.calls), 1)

    def test_cache_expires_but_min_gap_still_blocks_a_fast_retry(self):
        session = FakeSession(FakeResponse(200, ["a"]))
        clock = FakeClock()
        client = Client(session=session, clock=clock, cache_ttl=10, min_gap=61)
        client.list_groups()
        clock.advance(20)  # cache expired, but under min_gap
        with self.assertRaises(RateLimited):
            client.list_groups()
        self.assertEqual(len(session.calls), 1)

    def test_min_gap_clears_after_enough_time(self):
        session = FakeSession([FakeResponse(200, ["a"]), FakeResponse(200, ["b"])])
        clock = FakeClock()
        client = Client(session=session, clock=clock, cache_ttl=10, min_gap=61)
        client.list_groups()
        clock.advance(70)
        self.assertEqual(client.list_groups(), ["b"])
        self.assertEqual(len(session.calls), 2)

    def test_min_gap_is_per_endpoint_not_per_argument(self):
        """Two different group names still share the 'groupvictims' endpoint budget."""
        session = FakeSession([FakeResponse(200, ["a"]), FakeResponse(200, ["b"])])
        clock = FakeClock()
        client = Client(session=session, clock=clock, cache_ttl=10, min_gap=61)
        client.group_victims("lockbit3")
        with self.assertRaises(RateLimited):
            client.group_victims("alphv")

    def test_keyword_is_url_encoded(self):
        session = FakeSession(FakeResponse(200, []))
        client = Client(session=session, clock=FakeClock())
        client.search_victims("Acme & Co/inc")
        self.assertIn("Acme%20%26%20Co%2Finc", session.calls[0])

    def test_month_is_zero_padded(self):
        session = FakeSession(FakeResponse(200, []))
        client = Client(session=session, clock=FakeClock())
        client.victims_by_month(2026, 3)
        self.assertTrue(session.calls[0].endswith("/victims/2026/03"))

    def test_sector_victims_without_country(self):
        session = FakeSession(FakeResponse(200, []))
        client = Client(session=session, clock=FakeClock())
        client.sector_victims("healthcare")
        self.assertTrue(session.calls[0].endswith("/sectorvictims/healthcare"))

    def test_sector_victims_with_country_is_uppercased(self):
        session = FakeSession(FakeResponse(200, []))
        client = Client(session=session, clock=FakeClock())
        client.sector_victims("healthcare", "us")
        self.assertTrue(session.calls[0].endswith("/sectorvictims/healthcare/US"))

    def test_network_error_is_wrapped(self):
        import requests

        class BrokenSession:
            def get(self, *a, **k):
                raise requests.ConnectionError("boom")

        client = Client(session=BrokenSession(), clock=FakeClock())
        with self.assertRaises(RansomwareLiveError):
            client.list_groups()


if __name__ == "__main__":
    unittest.main()
