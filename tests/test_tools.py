import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import tools  # noqa: E402
from ransomware_live import NotFound  # noqa: E402


class FakeClient:
    """Stands in for ransomware_live.Client: one canned return or error per call."""

    def __init__(self, **returns):
        self.returns = returns
        self.calls = []

    def _handle(self, name, *args):
        self.calls.append((name, args))
        value = self.returns.get(name, [])
        if isinstance(value, Exception):
            raise value
        return value

    def recent_victims(self):
        return self._handle("recent_victims")

    def search_victims(self, keyword):
        return self._handle("search_victims", keyword)

    def list_groups(self):
        return self._handle("list_groups")

    def list_sectors(self):
        return self._handle("list_sectors")

    def group_info(self, group):
        return self._handle("group_info", group)

    def group_victims(self, group):
        return self._handle("group_victims", group)

    def country_victims(self, code):
        return self._handle("country_victims", code)

    def sector_victims(self, sector, country_code=None):
        return self._handle("sector_victims", sector, country_code)

    def victims_by_month(self, year, month):
        return self._handle("victims_by_month", year, month)

    def recent_cyberattacks(self):
        return self._handle("recent_cyberattacks")

    def country_cyberattacks(self, code):
        return self._handle("country_cyberattacks", code)

    def national_cert(self, code):
        return self._handle("national_cert", code)

    def group_yara_rules(self, group):
        return self._handle("group_yara_rules", group)


class ToolTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeClient()
        self.original = tools.client
        tools.client = self.fake

    def tearDown(self):
        tools.client = self.original

    def test_every_result_carries_attribution(self):
        self.fake.returns["list_groups"] = [{"name": "lockbit3"}]
        result = tools.list_ransomware_groups()
        self.assertIn("ransomware.live", result["attribution"].lower())
        self.assertEqual(result["data"], [{"name": "lockbit3"}])

    def test_errors_are_returned_not_raised(self):
        self.fake.returns["group_info"] = NotFound("no such group")
        result = tools.ransomware_group_info("made-up-group")
        self.assertIn("error", result)
        self.assertNotIn("data", result)

    def test_limit_is_applied_and_clamped(self):
        self.fake.returns["recent_victims"] = list(range(10))
        self.assertEqual(len(tools.recent_ransomware_victims(limit=3)["data"]), 3)
        self.assertEqual(len(tools.recent_ransomware_victims(limit=0)["data"]), 1)
        self.assertEqual(len(tools.recent_ransomware_victims(limit=9999)["data"]), 10)

    def test_month_limit_allows_up_to_200(self):
        self.fake.returns["victims_by_month"] = list(range(250))
        result = tools.ransomware_victims_by_month(2026, 1, limit=200)
        self.assertEqual(len(result["data"]), 200)

    def test_sector_victims_passes_country_through(self):
        tools.ransomware_victims_by_sector("healthcare", "US")
        self.assertEqual(self.fake.calls[-1], ("sector_victims", ("healthcare", "US")))

    def test_search_passes_keyword_through(self):
        tools.search_ransomware_victims("Acme Corp")
        self.assertEqual(self.fake.calls[-1], ("search_victims", ("Acme Corp",)))


    def test_limit_applies_inside_wrapped_responses(self):
        self.fake.returns["recent_victims"] = {"count": 10, "victims": list(range(10))}
        result = tools.recent_ransomware_victims(limit=4)
        self.assertEqual(result["data"], {"count": 10, "victims": [0, 1, 2, 3]})

    def test_sector_list_tool(self):
        self.fake.returns["list_sectors"] = [{"sector": "Healthcare", "count": 5}]
        self.assertEqual(tools.list_ransomware_sectors()["data"][0]["sector"], "Healthcare")


    def test_account_email_is_removed_from_results(self):
        self.fake.returns["list_groups"] = {"client": "someone@example.com", "count": 1, "groups": [{"group": "akira"}]}
        result = tools.list_ransomware_groups()
        self.assertNotIn("client", result["data"])
        self.assertNotIn("someone@example.com", str(result))

    def test_search_and_cert_results_are_limited(self):
        self.fake.returns["search_victims"] = {"count": 182, "victims": list(range(182))}
        self.assertEqual(len(tools.search_ransomware_victims("hospital", limit=5)["data"]["victims"]), 5)
        self.fake.returns["national_cert"] = {"count": 101, "results": list(range(101))}
        self.assertEqual(len(tools.national_cert_contact("US")["data"]["results"]), 20)


if __name__ == "__main__":
    unittest.main()
