"""Lab tests: DNS egress health + DoH fallback. Fully offline:
system resolver and DoH fetcher are fakes, no live target."""
import json
import sys
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dns_health


def doh_answer(*ips, rtype=1):
    return {"Status": 0, "Answer": [
        {"name": "canary", "type": rtype, "TTL": 60, "data": ip}
        for ip in ips]}


class FakeDoh:
    """Fetcher keyed by provider host; records every URL it saw."""

    def __init__(self, cloudflare=None, google=None):
        self.cloudflare = cloudflare
        self.google = google
        self.urls = []

    def __call__(self, url, timeout):
        self.urls.append(url)
        host = urlparse(url).hostname
        payload = (self.cloudflare if host == "cloudflare-dns.com"
                   else self.google)
        if payload is None:
            raise OSError(f"{host} unreachable")
        if isinstance(payload, Exception):
            raise payload
        return payload


def system_ok(ips):
    return lambda name, timeout: list(ips)


def system_dead(name, timeout):
    raise dns_health.DnsHealthError("system resolver dead")


class TestHealthVerdicts(unittest.TestCase):
    def test_ok_when_system_and_doh_agree(self):
        report = dns_health.check_dns_health(
            canaries=("example.com",),
            system_resolver=system_ok(["93.184.216.34", "93.184.216.35"]),
            fetcher=FakeDoh(cloudflare=doh_answer("93.184.216.34")))
        self.assertEqual(report["verdict"], "ok")
        self.assertTrue(report["canaries"][0]["agree"])
        self.assertEqual(report["actions"], [])

    def test_degraded_system_dead_doh_alive(self):
        report = dns_health.check_dns_health(
            canaries=("example.com",), system_resolver=system_dead,
            fetcher=FakeDoh(cloudflare=doh_answer("93.184.216.34")))
        self.assertEqual(report["verdict"], "degraded")
        self.assertIn("VULNEXGG_DOH_FALLBACK=1", report["actions"][0])

    def test_degraded_doh_dead_system_alive(self):
        report = dns_health.check_dns_health(
            canaries=("example.com",),
            system_resolver=system_ok(["93.184.216.34"]),
            fetcher=FakeDoh())
        self.assertEqual(report["verdict"], "degraded")
        self.assertIn("DoH is unreachable", report["actions"][0])

    def test_down_when_nothing_resolves(self):
        report = dns_health.check_dns_health(
            canaries=("example.com", "dns.google"),
            system_resolver=system_dead, fetcher=FakeDoh())
        self.assertEqual(report["verdict"], "down")
        self.assertIn("Do not trust empty recon", report["actions"][0])

    def test_degraded_when_resolvers_disagree_everywhere(self):
        report = dns_health.check_dns_health(
            canaries=("example.com",),
            system_resolver=system_ok(["10.0.0.1"]),
            fetcher=FakeDoh(cloudflare=doh_answer("93.184.216.34")))
        self.assertEqual(report["verdict"], "degraded")
        self.assertFalse(report["canaries"][0]["agree"])
        self.assertIn("disagree on every canary", report["actions"][0])

    def test_one_agreeing_canary_is_enough_for_ok(self):
        answers = {"a.example": ["1.2.3.4"], "b.example": ["10.0.0.1"]}
        report = dns_health.check_dns_health(
            canaries=("a.example", "b.example"),
            system_resolver=lambda n, t: answers[n],
            fetcher=FakeDoh(cloudflare=doh_answer("1.2.3.4")))
        self.assertEqual(report["verdict"], "ok")
        # The disagreeing canary still earns a warning line.
        self.assertTrue(any("Some canaries disagree" in a
                            for a in report["actions"]))


class TestDohResolver(unittest.TestCase):
    def test_provider_failover_cloudflare_to_google(self):
        fetcher = FakeDoh(google=doh_answer("8.8.8.8"))
        result = dns_health.resolve_via_doh("dns.google", fetcher=fetcher)
        self.assertEqual(result["provider"], "google")
        self.assertEqual(result["records"], ["8.8.8.8"])
        self.assertEqual(len(fetcher.urls), 2)
        query = parse_qs(urlparse(fetcher.urls[0]).query)
        self.assertEqual(query["name"], ["dns.google"])
        self.assertEqual(query["type"], ["A"])

    def test_all_providers_fail_raises_with_both_errors(self):
        with self.assertRaises(dns_health.DnsHealthError) as ctx:
            dns_health.resolve_via_doh("example.com", fetcher=FakeDoh())
        self.assertIn("cloudflare", str(ctx.exception))
        self.assertIn("google", str(ctx.exception))

    def test_nxdomain_status_is_an_error_not_empty(self):
        fetcher = FakeDoh(cloudflare={"Status": 3},
                          google={"Status": 3})
        with self.assertRaises(dns_health.DnsHealthError) as ctx:
            dns_health.resolve_via_doh("nope.example", fetcher=fetcher)
        self.assertIn("NXDOMAIN", str(ctx.exception))

    def test_cname_chain_entries_are_not_the_answer(self):
        payload = {"Status": 0, "Answer": [
            {"name": "www.example.com", "type": 5, "TTL": 60,
             "data": "example.com."},
            {"name": "example.com", "type": 1, "TTL": 60,
             "data": "93.184.216.34"}]}
        result = dns_health.resolve_via_doh(
            "www.example.com", fetcher=FakeDoh(cloudflare=payload))
        self.assertEqual(result["records"], ["93.184.216.34"])

    def test_txt_and_cname_record_cleanup(self):
        txt = dns_health.resolve_via_doh(
            "example.com", "TXT",
            fetcher=FakeDoh(cloudflare=doh_answer('"v=spf1 -all"',
                                                  rtype=16)))
        self.assertEqual(txt["records"], ["v=spf1 -all"])
        cname = dns_health.resolve_via_doh(
            "www.example.com", "CNAME",
            fetcher=FakeDoh(cloudflare=doh_answer("example.com.",
                                                  rtype=5)))
        self.assertEqual(cname["records"], ["example.com"])

    def test_bad_name_and_type_rejected(self):
        with self.assertRaises(ValueError):
            dns_health.resolve_via_doh("not a host!", fetcher=FakeDoh())
        with self.assertRaises(ValueError):
            dns_health.resolve_via_doh("example.com", "SRV",
                                       fetcher=FakeDoh())


class TestFallbackResolver(unittest.TestCase):
    def test_system_first_by_default(self):
        result = dns_health.resolve_with_fallback(
            "example.com", system_resolver=system_ok(["1.2.3.4"]),
            fetcher=FakeDoh(cloudflare=doh_answer("5.6.7.8")),
            prefer_doh=False)
        self.assertEqual(result["source"], "system")
        self.assertEqual(result["records"], ["1.2.3.4"])

    def test_falls_back_to_doh_when_system_dies(self):
        result = dns_health.resolve_with_fallback(
            "example.com", system_resolver=system_dead,
            fetcher=FakeDoh(cloudflare=doh_answer("5.6.7.8")),
            prefer_doh=False)
        self.assertEqual(result["source"], "doh:cloudflare")
        self.assertEqual(result["records"], ["5.6.7.8"])

    def test_prefer_doh_skips_system(self):
        def exploding_system(name, timeout):
            raise AssertionError("system resolver must not be called")

        result = dns_health.resolve_with_fallback(
            "example.com", system_resolver=exploding_system,
            fetcher=FakeDoh(google=doh_answer("5.6.7.8")),
            prefer_doh=True)
        self.assertEqual(result["source"], "doh:google")

    def test_both_paths_dead_raises(self):
        with self.assertRaises(dns_health.DnsHealthError):
            dns_health.resolve_with_fallback(
                "example.com", system_resolver=system_dead,
                fetcher=FakeDoh(), prefer_doh=False)


class TestCli(unittest.TestCase):
    def test_check_exit_codes(self):
        ok = dns_health.main(
            ["check", "--canary", "example.com"],
            system_resolver=system_ok(["1.2.3.4"]),
            fetcher=FakeDoh(cloudflare=doh_answer("1.2.3.4")))
        self.assertEqual(ok, 0)
        degraded = dns_health.main(
            ["check", "--canary", "example.com"],
            system_resolver=system_dead,
            fetcher=FakeDoh(cloudflare=doh_answer("1.2.3.4")))
        self.assertEqual(degraded, 1)
        down = dns_health.main(
            ["check", "--canary", "example.com"],
            system_resolver=system_dead, fetcher=FakeDoh())
        self.assertEqual(down, 2)

    def test_self_test(self):
        self.assertEqual(dns_health.main(["self-test"]), 0)

    def test_report_is_json_serializable(self):
        report = dns_health.check_dns_health(
            canaries=("example.com",), system_resolver=system_dead,
            fetcher=FakeDoh())
        json.dumps(report)
        self.assertIn("DOWN", dns_health.format_report(report))


if __name__ == "__main__":
    unittest.main()
