#!/usr/bin/env python3
"""Tests for platform known-issue dedup adapters and import.

No network: public search runs against injected fake transports
that return fixture payloads in each platform's public shape, and
the unreachable cases raise instead of returning empty lists.
Run: python3 -m unittest machine.tests.test_platform_dedup
"""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError, URLError

MACHINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(MACHINE))

import platform_dedup as pd  # noqa: E402

H1_PAYLOAD = {
    "data": {"search": {"total_count": 2, "nodes": [
        {"id": "111", "severity_rating": "high",
         "cwe": "CWE-639", "disclosed_at": "2026-01-02",
         "team": {"handle": "acme", "name": "Acme"},
         "report": {"id": 9001,
                    "title": "IDOR in invoice download lets any "
                             "user read other users invoices",
                    "substate": "resolved",
                    "url": "https://hackerone.com/reports/9001"}},
        {"id": "112", "severity_rating": "medium",
         "team": {"handle": "acme"},
         "report": {"id": 9002,
                    "title": "Stored XSS in admin comment "
                             "moderation queue",
                    "substate": "resolved"}},
    ]}}
}

BUGCROWD_PAYLOAD = {"results": [
    {"id": "uuid-1", "title": "SSRF via webhook URL fetch reaches "
                                "cloud metadata endpoint",
     "priority": "P2", "target": "api.acme.test",
     "disclosure_report_url": "/disclosures/uuid-1",
     "disclosed_at": "2026-02-03"},
    {"id": "uuid-2", "title": "Race condition in coupon redeem "
                                "allows double spend of discount",
     "priority": "P3", "target": "shop.acme.test",
     "disclosure_report_url": "https://bugcrowd.com/disclosures/2"},
]}


def fake_fetch(fixture, seen=None):
    def fetch(url, payload=None, timeout=20):
        if seen is not None:
            seen.append((url, payload))
        return fixture
    return fetch


class NormalizeTests(unittest.TestCase):
    def test_hackerone_node_flattens_report_and_team(self):
        record = pd.normalize_record(
            H1_PAYLOAD["data"]["search"]["nodes"][0],
            "hackerone", source="public-api")
        self.assertEqual(record["program"], "acme")
        self.assertEqual(record["severity"], "high")
        self.assertEqual(record["cwe"], "CWE-639")
        self.assertIn("invoice", record["title"])
        self.assertEqual(record["url"],
                         "https://hackerone.com/reports/9001")

    def test_intigriti_detail_nesting_and_asset_alias(self):
        record = pd.normalize_record(
            {"id": "INT-7",
             "detail": {"report": {
                 "title": "Broken access control on order export",
                 "endpointVulnerableComponent": "/api/orders/export",
                 "severity": {"name": "High"}}}},
            "intigriti", program="acme")
        self.assertEqual(record["asset"], "/api/orders/export")
        self.assertEqual(record["severity"], "High")
        self.assertEqual(record["program"], "acme")

    def test_record_with_nothing_scoreable_is_none(self):
        self.assertIsNone(pd.normalize_record(
            {"id": "x", "priority": "P1"}, "bugcrowd"))

    def test_unknown_platform_rejected(self):
        with self.assertRaises(ValueError):
            pd.normalize_record({"title": "x"}, "yeswehack")

    def test_dedupe_records_keeps_first(self):
        rows = [pd.normalize_record({"id": "1", "title": "a bug"},
                                    "bugcrowd"),
                pd.normalize_record({"id": "1", "title": "a bug"},
                                    "bugcrowd"),
                pd.normalize_record({"id": "2", "title": "b bug"},
                                    "bugcrowd")]
        self.assertEqual(len(pd.dedupe_records(rows)), 2)


class SearchTests(unittest.TestCase):
    def test_hackerone_search_builds_scoped_query(self):
        seen = []
        records = pd.search_hackerone(
            query="idor invoice", program="acme",
            fetch=fake_fetch(H1_PAYLOAD, seen))
        self.assertEqual(len(records), 2)
        url, payload = seen[0]
        self.assertTrue(url.endswith("/graphql"))
        query_string = payload["variables"]["queryString"]
        self.assertIn("team_handle:acme", query_string)
        self.assertIn("idor invoice", query_string)

    def test_hackerone_search_refuses_unbounded_scrape(self):
        with self.assertRaises(ValueError):
            pd.search_hackerone(fetch=fake_fetch(H1_PAYLOAD))

    def test_hackerone_graphql_errors_fail_loud(self):
        payload = {"errors": [{"message": "field search undefined"}]}
        with self.assertRaises(pd.PlatformUnavailable) as caught:
            pd.search_hackerone(program="acme",
                                fetch=fake_fetch(payload))
        self.assertIn("import", str(caught.exception))

    def test_bugcrowd_per_program_feed_and_relative_url(self):
        seen = []
        records = pd.search_bugcrowd(
            program="acme", fetch=fake_fetch(BUGCROWD_PAYLOAD, seen))
        self.assertEqual(len(records), 2)
        self.assertIn("/engagements/acme/crowdstream.json",
                      seen[0][0])
        self.assertIn("filter_by=disclosures", seen[0][0])
        self.assertEqual(records[0]["url"],
                         "https://bugcrowd.com/disclosures/uuid-1")

    def test_bugcrowd_query_filters_global_feed_locally(self):
        records = pd.search_bugcrowd(
            query="coupon", fetch=fake_fetch(BUGCROWD_PAYLOAD))
        self.assertEqual([r["id"] for r in records], ["uuid-2"])

    def test_bugcrowd_paging_stops_at_limit(self):
        calls = []

        def fetch(url, payload=None, timeout=20):
            calls.append(url)
            page = len(calls)
            return {"results": [
                {"id": f"p{page}-{i}", "title": f"bug {page} {i}"}
                for i in range(10)]}

        records = pd.search_bugcrowd(program="acme", limit=15,
                                     fetch=fetch)
        self.assertEqual(len(records), 15)
        self.assertEqual(len(calls), 2)

    def test_intigriti_search_refuses_without_credentials(self):
        with self.assertRaises(pd.PlatformUnavailable) as caught:
            pd.search_intigriti(program="acme")
        message = str(caught.exception)
        self.assertIn("no unauthenticated", message)
        self.assertIn("import", message)

    def test_limit_is_capped(self):
        with self.assertRaises(ValueError):
            pd.search_bugcrowd(program="acme", limit=500,
                              fetch=fake_fetch(BUGCROWD_PAYLOAD))

    def test_bad_program_handle_rejected(self):
        with self.assertRaises(ValueError):
            pd.search_hackerone(program="acme/../admin",
                                fetch=fake_fetch(H1_PAYLOAD))


class FetchFailureTests(unittest.TestCase):
    def test_http_403_fails_loud_with_import_hint(self):
        error = HTTPError("https://example.test", 403, "no", {}, None)
        with mock.patch.object(pd.urllib.request, "urlopen",
                               side_effect=error):
            with self.assertRaises(pd.PlatformUnavailable) as caught:
                pd.fetch_json("https://example.test/feed.json")
        self.assertIn("403", str(caught.exception))
        self.assertIn("credentials", str(caught.exception))

    def test_unreachable_fails_loud(self):
        with mock.patch.object(pd.urllib.request, "urlopen",
                               side_effect=URLError("dns fail")):
            with self.assertRaises(pd.PlatformUnavailable):
                pd.fetch_json("https://example.test/feed.json")

    def test_non_json_fails_loud(self):
        response = io.BytesIO(b"<html>login page</html>")
        response.__enter__ = lambda s: s
        response.__exit__ = lambda s, *a: False
        with mock.patch.object(pd.urllib.request, "urlopen",
                               return_value=response):
            with self.assertRaises(pd.PlatformUnavailable) as caught:
                pd.fetch_json("https://example.test/feed.json")
        self.assertIn("did not return JSON", str(caught.exception))

    def test_no_auth_header_is_ever_sent(self):
        captured = {}

        class Response(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def urlopen(request, timeout=20):
            captured["headers"] = dict(request.header_items())
            return Response(b'{"results": []}')

        with mock.patch.object(pd.urllib.request, "urlopen",
                               side_effect=urlopen):
            pd.fetch_json("https://example.test/feed.json")
        names = {name.lower() for name in captured["headers"]}
        self.assertNotIn("authorization", names)
        self.assertNotIn("cookie", names)


class ImportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        path = self.dir / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_import_json_envelope(self):
        path = self.write("export.json", json.dumps({"records": [
            {"id": "1", "title": "IDOR on invoice export",
             "severity": "high"},
            {"id": "2"},
        ]}))
        records, skipped = pd.import_records(path, "intigriti",
                                             program="acme")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["source"], "manual-import")
        self.assertEqual(len(skipped), 1)
        self.assertEqual(skipped[0]["row"], 2)

    def test_import_csv_with_loose_headers(self):
        path = self.write(
            "known.csv",
            "Report ID,Title,Severity,Status\n"
            "42,Stored XSS in profile bio,Medium,Resolved\n"
            "43,SSRF in webhook fetch,High,Triaged\n")
        records, skipped = pd.import_records(path, "bugcrowd")
        self.assertEqual(skipped, [])
        self.assertEqual([r["id"] for r in records], ["42", "43"])
        self.assertEqual(records[0]["status"], "Resolved")

    def test_import_jsonl(self):
        path = self.write(
            "known.jsonl",
            '{"id": "1", "title": "JWT auth bypass"}\n'
            '{"id": "2", "title": "SQL injection in search"}\n')
        records, _ = pd.import_records(path, "hackerone")
        self.assertEqual(len(records), 2)

    def test_empty_import_is_an_error_not_novelty(self):
        path = self.write("empty.json", "[]")
        with self.assertRaises(ValueError) as caught:
            pd.import_records(path, "intigriti")
        self.assertIn("zero usable records", str(caught.exception))

    def test_malformed_import_is_an_error(self):
        path = self.write("bad.json", "{not json")
        with self.assertRaises(ValueError):
            pd.import_records(path, "intigriti")

    def test_save_and_load_round_trip(self):
        records, _ = pd.import_records(
            self.write("in.json", json.dumps(
                [{"id": "9", "title": "Coupon race condition"}])),
            "bugcrowd", program="acme")
        out = self.dir / "records.json"
        pd.save_records(out, records, "bugcrowd")
        loaded = pd.load_records(out)
        self.assertEqual(loaded[0]["title"],
                         "Coupon race condition")
        self.assertIn("Coupon", loaded[0]["text"])

    def test_load_empty_records_refused(self):
        path = self.write("records.json",
                          json.dumps({"records": []}))
        with self.assertRaises(ValueError):
            pd.load_records(path)


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.records = pd.search_hackerone(
            program="acme", fetch=fake_fetch(H1_PAYLOAD))
        self.records += pd.search_bugcrowd(
            program="acme", fetch=fake_fetch(BUGCROWD_PAYLOAD))

    def test_close_candidate_scores_as_dupe(self):
        result = pd.check_candidate(
            "changing the invoice id lets me download other users "
            "invoices, missing authorization", self.records)
        self.assertIn(result["band"],
                      ("likely-dupe", "possible-dupe"))
        top = result["neighbours"][0]
        self.assertEqual(top["meta"]["platform"], "hackerone")
        self.assertIn("broken-access-control",
                      top["shared_concepts"])
        self.assertEqual(result["corpus_size"], 4)
        self.assertIn("Undisclosed", result["caveat"])

    def test_unrelated_candidate_is_likely_novel_with_caveat(self):
        result = pd.check_candidate(
            "bluetooth pairing accepts a zero passkey on the "
            "companion headset firmware", self.records)
        self.assertEqual(result["band"], "likely-novel")
        self.assertIn("not proof", result["caveat"])

    def test_exact_title_match_flagged(self):
        result = pd.check_candidate(
            "Stored XSS in admin comment moderation queue",
            self.records)
        self.assertTrue(result["neighbours"][0]
                        ["exact_title_match"])

    def test_empty_corpus_refused(self):
        with self.assertRaises(ValueError):
            pd.check_candidate("anything", [])


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            code = pd.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_platforms_command(self):
        code, out, _ = self.run_cli(["platforms"])
        self.assertEqual(code, 0)
        self.assertIn("intigriti: import only", out)
        self.assertIn("hackerone: public search", out)

    def test_intigriti_search_cli_exits_3(self):
        code, _out, err = self.run_cli(
            ["search", "--platform", "intigriti",
             "--program", "acme"])
        self.assertEqual(code, 3)
        self.assertIn("platform unavailable", err)

    def test_import_then_check_cli(self):
        export = self.dir / "known.csv"
        export.write_text(
            "id,title,severity\n"
            "1,IDOR invoice download other users,high\n"
            "2,Stored XSS comment moderation,medium\n",
            encoding="utf-8")
        records_file = self.dir / "records.json"
        code, out, _ = self.run_cli(
            ["import", "--platform", "intigriti",
             "--file", str(export), "--out", str(records_file)])
        self.assertEqual(code, 0)
        self.assertIn("2 known-issue records", out)

        code, out, _ = self.run_cli(
            ["check", "--records", str(records_file),
             "--candidate",
             "idor in invoice download reads other users invoices"])
        self.assertEqual(code, 1)
        self.assertIn("Band:", out)

        code, out, _ = self.run_cli(
            ["check", "--records", str(records_file), "--json",
             "--candidate",
             "bluetooth headset firmware zero passkey pairing"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["band"], "likely-novel")

    def test_check_import_on_the_fly(self):
        export = self.dir / "known.json"
        export.write_text(json.dumps(
            [{"id": "1", "title": "SSRF webhook metadata fetch"}]),
            encoding="utf-8")
        code, _out, _err = self.run_cli(
            ["check", "--import", str(export),
             "--platform", "bugcrowd",
             "--candidate", "ssrf through webhook url fetch to "
                            "metadata endpoint"])
        self.assertEqual(code, 1)

    def test_bad_input_exits_2(self):
        code, _out, err = self.run_cli(
            ["import", "--platform", "bugcrowd",
             "--file", str(self.dir / "missing.json")])
        self.assertEqual(code, 2)
        self.assertIn("bad input", err)


if __name__ == "__main__":
    unittest.main()
