#!/usr/bin/env python3
"""Unit tests for scopeguard. Stdlib unittest, dummy strings only.

Run: python3 -m unittest test_scopeguard -v   (from this directory)
"""
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scopeguard import Scope, ScopeError  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def scope(text):
    return Scope.from_text(text)


class TestExactAndWildcard(unittest.TestCase):
    def test_exact_host_in(self):
        self.assertTrue(scope("example.com").check("example.com").allowed)

    def test_subdomain_not_automatically_in(self):
        d = scope("example.com").check("api.example.com")
        self.assertFalse(d.allowed)

    def test_wildcard_matches_subdomain_any_depth(self):
        s = scope("*.example.com")
        self.assertTrue(s.check("api.example.com").allowed)
        self.assertTrue(s.check("a.b.example.com").allowed)

    def test_wildcard_does_not_match_apex(self):
        self.assertFalse(scope("*.example.com").check("example.com").allowed)

    def test_apex_plus_wildcard_both_in(self):
        s = scope("example.com\n*.example.com")
        self.assertTrue(s.check("example.com").allowed)
        self.assertTrue(s.check("api.example.com").allowed)

    def test_similar_hostname_rejected(self):
        s = scope("example.com\n*.example.com")
        for bad in ("evilexample.com", "example.com.evil.com",
                    "example-com.evil.com", "xexample.com",
                    "example.comx", "api.evilexample.com"):
            self.assertFalse(s.check(bad).allowed, bad)

    def test_trailing_dot_and_case_normalized(self):
        s = scope("Example.COM.")
        self.assertTrue(s.check("EXAMPLE.com.").allowed)
        self.assertTrue(s.check("https://Example.COM./x").allowed)

    def test_url_scheme_port_path_normalized(self):
        s = scope("example.com")
        self.assertTrue(
            s.check("https://example.com:8443/login?next=/home").allowed)
        self.assertTrue(s.check("example.com:8080/path").allowed)


class TestExclusionAndEmpty(unittest.TestCase):
    def test_exclusion_wins_over_wildcard(self):
        s = scope("*.example.com\n!admin.example.com")
        self.assertFalse(s.check("admin.example.com").allowed)
        self.assertTrue(s.check("api.example.com").allowed)

    def test_exclusion_wildcard_wins(self):
        s = scope("*.example.com\nexclude: *.internal.example.com")
        self.assertFalse(s.check("db.internal.example.com").allowed)
        self.assertTrue(s.check("api.example.com").allowed)

    def test_exclusion_wins_over_exact(self):
        s = scope("example.com\n!example.com")
        self.assertFalse(s.check("example.com").allowed)

    def test_empty_scope_denies_everything(self):
        for text in ("", "\n# only a comment\n", "!example.com"):
            self.assertFalse(scope(text).check("example.com").allowed)

    def test_scope_entry_forms_normalized(self):
        self.assertTrue(scope("https://*.example.com/").check(
            "api.example.com").allowed)
        self.assertTrue(scope("https://example.com/path").check(
            "example.com").allowed)
        self.assertTrue(scope("example.com:8443").check(
            "example.com").allowed)
        self.assertTrue(scope("::1").check("::1").allowed)

    def test_invalid_scope_line_fails_closed(self):
        with self.assertRaises(ScopeError):
            scope("example.com\nnot a host!!")
        with self.assertRaises(ScopeError):
            scope("*.com")  # wildcard over a bare TLD


class TestUrlTricks(unittest.TestCase):
    def setUp(self):
        self.s = scope("example.com\n*.example.com")

    def test_userinfo_hides_real_host(self):
        # Real host is evil.com; also the mirror form is refused.
        self.assertFalse(
            self.s.check("https://example.com@evil.com/").allowed)
        self.assertFalse(
            self.s.check("https://evil.com@example.com/").allowed)
        self.assertFalse(self.s.check("example.com@evil.com").allowed)

    def test_redirect_param_to_foreign_host_rejected(self):
        for bad in ("https://example.com/?redirect=https://evil.com/",
                    "https://example.com/?next=//evil.com/x",
                    "https://example.com/?next=evil.com",
                    "https://example.com/?host=evil.com",
                    "https://example.com/?url=https%3A%2F%2Fevil.com",
                    "https://example.com/#https://evil.com/"):
            self.assertFalse(self.s.check(bad).allowed, bad)

    def test_redirect_param_to_same_host_allowed(self):
        self.assertTrue(self.s.check(
            "https://example.com/?next=https://example.com/home").allowed)
        self.assertTrue(self.s.check(
            "https://example.com/?next=/dashboard").allowed)

    def test_bad_schemes_and_protocol_relative_rejected(self):
        for bad in ("file:///etc/passwd", "gopher://example.com/",
                    "//example.com/path", "dict://example.com/"):
            self.assertFalse(self.s.check(bad).allowed, bad)

    def test_wildcard_literal_target_rejected(self):
        self.assertFalse(self.s.check("*.example.com").allowed)

    def test_shell_metachars_rejected(self):
        for bad in ("example.com;id", "example.com|id", "$(id).example.com",
                    "example.com`id`", "exam ple.com", "example.com\nid"):
            self.assertFalse(self.s.check(bad).allowed, bad)


class TestTraversal(unittest.TestCase):
    def setUp(self):
        self.s = scope("example.com\n*.example.com")

    def test_path_traversal_rejected(self):
        for bad in ("../example.com", "../../etc/passwd", "/etc/passwd",
                    "example.com/../../etc/passwd",
                    "https://example.com/%2e%2e/%2e%2e/etc/passwd",
                    "..%2fexample.com", "example..com"):
            self.assertFalse(self.s.check(bad).allowed, bad)


class TestIpAndCidr(unittest.TestCase):
    def test_ip_in_cidr(self):
        s = scope("203.0.113.0/24")
        self.assertTrue(s.check("203.0.113.10").allowed)
        self.assertFalse(s.check("203.0.114.10").allowed)

    def test_hostname_never_matches_cidr_and_vice_versa(self):
        self.assertFalse(scope("203.0.113.0/24").check("example.com").allowed)
        self.assertFalse(scope("example.com").check("203.0.113.10").allowed)

    def test_cidr_target_must_fit_inside_scope(self):
        s = scope("203.0.113.0/24")
        self.assertTrue(s.check("203.0.113.0/25").allowed)
        self.assertFalse(s.check("203.0.112.0/23").allowed)  # larger
        self.assertFalse(s.check("0.0.0.0/0").allowed)

    def test_cidr_target_overlapping_exclusion_rejected(self):
        s = scope("203.0.113.0/24\n!203.0.113.128/25")
        self.assertFalse(s.check("203.0.113.0/24").allowed)
        self.assertTrue(s.check("203.0.113.0/25").allowed)
        self.assertFalse(s.check("203.0.113.200").allowed)

    def test_metadata_ip_denied_by_default(self):
        for text in ("example.com", "169.254.0.0/16", "0.0.0.0/0"):
            self.assertFalse(
                scope(text).check("169.254.169.254").allowed, text)

    def test_metadata_ip_allowed_only_when_exact(self):
        self.assertTrue(
            scope("169.254.169.254").check("169.254.169.254").allowed)
        # Exact inclusion still loses to an exclusion.
        s = scope("169.254.169.254\n!169.254.169.254")
        self.assertFalse(s.check("169.254.169.254").allowed)

    def test_loopback_and_localhost_denied_by_default(self):
        s = scope("127.0.0.0/8\n*.example.com")
        self.assertFalse(s.check("127.0.0.1").allowed)
        self.assertFalse(s.check("localhost").allowed)
        self.assertFalse(s.check("app.localhost").allowed)
        self.assertTrue(scope("127.0.0.1").check("127.0.0.1").allowed)
        self.assertTrue(scope("localhost").check("localhost").allowed)

    def test_noncanonical_ip_spellings_rejected(self):
        s = scope("169.254.169.254\n203.0.113.0/24")
        for bad in ("2852039166", "0xa9fea9fe", "0177254200376",
                    "169.254.43518", "203.0.113.010"):
            self.assertFalse(s.check(bad).allowed, bad)

    def test_ipv4_mapped_metadata_rejected(self):
        s = scope("0.0.0.0/0\n::/0")
        self.assertFalse(s.check("::ffff:169.254.169.254").allowed)
        self.assertFalse(
            s.check("https://[::ffff:a9fe:a9fe]/").allowed)

    def test_ipv6_cidr(self):
        s = scope("2001:db8::/32")
        self.assertTrue(s.check("2001:db8::1").allowed)
        self.assertTrue(s.check("https://[2001:db8::1]:8443/").allowed)
        self.assertFalse(s.check("2001:db9::1").allowed)


class TestHostLists(unittest.TestCase):
    def test_list_all_in(self):
        s = scope("*.example.com\nexample.com")
        ds = s.check_many(["example.com", "api.example.com"])
        self.assertTrue(all(d.allowed for d in ds))

    def test_list_one_out_rejects_whole_list(self):
        s = scope("*.example.com")
        ds = s.check_many(["api.example.com", "evil.com",
                           "www.example.com"])
        self.assertFalse(all(d.allowed for d in ds))
        self.assertEqual([d.allowed for d in ds], [True, False, True])

    def test_empty_list_denied(self):
        ds = scope("example.com").check_many([])
        self.assertFalse(ds[0].allowed)


class TestCli(unittest.TestCase):
    def run_cli(self, args, scope_text="example.com\n*.example.com\n"
                                     "!admin.example.com\n"):
        with tempfile.TemporaryDirectory() as td:
            scope_file = os.path.join(td, "scope.txt")
            with open(scope_file, "w") as fh:
                fh.write(scope_text)
            argv = [sys.executable, os.path.join(HERE, "scopeguard.py")]
            argv += [a.replace("{scope}", scope_file)
                     .replace("{td}", td) for a in args]
            # hosts file for list tests
            with open(os.path.join(td, "hosts.txt"), "w") as fh:
                fh.write("api.example.com\nevil.com\n")
            return subprocess.run(argv, capture_output=True, text=True)

    def test_cli_in_scope_exit_0_with_reason(self):
        r = self.run_cli(["check", "api.example.com", "--scope", "{scope}"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("IN-SCOPE api.example.com", r.stdout)

    def test_cli_out_of_scope_exit_3_with_reason(self):
        r = self.run_cli(["check", "admin.example.com",
                          "--scope", "{scope}"])
        self.assertEqual(r.returncode, 3)
        self.assertIn("OUT-OF-SCOPE", r.stderr)
        self.assertIn("excluded", r.stderr)
        self.assertIn("'!admin.example.com'", r.stderr)

    def test_cli_empty_scope_exit_3(self):
        r = self.run_cli(["check", "example.com", "--scope", "{scope}"],
                         scope_text="# nothing\n")
        self.assertEqual(r.returncode, 3)
        self.assertIn("empty", r.stderr)

    def test_cli_missing_scope_file_exit_2(self):
        r = self.run_cli(["check", "example.com", "--scope",
                          "{td}/nope.txt"])
        self.assertEqual(r.returncode, 2)

    def test_cli_targets_file_one_out_exit_3(self):
        r = self.run_cli(["check", "--targets-file", "{td}/hosts.txt",
                          "--scope", "{scope}"])
        self.assertEqual(r.returncode, 3)
        self.assertIn("IN-SCOPE api.example.com", r.stdout)
        self.assertIn("OUT-OF-SCOPE evil.com", r.stderr)

    def test_cli_check_list_and_comma_list(self):
        r = self.run_cli(["check-list", "{td}/hosts.txt",
                          "--scope", "{scope}"])
        self.assertEqual(r.returncode, 3)
        r = self.run_cli(["check", "api.example.com,evil.com",
                          "--scope", "{scope}"])
        self.assertEqual(r.returncode, 3)
        r = self.run_cli(["check", "api.example.com,www.example.com",
                          "--scope", "{scope}"])
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
