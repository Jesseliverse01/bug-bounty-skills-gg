import unittest

from check import validate


class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.data = {"project": {"name": "demo", "version": "1.0.0",
                                 "requires-python": ">=3.10"}}

    def test_valid(self):
        self.assertEqual(validate(self.data), [])

    def test_matching_tags(self):
        for tag in ("1.0.0", "v1.0.0"):
            self.assertEqual(validate(self.data, tag), [])

    def test_mismatch(self):
        self.assertTrue(validate(self.data, "v2.0.0"))

    def test_missing_project(self):
        self.assertTrue(validate({}))

    def test_missing_fields(self):
        for key in self.data["project"]:
            copy = self.data["project"].copy()
            del copy[key]
            self.assertTrue(validate({"project": copy}))

    def test_bad_versions(self):
        for version in (None, 1, "1.0", "01.0.0", "1.0.0rc1"):
            self.data["project"]["version"] = version
            self.assertTrue(validate(self.data))

    def test_empty_name(self):
        self.data["project"]["name"] = " "
        self.assertTrue(validate(self.data))

    def test_invalid_names(self):
        for name in ("bad name", ".demo", "demo/", "demo-", "demo\n"):
            self.data["project"]["name"] = name
            self.assertTrue(validate(self.data), name)

    def test_invalid_specifiers(self):
        for spec in ("three", "=>3.10", ">=3.*", "3.10"):
            self.data["project"]["requires-python"] = spec
            self.assertTrue(validate(self.data), spec)

    def test_compound_specifier(self):
        self.data["project"].update({"name": "demo_lib.tools-2",
                                     "requires-python": ">=3.10,!=3.11.*,<4"})
        self.assertEqual(validate(self.data), [])

    def test_dynamic_conflict(self):
        self.data["project"]["dynamic"] = ["version"]
        self.assertTrue(validate(self.data))

    def test_invalid_dynamic(self):
        self.data["project"]["dynamic"] = [123]
        self.assertTrue(validate(self.data))
