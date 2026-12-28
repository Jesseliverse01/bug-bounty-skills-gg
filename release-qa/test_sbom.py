import json
import tempfile
import unittest
from pathlib import Path

import sbom


class SbomTests(unittest.TestCase):
    def test_generate_and_verify_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            dist = td / "dist"
            dist.mkdir()
            (dist / "vulnexgg-1.0.0-py3-none-any.whl").write_bytes(b"wheel")
            (dist / "vulnexgg-1.0.0.tar.gz").write_bytes(b"sdist")
            out = td / "evidence"
            self.assertEqual(sbom.generate(dist, out), 0)
            data = json.loads((out / "sbom.cdx.json").read_text())
            self.assertEqual(data["bomFormat"], "CycloneDX")
            self.assertTrue(data["components"])
            self.assertEqual(sbom.verify(dist, out), 0)
            (dist / "vulnexgg-1.0.0.tar.gz").write_bytes(b"tampered")
            self.assertEqual(sbom.verify(dist, out), 1)

    def test_empty_dist_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "dist").mkdir()
            self.assertEqual(sbom.generate(td / "dist", td / "out"), 2)


if __name__ == "__main__":
    unittest.main()
