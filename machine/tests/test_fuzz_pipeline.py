import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import fuzz_pipeline as fp  # noqa: E402


class TestStages(unittest.TestCase):
    def test_advance_requires_artifact(self):
        state = fp.init_state("t")
        self.assertFalse(fp.advance(state, "")["ok"])
        self.assertEqual(state["stage"], "build")

    def test_full_pipeline(self):
        state = fp.init_state("t", "1.0")
        for stage in fp.STAGES[:-1]:
            self.assertTrue(fp.advance(state, f"{stage}.bin")["ok"])
        self.assertEqual(state["stage"], "done")
        self.assertFalse(fp.advance(state, "x")["ok"])
        self.assertEqual(len(fp.status(state)["completed"]), 8)


class TestTriage(unittest.TestCase):
    def test_heap_overflow_write_core(self):
        crash = fp.triage(fp.SAMPLE_ASAN, reachable="web")
        self.assertEqual(crash["bug_class"], "heap-buffer-overflow")
        self.assertEqual(crash["band"], "core")
        self.assertEqual(crash["verdict"], "report")
        self.assertEqual(crash["faulting_function"], "parse_header")

    def test_unproven_reachability_demotes(self):
        crash = fp.triage(
            "ERROR: AddressSanitizer: heap-use-after-free\n"
            "READ of size 8\n    #0 0x1 in use_it a.c:1\n")
        self.assertEqual(crash["band"], "likely")
        self.assertEqual(crash["verdict"], "report_after_reachability")

    def test_write_raises_stack_overflow(self):
        crash = fp.triage(
            "ERROR: AddressSanitizer: stack-buffer-overflow\n"
            "WRITE of size 1\n    #0 0x1 in f a.c:1\n",
            reachable="file")
        self.assertEqual(crash["band"], "core")

    def test_ubsan_weak_and_object_size(self):
        self.assertEqual(fp.triage(
            "runtime error: signed integer overflow: 1 + 2"
        )["verdict"], "note_only")
        crash = fp.triage(
            "parser.c:14: runtime error: store to address 0x5020 "
            "with insufficient space for an object of type 'char'")
        self.assertEqual(crash["bug_class"], "object-size-overflow")
        self.assertEqual(crash["band"], "likely")

    def test_discard_classes(self):
        self.assertEqual(fp.triage("Assertion failed")["verdict"],
                         "discard")
        self.assertEqual(fp.triage(
            "ERROR: AddressSanitizer: out-of-memory"
        )["verdict"], "discard")

    def test_dedupe_by_stack_hash(self):
        other = ("ERROR: AddressSanitizer: stack-buffer-overflow\n"
                 "    #0 0x2 in other b.c:2\n")
        groups = fp.dedupe([fp.SAMPLE_ASAN, fp.SAMPLE_ASAN, other])
        self.assertEqual(groups["unique"], 2)
        self.assertEqual(groups["groups"][0]["count"], 2)


if __name__ == "__main__":
    unittest.main()
