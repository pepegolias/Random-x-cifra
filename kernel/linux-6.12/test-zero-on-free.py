#!/usr/bin/env python3
import runpy
import subprocess
import unittest
from pathlib import Path

checker = runpy.run_path(str(Path(__file__).with_name("check-zero-on-free.py")))
boot_result, probe = (checker[key] for key in ("boot_result", "probe"))
on = "mem auto-init: stack:all(zero), heap alloc:off, heap free:on\n"
off = "mem auto-init: stack:all(zero), heap alloc:on, heap free:off\n"

class BootVerification(unittest.TestCase):
    def call(self, *answers):
        calls = []
        def run(argv, **options):
            calls.append(argv[0])
            answer = answers[len(calls) - 1]
            if isinstance(answer, Exception):
                raise answer
            code, output = answer
            return subprocess.CompletedProcess(argv, code, output, "")
        return probe(run), calls

    def test_exact_enabled(self):
        self.assertEqual(self.call((0, on)), (("on", "dmesg"), ["dmesg"]))

    def test_exact_disabled(self):
        self.assertEqual(self.call((0, off)), (("off", "dmesg"), ["dmesg"]))

    def test_fallback_for_rotated_ring(self):
        self.assertEqual(self.call((0, ""), (0, on)),
                         (("on", "journalctl"), ["dmesg", "journalctl"]))

    def test_permission_denied_and_missing_journal(self):
        self.assertEqual(self.call((1, on), FileNotFoundError()),
                         ((None, None), ["dmesg", "journalctl"]))

    def test_timed_out(self):
        self.assertEqual(self.call(subprocess.TimeoutExpired("dmesg", 10), (0, off)),
                         (("off", "journalctl"), ["dmesg", "journalctl"]))

    def test_conflict_cannot_pass(self):
        self.assertEqual(self.call((0, on + off)), (("conflict", "dmesg"), ["dmesg"]))

    def test_cmdline_text_is_not_effective_evidence(self):
        self.assertIsNone(boot_result("Kernel command line: init_on_free=1\n"))

    def test_similar_log_lines_do_not_pass(self):
        self.assertIsNone(boot_result("mem auto-init: warning: heap free:on\n"))

if __name__ == "__main__":
    unittest.main()
