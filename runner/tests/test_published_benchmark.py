"""Recompute the published comparison from archived, normalized label lists."""
import json
import unittest
from pathlib import Path

from runner.reporting import LAB_SCANNERS, build_normalized, generate_comparison_report


ROOT = Path(__file__).resolve().parents[2]
SNAPSHOT = ROOT / "runner/tests/fixtures/lab-detections-2026-05-08.json"


class PublishedBenchmarkTest(unittest.TestCase):
    def test_published_comparison(self):
        expected = ROOT / "runner/expected-findings.json"
        servers = json.loads(expected.read_text(encoding="utf-8"))["servers"]
        detections = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
        self.assertEqual(len(servers), 11)
        labels = [label for server in servers.values() for label in server["expected_findings"]]
        self.assertEqual(len(labels), 24)
        self.assertEqual(len(set(labels)), 20)
        self.assertEqual(set(detections), set(LAB_SCANNERS))

        rows = []
        for scanner in LAB_SCANNERS:
            self.assertEqual(set(detections[scanner]), set(servers), scanner)
            for name in sorted(servers):
                detected = detections[scanner][name]
                self.assertIsInstance(detected, list, (scanner, name))
                rows.append(build_normalized(scanner, name, servers[name], detected))

        # The generator adds a fresh timestamp on each invocation.
        published = (ROOT / "results/report/comparison.md").read_text(encoding="utf-8")
        actual = generate_comparison_report(rows)
        def without_timestamp(report):
            return [line for line in report.splitlines() if not line.startswith("Generated: ")]

        self.assertEqual(without_timestamp(actual), without_timestamp(published))
