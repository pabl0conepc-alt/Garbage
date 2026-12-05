"""Testes offline de acompanhamento e correlação de pipelines CI/CD."""

import unittest

from garbage_intel.cicd_audit import correlate_ci_pipelines, track_ci_pipelines
from garbage_intel.errors import ValidationError

LOOSE = """name: ci
on: [push]
jobs:
  test:
    steps:
      - uses: actions/checkout@v4
"""

TIGHT = """name: ci
on: [push]
permissions:
  contents: read
jobs:
  test:
    steps:
      - uses: actions/checkout@1111111111111111111111111111111111111111
"""


class TrackTests(unittest.TestCase):
    def test_new_and_resolved_between_snapshots(self):
        result = track_ci_pipelines([
            {"label": "before", "workflows": {"ci.yml": LOOSE}},
            {"label": "after", "workflows": {"ci.yml": TIGHT}},
        ])
        self.assertEqual(result["counts"]["snapshots"], 2)
        self.assertEqual(result["counts"]["new"], 0)
        self.assertEqual(result["counts"]["resolved"], 2)
        self.assertEqual(
            [(item["label"], item["findings"]) for item in result["snapshots"]],
            [("before", 2), ("after", 0)],
        )
        self.assertIn("resolved_findings", result["reason_codes"])
        self.assertEqual(result, track_ci_pipelines([
            {"label": "before", "workflows": {"ci.yml": LOOSE}},
            {"label": "after", "workflows": {"ci.yml": TIGHT}},
        ]))

    def test_single_snapshot_and_accepts_list_form(self):
        result = track_ci_pipelines([
            {"workflows": [{"path": "ci.yml", "content": LOOSE}]},
        ])
        self.assertEqual(result["snapshots"][0]["label"], "snapshot-1")
        self.assertIn("single_snapshot", result["reason_codes"])
        self.assertIn("findings_present", result["reason_codes"])

    def test_rejects_bad_shapes(self):
        for bad in (None, "text", [{"workflows": 1}]):
            with self.assertRaises(ValidationError):
                track_ci_pipelines(bad)


class CorrelateTests(unittest.TestCase):
    def test_links_changed_paths_by_file_and_by_reference(self):
        result = correlate_ci_pipelines(
            {"ci.yml": "on: [push]\nsteps:\n  - run: pytest src/app.py\n"},
            ["src/app.py", "docs/readme.md"],
        )
        self.assertEqual(result["counts"]["affected"], 1)
        self.assertEqual(result["matches"][0]["path"], "ci.yml")
        self.assertEqual(result["matches"][0]["changed_paths"], ["src/app.py"])
        self.assertEqual(result["unaffected"], [])

    def test_unreferenced_workflow_is_not_affected(self):
        result = correlate_ci_pipelines({"deploy.yml": "on: [push]\n"}, ["src/app.py"])
        self.assertEqual(result["counts"]["affected"], 0)
        self.assertEqual(result["unaffected"], ["deploy.yml"])
        self.assertIn("no_affected_workflows", result["reason_codes"])

    def test_rejects_bad_shapes(self):
        with self.assertRaises(ValidationError):
            correlate_ci_pipelines({"ci.yml": LOOSE}, None)
        with self.assertRaises(ValidationError):
            correlate_ci_pipelines({"ci.yml": 1}, ["a.py"])


    def test_correlates_yaml_style_mapping_with_bool_key(self):
        result = correlate_ci_pipelines(
            {"ci.yml": {True: ["push"], "name": "ci"}}, ["ci.yml"]
        )
        self.assertEqual(result["counts"]["affected"], 1)


if __name__ == "__main__":
    unittest.main()
