"""Tests for the offline, deterministic world-map builder."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "build_world_map.py"

LAND = {
    "type": "FeatureCollection",
    "features": [
        {
            "type": "Feature",
            "geometry": {
                "type": "Polygon",
                "coordinates": [[[-10, -5], [10, -5], [10, 5], [-10, 5], [-10, -5]]],
            },
        },
        {
            "type": "Feature",
            "geometry": {
                "type": "MultiPolygon",
                "coordinates": [
                    [[[170, 80], [180, 80], [180, 90], [170, 90], [170, 80]]]
                ],
            },
        },
        {"type": "Feature", "geometry": None},
        {"type": "Feature", "geometry": {"type": "Point", "coordinates": [0, 0]}},
    ],
}
BORDERS = {
    "type": "FeatureCollection",
    "features": [
        {
            "type": "Feature",
            "geometry": {"type": "LineString", "coordinates": [[0, 0], [1, 1]]},
        },
        {
            "type": "Feature",
            "geometry": {
                "type": "MultiLineString",
                "coordinates": [[[-1, -1], [0, 0]], [[2, 2], [3, 3]]],
            },
        },
    ],
}

LAND_PATH = "M170 95L190 95L190 85L170 85L170 95Z" + "M350 10L360 10L360 0L350 0L350 10Z"
BORDER_PATH = "M180 90L181 89" + "M179 91L180 90M182 88L183 87"


class WorldMapToolTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.land = self.directory / "ne_110m_land.geojson"
        self.borders = self.directory / "ne_110m_admin_0_boundary_lines_land.geojson"
        self.output = self.directory / "nested" / "world.json"
        self.manifest = Path(f"{self.output}.manifest.json")
        self.write(self.land, LAND)
        self.write(self.borders, BORDERS)

    def write(self, path, document):
        path.write_text(json.dumps(document), encoding="utf-8")

    def run_tool(self, *flags, land=None, borders=None, output=None, seed=None):
        environment = os.environ.copy()
        if seed is not None:
            environment["PYTHONHASHSEED"] = seed
        return subprocess.run(
            [
                sys.executable,
                str(TOOL),
                str(land or self.land),
                str(borders or self.borders),
                str(output or self.output),
                *flags,
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=environment,
            check=False,
        )

    def test_builds_projected_paths_and_hash_manifest(self):
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)

        payload = self.output.read_bytes()
        data = json.loads(payload)
        self.assertEqual(data["width"], 360)
        self.assertEqual(data["height"], 180)
        self.assertEqual(data["land"], LAND_PATH)
        self.assertEqual(data["borders"], BORDER_PATH)
        self.assertIn("Natural Earth", data["source"])
        self.assertIn("equirectangular", data["projection"])
        self.assertTrue(payload.startswith(b'{"borders":'))  # canonical key order
        self.assertTrue(payload.endswith(b"}\n"))

        manifest = json.loads(self.manifest.read_bytes())
        self.assertEqual(manifest["algorithm"], "sha256")
        self.assertEqual(manifest["version"], 1)
        self.assertEqual(manifest["output"]["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(manifest["output"]["bytes"], len(payload))
        self.assertEqual(manifest["output"]["name"], "world.json")
        self.assertEqual(
            [(item["role"], item["name"], item["sha256"]) for item in manifest["sources"]],
            [
                (
                    role,
                    path.name,
                    hashlib.sha256(path.read_bytes()).hexdigest(),
                )
                for role, path in (("land", self.land), ("borders", self.borders))
            ],
        )
        self.assertEqual(manifest["geometry"]["land"]["features"], 2)
        self.assertEqual(manifest["geometry"]["land"]["skipped"], 2)
        self.assertEqual(manifest["geometry"]["borders"]["features"], 2)
        self.assertEqual(manifest["geometry"]["land"]["paths"], 2)
        self.assertEqual(manifest["geometry"]["borders"]["paths"], 3)
        self.assertEqual(manifest["geometry"]["land"]["characters"], len(LAND_PATH))
        self.assertNotIn("created", manifest)
        self.assertNotIn("timestamp", manifest)
        self.assertNotIn(str(self.directory), self.manifest.read_text(encoding="utf-8"))

    def test_output_and_manifest_are_deterministic(self):
        first = self.run_tool(seed="1")
        self.assertEqual(first.returncode, 0, first.stderr)
        output_bytes, manifest_bytes = self.output.read_bytes(), self.manifest.read_bytes()

        second = self.run_tool(seed="777")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(self.output.read_bytes(), output_bytes)
        self.assertEqual(self.manifest.read_bytes(), manifest_bytes)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(list(self.output.parent.glob(".*.tmp")), [])

    def test_missing_sources_fail_cleanly_without_output(self):
        absent = self.directory / "absent.geojson"
        result = self.run_tool(land=absent)
        self.assertEqual(result.returncode, 2)
        self.assertIn("missing source", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(self.output.exists())
        self.assertFalse(self.manifest.exists())

        absent_borders = self.directory / "absent-borders.geojson"
        result = self.run_tool(borders=absent_borders)
        self.assertEqual(result.returncode, 2)
        self.assertIn("missing source", result.stderr)
        self.assertFalse(self.output.exists())

    def test_invalid_inputs_are_rejected(self):
        cases = {
            "invalid JSON": lambda path: path.write_text("{nope", encoding="utf-8"),
            "missing features": lambda path: self.write(path, {"type": "FeatureCollection"}),
            "string coordinate": lambda path: self.write(
                path,
                {
                    "type": "FeatureCollection",
                    "features": [
                        {"geometry": {"type": "LineString", "coordinates": [["0", 0], [1, 1]]}}
                    ],
                },
            ),
            "out of range": lambda path: self.write(
                path,
                {
                    "type": "FeatureCollection",
                    "features": [
                        {"geometry": {"type": "LineString", "coordinates": [[0, 0], [200, 1]]}}
                    ],
                },
            ),
            "non-finite number": lambda path: path.write_text(
                '{"features":[{"geometry":{"type":"LineString",'
                '"coordinates":[[0,0],[NaN,1]]}}]}',
                encoding="utf-8",
            ),
            "invalid ring": lambda path: self.write(
                path,
                {
                    "type": "FeatureCollection",
                    "features": [
                        {"geometry": {"type": "Polygon", "coordinates": [[[0, 0]]]}}
                    ],
                },
            ),
        }
        for label, mutate in cases.items():
            with self.subTest(label=label):
                mutate(self.land)
                result = self.run_tool()
                self.assertEqual(result.returncode, 2)
                self.assertIn("build_world_map:", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertFalse(self.output.exists())
                self.assertFalse(self.manifest.exists())
                self.write(self.land, LAND)

        result = self.run_tool(output=self.land)
        self.assertEqual(result.returncode, 2)
        self.assertIn("must not overwrite a source", result.stderr)
        self.assertEqual(json.loads(self.land.read_text(encoding="utf-8")), LAND)

        result = self.run_tool("--manifest", str(self.borders))
        self.assertEqual(result.returncode, 2)
        self.assertIn("manifest must not overwrite", result.stderr)
        self.assertEqual(json.loads(self.borders.read_text(encoding="utf-8")), BORDERS)

    def test_empty_collections_and_negative_zero(self):
        empty = self.directory / "empty.geojson"
        self.write(empty, {"type": "FeatureCollection", "features": []})
        result = self.run_tool(land=empty)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.output.read_text(encoding="utf-8"))["land"], "")

        tiny = {
            "type": "FeatureCollection",
            "features": [
                {
                    "geometry": {
                        "type": "LineString",
                        "coordinates": [[-0.001, -0.001], [0, 0]],
                    }
                }
            ],
        }
        self.write(self.land, tiny)
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual(data["land"], "M180 90L180 90Z")
        self.assertNotIn("-0", data["land"])
        self.assertNotIn("-0", data["borders"])

    def test_manifest_options(self):
        result = self.run_tool("--no-manifest")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.output.exists())
        self.assertFalse(self.manifest.exists())

        custom = self.directory / "checksums.json"
        result = self.run_tool("--manifest", str(custom))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(custom.is_file())
        self.assertFalse(self.manifest.exists())
        self.assertEqual(json.loads(custom.read_text())["output"]["name"], "world.json")

        result = self.run_tool("--manifest", str(custom), "--no-manifest")
        self.assertEqual(result.returncode, 2)
        self.assertIn("mutually exclusive", result.stderr)


if __name__ == "__main__":
    unittest.main()
