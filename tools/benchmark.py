"""Measure parser time and peak memory with controlled synthetic data (G-1151/G-1152).

Usage:
    python3 tools/benchmark.py --format json
    python3 tools/benchmark.py --parser entropy --sizes 1024,8192 --repeat 5
    python3 tools/benchmark.py --format csv --output /tmp/benchmark.csv

Safety: every payload is generated in memory from a fixed seed and a fixed ASCII
alphabet. The tool never reads a user file as input, resolves a URL, spawns a
process or executes input bytes. Requests above the configured size, dataset
count or repetition limits are refused before any payload is built. Reports go
to stdout or to the single path given by ``--output``.

This is an opt-in developer measurement, not a CI gate. ``tracemalloc`` counts
Python allocations only: memory allocated inside a compiled native engine is
not visible. Numbers are not a claim about production throughput.
"""

from __future__ import annotations

import argparse
import csv
import gc
import io
import json
import math
import random
import statistics
import sys
import time
import tracemalloc
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from garbage_intel import native  # noqa: E402
from garbage_intel.modules import fuzzy_hash  # noqa: E402

HARD_MAX_INPUT_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_INPUT_BYTES = 256 * 1024
MAX_DATASETS = 16
MAX_REPEAT = 10
MAX_TOTAL_BYTES = 4 * 1024 * 1024
DEFAULT_SIZES = (1024, 8192)
DEFAULT_SEED = 1151

# Fixed, printable alphabet: no bytes are taken from disk, network or user data.
SAFE_ALPHABET = b"abcdefghijklmnopqrstuvwxyz0123456789 .,:;-_"
_LABEL_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789"


class ConfigError(ValueError):
    """A CLI request exceeds a safety bound or is otherwise invalid."""


@dataclass(frozen=True, slots=True)
class Dataset:
    kind: str
    payload: Any
    requested_bytes: int
    size_bytes: int
    items: int


def _build_bytes_dataset(size: int, seed: int) -> Dataset:
    rng = random.Random(seed)
    block = bytes(rng.choice(SAFE_ALPHABET) for _ in range(min(size, 1024)))
    payload = (block * (size // len(block) + 1))[:size]
    return Dataset(
        kind="bytes",
        payload=payload,
        requested_bytes=size,
        size_bytes=len(payload),
        items=1,
    )


def _build_domain_dataset(size: int, seed: int) -> Dataset:
    """One synthetic target domain plus up to 600 synthetic candidates."""

    rng = random.Random(seed)
    count = min(600, max(1, size // 24))
    target = f"synthetic-{seed}.example"
    candidates = tuple(
        "{}-{}.example".format(
            "".join(rng.choice(_LABEL_CHARS) for _ in range(rng.randint(6, 18))),
            index % 10,
        )
        for index in range(count)
    )
    total = sum(len(value.encode("utf-8")) for value in (target, *candidates))
    return Dataset(
        kind="domain-pairs",
        payload=(target, candidates),
        requested_bytes=size,
        size_bytes=total,
        items=count,
    )


DATASETS: dict[str, Callable[[int, int], Dataset]] = {
    "bytes": _build_bytes_dataset,
    "domain-pairs": _build_domain_dataset,
}


# -- Engine callables -------------------------------------------------------
# Native callables use the real production entry points and return None when
# the optional library is absent. Fallbacks are the same Python routines the
# production modules use (entropy mirrors file_intel._entropy; the others call
# the public fallback helpers in garbage_intel.native / fuzzy_hash).


def _python_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    value = 0.0
    for count in counts.values():
        probability = count / len(data)
        value -= probability * math.log2(probability)
    return round(value, 3)


def _python_fuzzy(data: bytes) -> dict[str, Any]:
    return {"tlsh": fuzzy_hash.python_tlsh(data), "ssdeep": fuzzy_hash.python_ssdeep(data)}


def _native_domain(payload: tuple[str, tuple[str, ...]]) -> tuple[int, ...] | None:
    target, candidates = payload
    distances = [native.domain_distance(target, candidate, 2) for candidate in candidates]
    if any(value is None for value in distances):
        return None
    return tuple(int(value) for value in distances)


def _python_domain(payload: tuple[str, tuple[str, ...]]) -> tuple[int, ...]:
    target, candidates = payload
    return tuple(native.python_domain_distance(target, candidate, 2) for candidate in candidates)


def _entropy_parity(left: Any, right: Any) -> bool:
    return (
        isinstance(left, (int, float))
        and isinstance(right, (int, float))
        and abs(float(left) - float(right)) <= 0.001
    )


def _fuzzy_parity(left: Any, right: Any) -> bool:
    if not isinstance(left, dict) or not isinstance(right, dict):
        return False
    if left.get("ssdeep") != right.get("ssdeep"):
        return False
    first, second = left.get("tlsh"), right.get("tlsh")
    return first == second or first is None or second is None


def _domain_parity(left: Any, right: Any) -> bool:
    return isinstance(left, tuple) and isinstance(right, tuple) and left == right


@dataclass(frozen=True, slots=True)
class Target:
    dataset_kind: str
    native: Callable[[Any], Any]
    fallback: Callable[[Any], Any]
    parity: Callable[[Any, Any], bool]
    native_engine: str
    fallback_engine: str
    summary: str


TARGETS: dict[str, Target] = {
    "entropy": Target(
        dataset_kind="bytes",
        native=native.entropy,
        fallback=_python_entropy,
        parity=_entropy_parity,
        native_engine="c-native",
        fallback_engine="python-fallback",
        summary="byte-frequency Shannon entropy over a bounded synthetic buffer",
    ),
    "fuzzy-digests": Target(
        dataset_kind="bytes",
        native=native.fuzzy_digests,
        fallback=_python_fuzzy,
        parity=_fuzzy_parity,
        native_engine="c-native",
        fallback_engine="python-fallback",
        summary="TLSH and ssdeep over a bounded synthetic buffer",
    ),
    "domain-similarity": Target(
        dataset_kind="domain-pairs",
        native=_native_domain,
        fallback=_python_domain,
        parity=_domain_parity,
        native_engine="rust-native",
        fallback_engine="python-fallback",
        summary="bounded edit distance over synthetic domain candidates",
    ),
}


# -- Input validation -------------------------------------------------------


def _validate_max_input_bytes(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ConfigError("--max-input-bytes must be a positive integer")
    if value > HARD_MAX_INPUT_BYTES:
        raise ConfigError(
            f"--max-input-bytes {value} exceeds hard ceiling {HARD_MAX_INPUT_BYTES}"
        )
    return value


def parse_sizes(text: str, max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES) -> list[int]:
    """Parse, deduplicate and bound ``--sizes`` before any dataset is built."""

    parts = [part.strip() for part in text.split(",")]
    if not text.strip() or any(not part.isdigit() for part in parts):
        raise ConfigError("--sizes must be a comma-separated list of positive integers")
    sizes = list(dict.fromkeys(int(part) for part in parts))
    if any(size < 1 for size in sizes):
        raise ConfigError("--sizes values must be positive integers")
    if len(sizes) > MAX_DATASETS:
        raise ConfigError(f"--sizes has {len(sizes)} entries; limit is {MAX_DATASETS}")
    for size in sizes:
        if size > max_input_bytes:
            raise ConfigError(f"size {size} exceeds --max-input-bytes {max_input_bytes}")
        if size > HARD_MAX_INPUT_BYTES:
            raise ConfigError(f"size {size} exceeds hard ceiling {HARD_MAX_INPUT_BYTES}")
    if sum(sizes) > MAX_TOTAL_BYTES:
        raise ConfigError(
            f"total requested bytes {sum(sizes)} exceeds ceiling {MAX_TOTAL_BYTES}"
        )
    return sizes


def _validate_repeat(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_REPEAT:
        raise ConfigError(f"--repeat must be between 1 and {MAX_REPEAT}")
    return value


def _validate_seed(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 2**31 - 1:
        raise ConfigError("--seed must be between 0 and 2147483647")
    return value


# -- Measurement and report -------------------------------------------------


def _native_available(target: Target, seed: int) -> bool:
    probe = DATASETS[target.dataset_kind](256, seed)
    try:
        return target.native(probe.payload) is not None
    except (AttributeError, OSError, TypeError, ValueError):
        return False


def _measure(function: Callable[[Any], Any], payload: Any, repeat: int) -> dict[str, Any]:
    # One untimed warm-up keeps lazy imports and first-call caches out of the
    # measured samples. It runs on the same synthetic payload as the samples.
    function(payload)
    samples: list[dict[str, int | float]] = []
    result: Any = None
    for _ in range(repeat):
        gc.collect()
        owns_trace = not tracemalloc.is_tracing()
        if owns_trace:
            tracemalloc.start()
        started = time.perf_counter()
        try:
            result = function(payload)
        finally:
            elapsed = time.perf_counter() - started
            _, peak = tracemalloc.get_traced_memory()
            if owns_trace:
                tracemalloc.stop()
        samples.append({"seconds": round(elapsed, 6), "peak_bytes": peak})
    ordered = sorted(samples, key=lambda sample: sample["seconds"])
    return {
        "samples": samples,
        "median_seconds": round(statistics.median(item["seconds"] for item in ordered), 6),
        "min_seconds": ordered[0]["seconds"],
        "max_seconds": ordered[-1]["seconds"],
        "peak_bytes": max(sample["peak_bytes"] for sample in samples),
        "_result": result,
    }


def _engine_label(target: Target, engine: str, result: Any) -> str:
    if isinstance(result, dict) and isinstance(result.get("engine"), str):
        return result["engine"]
    return target.native_engine if engine == "native" else target.fallback_engine


def _public_stats(target: Target, engine: str, run: dict[str, Any]) -> dict[str, Any]:
    return {
        "engine": _engine_label(target, engine, run["_result"]),
        "available": True,
        "median_seconds": run["median_seconds"],
        "min_seconds": run["min_seconds"],
        "max_seconds": run["max_seconds"],
        "peak_bytes": run["peak_bytes"],
        "samples": run["samples"],
    }


def build_report(
    parsers: list[str], sizes: list[int], repeat: int, max_input_bytes: int, seed: int
) -> dict[str, Any]:
    """Run the requested targets and return a JSON-serialisable report."""

    unknown = [name for name in parsers if name not in TARGETS]
    if unknown:
        raise ConfigError(f"unknown parser(s): {', '.join(unknown)}")
    max_input_bytes = _validate_max_input_bytes(max_input_bytes)
    sizes = parse_sizes(",".join(str(size) for size in sizes), max_input_bytes)
    repeat = _validate_repeat(repeat)
    seed = _validate_seed(seed)

    results: list[dict[str, Any]] = []
    for name in parsers:
        target = TARGETS[name]
        native_ok = _native_available(target, seed)
        for size in sizes:
            dataset = DATASETS[target.dataset_kind](size, seed)
            entry: dict[str, Any] = {
                "parser": name,
                "dataset": {
                    "kind": dataset.kind,
                    "requested_bytes": dataset.requested_bytes,
                    "size_bytes": dataset.size_bytes,
                    "items": dataset.items,
                },
                "engines": {},
                "comparison": None,
            }
            fallback_run = _measure(target.fallback, dataset.payload, repeat)
            entry["engines"]["fallback"] = _public_stats(target, "fallback", fallback_run)
            if native_ok:
                native_run = _measure(target.native, dataset.payload, repeat)
                entry["engines"]["native"] = _public_stats(target, "native", native_run)
                native_stats = entry["engines"]["native"]
                baseline = entry["engines"]["fallback"]
                speedup = (
                    round(baseline["median_seconds"] / native_stats["median_seconds"], 3)
                    if native_stats["median_seconds"] > 0
                    else None
                )
                peak_ratio = (
                    round(native_stats["peak_bytes"] / baseline["peak_bytes"], 3)
                    if baseline["peak_bytes"] > 0
                    else None
                )
                entry["comparison"] = {
                    "parity": target.parity(native_run["_result"], fallback_run["_result"]),
                    "speedup": speedup,
                    "peak_ratio": peak_ratio,
                }
            else:
                entry["note"] = "native-engine-unavailable"
            results.append(entry)

    return {
        "tool": "benchmark",
        "schema_version": 1,
        "seed": seed,
        "repeat": repeat,
        "limits": {
            "max_input_bytes": max_input_bytes,
            "hard_max_input_bytes": HARD_MAX_INPUT_BYTES,
            "max_datasets": MAX_DATASETS,
            "max_total_bytes": MAX_TOTAL_BYTES,
        },
        "native_engines": native.native_status()["engines"],
        "results": results,
    }


CSV_FIELDS = (
    "parser",
    "dataset_kind",
    "requested_bytes",
    "size_bytes",
    "items",
    "engine",
    "available",
    "median_seconds",
    "min_seconds",
    "max_seconds",
    "peak_bytes",
    "samples",
    "parity",
    "speedup",
    "peak_ratio",
    "note",
)


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def render_csv(report: dict[str, Any]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS)
    writer.writeheader()
    for entry in report["results"]:
        for engine in ("native", "fallback"):
            stats = entry["engines"].get(engine)
            comparison = entry["comparison"] or {}
            native_row = engine == "native"
            writer.writerow(
                {
                    "parser": entry["parser"],
                    "dataset_kind": entry["dataset"]["kind"],
                    "requested_bytes": entry["dataset"]["requested_bytes"],
                    "size_bytes": entry["dataset"]["size_bytes"],
                    "items": entry["dataset"]["items"],
                    "engine": (
                        TARGETS[entry["parser"]].native_engine
                        if stats is None
                        else stats["engine"]
                    ),
                    "available": stats is not None,
                    "median_seconds": stats["median_seconds"] if stats else "",
                    "min_seconds": stats["min_seconds"] if stats else "",
                    "max_seconds": stats["max_seconds"] if stats else "",
                    "peak_bytes": stats["peak_bytes"] if stats else "",
                    "samples": len(stats["samples"]) if stats else 0,
                    "parity": comparison.get("parity", "") if native_row else "",
                    "speedup": comparison.get("speedup", "") if native_row else "",
                    "peak_ratio": comparison.get("peak_ratio", "") if native_row else "",
                    "note": entry.get("note", ""),
                }
            )
    return buffer.getvalue()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark local parsers with deterministic synthetic datasets."
    )
    parser.add_argument(
        "--parser",
        action="append",
        choices=sorted(TARGETS),
        help="parser to run; repeat for several, default is all",
    )
    parser.add_argument(
        "--sizes",
        default=",".join(str(size) for size in DEFAULT_SIZES),
        help=f"comma-separated requested sizes in bytes (default: {DEFAULT_SIZES})",
    )
    parser.add_argument("--repeat", type=int, default=3, help=f"runs per sample (1-{MAX_REPEAT})")
    parser.add_argument(
        "--max-input-bytes",
        type=int,
        default=DEFAULT_MAX_INPUT_BYTES,
        help=f"ceiling for any requested size (default: {DEFAULT_MAX_INPUT_BYTES})",
    )
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="deterministic seed")
    parser.add_argument("--format", choices=("json", "csv"), default="json")
    parser.add_argument("--output", default="-", help="report path, or - for stdout")
    parser.add_argument(
        "--list-parsers", action="store_true", help="print parser names and exit"
    )
    args = parser.parse_args(argv)

    if args.list_parsers:
        print(
            json.dumps(
                [
                    {"name": name, "dataset": target.dataset_kind, "summary": target.summary}
                    for name, target in sorted(TARGETS.items())
                ],
                indent=2,
            )
        )
        return 0

    try:
        max_input_bytes = _validate_max_input_bytes(args.max_input_bytes)
        sizes = parse_sizes(args.sizes, max_input_bytes)
        report = build_report(
            args.parser or sorted(TARGETS),
            sizes,
            _validate_repeat(args.repeat),
            max_input_bytes,
            _validate_seed(args.seed),
        )
        text = render_json(report) if args.format == "json" else render_csv(report)
        if args.output == "-":
            sys.stdout.write(text)
        else:
            Path(args.output).write_text(text, encoding="utf-8")
    except (ConfigError, OSError) as exc:
        print(f"benchmark: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
