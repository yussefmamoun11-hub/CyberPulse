"""Immutable test-split fingerprints for reproducible Day 2 evaluations."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")


def fingerprint(value: Any) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest()


def record_or_verify_manifest(
    path: str | Path,
    *,
    task: str,
    dataset_records: list[Any],
    train_records: list[Any],
    validation_records: list[Any],
    test_records: list[Any],
    split_method: str,
    seed: int,
    group_key: str | None = None,
) -> dict[str, Any]:
    """Create a split lock once, then fail closed if data/split changes later."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    expected = {
        "schema": "cyberpulse-day2-test-split-v1",
        "task": task,
        "dataset_sha256": fingerprint(dataset_records),
        "train_sha256": fingerprint(train_records),
        "validation_sha256": fingerprint(validation_records),
        "test_sha256": fingerprint(test_records),
        "counts": {
            "dataset": len(dataset_records),
            "train": len(train_records),
            "validation": len(validation_records),
            "test": len(test_records),
        },
        "split_method": split_method,
        "seed": seed,
        "group_key": group_key,
        "frozen": True,
        "frozen_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    if target.exists():
        existing = json.loads(target.read_text(encoding="utf-8"))
        for key in expected:
            if key == "frozen_at_utc":
                continue
            if existing.get(key) != expected[key]:
                raise RuntimeError(
                    f"Frozen {task} test split changed ({key}); refusing to retrain/evaluate on a different split. "
                    f"Review {target} explicitly before changing the test protocol."
                )
        return existing
    target.write_text(json.dumps(expected, indent=2) + "\n", encoding="utf-8")
    return expected
