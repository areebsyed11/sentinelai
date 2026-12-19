"""Regenerate the synthetic telemetry lake and ground truth in app/data/dataset/."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.data.generator import write_dataset  # noqa: E402

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--seed", type=int, default=20261130)
    args = ap.parse_args()
    sizes = write_dataset(seed=args.seed)
    for name, n in sizes.items():
        print(f"{name:16s} {n}")
