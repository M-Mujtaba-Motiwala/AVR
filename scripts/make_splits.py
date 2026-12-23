"""Validate the BODMAS features/metadata and create the 70/10/20 split."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import data  # noqa: E402


def main() -> None:
    checks = data.validate_data()
    print(json.dumps(checks, indent=2))
    if not checks["all_required_checks_passed"]:
        raise SystemExit("BODMAS validation failed; see data/processed/eda.json")

    meta = data.make_splits()
    print("\nSplit created:")
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
