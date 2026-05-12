from __future__ import annotations

import shutil
from pathlib import Path


def copy_fixture(tmp_path: Path) -> Path:
    source = Path(__file__).resolve().parents[1] / "fixtures" / "mini_intrusion"
    target = tmp_path / "mini_intrusion"
    ignore = shutil.ignore_patterns("analysis", "reports", "exports", "logs")
    shutil.copytree(source, target, ignore=ignore)
    return target
