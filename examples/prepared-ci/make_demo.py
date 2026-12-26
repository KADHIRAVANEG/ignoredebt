"""Copy committed fictitious evidence into single-target bundles for a local CI demo."""

from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

from ruamel.yaml import YAML


def make_demo(destination: Path) -> None:
    source = Path(__file__).resolve().parents[2] / "tests/fixtures/still-matched"
    destination.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(source / ".trivyignore.yaml", destination / ".trivyignore.yaml")
    source_manifest = YAML(typ="safe").load((source / "targets.yaml").read_text())
    for target in source_manifest["targets"]:
        target["platform"] = "linux/amd64"
        bundle = destination / target["name"]
        (bundle / "scans").mkdir(parents=True)
        for field in ("report", "metadata"):
            relative = Path(target[field])
            shutil.copyfile(source / relative, bundle / relative)
        (bundle / "targets.yaml").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "policy": {"max_scan_age_hours": 24},
                    "targets": [target],
                }
            )
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    make_demo(parser.parse_args().destination)
