"""Freeze a collected report with separately supplied, image-bound package provenance."""

import argparse
import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent
HARNESS = (
    "collect.py", "reference.py", "client_errors.py", "probe.py", "idmap_client.py",
    "nss_client.c", "winbind_layout.c", "sssd_layout.c", "sssd_probe_config.h",
)


def snapshot(evidence, provenance):
    if evidence["image_id"] != provenance["image_id"]:
        raise ValueError("package provenance belongs to a different image")
    expected = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in HARNESS}
    if evidence["harness_sha256"] != expected:
        raise ValueError("evidence was not executed with the current harness")
    if evidence["network"] != "none" or len(evidence["calls"]) != 28 or len(evidence["client_controls"]) != 14:
        raise ValueError("incomplete or non-isolated reference evidence")
    for name in ("package_archives", "package_archive_scope", "base_image"):
        if not provenance[name]:
            raise ValueError(f"missing package provenance: {name}")
    result = dict(evidence)
    for name in ("package_archives", "package_archive_scope", "base_image"):
        result[name] = provenance[name]
    return (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", required=True, type=Path, help="collector's collected.json")
    parser.add_argument("--provenance", required=True, type=Path,
                        help="JSON with matching image_id, package_archives, package_archive_scope, base_image")
    parser.add_argument("--output", required=True, type=Path, help="new snapshot file; never overwritten")
    args = parser.parse_args()
    payload = snapshot(json.loads(args.evidence.read_text()), json.loads(args.provenance.read_text()))
    with args.output.open("xb") as output:
        output.write(payload)
    print(hashlib.sha256(payload).hexdigest())


if __name__ == "__main__":
    main()
