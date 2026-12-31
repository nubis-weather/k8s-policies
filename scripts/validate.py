#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: Apache-2.0
#
# /// script
# requires-python = ">=3.12"
# dependencies = ["jsonschema[format-nongpl]==4.26.0"]
#
# [tool.uv]
# exclude-newer = "2026-12-24T00:00:00Z"
# ///
"""Checks the documents under security/ against their schemas and the rules
that a schema cannot hold: who the author is and how long a risk is accepted.
Flux Scanner skips an entry it cannot use, so a mistake is caught here."""

import argparse
import json
import subprocess
import sys
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import unquote

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

# The release of Flux Scanner whose accepted-risks schema is used: the oldest
# one a cluster runs, so that every cluster can read the documents.
SCANNER_VERSION = "v0.0.4"
RISKS_SCHEMA = (
    "https://raw.githubusercontent.com/controlplaneio-fluxcd/flux-scanner/"
    f"{SCANNER_VERSION}/docs/schemas/accepted-risks-v1.json"
)
AUTHOR = "platform-team"
MAX_ACCEPTANCE = timedelta(days=366)

ROOT = Path(__file__).resolve().parent.parent
VEX = ROOT / "security/vex"
RISKS = ROOT / "security/accepted-risks"


def changed_since(base):
    """The accepted-risk documents that differ from the base commit."""
    out = subprocess.run(
        ["git", "diff", "-z", "--name-only", "--diff-filter=d", base, "HEAD", "--", RISKS],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout
    return {ROOT / name for name in out.split("\0") if name}


def unique_keys(pairs):
    """Flux Scanner rejects a repeated key, where json keeps the last one."""
    keys = [key for key, _ in pairs]
    for key in keys:
        if keys.count(key) > 1:
            raise ValueError(f"duplicate key {key!r}")
    return dict(pairs)


def check_images(entries):
    """Flux Scanner skips an image whose repository_url has a tag or a digest."""
    for i, entry in enumerate(entries):
        for product in entry["products"]:
            _, _, repository = product["@id"].partition("?repository_url=")
            if product["@id"].startswith("pkg:oci/") and set(":@") & set(unquote(repository).rpartition("/")[2]):
                yield f"entry {i}: {product['@id']} has a tag or a digest in repository_url"


def check_authors(doc, entries):
    """Every decision is signed by the team; who approved it is on the pull request."""
    for where, holder in [("document", doc), *((f"entry {i}", e) for i, e in enumerate(entries))]:
        if holder.get("author", AUTHOR) != AUTHOR:
            yield f"{where}: author is {holder['author']!r}, not {AUTHOR!r}"


def check_dates(doc, reject_expired):
    for i, entry in enumerate(doc["accepted_risks"]):
        start = datetime.fromisoformat(entry.get("timestamp", doc["timestamp"]))
        end = datetime.fromisoformat(entry["expires"])
        name = f"entry {i} ({entry['vulnerability']['name']})"
        if end <= start:
            yield f"{name}: expires is not after its timestamp"
        elif end - start > MAX_ACCEPTANCE:
            yield f"{name}: expires more than {MAX_ACCEPTANCE.days} days after its timestamp"
        elif reject_expired and end <= datetime.now(UTC):
            yield f"{name}: expired at {entry['expires']}, renew or remove it"


def check(path, validator, entries_key, reject_expired):
    try:
        doc = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
    except ValueError as err:
        return [f"not valid UTF-8 JSON: {err}"]
    errors = sorted(validator.iter_errors(doc), key=lambda e: e.json_path)
    if errors:
        return [f"{e.json_path}: {e.message}" for e in errors]
    found = [*check_authors(doc, doc[entries_key]), *check_images(doc[entries_key])]
    if entries_key == "accepted_risks":
        found += check_dates(doc, reject_expired)
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", help="also reject expired risks in the documents changed since this commit")
    args = parser.parse_args()

    with urllib.request.urlopen(RISKS_SCHEMA, timeout=30) as response:
        risks_schema = json.load(response)
    vex_schema = json.loads((ROOT / "schemas/vex.json").read_bytes())
    registry = Registry().with_resource(risks_schema["$id"], Resource.from_contents(risks_schema))
    changed = changed_since(args.base) if args.base else set()

    failed = False
    count = 0
    for directory, schema, key in [(VEX, vex_schema, "statements"), (RISKS, risks_schema, "accepted_risks")]:
        validator = Draft202012Validator(
            schema, registry=registry, format_checker=Draft202012Validator.FORMAT_CHECKER
        )
        for path in sorted(p for p in directory.rglob("*") if p.is_file() and p.name != ".gitkeep"):
            count += 1
            if path.suffix != ".json":
                errors = ["not a .json file, Flux Scanner ignores it"]
            else:
                errors = check(path, validator, key, path in changed)
            for error in errors:
                failed = True
                print(f"✗ {path.relative_to(ROOT)}: {error}", file=sys.stderr)
    if failed:
        sys.exit(1)
    print(f"✔ {count} documents are valid")


if __name__ == "__main__":
    main()
