"""Validate CycloneDX 1.6 CBOMs against pinned official schemas, offline after setup."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from urllib.request import urlopen

from jsonschema import Draft7Validator
from referencing import Registry, Resource

REVISION = "55343ba19dee1785acf1ce9191540d5fd7b590db"
SCHEMA_BASE = f"https://raw.githubusercontent.com/CycloneDX/specification/{REVISION}/schema/"
PINS = {
    "bom-1.6.schema.json": "3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93",
    "spdx.schema.json": "baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
}
CACHE = Path(__file__).resolve().parent / ".schema-cache"

def checked_schema(name, data):
    if hashlib.sha256(data).hexdigest() != PINS[name]:
        raise ValueError(f"Schema digest mismatch: {name}")
    doc = json.loads(data)
    Draft7Validator.check_schema(doc)
    return doc

def fetch_schemas(cache=CACHE):
    cache.mkdir(parents=True, exist_ok=True)
    for name in PINS:
        with urlopen(SCHEMA_BASE + name, timeout=30) as response:
            data = response.read(1_000_001)
        if len(data) > 1_000_000:
            raise ValueError("Schema exceeds size limit")
        checked_schema(name, data)
        (cache / name).write_bytes(data)

def validator(cache=CACHE):
    docs = {name: checked_schema(name, (cache/name).read_bytes()) for name in PINS}
    registry = Registry().with_resources(
        (doc["$id"], Resource.from_contents(doc)) for doc in docs.values()
    )
    return Draft7Validator(docs["bom-1.6.schema.json"], registry=registry,
                           format_checker=Draft7Validator.FORMAT_CHECKER)

def validate_bom(bom, cache=CACHE):
    if not isinstance(bom, dict) or bom.get("specVersion") != "1.6":
        raise ValueError("Only CycloneDX 1.6 is supported")
    validator(cache).validate(bom)
    # Additional local invariant for flat scanner-produced inventories, not a
    # replacement for CycloneDX validation.
    refs = [c.get("bom-ref") for c in bom.get("components", []) if "bom-ref" in c]
    if len(set(refs)) != len(refs):
        raise ValueError("Duplicate top-level bom-ref")
    return True

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("files", nargs="*", type=Path)
    p.add_argument("--fetch", action="store_true", help="Download pinned upstream schema files")
    p.add_argument("--cache", type=Path, default=CACHE)
    a = p.parse_args()
    if not a.fetch and not a.files:
        p.error("provide CBOM files and/or --fetch")
    try:
        if a.fetch:
            fetch_schemas(a.cache)
        for f in a.files:
            validate_bom(json.loads(f.read_bytes()), a.cache)
            print(f"VALID CycloneDX 1.6: {f}")
        return 0
    except Exception as exc:
        print(f"CBOM validation failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
