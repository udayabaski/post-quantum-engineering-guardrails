"""Narrow static discovery of literal Java cryptography API calls; not a security audit."""
import argparse
import dataclasses
import hashlib
import json
import re
import sys
from pathlib import Path

# Match Java comments, string/text-block and character literals before identifiers.
TOKEN = re.compile(r'//[^\n]*|/\*.*?\*/|"""(?:\\.|(?!""").)*"""|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[A-Za-z_$][\w$]*|[^\s]', re.S)
APIS = {"Cipher", "Signature", "KeyPairGenerator", "KeyAgreement", "KEM", "MessageDigest"}
SKIP = {".git", "target", "build", ".gradle", "node_modules"}

@dataclasses.dataclass(frozen=True)
class Finding:
    path: str
    line: int
    api: str
    algorithm: str | None
    family: str
    classification: str

def family_of(value):
    if value is None:
        return "UNKNOWN", "unresolved"
    name = value.upper().replace("-", "").replace("_", "")
    if name.startswith("MLKEM"):
        return "ML-KEM", "pqc"
    if name.startswith("MLDSA"):
        return "ML-DSA", "pqc"
    if name.startswith("SLHDSA"):
        return "SLH-DSA", "pqc"
    if name.startswith("RSA") or "WITHRSA" in name:
        return "RSA", "quantum-vulnerable"
    if name in {"ECC", "EC", "ECDH", "ECDHC", "ECDHE", "ECDSA", "XDH", "X25519", "X448", "EDDSA", "ED25519", "ED448"} or "WITHECDSA" in name:
        return "ECC", "quantum-vulnerable"
    if name in {"DH", "DIFFIEHELLMAN", "DHIES"}:
        return "DH", "quantum-vulnerable"
    if name.startswith("AES") or name.startswith("CHACHA20"):
        return "SYMMETRIC", "other"
    if name.startswith(("SHA", "MD5")):
        return "HASH", "other"
    return "UNKNOWN", "unclassified"

def scan_text(source, path):
    tokens = [(m.group(), m.start()) for m in TOKEN.finditer(source)
              if not m.group().startswith(("//", "/*"))]
    values = [t[0] for t in tokens]
    out = []
    for i in range(len(values) - 4):
        if values[i] not in APIS or values[i+1:i+4] != [".", "getInstance", "("]:
            continue
        arg = values[i+4]
        # Accept a single simple literal, not concatenations or escaped strings.
        literal = (i+5 < len(values) and values[i+5] in {")", ","}
                   and re.fullmatch(r'"[A-Za-z0-9 /+_.-]+"', arg))
        value = arg[1:-1] if literal else None
        family, classification = family_of(value)
        out.append(Finding(path, source.count("\n", 0, tokens[i][1])+1,
                           values[i], value, family, classification))
    return out

def scan(root):
    files = sorted(p for p in root.rglob("*.java")
                   if not any(part in SKIP for part in p.relative_to(root).parts)
                   and not p.is_symlink())
    results = []
    for path in files:
        results.extend(scan_text(path.read_text(encoding="utf-8"), path.relative_to(root).as_posix()))
    return results, len(files)

def cbom(findings):
    components = []
    for f in findings:
        if not f.algorithm:
            continue  # dynamic arguments are evidence gaps, not invented assets
        identifier = hashlib.sha256(json.dumps(dataclasses.asdict(f), sort_keys=True).encode()).hexdigest()
        components.append({
            "type": "cryptographic-asset", "name": f.algorithm,
            "bom-ref": f"crypto-{identifier}-{len(components)}",
            "cryptoProperties": {"assetType": "algorithm"},
            "properties": [{"name": "pqc-guardrails:family", "value": f.family},
                           {"name": "pqc-guardrails:classification", "value": f.classification},
                           {"name": "pqc-guardrails:source", "value": f.path},
                           {"name": "pqc-guardrails:line", "value": str(f.line)},
                           {"name": "pqc-guardrails:api", "value": f.api}]
        })
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": components}

def load_policy(path):
    policy = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(policy, dict) or set(policy) != {"blocked_families", "block_unresolved"}:
        raise ValueError("policy requires blocked_families and block_unresolved")
    families = policy["blocked_families"]
    if not isinstance(families, list) or any(x not in {"RSA", "ECC", "DH", "ML-KEM", "ML-DSA", "SLH-DSA", "SYMMETRIC", "HASH", "UNKNOWN"} for x in families):
        raise ValueError("invalid blocked_families")
    if type(policy["block_unresolved"]) is not bool:
        raise ValueError("block_unresolved must be boolean")
    return policy

def violations(findings, policy):
    return [f for f in findings if f.family in policy["blocked_families"]
            or (policy["block_unresolved"] and f.classification in {"unresolved", "unclassified"})]

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path)
    p.add_argument("--policy", type=Path, required=True)
    p.add_argument("--out", type=Path, default=Path("reports"))
    args = p.parse_args()
    try:
        if not args.root.is_dir():
            raise ValueError("scan root must be a directory")
        policy = load_policy(args.policy)
        findings, file_count = scan(args.root)
        if not file_count:
            raise ValueError("no Java files found; refusing to report a clean scan")
        blocked = violations(findings, policy)
        args.out.mkdir(parents=True, exist_ok=True)
        for name, obj in [
            ("cbom.json", cbom(findings)),
            ("findings.json", {"files_scanned": file_count, "findings": [dataclasses.asdict(f) for f in findings],
                              "violations": [dataclasses.asdict(f) for f in blocked],
                              "scope": "literal Java getInstance calls only; no runtime assurance"})]:
            (args.out/name).write_text(json.dumps(obj, indent=2)+"\n", encoding="utf-8")
        print(f"Scanned {file_count} Java files; {len(findings)} findings; {len(blocked)} policy violations.")
        return 1 if blocked else 0
    except (OSError, ValueError) as exc:
        print(f"Scan failed: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
