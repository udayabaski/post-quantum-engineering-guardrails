# Post-Quantum Engineering Guardrails

A deliberately narrow, evidence-first prototype for inventorying Java cryptographic
dependencies and applying deterministic migration policies.

**AI may investigate and recommend; rules decide.** The optional advisory reviewer supports structured OpenAI Responses API output, independently validates recommendation IDs and fields, and cannot modify the scanner policy or its verdict. The offline demo is intentionally not AI. Live model quality has not yet been evaluated.

## Quick start

Requires Python 3.10+ for scanning and advisory review; install the pinned validation dependency and fetch official schemas for tests and CBOM validation.

```sh
python -m pip install -r requirements-validation.txt
python cbom_validate.py --fetch
python -m unittest discover -s tests -v
python pqc_guard.py examples/clean --policy policy.json --out reports/clean
python pqc_guard.py examples/legacy --policy policy.json --out reports/legacy
```

The legacy command is expected to exit 1. Scan a Java source tree using the same
command with its directory in place of the example. Exit 0 means no supported
policy violation found; 1 means a violation; 2 means invalid input or a scan
error. Results are written to `findings.json` and a CycloneDX 1.6-shaped
`cbom.json`. Validate the CBOM with `python cbom_validate.py reports/clean/cbom.json reports/legacy/cbom.json`. The validator pins the official CycloneDX 1.6 schema and dependency hashes, checks them offline after download, and rejects invalid documents. Schema conformance is not evidence of comprehensive asset discovery. JSON evidence
includes source paths and lines, not cryptographic secrets.

The example policy deliberately blocks RSA, ECC and DH in the scanned demo and
requires review of unresolved/unclassified arguments. It is **not** a universal
production requirement or a claim these algorithms are already broken. Tailor
migration policy to purpose, data lifetime and approved exceptions. The demo
workflow runs tests and exercises both outcomes. For real enforcement, protect
the policy and scanner version outside the untrusted pull request, require a
trusted CI check, and review permissions; the example does not configure branch
protection or solve policy self-modification.

## Scope and limits

* Recognizes selected Java JCA/JCE `getInstance` calls with simple literal
  algorithm names. It ignores ordinary comments and string literals.
* Tracks ambiguous arguments as unresolved. It is not a Java AST, compiler or
  data-flow analysis; coverage is incomplete and false positives/negatives are
  expected (including custom classes with similar API names).
* Does not scan YAML, dependencies, native code, runtime TLS negotiation,
  certificate chains or infrastructure. A zero-finding report is not clearance.
* The CBOM contains observed algorithm mentions, not an exhaustive inventory.
  No automated changes to application code, production keys or certificates.
* Demo fixtures are source evidence, not full working applications.

## Optional AI-assisted review

The scanner and CI gate remain mandatory and independent. Run the reviewer only
after generating a findings report:

```sh
python ai_review.py reports/legacy/findings.json --provider demo --out reports/legacy/advisory.json
```

The demo is deterministic and does not call a model. To opt in to the real
OpenAI Responses API adapter, configure an account/API key and a model supporting
Structured Outputs in the environment, then run:

```sh
# Set OPENAI_API_KEY securely using your shell/secret manager; do not commit it.
export PQC_AI_MODEL='<your approved Structured Outputs model>'
python ai_review.py reports/legacy/findings.json --provider openai --send-evidence --out reports/legacy/live-advisory.json
```

The live path sends only allowlisted API/family/classification categories,
synthetic finding IDs and reported violation flags. It does not send source
files, raw algorithm strings, file paths, secrets or keys. Provider-side data
handling is subject to the account and service terms; store=false is requested
but not a promise of zero retention. Review the privacy requirements and
costs before enabling it. No model or API credentials are used in CI.

Responses must match the allowlisted advisory schema exactly: one result per
finding, no unknown or duplicate IDs, no policy override fields. Provider errors,
missing results, refusals and invalid output fail the advisory command but
cannot clear deterministic policy violations. Output is written to a separate
new file and is bound to the input report digest. Local paths are reattached
after the call. An AI recommendation is untrusted text for human review, not an
approval or executable instruction. No source code is interpreted by AI in v1;
context and semantic coverage are limited.

## Preliminary transport experiment

Using OpenSSL 3.5.10 on an x86-64 Linux environment, with the same disposable
P-256 self-signed certificate and TLS 1.3 on loopback, we recorded 30 new
connections for each named group after four warm-up pairs.

| Group | Median OpenSSL-reported handshake bytes | Median client subprocess wall time |
|---|---:|---:|
| X25519 | 1,059 | 9.347 ms |
| X25519MLKEM768 | 3,333 | 9.659 ms |

The hybrid delta was 2,274 bytes in this particular run. RFC 10024 specifies
2,272 additional raw key-share bytes; additional framing and variable signature
encoding account for possible differences. No packet capture was taken. Client
wall time includes process launch, certificate validation and shutdown; it is
**not** isolated handshake latency, CPU cost, or a statistically established
performance regression.

A separate verified local signing experiment observed:

| Artifact | ECDSA P-256 | ML-DSA-65 |
|---|---:|---:|
| DER SPKI public key | 91 B | 1,974 B |
| Self-signed DER certificate | 385 B | 5,510 B |
| Signature file | 71 B | 3,309 B |

These are single generated artifacts, not equivalents in security strength.
ECDSA DER signatures and generated certificates can vary. All keys were temporary
and are not retained. Raw observations and scripts are in `benchmarks/`.

Reproduce with an OpenSSL version that supports ML-DSA and X25519MLKEM768:

```sh
python benchmarks/tls_smoke.py --runs 30 --out reports/tls-smoke.csv
python benchmarks/artifact_sizes.py
```

The second command overwrites the artifact-size CSV with a new run.

## Completed Java provider microbenchmarks

The [December 17 JMH experiment](benchmarks/results/2026-12-17/README.md)
completed all 12 provider/operation cases on the same GitHub-hosted runner.
Temurin 27.0.1.1+4 and Bouncy Castle 1.87 were compared using identical
ML-KEM-768 and ML-DSA-65 parameters. Raw JMH results, score errors, allocation
data, and the workflow reference are retained in the repository.
These preliminary microbenchmarks are not production load tests.

## Next steps

1. Add AST and data-flow analysis and broaden inventory coverage.
2. Integrate a trusted CI policy baseline and signed evidence.
3. Repeat the completed JMH provider experiment on controlled hardware with longer measurement runs before making capacity recommendations.
4. Measure TLS handshake latency using an in-process harness, verify negotiated groups and add packet captures and load tests.
5. Evaluate the real optional advisory model on an independently labeled corpus; publish misses and false positives as well as wins.

## Primary references

- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)
- [FIPS 203: ML-KEM](https://doi.org/10.6028/NIST.FIPS.203)
- [FIPS 204: ML-DSA](https://doi.org/10.6028/NIST.FIPS.204)
- [FIPS 205: SLH-DSA](https://doi.org/10.6028/NIST.FIPS.205)
- [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)
- [CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/)
