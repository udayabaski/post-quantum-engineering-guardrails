# Post-Quantum Engineering Guardrails

A deliberately narrow, evidence-first prototype for inventorying Java cryptographic
dependencies and applying deterministic migration policies.

**AI may identify and recommend; rules decide.** Version 0.1 does not yet call an
AI model. Build and evaluate deterministic evidence first, then add advisory AI.

## Quick start

Requires Python 3.10+; no third-party packages.

```sh
python -m unittest discover -s tests -v
python pqc_guard.py examples/clean --policy policy.json --out reports/clean
python pqc_guard.py examples/legacy --policy policy.json --out reports/legacy
```

The legacy command is expected to exit 1. Scan a Java source tree using the same
command with its directory in place of the example. Exit 0 means no supported
policy violation found; 1 means a violation; 2 means invalid input or a scan
error. Results are written to `findings.json` and a CycloneDX 1.6-shaped
`cbom.json`. The CBOM is not yet independently schema-validated. JSON evidence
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

## Next steps

1. Add AST and data-flow analysis plus a schema-validated CBOM exporter.
2. Integrate a trusted CI policy baseline and signed evidence.
3. Use JMH on a pinned JDK 27 and Bouncy Castle provider version; isolate
   key generation, encapsulation, decapsulation, signing and verification.
4. Measure TLS handshake latency using an in-process harness, verify negotiated
   groups and add packet captures and load tests.
5. Add optional advisory AI review, with no power to waive or override policy.
6. Evaluate on an independently labeled corpus and publish misses as well as wins.

## Primary references

- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)
- [FIPS 203: ML-KEM](https://doi.org/10.6028/NIST.FIPS.203)
- [FIPS 204: ML-DSA](https://doi.org/10.6028/NIST.FIPS.204)
- [FIPS 205: SLH-DSA](https://doi.org/10.6028/NIST.FIPS.205)
- [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)
- [CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/)
