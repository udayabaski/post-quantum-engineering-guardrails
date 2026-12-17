"""Validate and summarize the preliminary paired-provider JMH run."""
import json
import math
from pathlib import Path
import sys

PROVIDERS = {"JDK", "BC"}
OPERATIONS = {"kemKeygen", "signatureKeygen", "encapsulate", "decapsulate", "sign", "verify"}

def summarize(rows):
    seen = {}
    for row in rows:
        operation = row["benchmark"].rsplit(".", 1)[1]
        provider = row["params"]["implementation"]
        key = operation,provider
        if key in seen or operation not in OPERATIONS or provider not in PROVIDERS:
            raise ValueError("Unexpected or duplicate case")
        if row.get("mode")!="avgt" or row.get("forks")!=2 or row.get("measurementIterations")!=5 or row.get("warmupIterations")!=3 or row.get("threads")!=1:
            raise ValueError("Unexpected experiment configuration")
        metric=row["primaryMetric"]
        raw=metric.get("rawData",[])
        if len(raw)!=2 or any(len(fork)!=5 for fork in raw):
            raise ValueError("Expected two independent forks of five measurements each")
        if metric["scoreUnit"]!="us/op" or not math.isfinite(metric["score"]) or metric["score"]<=0:
            raise ValueError("Invalid primary measurement")
        if not all(math.isfinite(x) and x>0 for fork in raw for x in fork):
            raise ValueError("Invalid raw measurement")
        seen[key]=metric
    if set(seen)!={(o,p) for o in OPERATIONS for p in PROVIDERS}:
        raise ValueError("Missing measurements")
    lines=["| Operation | JDK (us/op) | Bouncy Castle (us/op) |",
           "|---|---:|---:|"]
    for o in sorted(OPERATIONS):
        lines.append(f"| {o} | {seen[o,'JDK']['score']:.3f} | {seen[o,'BC']['score']:.3f} |")
    return "\n".join(lines)

if __name__=="__main__":
    rows=json.loads(Path(sys.argv[1]).read_bytes())
    print(summarize(rows))
    # Include machine-readable measurement evidence in the job log for auditability.
    print("JMH_RAW_JSON=" + json.dumps(rows, separators=(",",":")))
