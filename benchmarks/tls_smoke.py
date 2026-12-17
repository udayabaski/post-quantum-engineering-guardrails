"""Loopback TLS 1.3 byte accounting + subprocess wall time; NOT isolated handshake latency."""
import argparse
import csv
import platform
import re
import socket
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

GROUPS = ("X25519", "X25519MLKEM768")
SIZES = re.compile(r"SSL handshake has read (\d+) bytes and written (\d+) bytes")

def run(*args, **kw):
    return subprocess.run(["openssl", *args], capture_output=True, text=True,
                          check=True, timeout=20, **kw)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runs",type=int,default=30)
    p.add_argument("--out",type=Path,default=Path("tls-smoke.csv"))
    args=p.parse_args()
    if args.runs < 1:
        p.error("--runs must be positive")
    print(run("version").stdout.strip(), platform.platform())
    rows=[]
    with tempfile.TemporaryDirectory() as d:
        cert, key = str(Path(d)/"cert.pem"), str(Path(d)/"key.pem")
        run("req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256",
            "-nodes","-days","1","-subj","/CN=localhost","-keyout",key,"-out",cert)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            port=listener.getsockname()[1]
        endpoint=f"127.0.0.1:{port}"
        server=subprocess.Popen(["openssl","s_server","-accept",endpoint,"-cert",cert,
                                 "-key",key,"-tls1_3","-groups",":".join(GROUPS),"-quiet"],
                                 stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise RuntimeError("TLS test server exited")
                try:
                    with socket.create_connection(("127.0.0.1",port),timeout=.1):
                        break
                except OSError:
                    time.sleep(.02)
            else:
                raise RuntimeError("TLS test server did not start")
            for i in range(-4,args.runs):
                # Alternate which group runs first; 4 unrecorded warm-up pairs.
                groups=GROUPS if i%2==0 else GROUPS[::-1]
                for group in groups:
                    start=time.perf_counter_ns()
                    result=run("s_client","-connect",endpoint,"-tls1_3","-groups",group,
                               "-CAfile",cert,"-verify_return_error","-verify_hostname","localhost",
                               "-no_ticket",input="")
                    ms=(time.perf_counter_ns()-start)/1e6
                    output=result.stdout+"\n"+result.stderr
                    if "Verify return code: 0 (ok)" not in output:
                        raise RuntimeError("certificate verification did not succeed")
                    if group=="X25519MLKEM768" and "Negotiated TLS1.3 group: X25519MLKEM768" not in output:
                        raise RuntimeError("hybrid group not confirmed")
                    # Classical run advertises only X25519; require a visible confirmation as well.
                    if group=="X25519" and not re.search(r"(?:Negotiated TLS1.3 group:|(?:Peer|Server) temp(?:orary)? key:)\s*X25519\b",output,re.I):
                        raise RuntimeError("classical group not confirmed: "+output)
                    m=SIZES.search(output)
                    if not m:
                        raise RuntimeError("OpenSSL did not report handshake byte counts")
                    if i>=0:
                        read,written=map(int,m.groups())
                        rows.append({"run":i+1,"group":group,"read_bytes":read,"written_bytes":written,
                                     "total_bytes":read+written,"client_process_ms":round(ms,3)})
        finally:
            server.terminate()
            server.wait(timeout=5)
    args.out.parent.mkdir(parents=True,exist_ok=True)
    with args.out.open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    for group in GROUPS:
        subset=[r for r in rows if r["group"]==group]
        print(group, "n=",len(subset),"handshake bytes (median)=",statistics.median(x["total_bytes"] for x in subset),
              "subprocess wall ms (median)=",round(statistics.median(x["client_process_ms"] for x in subset),3))
    print("Wall time includes client process startup, certificate validation and shutdown.")

if __name__=="__main__":
    main()
