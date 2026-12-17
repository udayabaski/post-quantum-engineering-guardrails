"""Measure DER certificate/SPKI and signature-file sizes using local disposable keys."""
import csv
from pathlib import Path
import subprocess
import tempfile

def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True, timeout=20)

def main():
    rows=[]
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)
        message=p/"message"
        message.write_bytes(b"Post-quantum engineering artifact-size experiment\n")
        for name,args in [
            ("ECDSA-P256",["-algorithm","EC","-pkeyopt","ec_paramgen_curve:P-256"]),
            ("ML-DSA-65",["-algorithm","ML-DSA-65"])]:
            key, pub, cert, sig = (str(p/x) for x in ("key.pem","pub.der","cert.der","signature.bin"))
            openssl("genpkey",*args,"-out",key)
            openssl("pkey","-in",key,"-pubout","-outform","DER","-out",pub)
            openssl("req","-new","-x509","-key",key,"-days","1","-subj","/CN=localhost","-outform","DER","-out",cert)
            openssl("pkeyutl","-sign","-rawin","-inkey",key,"-in",str(message),"-out",sig)
            openssl("pkeyutl","-verify","-rawin","-pubin","-keyform","DER","-inkey",pub,"-in",str(message),"-sigfile",sig)
            rows.append({"algorithm":name,"public_key_spki_bytes":Path(pub).stat().st_size,
                         "certificate_der_bytes":Path(cert).stat().st_size,"signature_bytes":Path(sig).stat().st_size})
    out=Path(__file__).with_name("artifact-sizes.csv")
    with out.open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    for row in rows: print(row)
    print("ECDSA DER signatures and generated certificates can vary in size across runs.")

if __name__=="__main__":
    main()
