"""Rebuild tables in a temporary directory. Leave the archived tables untouched."""
import tempfile, subprocess, sys, hashlib, json, os
from pathlib import Path

def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
if __name__=='__main__':
    if not __debug__:raise RuntimeError('Run without -O so that assertions are checked')
    code=Path(__file__).resolve().parent
    root=code.parent
    base=root/'03_results'
    expected={f.name:digest(f) for f in base.iterdir() if f.suffix in ('.csv','.json')}
    with tempfile.TemporaryDirectory(dir=root/'06_audit') as tmp:
        for name in ('analyze.py','sensitivity.py','verify.py','cluster_uncertainty.py'):
            subprocess.run([sys.executable,'-B',str(code/name),tmp],check=True,stdout=subprocess.DEVNULL)
        actual={f.name:digest(f) for f in Path(tmp).iterdir()}
    mismatch=sorted(k for k in expected.keys()|actual.keys() if expected.get(k)!=actual.get(k))
    print(json.dumps(dict(python=sys.version.split()[0],matched=len(expected)-len(mismatch),
          differences=mismatch,result='FAIL' if mismatch else 'PASS',sha256=actual),indent=2))
    sys.exit(1 if mismatch else 0)
