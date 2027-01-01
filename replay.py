"""Offline reproduction of OpenWrt tables and decisions, plus Debian field checks."""
import csv
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from email.parser import Parser

ROOT = Path(__file__).resolve().parent
AUDIT = ROOT / "06_audit"
CODE = ROOT / "04_code"
RESULTS = ROOT / "03_results"
DEB = ROOT / "09_external_validation"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def check_debian():
    # Read each archived CycloneDX document directly. Compare only installed package names.
    pilot = DEB / "debian_pilot"
    sources = read(DEB / "debian_oci_inventory_sources.json")["tags"]
    snapshots = {}
    counts = {}
    for date, data in sources.items():
        for arch, meta in data["architectures"].items():
            status = DEB / "oci_cache" / date / arch / "dpkg-status"
            assert sha(status) == meta["dpkg_status_sha256"], status
            packages = {}
            for block in status.read_text(encoding="utf-8").split("\n\n"):
                msg = Parser().parsestr(block)
                if msg.get("Status", "").endswith(" installed"):
                    assert msg["Package"] not in packages and msg["Version"]
                    packages[msg["Package"]] = msg["Version"]
            label = f"{date}_{arch}"
            assert len(packages) == 88, label
            for source in (pilot, pilot / "syft_independent"):
                components = read(source / (label + ".cdx.json"))["components"]
                paired = [(x["name"], x.get("version")) for x in components if x.get("name") in packages]
                assert len(paired) == len(packages) and dict(paired) == packages, (source, label)
            snapshots[date, arch] = packages
    for arch in ("amd64", "arm64"):
        before, after = [snapshots[d, arch] for d in ("20240904", "20250721")]
        assert before.keys() == after.keys()
        counts[arch] = sum(v != after[n] for n, v in before.items())
        assert counts[arch] == 26
    assert len(snapshots) == 4
    return dict(status_files=len(snapshots), matched_per_snapshot_per_tool=88, changes=counts,
                scope="Archived same-source fields only. Scanners not invoked by replay.py.")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without -O or PYTHONOPTIMIZE.")
    AUDIT.mkdir(exist_ok=True)
    report = json.loads(subprocess.check_output([sys.executable, "-B", str(CODE / "reproduce.py")]))
    assert report["matched"] == 20 and report["result"] == "PASS"
    print("PASS  OpenWrt: 20/20 tables (SHA-256)")
    with tempfile.TemporaryDirectory(dir=AUDIT) as temp:
        out = Path(temp) / "decisions.csv"
        subprocess.run([sys.executable, "-B", str(CODE / "advisory_replay.py"), "--output", str(out)],
                       stdout=subprocess.DEVNULL, check=True)
        assert sha(out) == sha(RESULTS / "decision_support" / "decisions.csv")
        with out.open(encoding="utf-8", newline="") as stream:
            n = sum(1 for _ in csv.DictReader(stream))
        assert n == read(RESULTS / "counts.json")["observations"] == 13434
        report["decision_replay"] = dict(rows=n, sha256=sha(out))
    print("PASS  OpenWrt: 13434 decisions (SHA-256)")
    report["debian_fields"] = check_debian()
    print("PASS  Debian: 4 status files, 8 SBOMs, 88 packages each, 26 changes per architecture")
    print(json.dumps(report, indent=2))
