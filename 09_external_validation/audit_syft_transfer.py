import csv
import json
from email.parser import Parser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sources = json.loads((ROOT / "debian_oci_inventory_sources.json").read_text(encoding="utf-8"))
audit = json.loads((ROOT / "debian_pilot" / "syft_independent" / "syft_transfer_audit.json").read_text(encoding="utf-8"))
rows = []
by_label = {}
for snapshot in audit["snapshots"]:
    source = sources["tags"][snapshot["date"]]["architectures"][snapshot["architecture"]]
    status = (ROOT / source["dpkg_status_path"]).read_text(encoding="utf-8", errors="replace")
    expected = {}
    for block in status.split("\n\n"):
        msg = Parser().parsestr(block)
        if msg.get("Status", "").endswith(" installed") and msg.get("Package") and msg.get("Version"):
            expected[msg["Package"]] = msg["Version"]
    actual = snapshot["syft_components"]
    names = set(expected) & set(actual)
    mismatches = [{"package": n, "dpkg": expected[n], "syft": actual[n]} for n in sorted(names) if expected[n] != actual[n]]
    by_label[snapshot["label"]] = {"expected": expected, "actual": actual}
    rows.append({"label": snapshot["label"], "dpkg_packages": len(expected), "syft_components": len(actual),
                 "name_overlap": len(names), "exact_name_version_matches": len(names) - len(mismatches),
                 "version_mismatches": mismatches})

transitions = {}
for arch in ("amd64", "arm64"):
    old = by_label[f"20240904_{arch}"]
    new = by_label[f"20250721_{arch}"]
    matched = sorted(set(old["expected"]) & set(new["expected"]) & set(old["actual"]) & set(new["actual"]))
    changed_truth = [n for n in matched if old["expected"][n] != new["expected"][n]]
    changed_syft = [n for n in matched if old["actual"][n] != new["actual"][n]]
    transitions[arch] = {"matched_packages": len(matched), "dpkg_version_changes": len(changed_truth),
                         "syft_version_changes": len(changed_syft),
                         "true_changes_preserved": len(set(changed_truth) & set(changed_syft)),
                         "change_set_symmetric_difference": sorted(set(changed_truth) ^ set(changed_syft))}

summary = {"external_scanner": "Syft 1.58.0", "evidence_scope": "scanner transfer check on official Debian OCI image package databases; not independent Debian SBOM release records", "snapshots": rows, "transitions": transitions}
out = ROOT / "debian_pilot" / "syft_independent" / "syft_transfer_results.json"
out.write_text(json.dumps(summary, indent=2), encoding="utf-8")
print(json.dumps(summary, indent=2))
