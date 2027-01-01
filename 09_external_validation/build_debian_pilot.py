import csv
import hashlib
import json
import re
import subprocess
from email.parser import Parser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY = ROOT / ".venv" / "Scripts" / "python.exe"
CLI = ROOT / ".venv" / "Scripts" / "distro2sbom.exe"
SOURCES = json.loads((ROOT / "debian_oci_inventory_sources.json").read_text(encoding="utf-8"))


def read_installed(path):
    raw = path.read_text(encoding="utf-8", errors="replace")
    records = []
    for block in re.split(r"\n\s*\n", raw):
        if not block.strip():
            continue
        msg = Parser().parsestr(block)
        if msg.get("Status", "").endswith(" installed") and msg.get("Package") and msg.get("Version"):
            records.append({
                "name": msg["Package"],
                "version": msg["Version"],
                "architecture": msg.get("Architecture", "all"),
                "description": (msg.get("Description", "") or "").splitlines()[0],
            })
    return records


def split_deb_version(version):
    if ":" in version:
        epoch, version = version.split(":", 1)
    else:
        epoch = "0"
    upstream, sep, revision = version.rpartition("-")
    if not sep:
        upstream, revision = version, "0"
    return epoch, upstream, revision


base = ROOT / "debian_pilot"
base.mkdir(exist_ok=True)
snapshots = {}
for date, tagdata in SOURCES["tags"].items():
    for arch, info in tagdata["architectures"].items():
        label = f"{date}_{arch}"
        status_path = ROOT / info["dpkg_status_path"]
        packages = read_installed(status_path)
        dpkg_file = base / f"{label}.dpkg-l.txt"
        with dpkg_file.open("w", encoding="utf-8", newline="\n") as f:
            f.write("Desired=Unknown/Install/Remove/Purge/Hold\n")
            f.write("| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n")
            f.write("|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n")
            f.write("||/ Name Version Architecture Description\n")
            f.write("+++-================================================-===================================-============-========================\n")
            for p in sorted(packages, key=lambda x: x["name"]):
                f.write(f"ii  {p['name']} {p['version']} {p['architecture']} {p['description']}\n")
        sbom_file = base / f"{label}.cdx.json"
        cmd = [str(CLI), "--distro", "deb", "--input-file", str(dpkg_file),
               "--name", f"Debian bookworm {date} {arch}", "--release", date,
               "--distro-namespace", "debian.org", "--sbom", "cyclonedx", "--format", "json",
               "--output-file", str(sbom_file)]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode:
            raise RuntimeError(proc.stdout + "\n" + proc.stderr)
        sbom = json.loads(sbom_file.read_text(encoding="utf-8"))
        components = sbom.get("components", [])
        sbom_by_name = {c.get("name"): c for c in components if c.get("name")}
        by_name = {p["name"]: p for p in packages}
        matched = set(by_name) & set(sbom_by_name)
        exact_versions = sum(str(by_name[n]["version"]) == str(sbom_by_name[n].get("version", "")) for n in matched)
        snapshots[label] = {
            "date": date, "architecture": arch,
            "manifest_digest": info["manifest_digest"],
            "status_sha256": info["dpkg_status_sha256"],
            "dpkg_input_sha256": hashlib.sha256(dpkg_file.read_bytes()).hexdigest(),
            "sbom_sha256": hashlib.sha256(sbom_file.read_bytes()).hexdigest(),
            "installed_package_count": len(packages), "sbom_component_count": len(components),
            "name_match_count": len(matched), "version_exact_match_count": exact_versions,
            "name_coverage": len(matched) / len(packages) if packages else 0,
            "version_match_rate_on_matched_names": exact_versions / len(matched) if matched else 0,
            "packages": by_name,
            "sbom_packages": {n: {"version": sbom_by_name[n].get("version")} for n in matched},
        }

rows = []
for arch in ("amd64", "arm64"):
    a = snapshots[f"20240904_{arch}"]["packages"]
    b = snapshots[f"20250721_{arch}"]["packages"]
    sa = snapshots[f"20240904_{arch}"]["sbom_packages"]
    sb = snapshots[f"20250721_{arch}"]["sbom_packages"]
    common = sorted(set(a) & set(b) & set(sa) & set(sb))
    for name in common:
        p0, p1 = a[name], b[name]
        s0, s1 = sa[name], sb[name]
        inv_change = p0["version"] != p1["version"]
        sbom_change = s0["version"] != s1["version"]
        e0, u0, r0 = split_deb_version(p0["version"])
        e1, u1, r1 = split_deb_version(p1["version"])
        rows.append({
            "architecture": arch, "package": name,
            "dpkg_version_20240904": p0["version"], "dpkg_version_20250721": p1["version"],
            "cyclonedx_version_20240904": s0["version"], "cyclonedx_version_20250721": s1["version"],
            "inventory_changed": int(inv_change), "sbom_changed": int(sbom_change),
            "change_signal_preserved": int(inv_change == sbom_change),
            "upstream_component_changed": int(u0 != u1), "debian_revision_changed": int(r0 != r1),
            "epoch_changed": int(e0 != e1),
        })

fields = list(rows[0]) if rows else []
with (base / "package_transition_rows.csv").open("w", newline="", encoding="utf-8-sig") as f:
    writer = csv.DictWriter(f, fieldnames=fields); writer.writeheader(); writer.writerows(rows)

summary = {"design": "controlled cross-distribution/tool-transfer pilot; CycloneDX generated from the same dpkg inventory, not an independent native SBOM", "snapshots": [], "transitions": {}}
for key, item in snapshots.items():
    summary["snapshots"].append({k: v for k, v in item.items() if k not in ("packages", "sbom_packages")})
for arch in ("amd64", "arm64"):
    r = [x for x in rows if x["architecture"] == arch]
    n = len(r); changes = sum(x["inventory_changed"] for x in r)
    revision_only = sum(x["inventory_changed"] and not x["upstream_component_changed"] and x["debian_revision_changed"] for x in r)
    summary["transitions"][arch] = {
        "matched_packages": n, "inventory_changes": changes,
        "sbom_signal_mismatches": sum(x["inventory_changed"] != x["sbom_changed"] for x in r),
        "exact_signal_agreement": sum(x["inventory_changed"] == x["sbom_changed"] for x in r) / n if n else None,
        "debian_revision_only_changes": revision_only,
    }
(base / "pilot_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
print(json.dumps(summary, indent=2))
