import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCES = json.loads((ROOT / "debian_oci_inventory_sources.json").read_text(encoding="utf-8"))
SYFT = ROOT / "tools" / "syft-1.58.0" / "syft.exe"
OUT = ROOT / "debian_pilot" / "syft_independent"
OUT.mkdir(parents=True, exist_ok=True)
result = {"tool": "Anchore Syft 1.58.0", "tool_sha256": hashlib.sha256(SYFT.read_bytes()).hexdigest(), "source": "official Debian OCI image layers pinned by manifest digest", "snapshots": []}

for date, tagdata in SOURCES["tags"].items():
    for arch, info in tagdata["architectures"].items():
        label = f"{date}_{arch}"
        rootfs = OUT / "rootfs" / label
        rootfs.mkdir(parents=True, exist_ok=True)
        status_source = ROOT / info["dpkg_status_path"]
        status_target = rootfs / "var" / "lib" / "dpkg" / "status"
        status_target.parent.mkdir(parents=True, exist_ok=True)
        status_target.write_bytes(status_source.read_bytes())
        sbom = OUT / f"{label}.cdx.json"
        cmd = [str(SYFT), "scan", f"dir:{rootfs}", "-o", f"cyclonedx-json={sbom}", "-q"]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode:
            raise RuntimeError(f"Syft failed for {label}: {proc.stdout}\n{proc.stderr}")
        data = json.loads(sbom.read_text(encoding="utf-8"))
        comps = [x for x in data.get("components", []) if x.get("type") != "operating-system"]
        result["snapshots"].append({
            "label": label, "date": date, "architecture": arch,
            "source_manifest_digest": info["manifest_digest"],
            "dpkg_status_sha256": info["dpkg_status_sha256"],
            "syft_sbom_sha256": hashlib.sha256(sbom.read_bytes()).hexdigest(),
            "component_count": len(comps),
            "syft_components": {c.get("name"): c.get("version") for c in comps if c.get("name")},
            "syft_path": str(sbom.relative_to(ROOT)),
        })

(OUT / "syft_transfer_audit.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
print(json.dumps([{k: v for k, v in x.items() if k != "syft_components"} for x in result["snapshots"]], indent=2))
