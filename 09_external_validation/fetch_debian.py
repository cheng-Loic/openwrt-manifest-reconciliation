import hashlib
import json
import re
import tarfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CACHE = ROOT / "oci_cache"
CACHE.mkdir(exist_ok=True)
REPO = "library/debian"
TAGS = {
    "20240904": "bookworm-20240904-slim",
    "20250721": "bookworm-20250721-slim",
}
ARCHES = {"amd64": "amd64", "arm64": "arm64"}
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


def get(url, headers=None, output=None):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=120) as response:
        if output is None:
            return response.read(), dict(response.headers)
        digest = hashlib.sha256()
        size = 0
        with output.open("wb") as handle:
            while block := response.read(1024 * 1024):
                handle.write(block)
                digest.update(block)
                size += len(block)
        return {"size": size, "sha256": digest.hexdigest()}, dict(response.headers)


def bearer_token():
    query = urllib.parse.urlencode({"service": "registry.docker.io", "scope": f"repository:{REPO}:pull"})
    body, _ = get("https://auth.docker.io/token?" + query)
    return json.loads(body)["token"]


token = bearer_token()
headers = {"Authorization": f"Bearer {token}", "Accept": ACCEPT}
summary = {"repository": "docker.io/debian", "tags": {}, "tool_note": "Official image OCI layers; package inventory extracted from final merged /var/lib/dpkg/status."}

for date, tag in TAGS.items():
    url = f"https://registry-1.docker.io/v2/{REPO}/manifests/{tag}"
    body, response_headers = get(url, headers)
    doc = json.loads(body)
    body_digest = "sha256:" + hashlib.sha256(body).hexdigest()
    if response_headers.get("Docker-Content-Digest") not in (None, body_digest):
        raise RuntimeError(f"Tag manifest header digest mismatch: {tag}")
    arch_manifests = {}
    if "manifests" in doc:
        for item in doc["manifests"]:
            p = item.get("platform", {})
            if p.get("architecture") in ARCHES and p.get("os") == "linux":
                arch_manifests[p["architecture"]] = item["digest"]
    else:
        arch_manifests[doc.get("architecture")] = response_headers.get("Docker-Content-Digest")

    summary["tags"][date] = {"tag": tag, "index_digest": response_headers.get("Docker-Content-Digest"), "index_body_digest": body_digest, "architectures": {}}
    for arch in ARCHES:
        digest = arch_manifests[arch]
        mbody, mh = get(f"https://registry-1.docker.io/v2/{REPO}/manifests/{digest}", headers)
        if "sha256:" + hashlib.sha256(mbody).hexdigest() != digest:
            raise RuntimeError(f"Manifest digest mismatch for {date} {arch}")
        manifest = json.loads(mbody)
        image_dir = CACHE / date / arch
        image_dir.mkdir(parents=True, exist_ok=True)
        config_digest = manifest.get("config", {}).get("digest")
        config_body, _ = get(f"https://registry-1.docker.io/v2/{REPO}/blobs/{config_digest}", headers)
        if "sha256:" + hashlib.sha256(config_body).hexdigest() != config_digest:
            raise RuntimeError(f"Config digest mismatch for {date} {arch}")
        config = json.loads(config_body)
        (image_dir / "image-config.json").write_bytes(config_body)
        status_bytes = None
        layer_records = []
        for i, layer in enumerate(manifest["layers"]):
            ldigest = layer["digest"]
            lfile = CACHE / (ldigest.replace(":", "_") + ".layer")
            if lfile.exists() and hashlib.sha256(lfile.read_bytes()).hexdigest() == ldigest.split(":", 1)[1]:
                layer_info = {"cached": True, "size": lfile.stat().st_size, "sha256": ldigest.split(":", 1)[1]}
            else:
                layer_info, _ = get(f"https://registry-1.docker.io/v2/{REPO}/blobs/{ldigest}", headers, lfile)
                if layer_info["sha256"] != ldigest.split(":", 1)[1]:
                    raise RuntimeError(f"Layer digest mismatch for {ldigest}")
            layer_records.append({"digest": ldigest, "mediaType": layer.get("mediaType"), **layer_info})
            with tarfile.open(lfile, mode="r:*") as tf:
                names = set(tf.getnames())
                if "var/lib/dpkg/.wh.status" in names or "var/lib/dpkg/.wh..wh..opq" in names:
                    status_bytes = None
                member = next((n for n in names if n.lstrip("./") == "var/lib/dpkg/status"), None)
                if member:
                    extracted = tf.extractfile(member)
                    status_bytes = extracted.read() if extracted else None
        if not status_bytes:
            raise RuntimeError(f"No final dpkg status found for {date} {arch}")
        status_path = image_dir / "dpkg-status"
        status_path.write_bytes(status_bytes)
        summary["tags"][date]["architectures"][arch] = {
            "manifest_digest": digest,
            "config_digest": config_digest,
            "image_created": config.get("created"),
            "image_architecture": config.get("architecture"),
            "image_os": config.get("os"),
            "layers": layer_records,
            "dpkg_status_sha256": hashlib.sha256(status_bytes).hexdigest(),
            "dpkg_status_bytes": len(status_bytes),
            "dpkg_status_path": str(status_path.relative_to(ROOT)),
        }

out = ROOT / "debian_oci_inventory_sources.json"
out.write_text(json.dumps(summary, indent=2), encoding="utf-8")
print(out)
for date, item in summary["tags"].items():
    for arch, details in item["architectures"].items():
        print(date, arch, details["manifest_digest"], details["dpkg_status_bytes"])
