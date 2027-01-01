"""Explainable, deterministic replay of the release-inventory decision rules."""
import argparse
import csv
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "03_results" / "observations.csv"


def decide(local, peer_n, peer_families, peer_changes, quorum):
    if local:
        return "change", "local_version_changed"
    if peer_families < quorum or peer_n == 0:
        return "review", "insufficient_external_family_evidence"
    if 0 < peer_changes < peer_n:
        return "review", "external_targets_disagree"
    if peer_changes == peer_n:
        return "change", "all_available_external_targets_changed"
    return "stable", "all_available_external_targets_stable"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, default=INPUT)
    parser.add_argument(
        "--output", type=Path, default=ROOT / "03_results" / "decision_support" / "decisions.csv"
    )
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    fields = [
        "track", "transition", "target", "family", "package", "m0", "m1", "b0", "b1",
        "local", "peer_n", "peer_families", "peer_changes", "majority",
        "quorum1_decision", "quorum1_reason", "quorum2_decision", "quorum2_reason",
    ]
    n = 0
    with args.input.open(encoding="utf-8", newline="") as src, args.output.open(
        "w", encoding="utf-8", newline=""
    ) as dst:
        reader = csv.DictReader(src)
        writer = csv.DictWriter(dst, fieldnames=fields)
        writer.writeheader()
        for row in reader:
            local = int(row["local"])
            peer_n = int(row["peer_n"])
            peer_families = int(row["peer_families"])
            peer_changes = int(row["peer_changes"])
            q1, r1 = decide(local, peer_n, peer_families, peer_changes, 1)
            q2, r2 = decide(local, peer_n, peer_families, peer_changes, 2)
            writer.writerow(
                {
                    **{field: row[field] for field in fields if field in row},
                    "quorum1_decision": q1,
                    "quorum1_reason": r1,
                    "quorum2_decision": q2,
                    "quorum2_reason": r2,
                }
            )
            n += 1
    print(f"wrote {n} explained decisions to {args.output}")


if __name__ == "__main__":
    main()
