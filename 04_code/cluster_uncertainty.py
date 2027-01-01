"""Cluster-bootstrap uncertainty summaries by adjacent release transition.

This is an exploratory uncertainty analysis. Release transitions are the
resampling units because observations within a transition share release-level
build and package-generation conditions. Results do not estimate variation
across distributions or vendors.
"""
import csv
import gzip
import random
import statistics
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "03_results"
N_BOOT = 20000
SEED = 20261221


def load(path):
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def summarize(rows, method):
    n = changes = errors = false_changes = missed_changes = reviews = decided = 0
    for r in rows:
        pred = int(r[method])
        y = int(r["changed"])
        n += 1
        changes += y
        if pred == -1:
            reviews += 1
        else:
            decided += 1
            errors += pred != y
            false_changes += pred == 1 and y == 0
            missed_changes += pred == 0 and y == 1
    return {
        "n": n,
        "changes": changes,
        "error_rate": errors / decided if decided else float("nan"),
        "miss_rate": missed_changes / changes if changes else float("nan"),
        "review_rate": reviews / n if n else float("nan"),
        "false_change_rate": false_changes / (n - changes) if n > changes else float("nan"),
    }


def interval(values):
    values = sorted(x for x in values if x == x)
    if not values:
        return "", ""
    return values[int(0.025 * (len(values) - 1))], values[int(0.975 * (len(values) - 1))]


def run_panel(name, rows, methods, rng):
    clusters = defaultdict(list)
    for r in rows:
        clusters[r["transition"]].append(r)
    keys = sorted(clusters)
    observed = {m: summarize(rows, m) for m in methods}
    draws = {m: defaultdict(list) for m in methods}
    # Precompute sufficient counts for each transition and method. This keeps
    # bootstrap work independent of the number of package rows.
    cluster_counts = {}
    for m in methods:
        cluster_counts[m] = {}
        for key in keys:
            part = clusters[key]
            stats = summarize(part, m)
            # Store raw counts to pool ratios correctly across resampled clusters.
            pred = [int(r[m]) for r in part]
            truth = [int(r["changed"]) for r in part]
            decided_mask = [p != -1 for p in pred]
            cluster_counts[m][key] = (
                len(part), sum(truth), sum(p != y for p, y in zip(pred, truth) if p != -1),
                sum(p == 1 and y == 0 for p, y in zip(pred, truth)),
                sum(p == 0 and y == 1 for p, y in zip(pred, truth)),
                sum(p == -1 for p in pred), sum(decided_mask),
                sum(y == 0 for y in truth),
            )
    samples = []
    for _ in range(N_BOOT):
        sampled_keys = [rng.choice(keys) for _ in keys]
        if len(sys.argv) > 2:
            samples.append(sampled_keys)
        for m in methods:
            c = [sum(cluster_counts[m][key][i] for key in sampled_keys) for i in range(8)]
            n, changes, errors, false_changes, missed_changes, reviews, decided, unchanged = c
            s = {
                "n": n,
                "changes": changes,
                "error_rate": errors / decided if decided else float("nan"),
                "miss_rate": missed_changes / changes if changes else float("nan"),
                "review_rate": reviews / n if n else float("nan"),
                "false_change_rate": false_changes / unchanged if unchanged else float("nan"),
            }
            for metric, value in s.items():
                draws[m][metric].append(value)
    if samples:
        export = Path(sys.argv[2])
        export.mkdir(exist_ok=True, parents=True)
        with gzip.open(export / (name + ".csv.gz"), "wt", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["draw"] + [f"transition_{i+1}" for i in range(len(keys))])
            writer.writerows([i, *sample] for i, sample in enumerate(samples, 1))
    output = []
    for method in methods:
        for metric, value in observed[method].items():
            lo, hi = interval(draws[method][metric]) if metric not in ("n", "changes") else ("", "")
            output.append({
                "panel": name,
                "clusters": len(keys),
                "bootstrap_replicates": N_BOOT,
                "method": method,
                "metric": metric,
                "estimate": value,
                "ci95_low": lo,
                "ci95_high": hi,
                "interval": "percentile cluster bootstrap by release transition" if lo != "" else "count",
            })
    return output


def main():
    primary = load(RESULTS / "observations.csv")
    extension = load(RESULTS / "extension_rows.csv")
    panels = [
        ("primary_all", primary, ["local", "majority", "one", "both"]),
        ("primary_25.12_holdout", [r for r in primary if r["track"] == "25.12"], ["local", "majority", "one", "both"]),
        ("primary_noncore", [r for r in primary if r["core"] == "0"], ["local", "majority", "one", "both"]),
        ("primary_25.12_noncore", [r for r in primary if r["track"] == "25.12" and r["core"] == "0"], ["local", "majority", "one", "both"]),
        ("extension_three_new_targets", extension, ["local", "majority", "one", "both"]),
    ]
    rng = random.Random(SEED)
    results = []
    influence = []
    for name, rows, methods in panels:
        results.extend(run_panel(name, rows, methods, rng))
        clusters = sorted({r["transition"] for r in rows})
        for method in methods:
            for omitted in clusters:
                kept = [r for r in rows if r["transition"] != omitted]
                s = summarize(kept, method)
                influence.append({
                    "panel": name,
                    "method": method,
                    "omitted_transition": omitted,
                    "rows_remaining": s["n"],
                    "changes_remaining": s["changes"],
                    "error_rate": s["error_rate"],
                    "miss_rate": s["miss_rate"],
                    "review_rate": s["review_rate"],
                })
    out = RESULTS / "cluster_uncertainty.csv"
    with out.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(results[0]))
        writer.writeheader()
        writer.writerows(results)
    influence_out = RESULTS / "transition_influence.csv"
    with influence_out.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(influence[0]))
        writer.writeheader()
        writer.writerows(influence)
    print(f"wrote {out} ({len(results)} rows) and {influence_out} ({len(influence)} leave-one-transition-out rows; {N_BOOT} replicates; seed={SEED})")
    for panel, rows, methods in panels:
        print(panel, "transitions=", len({r["transition"] for r in rows}))
        for method in methods:
            x = [r for r in results if r["panel"] == panel and r["method"] == method and r["metric"] in ("error_rate", "miss_rate", "review_rate")]
            print(method, " ".join(f"{r['metric']}={r['estimate']:.4%} [{r['ci95_low']:.4%},{r['ci95_high']:.4%}]" for r in x))
            for metric in ("error_rate", "miss_rate"):
                vals = [r[metric] for r in influence if r["panel"] == panel and r["method"] == method]
                print(f"  leave-one-transition-out {metric} range={min(vals):.4%}--{max(vals):.4%}")


if __name__ == "__main__":
    main()
