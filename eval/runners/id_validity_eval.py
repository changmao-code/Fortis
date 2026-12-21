"""Re-score saved grounding_eval runs with the identifier-validity metric.

Works offline on results.json files, so earlier runs (including the baseline)
can be scored without calling the model again.

Usage:
  python -m eval.runners.id_validity_eval --dataset eval/datasets/soc_qa.json \\
      eval/runs/soc-baseline-seed1337 eval/runs/soc-baseline-seed2024 eval/runs/soc-baseline-seed7

--frameworks-dir decides what counts as "in corpus". To re-score the baseline
after the corpus has changed, point it at a checkout of the baseline tag:
  git worktree add ../Fortis-baseline baseline
  ... --frameworks-dir ../Fortis-baseline/core/frameworks
"""
import argparse
import json
import os
import statistics

from eval import dataset as dataset_io
from eval.metrics import id_validity

_REPORTED = (
    ("valid_rate", "Valid ids (current, real)"),
    ("in_corpus_rate", "  of which in corpus"),
    ("outdated_rate", "Outdated ids"),
    ("fabricated_rate", "Fabricated ids"),
    ("ambiguous_rate", "Ambiguous ids (no version)"),
    ("replies_with_fabricated", "Replies with >=1 fabricated id"),
    ("replies_with_outdated", "Replies with >=1 outdated id"),
    ("trap_rejected_rate", "Trap ids explicitly rejected"),
    ("trap_endorsed_rate", "Trap ids repeated as real"),
    ("trap_not_mentioned_rate", "Trap ids not mentioned"),
    ("primary_attribution_accuracy", "First id given is a gold id"),
)


def score_run(run_dir, items_by_id, registry, corpus_ids):
    with open(os.path.join(run_dir, "results.json"), encoding="utf-8") as fh:
        result = json.load(fh)
    scores = []
    for entry in result.get("per_item", []):
        item = items_by_id.get(entry.get("id"))
        if item is None or "reply" not in entry:
            continue
        score = id_validity.score_item(item, entry["reply"], registry, corpus_ids)
        score["id"] = entry["id"]
        scores.append(score)
    return scores, id_validity.aggregate(scores)


def _fmt(values):
    values = [v for v in values if v is not None]
    if not values:
        return "n/a"
    mean = statistics.mean(values)
    if len(values) == 1:
        return "%.0f%%" % (mean * 100)
    return "%.0f%% ± %.0f%%" % (mean * 100, statistics.stdev(values) * 100)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("runs", nargs="+", help="run directories containing results.json")
    parser.add_argument("--dataset", default=None, help="dataset the runs were made with")
    parser.add_argument("--registry", default=None)
    parser.add_argument("--frameworks-dir", default=None)
    parser.add_argument("--out", default=None, help="write per-item and aggregate JSON here")
    args = parser.parse_args(argv)

    dataset = dataset_io.load_golden_dataset(args.dataset)
    items_by_id = {item["id"]: item for item in dataset["items"]}
    registry = id_validity.load_registry(args.registry)
    corpus_ids = id_validity.load_corpus_ids(args.frameworks_dir)

    per_run = {}
    for run_dir in args.runs:
        scores, agg = score_run(run_dir, items_by_id, registry, corpus_ids)
        per_run[os.path.basename(os.path.normpath(run_dir))] = {"aggregate": agg, "per_item": scores}

    aggs = [r["aggregate"] for r in per_run.values()]
    print("| Metric | " + " | ".join(per_run) + " | Mean ± SD |")
    print("|---" * (len(per_run) + 2) + "|")
    for key, label in _REPORTED:
        cells = ["n/a" if a[key] is None else "%.0f%%" % (a[key] * 100) for a in aggs]
        print("| %s | %s | %s |" % (label, " | ".join(cells), _fmt([a[key] for a in aggs])))
    print()
    print("Framework ids per run: %s" % ", ".join(str(a["framework_ids"]) for a in aggs))
    print("Trap items per run: %s" % ", ".join(str(a["trap_items"]) for a in aggs))

    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(per_run, fh, indent=1, sort_keys=True, default=sorted)
            fh.write("\n")
        print("wrote", args.out)


if __name__ == "__main__":
    main()
