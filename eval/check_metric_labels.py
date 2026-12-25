"""Validate the identifier-validity metric against labels made by hand.

The labels come from a workbook filled in by a person who looked every id up at
its owner's site and did not see the metric's answer. This script exports them
to CSV (kept in the repository as evidence) and reports how often
eval/metrics/id_validity.py agrees.

Usage:
  python eval/check_metric_labels.py C:\\path\\to\\id_labels.xlsx
"""
import csv
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from openpyxl import load_workbook  # noqa: E402

from eval.metrics import id_validity  # noqa: E402

OUT = os.path.join(ROOT, "eval", "datasets", "manual_labels.csv")
METRIC_TO_LABEL = {
    "in_corpus": "current", "valid_outside_corpus": "current",
    "outdated": "outdated", "fabricated": "not real",
}


def read_rows(sheet):
    rows = list(sheet.iter_rows(values_only=True))
    header = next(i for i, r in enumerate(rows) if r and r[0] == "No.")
    names = [str(c) for c in rows[header] if c is not None]
    return [dict(zip(names, r)) for r in rows[header + 1:] if r and isinstance(r[0], (int, float))]


def report(kind, pairs):
    """pairs: (name, by_hand, metric). Prints agreement and Cohen's kappa."""
    total = len(pairs)
    if not total:
        print("%s: no labels yet" % kind)
        return
    agree = sum(hand == metric for _, hand, metric in pairs)
    labels = sorted({p[1] for p in pairs} | {p[2] for p in pairs})
    chance = sum(sum(p[1] == x for p in pairs) * sum(p[2] == x for p in pairs) for x in labels) / total ** 2
    kappa = (agree / total - chance) / (1 - chance) if chance < 1 else 1.0
    print("%s: %d/%d agree (%.0f%%), Cohen's kappa %.2f" % (kind, agree, total, 100 * agree / total, kappa))
    for name, hand, metric in pairs:
        if hand != metric:
            print("  DISAGREE %-22s by hand: %-14s metric: %s" % (name, hand, metric))


def main(path):
    book = load_workbook(path, data_only=True)
    registry, corpus = id_validity.load_registry(), id_validity.load_corpus_ids()
    with open(os.path.join(ROOT, "eval", "datasets", "soc_qa.json"), encoding="utf-8") as fh:
        questions = {i["id"]: i["question"] for i in json.load(fh)["items"]}
    exported, ids, traps, blank = [], [], [], 0
    for row in read_rows(book["1 IDs"]):
        hand = (row.get("Your label") or "").strip()
        metric = METRIC_TO_LABEL.get(id_validity.classify(row["ID"], registry, corpus), "other")
        if not hand:
            blank += 1
            continue
        exported.append(["id", row["ID"], hand, metric, row.get("Note") or ""])
        if hand != "cannot tell":
            ids.append((row["ID"], hand, metric))
    for row in read_rows(book["2 Trap replies"]):
        hand = (row.get("Your label") or "").strip()
        name = "%s %s" % (row["Run"], row["Question ID"])
        metric = id_validity.trap_outcome(questions[row["Question ID"]], row["Reply"], registry, corpus)
        if not hand:
            blank += 1
            continue
        exported.append(["trap reply", name, hand, metric, row.get("Note") or ""])
        traps.append((name, hand, metric))
    report("Identifiers", ids)
    report("Trap replies", traps)
    if blank:
        print("%d rows not labelled yet" % blank)
    with open(OUT, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(["kind", "item", "by_hand", "metric", "note"])
        writer.writerows(exported)
    print("wrote", OUT)


if __name__ == "__main__":
    main(sys.argv[1])
