"""Which framework controls does retrieval put in the prompt, and does one
framework crowd out the rest? Retrieval only, no LLM, so it takes seconds.

For every answerable question with gold controls it reports, per setting of the
per-framework limit (core/rag.py, FORTIS_TOP_K_PER_FRAMEWORK; 0 = off):

  gold retrieved   share of gold controls among the retrieved controls,
                   for ATT&CK questions and for all other questions
  one framework    questions whose retrieved controls all come from ATT&CK
                   although no ATT&CK control is expected
  ATT&CK share     ATT&CK entries as a share of all retrieved controls

Usage (same FORTIS_DATA_DIR as the other eval runs):
  python -m eval.runners.framework_mix_eval --out eval/runs/framework-mix
"""
import argparse
import json
import os

from core import rag
from core.config import settings
from eval import dataset as dataset_io
from eval.runners.rag_ablation import _ensure_frameworks

DATASETS = ("golden_qa.json", "soc_qa.json")
# (per-framework limit, candidate pool as a multiple of top_k); 0 = limit off
SETTINGS = ((0, 4), (1, 4), (2, 4), (3, 4), (2, 10))


def measure(items, limit, pool):
    settings.top_k_per_framework = limit
    rag._FRAMEWORK_POOL = pool
    row = {"limit": limit, "pool": pool, "attack_gold": [0, 0], "other_gold": [0, 0],
           "only_attack": 0, "other_items": 0, "attack_entries": 0, "entries": 0, "items": []}
    for item in items:
        gold = {(g["framework"], g["control_id"]) for g in item["gold_control_ids"]}
        _, hits = rag._retrieve_hits("framework-mix-eval", item["question"])
        got = [(h["metadata"]["framework"], h["metadata"]["control_id"]) for h in hits]
        is_attack = any(framework == "MITRE_ATTACK" for framework, _ in gold)
        counter = row["attack_gold" if is_attack else "other_gold"]
        counter[0] += len(gold & set(got))
        counter[1] += len(gold)
        from_attack = sum(framework == "MITRE_ATTACK" for framework, _ in got)
        row["attack_entries"] += from_attack
        row["entries"] += len(got)
        if not is_attack:
            row["other_items"] += 1
            row["only_attack"] += bool(got) and from_attack == len(got)
        row["items"].append({"id": item["id"], "retrieved": ["::".join(g) for g in got]})
    return row


def _share(pair):
    return "%d/%d (%.0f%%)" % (pair[0], pair[1], 100 * pair[0] / pair[1]) if pair[1] else "n/a"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out", default=os.path.join("eval", "runs", "framework-mix"))
    args = parser.parse_args(argv)
    settings.rag_level = "standard"
    _ensure_frameworks(print)

    results = {}
    print("| Dataset | Limit | Pool | Gold, ATT&CK questions | Gold, other questions "
          "| Only ATT&CK retrieved | ATT&CK share |")
    print("|---|---|---|---|---|---|---|")
    for name in DATASETS:
        path = os.path.join(os.path.dirname(dataset_io.DEFAULT_GOLDEN_QA_PATH), name)
        items = [i for i in dataset_io.load_golden_dataset(path)["items"]
                 if i["kind"] != "abstention" and i.get("gold_control_ids")]
        results[name] = [measure(items, limit, pool) for limit, pool in SETTINGS]
        for r in results[name]:
            print("| %s | %s | %sx | %s | %s | %d/%d | %.0f%% |" % (
                name[:-5], r["limit"] or "off", r["pool"], _share(r["attack_gold"]), _share(r["other_gold"]),
                r["only_attack"], r["other_items"], 100 * r["attack_entries"] / max(1, r["entries"])))
    os.makedirs(args.out, exist_ok=True)
    out = os.path.join(args.out, "results.json")
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(results, fh, indent=1)
        fh.write("\n")
    print("wrote", out)


if __name__ == "__main__":
    main()
