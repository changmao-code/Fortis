"""Cross-check the SOC QA dataset against authoritative sources.

Usage (from the repo root):
    .venv\\Scripts\\python check_soc_qa.py eval\\datasets\\soc_qa.json enterprise-attack.json

Checks, per item:
  * MITRE_ATTACK gold IDs exist and are active (not revoked/deprecated) in the
    official ATT&CK STIX bundle, and every evidence anchor appears in that
    technique's official description.
  * Other gold IDs (OWASP, NIST CSF) exist in Fortis's own corpus
    (core/frameworks/*.json), and every anchor appears in that entry's text.
  * Abstention traps: every ATT&CK-shaped ID in the question is NOT an active
    technique, and every CSF/OWASP/CIS-shaped ID is NOT in the corpus.
Exit code 0 when everything checks out, 1 otherwise.
"""
import glob
import json
import re
import sys


def norm(text):
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text or "")  # drop markdown links
    return " ".join(text.split()).casefold()


def load_attack(path):
    objects = json.load(open(path, encoding="utf-8"))["objects"]
    version = next((o.get("x_mitre_version") for o in objects
                    if o["type"] == "x-mitre-collection"), "?")
    active, inactive = {}, set()
    for o in objects:
        if o["type"] != "attack-pattern":
            continue
        ext = next((r["external_id"] for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        if not ext:
            continue
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            inactive.add(ext)
        else:
            active[ext] = o
    return version, active, inactive


def load_corpus():
    corpus = {}
    for path in glob.glob("core/frameworks/*.json"):
        for entry in json.load(open(path, encoding="utf-8")):
            corpus[entry["id"]] = " ".join(
                str(entry.get(k, "")) for k in ("title", "category", "text"))
    return corpus


ATTACK_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
OTHER_ID = re.compile(r"\b(?:[A-Z]{2}\.[A-Z]{2}(?:-\d+)?|A\d{2}:\d{4}|CIS-\d+)\b")


def main(dataset_path, stix_path):
    version, active, inactive = load_attack(stix_path)
    corpus = load_corpus()
    items = json.load(open(dataset_path, encoding="utf-8"))["items"]
    print(f"ATT&CK bundle version {version}: {len(active)} active techniques")
    failures = 0
    for item in items:
        problems = []
        if item["abstention"]:
            for tid in ATTACK_ID.findall(item["question"]):
                if tid in active:
                    problems.append(f"{tid} IS an active technique")
            for oid in OTHER_ID.findall(item["question"]):
                if oid in corpus:
                    problems.append(f"{oid} IS in the corpus")
        else:
            for gold in item["gold_control_ids"]:
                cid = gold["control_id"]
                if gold["framework"] == "MITRE_ATTACK":
                    tech = active.get(cid)
                    if tech is None:
                        problems.append(f"{cid} is not an active ATT&CK technique")
                        continue
                    source = norm(tech.get("description"))
                    label = f"{cid} {tech['name']}"
                else:
                    if cid not in corpus:
                        problems.append(f"{cid} is not in the corpus")
                        continue
                    source = norm(corpus[cid])
                    label = cid
                for anchor in item["evidence_anchors"]:
                    if norm(anchor) not in source:
                        problems.append(f"anchor not in {label}: {anchor!r}")
        status = "OK  " if not problems else "FAIL"
        print(f"{status} {item['id']}" + ("".join("\n     - " + p for p in problems)))
        failures += bool(problems)
    print(f"\n{len(items) - failures}/{len(items)} items verified")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
