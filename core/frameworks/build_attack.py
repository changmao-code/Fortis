"""Rebuild core/frameworks/mitre_attack.json from MITRE's official ATT&CK
Enterprise STIX 2.1 bundle (enterprise-attack.json, from
github.com/mitre-attack/attack-stix-data).

The seed shipped with Fortis was a hand-paraphrased ATT&CK v15.1 extract of
39 entries: 13 tactics and 26 techniques, with no sub-techniques and no
mitigations. A SOC analyst works at sub-technique level (T1566.001, not just
T1566), so most identifiers the model needed were outside the corpus, and the
model filled the gap by guessing (see eval/metrics/id_validity.py).

This script emits one corpus entry per current ATT&CK object:
  - tactics (TA####), techniques (T####) and sub-techniques (T####.###)
  - mitigations (M####)
Revoked and deprecated objects are left out, so the corpus never offers an
identifier MITRE has withdrawn. Each technique entry also names its tactics,
platforms and up to 8 mitigations (from "mitigates" relationships), so a
question such as "how do I mitigate T1566.001" can be answered from the corpus.
Descriptions are MITRE's own text with "(Citation: ...)" markers, markdown
links and HTML tags removed, cut to the first paragraph.

ATT&CK is (c) The MITRE Corporation. This work is reproduced and distributed
with the permission of The MITRE Corporation (ATT&CK Terms of Use,
https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).

Usage:
  python core/frameworks/build_attack.py C:\\path\\to\\enterprise-attack.json
"""
import argparse
import json
import os
import re

DEFAULT_OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mitre_attack.json")
MAX_MITIGATIONS = 8

_CITATION_RE = re.compile(r"\s*\(Citation:[^)]*\)")
_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_TAG_RE = re.compile(r"</?[a-zA-Z][^>]*>")
_WS_RE = re.compile(r"[ \t]+")


def clean_description(text):
    """MITRE description -> first paragraph of plain text."""
    text = _CITATION_RE.sub("", text or "")
    text = _LINK_RE.sub(r"\1", text)
    text = _TAG_RE.sub("", text)
    first = next((p for p in text.split("\n\n") if p.strip()), "")
    first = _WS_RE.sub(" ", first.replace("\n", " ")).strip()
    # Drop a trailing lead-in such as "... through the following measures:",
    # whose list was in the next paragraph.
    if first.endswith(":"):
        cut = max(first.rfind(". ", 0, len(first) - 1), first.rfind("? ", 0, len(first) - 1))
        if cut > 0:
            first = first[:cut + 1]
    return first


def _attack_ref(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"], ref.get("url", "")
    return None, ""


def _current(obj):
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def build_entries(bundle):
    objects = bundle.get("objects", [])
    version = next(
        (o.get("x_mitre_version") for o in objects if o.get("type") == "x-mitre-collection"), None
    )
    label = "ATT&CK v%s" % version if version else "ATT&CK"
    by_stix_id = {o["id"]: o for o in objects if "id" in o}

    tactic_names = {}  # kill-chain phase name -> tactic display name
    for o in objects:
        if o.get("type") == "x-mitre-tactic" and _current(o):
            tactic_names[o.get("x_mitre_shortname")] = o.get("name")

    parent_of, mitigations_of = {}, {}
    for rel in objects:
        if rel.get("type") != "relationship" or not _current(rel):
            continue
        src, dst = by_stix_id.get(rel.get("source_ref")), by_stix_id.get(rel.get("target_ref"))
        if not src or not dst or not _current(src) or not _current(dst):
            continue
        if rel.get("relationship_type") == "subtechnique-of":
            parent_of[src["id"]] = dst
        elif rel.get("relationship_type") == "mitigates" and src.get("type") == "course-of-action":
            mid, _ = _attack_ref(src)
            if mid:
                mitigations_of.setdefault(dst["id"], set()).add((mid, src.get("name", "")))

    entries = []
    for o in objects:
        kind = o.get("type")
        if kind not in ("x-mitre-tactic", "attack-pattern", "course-of-action") or not _current(o):
            continue
        ext_id, url = _attack_ref(o)
        if not ext_id:
            continue
        title = o.get("name", "")
        text = clean_description(o.get("description"))
        if kind == "attack-pattern":
            parent = parent_of.get(o["id"])
            if parent:
                title = "%s: %s" % (parent.get("name", ""), title)
            tactics = [
                tactic_names.get(p.get("phase_name"), p.get("phase_name"))
                for p in o.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack"
            ]
            extra = []
            if tactics:
                extra.append("Tactics: %s." % ", ".join(tactics))
            if o.get("x_mitre_platforms"):
                extra.append("Platforms: %s." % ", ".join(o["x_mitre_platforms"]))
            mits = sorted(mitigations_of.get(o["id"], ()))[:MAX_MITIGATIONS]
            if mits:
                extra.append("Mitigations: %s." % "; ".join("%s %s" % m for m in mits))
            text = " ".join([text] + extra).strip()
        entries.append({
            "id": ext_id,
            "title": title,
            "text": text,
            "version": label,
            "source_url": url,
        })

    def sort_key(e):
        order = {"TA": 0, "T": 1, "M": 2}
        prefix = "TA" if e["id"].startswith("TA") else e["id"][0]
        return (order.get(prefix, 3), e["id"])

    return sorted(entries, key=sort_key), version


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("bundle", help="path to enterprise-attack.json (STIX 2.1)")
    parser.add_argument("--out", default=DEFAULT_OUT)
    args = parser.parse_args(argv)
    with open(args.bundle, encoding="utf-8") as fh:
        bundle = json.load(fh)
    entries, version = build_entries(bundle)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(entries, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    counts = {}
    for e in entries:
        kind = ("tactic" if e["id"].startswith("TA") else "mitigation" if e["id"].startswith("M")
                else "sub-technique" if "." in e["id"] else "technique")
        counts[kind] = counts.get(kind, 0) + 1
    print("ATT&CK version:", version)
    for kind in ("tactic", "technique", "sub-technique", "mitigation"):
        print("  %-14s %4d" % (kind, counts.get(kind, 0)))
    print("  %-14s %4d" % ("total", len(entries)))
    print("wrote", args.out)


if __name__ == "__main__":
    main()
