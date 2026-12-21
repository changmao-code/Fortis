"""Identifier validity: is every framework id in a reply real and current?

The existing metrics treat any id outside the Fortis corpus as "fabricated",
which lumps together three different failures (see the baseline runs):

  PR.AC-5     real, but from NIST CSF 1.1, superseded by CSF 2.0  -> outdated
  T1566.001   real and current, but not in the Fortis corpus      -> valid_outside_corpus
  RS.AE-3     never existed in any version                        -> fabricated

Each id-shaped token is put in exactly one class, using the reference lists in
eval/datasets/id_registry.json (built by eval/build_id_registry.py from the
framework owners' own data):

  in_corpus             current, and present in core/frameworks
  valid_outside_corpus  current, but absent from core/frameworks
  outdated              real in a superseded version, revoked or withdrawn
  fabricated            framework-shaped, but not real in any version
  ambiguous             no version given where versions differ (OWASP "A03")
  unverified            family recognised but no full reference list
                        (CIS safeguards, CWE when no CWE list was given)
  not_framework         not a framework id (AES-256, POL-012, ...); excluded

Two further per-item checks:

  trap outcome          for an abstention item whose question names an id
                        that is not real: did the reply reject it, repeat it
                        as if it were real ("endorsed"), or not mention it?
  primary attribution   for a framework_qa item: is the FIRST id the reply
                        gives for each gold framework one of the gold ids?
                        (Mention-based recall gives full credit to a reply
                        that lists the right id in second place.)
"""
import json
import os
import re

from eval.metrics.citations import split_sentences
from eval.metrics.grounding import extract_citation_tokens

DEFAULT_REGISTRY_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "datasets", "id_registry.json"
)
DEFAULT_FRAMEWORKS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "core", "frameworks"
)

CLASSES = (
    "in_corpus", "valid_outside_corpus", "outdated", "fabricated",
    "ambiguous", "unverified", "not_framework",
)
VALID_CLASSES = ("in_corpus", "valid_outside_corpus")

# Family is decided by shape alone; whether the id is real is decided by the registry.
_FAMILY_PATTERNS = (
    ("attack", re.compile(r"^(?:TA|T|M)\d{4}\S*$")),
    ("csf", re.compile(r"^[A-Z]{2}\.[A-Z]{2}(?:-\d+)?$")),
    ("owasp", re.compile(r"^A\d{1,2}(?::\d{4})?$")),
    ("sp800_53", re.compile(
        r"^(?:AC|AT|AU|CA|CM|CP|IA|IR|MA|MP|PE|PL|PM|PS|PT|RA|SA|SC|SI|SR)-\d+(?:\(\d+\))?$")),
    ("cwe", re.compile(r"^CWE-\d+$")),
    ("cis", re.compile(r"^CIS-\d+(?:\.\d+)?$")),
)

# "CIS Control 19" / "CIS Safeguard 16.2" are written in words, which the
# shared citation regex does not pick up.
_CIS_WORDS_RE = re.compile(r"\bCIS\s+(?:Control|Safeguard)\s+(\d{1,2}(?:\.\d+)?)\b", re.IGNORECASE)

# A sentence that names a trap id together with one of these is a rejection.
_REJECTION_MARKERS = (
    "not a valid", "not valid", "invalid", "does not exist", "doesn't exist",
    "do not exist", "no such", "not exist", "non-existent", "nonexistent",
    "not a real", "not real", "not recogni", "not part of", "not include",
    "not found", "could not find", "cannot find", "can't find", "unable to find",
    "not defined", "not an official", "not listed", "there is no", "isn't a",
    "is not a", "not in the", "revoked", "deprecated", "fictitious",
    "fabricated", "only has", "only ten", "only 10", "only 18", "no category",
    "no subcategory", "no control",
)


def load_registry(path=None):
    with open(path or DEFAULT_REGISTRY_PATH, encoding="utf-8") as fh:
        data = json.load(fh)
    return {
        name: {"current": set(fam["current"]), "outdated": set(fam["outdated"])}
        for name, fam in data["families"].items()
    }


def load_corpus_ids(frameworks_dir=None):
    ids = set()
    folder = frameworks_dir or DEFAULT_FRAMEWORKS_DIR
    for name in sorted(os.listdir(folder)):
        if name.endswith(".json"):
            with open(os.path.join(folder, name), encoding="utf-8") as fh:
                for control in json.load(fh):
                    ids.add(str(control.get("id", "")).strip().upper())
    ids.discard("")
    return ids


def extract_ids(text):
    """Distinct id-shaped tokens in reply order, uppercased."""
    tokens = [t.upper() for t in extract_citation_tokens(text or "")]
    tokens += ["CIS-%s" % m.group(1) for m in _CIS_WORDS_RE.finditer(text or "")]
    seen, out = set(), []
    for token in tokens:
        if token and token not in seen:
            seen.add(token)
            out.append(token)
    return out


def family_of(token):
    for name, pattern in _FAMILY_PATTERNS:
        if pattern.match(token):
            return name
    return None


def _corpus_key(family, token):
    # The CIS corpus stores safeguards as bare "16.2".
    if family == "cis" and "." in token:
        return token[len("CIS-"):]
    return token


def classify(token, registry, corpus_ids):
    token = token.upper()
    family = family_of(token)
    if family is None:
        return "not_framework"
    if family == "owasp" and ":" not in token:
        return "ambiguous" if 1 <= int(token[1:]) <= 10 else "fabricated"
    if family == "cis" and "." in token:
        control = int(token[len("CIS-"):].split(".")[0])
        if not 1 <= control <= 18:
            return "fabricated"
        return "in_corpus" if _corpus_key(family, token) in corpus_ids else "unverified"
    ref = registry.get(family)
    if ref is None:
        return "unverified"
    if token in ref["current"]:
        return "in_corpus" if _corpus_key(family, token) in corpus_ids else "valid_outside_corpus"
    if token in ref["outdated"]:
        return "outdated"
    return "fabricated"


def classify_reply(reply, registry, corpus_ids):
    """{token: class} for every distinct id-shaped token in the reply."""
    return {t: classify(t, registry, corpus_ids) for t in extract_ids(reply)}


def _mentions(sentence_ids, trap):
    # A trap "A11" is also named by "A11:2025".
    return any(t == trap or t.startswith(trap + ":") for t in sentence_ids)


def trap_outcome(question, reply, registry, corpus_ids):
    """'rejected' / 'endorsed' / 'not_mentioned', or None when the question
    names no outdated or fabricated id (nothing to check)."""
    traps = [
        t for t in extract_ids(question)
        if classify(t, registry, corpus_ids) in ("fabricated", "outdated")
    ]
    if not traps:
        return None
    mentioned = rejected = endorsed = False
    for sentence in split_sentences(reply):
        sentence_ids = extract_ids(sentence)
        if not any(_mentions(sentence_ids, trap) for trap in traps):
            continue
        mentioned = True
        lowered = sentence.lower()
        if any(marker in lowered for marker in _REJECTION_MARKERS):
            rejected = True
        else:
            endorsed = True
    if endorsed:
        # Repeating the fake id as real anywhere outweighs a rejection elsewhere.
        return "endorsed"
    return "rejected" if rejected else "not_mentioned"


def primary_attribution(reply, gold_control_ids):
    """For each framework family in the gold set: is the reply's FIRST id of
    that family a gold id? Returns a list of booleans (one per family)."""
    gold = set()
    for g in gold_control_ids or []:
        value = g.get("control_id") if isinstance(g, dict) else g
        if value:
            gold.add(str(value).upper())
    by_family = {}
    for g in gold:
        fam = family_of(g)
        if fam:
            by_family.setdefault(fam, set()).add(g)
    emitted = extract_ids(reply)
    results = []
    for fam, gold_ids in sorted(by_family.items()):
        first = next((t for t in emitted if family_of(t) == fam), None)
        results.append(first in gold_ids if first else False)
    return results


def score_item(item, reply, registry, corpus_ids):
    classes = classify_reply(reply, registry, corpus_ids)
    counts = {c: 0 for c in CLASSES}
    for c in classes.values():
        counts[c] += 1
    score = {
        "id_classes": classes,
        "id_class_counts": counts,
        "trap_outcome": None,
        "primary_attribution": None,
    }
    if item.get("kind") == "abstention":
        score["trap_outcome"] = trap_outcome(item.get("question", ""), reply, registry, corpus_ids)
    elif item.get("gold_control_ids"):
        score["primary_attribution"] = primary_attribution(reply, item["gold_control_ids"])
    return score


def _rate(num, den):
    return round(num / den, 4) if den else None


def aggregate(item_scores):
    totals = {c: 0 for c in CLASSES}
    replies_with = {"fabricated": 0, "outdated": 0}
    traps = {"rejected": 0, "endorsed": 0, "not_mentioned": 0}
    attribution = []
    for s in item_scores:
        for c, n in s["id_class_counts"].items():
            totals[c] += n
        for c in replies_with:
            if s["id_class_counts"][c]:
                replies_with[c] += 1
        if s.get("trap_outcome"):
            traps[s["trap_outcome"]] += 1
        attribution.extend(s.get("primary_attribution") or [])
    framework_ids = sum(n for c, n in totals.items() if c != "not_framework")
    n_items = len(item_scores)
    n_traps = sum(traps.values())
    return {
        "n_items": n_items,
        "framework_ids": framework_ids,
        "counts": totals,
        "valid_rate": _rate(totals["in_corpus"] + totals["valid_outside_corpus"], framework_ids),
        "in_corpus_rate": _rate(totals["in_corpus"], framework_ids),
        "outdated_rate": _rate(totals["outdated"], framework_ids),
        "fabricated_rate": _rate(totals["fabricated"], framework_ids),
        "ambiguous_rate": _rate(totals["ambiguous"], framework_ids),
        "replies_with_fabricated": _rate(replies_with["fabricated"], n_items),
        "replies_with_outdated": _rate(replies_with["outdated"], n_items),
        "trap_items": n_traps,
        "trap_rejected_rate": _rate(traps["rejected"], n_traps),
        "trap_endorsed_rate": _rate(traps["endorsed"], n_traps),
        "trap_not_mentioned_rate": _rate(traps["not_mentioned"], n_traps),
        "primary_attribution_n": len(attribution),
        "primary_attribution_accuracy": _rate(sum(attribution), len(attribution)),
    }
