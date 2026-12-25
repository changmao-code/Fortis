"""Build eval/datasets/id_registry.json: the reference list of real framework
identifiers that eval/metrics/id_validity.py classifies model output against.

Every list comes from the framework owner, so the metric never decides on its
own what is "real":

  ATT&CK       MITRE STIX bundle (enterprise-attack.json), passed with --attack.
               Revoked or deprecated objects are recorded as outdated.
  SP 800-53    NIST OSCAL catalog (NIST_SP-800-53_rev5_catalog.json), --sp80053.
               Controls with status "withdrawn" are recorded as outdated.
  CWE          MITRE CWE list (cwec_latest.xml or .xml.zip), optional --cwe.
               Deprecated or obsolete entries are recorded as outdated. Without it, CWE
               ids are scored as "unverified".
  CSF          NIST CSWP 29 (CSF 2.0, Feb 2024) and the CSF 1.1 Framework Core
               (Apr 2018), transcribed below. 2.0 is current, 1.1 is outdated.
               Totals match NIST's published counts: 22 categories and 106
               subcategories in 2.0, 23 categories and 108 subcategories in 1.1.
  OWASP        Top 10:2025 is current; 2021 and 2017 are outdated.
  CIS          Controls v8/v8.1 have 18 controls (current); v7.1 had 20, so
               CIS-19 and CIS-20 are outdated. Safeguard numbers (e.g. 16.2)
               are not checked and are scored as "unverified".

Usage:
  python eval/build_id_registry.py --attack enterprise-attack.json \\
      --sp80053 NIST_SP-800-53_rev5_catalog.json [--cwe cwec_latest.xml.zip]
"""
import argparse
import hashlib
import io
import json
import os
import re
import xml.etree.ElementTree as ET
import zipfile

DEFAULT_OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "datasets", "id_registry.json")

# CSF 2.0 (NIST CSWP 29, Appendix A). Withdrawn numbers are skipped, as in NIST's table.
CSF_20 = {
    "GV.OC": range(1, 6), "GV.RM": range(1, 8), "GV.RR": range(1, 5),
    "GV.PO": range(1, 3), "GV.OV": range(1, 4), "GV.SC": range(1, 11),
    "ID.AM": [1, 2, 3, 4, 5, 7, 8], "ID.RA": range(1, 11), "ID.IM": range(1, 5),
    "PR.AA": range(1, 7), "PR.AT": range(1, 3), "PR.DS": [1, 2, 10, 11],
    "PR.PS": range(1, 7), "PR.IR": range(1, 5),
    "DE.CM": [1, 2, 3, 6, 9], "DE.AE": [2, 3, 4, 6, 7, 8],
    "RS.MA": range(1, 6), "RS.AN": [3, 6, 7, 8], "RS.CO": [2, 3], "RS.MI": [1, 2],
    "RC.RP": range(1, 7), "RC.CO": [3, 4],
}

# CSF 1.1 Framework Core: number of subcategories per category (numbered 1..n).
CSF_11 = {
    "ID.AM": 6, "ID.BE": 5, "ID.GV": 4, "ID.RA": 6, "ID.RM": 3, "ID.SC": 5,
    "PR.AC": 7, "PR.AT": 5, "PR.DS": 8, "PR.IP": 12, "PR.MA": 2, "PR.PT": 5,
    "DE.AE": 5, "DE.CM": 8, "DE.DP": 5,
    "RS.RP": 1, "RS.CO": 5, "RS.AN": 5, "RS.MI": 3, "RS.IM": 2,
    "RC.RP": 1, "RC.IM": 2, "RC.CO": 3,
}


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _split(current, outdated):
    """A real id can appear twice (e.g. a deprecated mitigation reusing a
    technique number); the current meaning wins."""
    current = set(current)
    return sorted(current), sorted(set(outdated) - current)


def build_csf():
    current = set(CSF_20)
    for cat, numbers in CSF_20.items():
        current.update("%s-%02d" % (cat, n) for n in numbers)
    outdated = set(CSF_11)
    for cat, count in CSF_11.items():
        outdated.update("%s-%d" % (cat, n) for n in range(1, count + 1))
    return _split(current, outdated)


def build_owasp():
    current = ["A%02d:2025" % n for n in range(1, 11)]
    outdated = ["A%02d:2021" % n for n in range(1, 11)]
    outdated += ["A%02d:2017" % n for n in range(1, 11)]
    outdated += ["A%d:2017" % n for n in range(1, 11)]
    return _split(current, outdated)


def build_cis():
    return _split(["CIS-%d" % n for n in range(1, 19)], ["CIS-19", "CIS-20"])


def build_attack(path):
    with open(path, encoding="utf-8") as fh:
        bundle = json.load(fh)
    version = None
    current, outdated = set(), set()
    for obj in bundle.get("objects", []):
        kind = obj.get("type")
        if kind == "x-mitre-collection":
            version = obj.get("x_mitre_version")
        if kind not in ("attack-pattern", "x-mitre-tactic", "course-of-action"):
            continue
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                ext = ref["external_id"].upper()
                if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                    outdated.add(ext)
                else:
                    current.add(ext)
    return _split(current, outdated), version


def _oscal_label(control_id):
    """'ac-2' -> 'AC-2', 'ac-2.1' -> 'AC-2(1)'."""
    m = re.fullmatch(r"([a-z]{2})-(\d+)(?:\.(\d+))?", control_id)
    if not m:
        return None
    label = "%s-%s" % (m.group(1).upper(), m.group(2))
    return label + ("(%s)" % m.group(3) if m.group(3) else "")


def build_sp80053(path):
    with open(path, encoding="utf-8") as fh:
        catalog = json.load(fh)["catalog"]
    current, outdated = set(), set()

    def walk(controls):
        for control in controls or []:
            label = _oscal_label(control.get("id", ""))
            withdrawn = any(
                p.get("name") == "status" and p.get("value") == "withdrawn"
                for p in control.get("props", [])
            )
            if label:
                (outdated if withdrawn else current).add(label)
            walk(control.get("controls"))

    for group in catalog.get("groups", []):
        walk(group.get("controls"))
    version = catalog.get("metadata", {}).get("version")
    return _split(current, outdated), version


def build_cwe(path):
    if path.lower().endswith(".zip"):
        with zipfile.ZipFile(path) as zf:
            name = next(n for n in zf.namelist() if n.lower().endswith(".xml"))
            data = zf.read(name)
    else:
        with open(path, "rb") as fh:
            data = fh.read()
    root = ET.parse(io.BytesIO(data)).getroot()
    current, outdated = set(), set()
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1]
        # CWE 5.0 renamed "Category" to "Grouping"; both are real CWE ids.
        if tag in ("Weakness", "Category", "Grouping", "View") and elem.get("ID"):
            cwe = "CWE-%s" % elem.get("ID")
            (outdated if elem.get("Status") in ("Deprecated", "Obsolete") else current).add(cwe)
    return _split(current, outdated), root.get("Version")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--attack", required=True, help="MITRE enterprise-attack.json STIX bundle")
    parser.add_argument("--sp80053", required=True, help="NIST SP 800-53 Rev.5 OSCAL catalog JSON")
    parser.add_argument("--cwe", default=None, help="MITRE cwec_latest.xml or .xml.zip (optional)")
    parser.add_argument("--out", default=DEFAULT_OUT)
    args = parser.parse_args(argv)

    families, sources = {}, {}
    (cur, old), ver = build_attack(args.attack)
    families["attack"] = {"current": cur, "outdated": old}
    sources["attack"] = {"file": os.path.basename(args.attack), "version": ver, "sha256": _sha256(args.attack)}
    (cur, old), ver = build_sp80053(args.sp80053)
    families["sp800_53"] = {"current": cur, "outdated": old}
    sources["sp800_53"] = {"file": os.path.basename(args.sp80053), "version": ver, "sha256": _sha256(args.sp80053)}
    if args.cwe:
        (cur, old), ver = build_cwe(args.cwe)
        families["cwe"] = {"current": cur, "outdated": old}
        sources["cwe"] = {"file": os.path.basename(args.cwe), "version": ver, "sha256": _sha256(args.cwe)}
    for name, builder, note in (
        ("csf", build_csf, "NIST CSWP 29 (CSF 2.0) and CSF 1.1 Framework Core, transcribed"),
        ("owasp", build_owasp, "OWASP Top 10 2025 / 2021 / 2017"),
        ("cis", build_cis, "CIS Controls v8.1 (18 controls) / v7.1 (20 controls)"),
    ):
        cur, old = builder()
        families[name] = {"current": cur, "outdated": old}
        sources[name] = {"note": note}

    registry = {"schema_version": "1.0", "sources": sources, "families": families}
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(registry, fh, indent=1, sort_keys=True)
        fh.write("\n")
    for name, fam in sorted(families.items()):
        print("%-9s current=%5d outdated=%5d" % (name, len(fam["current"]), len(fam["outdated"])))
    print("wrote", args.out)


if __name__ == "__main__":
    main()
