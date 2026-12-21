"""Tests for core/frameworks/build_attack.py (ATT&CK STIX -> corpus) and for
the committed core/frameworks/mitre_attack.json it produced."""
import json
import os

from core.frameworks import build_attack

FRAMEWORKS_DIR = os.path.dirname(build_attack.__file__)


def _ref(ext_id, kind):
    return [{
        "source_name": "mitre-attack",
        "external_id": ext_id,
        "url": "https://attack.mitre.org/%s/%s" % (kind, ext_id.replace(".", "/")),
    }]


BUNDLE = {"type": "bundle", "objects": [
    {"type": "x-mitre-collection", "id": "x-mitre-collection--1", "x_mitre_version": "99.0"},
    {"type": "x-mitre-tactic", "id": "x-mitre-tactic--ia", "name": "Initial Access",
     "x_mitre_shortname": "initial-access", "description": "The adversary is trying to get in.",
     "external_references": _ref("TA0001", "tactics")},
    {"type": "attack-pattern", "id": "attack-pattern--phish", "name": "Phishing",
     "description": "Adversaries may send phishing messages. (Citation: Some Report)\n\nSecond paragraph.",
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}],
     "x_mitre_platforms": ["Windows", "Linux"],
     "external_references": _ref("T1566", "techniques")},
    {"type": "attack-pattern", "id": "attack-pattern--att", "name": "Spearphishing Attachment",
     "description": "Adversaries may send [spearphishing](https://example.org) emails with a "
                    "<code>malicious</code> attachment.",
     "x_mitre_is_subtechnique": True,
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}],
     "external_references": _ref("T1566.001", "techniques")},
    {"type": "attack-pattern", "id": "attack-pattern--old", "name": "Old Technique",
     "description": "Withdrawn.", "revoked": True,
     "external_references": _ref("T1058", "techniques")},
    {"type": "attack-pattern", "id": "attack-pattern--dep", "name": "Deprecated Technique",
     "description": "Deprecated.", "x_mitre_deprecated": True,
     "external_references": _ref("T1099", "techniques")},
    {"type": "course-of-action", "id": "course-of-action--train", "name": "User Training",
     "description": "Train users. This can be done through the following measures:",
     "external_references": _ref("M1017", "mitigations")},
    {"type": "relationship", "id": "relationship--1", "relationship_type": "subtechnique-of",
     "source_ref": "attack-pattern--att", "target_ref": "attack-pattern--phish"},
    {"type": "relationship", "id": "relationship--2", "relationship_type": "mitigates",
     "source_ref": "course-of-action--train", "target_ref": "attack-pattern--att"},
    {"type": "relationship", "id": "relationship--3", "relationship_type": "mitigates",
     "source_ref": "course-of-action--train", "target_ref": "attack-pattern--old"},
]}


def _built():
    entries, version = build_attack.build_entries(BUNDLE)
    return {e["id"]: e for e in entries}, version


def test_only_current_objects_are_emitted_in_order():
    entries, version = build_attack.build_entries(BUNDLE)
    assert version == "99.0"
    assert [e["id"] for e in entries] == ["TA0001", "T1566", "T1566.001", "M1017"]
    assert all(e["version"] == "ATT&CK v99.0" for e in entries)


def test_subtechnique_title_carries_parent_name():
    by_id, _ = _built()
    assert by_id["T1566.001"]["title"] == "Phishing: Spearphishing Attachment"
    assert by_id["T1566"]["title"] == "Phishing"


def test_description_is_cleaned_to_first_paragraph():
    by_id, _ = _built()
    assert by_id["T1566"]["text"].startswith("Adversaries may send phishing messages. Tactics:")
    assert "Citation" not in by_id["T1566"]["text"]
    assert "Second paragraph" not in by_id["T1566"]["text"]
    sub = by_id["T1566.001"]["text"]
    assert sub.startswith("Adversaries may send spearphishing emails with a malicious attachment.")
    # Dangling "... following measures:" lead-in is dropped.
    assert by_id["M1017"]["text"] == "Train users."


def test_technique_text_names_tactics_platforms_and_mitigations():
    by_id, _ = _built()
    assert "Tactics: Initial Access." in by_id["T1566"]["text"]
    assert "Platforms: Windows, Linux." in by_id["T1566"]["text"]
    assert "Mitigations: M1017 User Training." in by_id["T1566.001"]["text"]


def test_committed_corpus_is_current_official_attack():
    with open(os.path.join(FRAMEWORKS_DIR, "mitre_attack.json"), encoding="utf-8") as fh:
        corpus = json.load(fh)
    ids = {e["id"] for e in corpus}
    assert len(ids) == len(corpus)  # no duplicates
    assert {"T1566.001", "T1059.001", "T1003.001", "M1049", "TA0001"} <= ids
    assert "T1058" not in ids  # revoked by MITRE
    assert all(e["version"].startswith("ATT&CK v") for e in corpus)
    registry_path = os.path.join(
        os.path.dirname(os.path.dirname(FRAMEWORKS_DIR)), "eval", "datasets", "id_registry.json"
    )
    if os.path.exists(registry_path):
        with open(registry_path, encoding="utf-8") as fh:
            current = set(json.load(fh)["families"]["attack"]["current"])
        assert ids <= current  # every corpus id is current in the official registry
