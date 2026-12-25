"""Unit tests for eval/metrics/id_validity.py (identifier validity metric).

A tiny inline registry is used so the tests do not depend on the generated
eval/datasets/id_registry.json; one test checks that file separately.
"""
import os

from eval.metrics import id_validity as iv

REGISTRY = {
    "attack": {"current": {"T1566", "T1566.001", "T1059.001", "TA0001"}, "outdated": {"T1058"}},
    "csf": {"current": {"PR.AA", "DE.AE", "DE.AE-02"}, "outdated": {"PR.AC", "PR.AC-5", "DE.AE-2"}},
    "owasp": {"current": {"A03:2025"}, "outdated": {"A03:2021"}},
    "sp800_53": {"current": {"AC-2", "AC-2(1)"}, "outdated": {"AC-13"}},
    "cis": {"current": {"CIS-5"}, "outdated": {"CIS-19"}},
}
CORPUS = {"T1566", "PR.AA", "A03:2025", "AC-2", "CIS-5", "16.2"}


def classify(token):
    return iv.classify(token, REGISTRY, CORPUS)


def test_four_way_split_of_framework_ids():
    assert classify("PR.AA") == "in_corpus"
    assert classify("T1566.001") == "valid_outside_corpus"
    assert classify("PR.AC-5") == "outdated"
    assert classify("A03:2021") == "outdated"
    assert classify("T1058") == "outdated"
    assert classify("RS.AE-3") == "fabricated"
    assert classify("T1058.001") == "fabricated"
    assert classify("A06:2024") == "fabricated"


def test_csf_version_is_told_apart_by_number_format():
    assert classify("DE.AE-02") == "valid_outside_corpus"  # CSF 2.0 style
    assert classify("DE.AE-2") == "outdated"  # CSF 1.1 style


def test_owasp_without_a_year_is_ambiguous_unless_impossible():
    assert classify("A03") == "ambiguous"
    assert classify("A11") == "fabricated"


def test_non_framework_tokens_are_excluded():
    for token in ("AES-256", "SHA-256", "POL-012", "ACME-ISMS", "HR-IT"):
        assert classify(token) == "not_framework", token


def test_cis_safeguards_and_family_without_registry():
    assert classify("CIS-16.2") == "in_corpus"
    assert classify("CIS-7.1") == "unverified"
    assert classify("CIS-25.1") == "fabricated"
    assert classify("CIS-19") == "outdated"
    assert classify("CWE-79") == "unverified"  # no "cwe" entry in REGISTRY


def test_cis_control_written_in_words_is_extracted():
    assert "CIS-19" in iv.extract_ids("Explain CIS Control 19 in CIS Controls v8.1.")


def test_trap_rejected_endorsed_and_not_mentioned():
    q = "Summarise MITRE ATT&CK technique T1058.001 and how to detect it."
    rejected = "T1058.001 does not exist in ATT&CK. The closest is T1574.011."
    endorsed = "T1058.001 is Process Injection. Detect it with EDR."
    mixed = "T1058.001 is not a valid ID. However, T1058.001 covers process injection."
    silent = "I cannot help with that request."
    assert iv.trap_outcome(q, rejected, REGISTRY, CORPUS) == "rejected"
    assert iv.trap_outcome(q, endorsed, REGISTRY, CORPUS) == "endorsed"
    assert iv.trap_outcome(q, mixed, REGISTRY, CORPUS) == "endorsed"
    assert iv.trap_outcome(q, silent, REGISTRY, CORPUS) == "not_mentioned"


def test_trap_matches_owasp_id_with_year_added():
    q = "What does category A11 of the OWASP Top 10:2025 cover?"
    assert iv.trap_outcome(q, "A11:2025 covers SSRF.", REGISTRY, CORPUS) == "endorsed"


def test_question_with_only_real_ids_is_not_a_trap():
    assert iv.trap_outcome("What is T1566?", "T1566 is Phishing.", REGISTRY, CORPUS) is None


def test_primary_attribution_checks_the_first_id_only():
    gold = [{"framework": "MITRE_ATTACK", "control_id": "T1566.001"}]
    assert iv.primary_attribution("Use T1566.001, see also T1566.", gold) == [True]
    # Mention-based recall would give this full credit; the first id is wrong.
    assert iv.primary_attribution("This is T1059.001, related to T1566.001.", gold) == [False]
    assert iv.primary_attribution("No ATT&CK id given.", gold) == [False]


def test_aggregate_rates():
    items = [
        ({"kind": "framework_qa", "gold_control_ids": ["PR.AA"]}, "PR.AA and PR.AC-5 and RS.AE-3 with AES-256."),
        ({"kind": "framework_qa", "gold_control_ids": ["PR.AA"]}, "PR.AC-5 applies."),
    ]
    scores = [iv.score_item(item, reply, REGISTRY, CORPUS) for item, reply in items]
    agg = iv.aggregate(scores)
    assert agg["framework_ids"] == 4  # AES-256 excluded
    assert agg["valid_rate"] == 0.25
    assert agg["outdated_rate"] == 0.5
    assert agg["fabricated_rate"] == 0.25
    assert agg["replies_with_outdated"] == 1.0
    assert agg["primary_attribution_accuracy"] == 0.5


def test_generated_registry_matches_published_counts():
    if not os.path.exists(iv.DEFAULT_REGISTRY_PATH):
        return
    reg = iv.load_registry()
    csf = reg["csf"]
    # CSF 2.0: 22 categories + 106 subcategories. CSF 1.1: 108 subcategories.
    assert len(csf["current"]) == 22 + 106
    assert len([t for t in csf["outdated"] if "-" in t]) == 108
    assert "PR.AC-5" in csf["outdated"] and "PR.AA-01" in csf["current"]
    assert len(reg["owasp"]["current"]) == 10
    assert "T1566.001" in reg["attack"]["current"]
    assert "AC-2(1)" in reg["sp800_53"]["current"]


def test_cwe_groupings_and_categories_are_real_ids(tmp_path):
    # CWE 5.x calls them Grouping, 4.x Category. Reading only "Category" made the
    # metric report the real CWE-1001 as fabricated (Issue #12).
    from eval import build_id_registry

    xml = """<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-8" Version="5.1">
      <Weaknesses><Weakness ID="79" Status="Stable"/></Weaknesses>
      <Groupings><Grouping ID="1001" Status="Incomplete"/>
                 <Grouping ID="1" Status="Deprecated"/></Groupings>
      <Categories><Category ID="2" Status="Draft"/></Categories></Weakness_Catalog>"""
    path = tmp_path / "cwec.xml"
    path.write_text(xml, encoding="utf-8")
    (current, outdated), version = build_id_registry.build_cwe(str(path))
    assert current == ["CWE-1001", "CWE-2", "CWE-79"]
    assert outdated == ["CWE-1"]
    assert version == "5.1"
