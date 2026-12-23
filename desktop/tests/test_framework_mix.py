"""One framework must not crowd the others out of the retrieved controls (Issue #11)."""
import pytest

from core import config, rag, vectorstore


def _hit(framework, control_id):
    return {"text": control_id, "metadata": {"framework": framework, "control_id": control_id}, "distance": 0.1}


ATTACK = [_hit("MITRE_ATTACK", "T%d" % n) for n in range(1, 9)]
CSF, ISO = _hit("NIST_CSF", "PR.AA"), _hit("ISO_27001", "A.5.16")


def _ids(hits):
    return [h["metadata"]["control_id"] for h in hits]


@pytest.fixture()
def ranked(monkeypatch):
    """Retrieval where ATT&CK holds ranks 1-6, as seen for soc-ver-006 (PR.AA)."""
    ranking = ATTACK[:6] + [CSF, ISO] + ATTACK[6:]
    monkeypatch.setattr(vectorstore, "query_user_documents_hybrid", lambda *a, **k: [])
    monkeypatch.setattr(
        vectorstore, "query_frameworks_hybrid",
        lambda query, top_k, candidate_multiplier=4, framework=None: ranking[:top_k],
    )
    monkeypatch.setattr(config.settings, "rag_level", "standard")
    monkeypatch.setattr(config.settings, "top_k_framework", 4)


def test_other_frameworks_reach_the_prompt(ranked):
    _, hits = rag._retrieve_hits("eng", "question")
    assert _ids(hits) == ["T1", "T2", "PR.AA", "A.5.16"]


def test_limit_zero_restores_plain_ranking(ranked, monkeypatch):
    monkeypatch.setattr(config.settings, "top_k_per_framework", 0)
    _, hits = rag._retrieve_hits("eng", "question")
    assert _ids(hits) == ["T1", "T2", "T3", "T4"]


def test_single_framework_still_fills_the_list():
    assert _ids(rag._limit_per_framework(ATTACK, 4, 2)) == ["T1", "T2", "T3", "T4"]


def test_order_within_the_limit_is_unchanged():
    hits = [CSF, ATTACK[0], ISO, ATTACK[1], ATTACK[2]]
    assert _ids(rag._limit_per_framework(hits, 4, 2)) == ["PR.AA", "T1", "A.5.16", "T2"]
