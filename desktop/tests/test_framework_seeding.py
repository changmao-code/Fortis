"""Framework seeding must follow changes to core/frameworks/*.json (Issue #8).

Before the fix, seed_framework_chunks returned early whenever a framework
already had entries, so an edited corpus file never reached an existing
store. Each test uses its own framework name so it cannot disturb the real
seeded corpus or other tests.
"""
from core import vectorstore


def _entries(framework):
    data = vectorstore.framework_collection().get(
        where={"framework": framework}, include=["documents", "metadatas"]
    )
    return sorted(zip(data["ids"], data["documents"], data["metadatas"]))


def _cleanup(framework):
    ids = vectorstore.framework_collection().get(where={"framework": framework})["ids"]
    if ids:
        vectorstore.framework_collection().delete(ids=ids)


V1 = [{"id": "X-1", "text": "first version of control one"}]
V2 = [
    {"id": "X-1", "text": "second version of control one"},
    {"id": "X-2", "text": "a control added in the second version"},
]


def test_changed_seed_replaces_existing_entries():
    fw = "TEST_SEED_CHANGED"
    try:
        vectorstore.seed_framework_chunks(fw, V1)
        vectorstore.seed_framework_chunks(fw, V2)
        entries = _entries(fw)
        assert [doc for _, doc, _ in entries] == [
            "second version of control one",
            "a control added in the second version",
        ]
    finally:
        _cleanup(fw)


def test_unchanged_seed_is_not_rebuilt(monkeypatch):
    fw = "TEST_SEED_UNCHANGED"
    try:
        vectorstore.seed_framework_chunks(fw, V2)
        before = _entries(fw)

        def fail(*args, **kwargs):
            raise AssertionError("unchanged seed must not be re-embedded")

        monkeypatch.setattr(vectorstore, "embed_texts", fail)
        vectorstore.seed_framework_chunks(fw, [dict(c) for c in V2])
        assert _entries(fw) == before
    finally:
        _cleanup(fw)


def test_seed_from_older_store_without_digest_is_refreshed():
    fw = "TEST_SEED_LEGACY"
    try:
        # What a store seeded by the old code looks like: no seed_digest.
        vectorstore.framework_collection().add(
            ids=[fw + "::X-1"],
            embeddings=vectorstore.embed_texts(["old text"]),
            documents=["old text"],
            metadatas=[{"framework": fw, "control_id": "X-1", "source_type": "built_in"}],
        )
        vectorstore.seed_framework_chunks(fw, V1)
        entries = _entries(fw)
        assert [doc for _, doc, _ in entries] == ["first version of control one"]
        assert entries[0][2]["seed_digest"] == vectorstore.seed_digest(V1)
    finally:
        _cleanup(fw)


def test_user_loaded_official_document_is_kept():
    fw = "TEST_SEED_VERBATIM"
    try:
        vectorstore.load_verbatim_framework_document(fw, "official.pdf", ["official text"])
        vectorstore.seed_framework_chunks(fw, V1)
        entries = _entries(fw)
        assert [doc for _, doc, _ in entries] == ["official text"]
        assert entries[0][2]["source_type"] == "verbatim_official"
    finally:
        _cleanup(fw)


def test_seed_digest_ignores_key_order():
    a = [{"id": "X-1", "text": "t", "title": "T"}]
    b = [{"title": "T", "text": "t", "id": "X-1"}]
    assert vectorstore.seed_digest(a) == vectorstore.seed_digest(b)
    assert vectorstore.seed_digest(a) != vectorstore.seed_digest(V1)
