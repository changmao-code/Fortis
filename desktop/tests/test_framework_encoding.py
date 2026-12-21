"""Framework seed files must be read as UTF-8 whatever the OS locale (Issue #9).

seed_all_frameworks() used open(path) with no encoding, so Python fell back
to the Windows locale code page: GBK (cp936) on a Chinese Windows, where the
first non-ASCII character in a seed file (a curly apostrophe in MITRE's
ATT&CK text) raised UnicodeDecodeError and the app could not start; cp1252 on
an English Windows, where the same bytes decoded silently into mojibake.
Linux and macOS default to UTF-8, which is why the CI never saw it.

The test simulates a GBK locale on any OS by giving the module an open() whose
default encoding is GBK, then seeds a small UTF-8 file with such characters.
"""
import builtins
import json

import core.frameworks as frameworks


def _gbk_default_open(file, mode="r", *args, **kwargs):
    if "b" not in mode:
        kwargs.setdefault("encoding", "gbk")  # what a Chinese Windows would use
    return builtins.open(file, mode, *args, **kwargs)


def test_seed_files_are_read_as_utf8_whatever_the_locale(monkeypatch, tmp_path):
    entry = {"id": "X-1", "text": "Adversaries\u2019 tools \u2014 \u201cquoted\u201d, caf\u00e9"}
    (tmp_path / "test.json").write_text(json.dumps([entry], ensure_ascii=False), encoding="utf-8")
    seeded = {}
    monkeypatch.setattr(frameworks, "_DIR", str(tmp_path))
    monkeypatch.setattr(frameworks, "_FILES", {"TEST_FW": "test.json"})
    monkeypatch.setattr(frameworks, "open", _gbk_default_open, raising=False)
    monkeypatch.setattr(frameworks, "seed_framework_chunks", lambda fw, entries: seeded.setdefault(fw, entries))

    frameworks.seed_all_frameworks()

    assert seeded["TEST_FW"][0]["text"] == entry["text"]
