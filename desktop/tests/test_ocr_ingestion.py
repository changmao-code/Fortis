"""Scanned PDFs must be read with OCR, or refused - never indexed empty (Issue #10)."""
import types

import pymupdf
import pytest

from core import ingestion, ocr
from core.config import settings

LINES = ["Attacker address 203.0.113.45 on port 8443", "Technique T1566.001 and CVE-2024-3400"]


def _text_page(pdf, lines):
    page = pdf.new_page()
    for i, line in enumerate(lines):
        page.insert_text((60, 90 + 30 * i), line, fontsize=12)
    return page


def _scan_page(pdf, lines):
    """A page that holds only a picture of the text, like a scanner output."""
    src = pymupdf.open()
    png = _text_page(src, lines).get_pixmap(dpi=200).tobytes("png")
    page = pdf.new_page()
    page.insert_image(page.rect, stream=png)


def _save(pdf, tmp_path):
    path = str(tmp_path / "doc.pdf")
    pdf.save(path)
    return path


@pytest.fixture()
def fake_ocr(monkeypatch):
    """Replaces the engine; returns the list of pages it was asked to read."""
    calls = []

    def engine(png):
        calls.append(png)
        box = lambda x, y: [[x, y], [x + 50, y], [x + 50, y + 10], [x, y + 10]]
        # Detection order is not reading order: value before label.
        return types.SimpleNamespace(
            txts=("203.0.113.45", "Address", "second row"),
            boxes=[box(200, 11), box(10, 10), box(10, 40)],
        )

    monkeypatch.setattr(ocr, "_engine", engine)
    monkeypatch.setattr(settings, "ocr_enabled", True)
    return calls


def test_scan_without_ocr_yields_no_text(tmp_path, monkeypatch):
    # Both upload paths refuse a file whose text is empty. Before the fix the
    # page marker alone was returned, so a scan was reported as indexed.
    monkeypatch.setattr(settings, "ocr_enabled", False, raising=False)
    pdf = pymupdf.open()
    _scan_page(pdf, LINES)
    assert ingestion.extract_text(_save(pdf, tmp_path)).strip() == ""


def test_scan_is_read_in_row_order_and_labelled(tmp_path, fake_ocr):
    pdf = pymupdf.open()
    _scan_page(pdf, LINES)
    text = ingestion.extract_text(_save(pdf, tmp_path))
    assert "--- Page 1 (OCR) ---" in text
    assert "Address 203.0.113.45\nsecond row" in text
    chunks, metas = ingestion.chunk_text_enriched(text, "doc.pdf", return_meta=True)
    assert chunks[0].startswith("[From doc.pdf — page 1 (OCR)]")
    assert metas[0]["page_label"] == "page 1 (OCR)"


def test_text_pages_do_not_use_ocr(tmp_path, fake_ocr):
    pdf = pymupdf.open()
    _text_page(pdf, LINES)
    text = ingestion.extract_text(_save(pdf, tmp_path))
    assert fake_ocr == []
    assert "--- Page 1 ---" in text and "203.0.113.45" in text


def test_page_limit_marks_the_rest_as_unread(tmp_path, fake_ocr, monkeypatch):
    monkeypatch.setattr(settings, "ocr_max_pages", 1)
    pdf = pymupdf.open()
    _scan_page(pdf, LINES)
    _scan_page(pdf, LINES)
    text = ingestion.extract_text(_save(pdf, tmp_path))
    assert len(fake_ocr) == 1
    assert "--- Page 2 ---\n" + ingestion._UNREAD_PAGE in text


def test_mixed_document_without_ocr_keeps_text_and_flags_the_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "ocr_enabled", False)
    pdf = pymupdf.open()
    _text_page(pdf, LINES)
    _scan_page(pdf, LINES)
    text = ingestion.extract_text(_save(pdf, tmp_path))
    assert "203.0.113.45" in text and ingestion._UNREAD_PAGE in text


def test_huge_page_is_rendered_within_the_pixel_cap():
    pdf = pymupdf.open()
    page = pdf.new_page(width=14400, height=14400)  # 5 m x 5 m
    pix = pymupdf.Pixmap(ocr._render(page))
    assert pix.width * pix.height <= ocr.MAX_PIXELS * 1.01


def test_multi_page_label_keeps_the_ocr_mark():
    text = "--- Page 1 ---\nalpha\n--- Page 2 (OCR) ---\nbeta\n"
    assert ingestion._page_span_label(text, 0, len(text)) == "pages 1-2 (OCR)"


def test_real_engine_reads_indicators_exactly(tmp_path):
    pytest.importorskip("rapidocr")
    pdf = pymupdf.open()
    _scan_page(pdf, LINES)
    text = ingestion.extract_text(_save(pdf, tmp_path))
    for indicator in ("203.0.113.45", "8443", "T1566.001", "CVE-2024-3400"):
        assert indicator in text
