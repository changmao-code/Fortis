"""The user must see that text came from OCR, and which pages were not read."""
import types

import pymupdf
from fastapi.testclient import TestClient

from core import ingestion, ocr, store
from core.config import settings
from core.main import app as core_app


def _scan_pdf(pages=1):
    src = pymupdf.open()
    src.new_page().insert_text((60, 90), "scan", fontsize=12)
    png = src[0].get_pixmap(dpi=72).tobytes("png")
    pdf = pymupdf.open()
    for _ in range(pages):
        page = pdf.new_page()
        page.insert_image(page.rect, stream=png)
    return pdf.tobytes()


def _fake_engine(png):
    return types.SimpleNamespace(
        txts=("Attacker 203.0.113.45",), boxes=[[[0, 0], [9, 0], [9, 9], [0, 9]]]
    )


def test_notice_lists_ocr_and_unread_pages():
    text = "--- Page 1 ---\nnormal\n--- Page 2 (OCR) ---\nscan\n--- Page 3 ---\n" + ingestion._UNREAD_PAGE
    notice = ingestion.scan_notice(text)
    assert "Read with OCR: page 2." in notice
    assert "against the original" in notice
    assert "Scanned but not read: page 3." in notice


def test_no_notice_for_ordinary_text():
    assert ingestion.scan_notice("--- Page 1 ---\nnormal text") == ""
    assert ingestion.scan_notice("plain text file") == ""


def test_long_page_lists_are_shortened():
    text = "\n".join("--- Page %d (OCR) ---\nx" % n for n in range(1, 14))
    assert "8, 9, 10 and 3 more" in ingestion.scan_notice(text)


def test_upload_response_carries_the_notice(monkeypatch):
    monkeypatch.setattr(ocr, "_engine", _fake_engine)
    monkeypatch.setattr(settings, "ocr_enabled", True)
    monkeypatch.setattr(settings, "ocr_max_pages", 1)
    engagement = store.create_engagement("Notice", "Scan notice")
    with TestClient(core_app) as client:
        response = client.post(
            "/upload",
            files={"file": ("scan.pdf", _scan_pdf(pages=2), "application/pdf")},
            data={"engagement_id": engagement["id"]},
        )
    assert response.status_code == 200, response.text
    notice = response.json()["notice"]
    assert "Read with OCR: page 1." in notice and "not read: page 2." in notice
