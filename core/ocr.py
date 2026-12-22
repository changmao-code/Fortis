"""Local OCR for scanned PDF pages (RapidOCR / PP-OCR on ONNX Runtime, CPU).

The OCR models ship inside the rapidocr wheel, so nothing is downloaded at run
time and no page image leaves the machine: the same local-only guarantee as
the rest of Fortis. The package is imported lazily; without it, a scanned page
is reported as unread instead of being indexed as if it were empty.
"""
import logging
import threading

import pymupdf

from .config import settings

logger = logging.getLogger(__name__)

# A page with less real text than this, plus at least one image, is a scan
# (a scanner may still stamp a page number or a header as real text).
MIN_TEXT_CHARS = 20
# Upper bound on the rendered bitmap. Page size comes from the uploaded file,
# so without a cap one crafted page could exhaust memory.
MAX_PIXELS = 20_000_000

_engine = None
_engine_error = None
_lock = threading.Lock()


def needs_ocr(page, text: str) -> bool:
    if len("".join((text or "").split())) >= MIN_TEXT_CHARS:
        return False
    return bool(page.get_images())


def _get_engine():
    """The shared OCR engine, or None when rapidocr is not usable."""
    global _engine, _engine_error
    if _engine is None and _engine_error is None:
        try:
            from rapidocr import RapidOCR

            _engine = RapidOCR(params={"Global.log_level": "warning"})
        except Exception as exc:  # missing package, broken ONNX runtime, ...
            _engine_error = exc
            logger.warning("OCR unavailable, scanned pages will not be read: %s", exc)
    return _engine


def _render(page) -> bytes:
    zoom = settings.ocr_dpi / 72.0
    pixels = page.rect.width * page.rect.height * zoom * zoom
    if pixels > MAX_PIXELS:
        zoom *= (MAX_PIXELS / pixels) ** 0.5
    return page.get_pixmap(matrix=pymupdf.Matrix(zoom, zoom), alpha=False).tobytes("png")


def _join_rows(boxes, texts) -> str:
    """Detected boxes -> lines of text. Boxes whose centres are on the same
    height are one row, so a table row keeps its label next to its value."""
    items = []
    for box, text in zip(boxes, texts):
        ys = [float(p[1]) for p in box]
        items.append((sum(ys) / len(ys), min(float(p[0]) for p in box), max(ys) - min(ys), text))
    items.sort(key=lambda item: item[0])
    rows = []
    for item in items:
        if rows and item[0] - rows[-1][-1][0] < 0.5 * min(item[2], rows[-1][-1][2]):
            rows[-1].append(item)
        else:
            rows.append([item])
    return "\n".join(" ".join(i[3] for i in sorted(row, key=lambda i: i[1])) for row in rows)


def read_page(page):
    """Text of one page image, or None when OCR is off or unavailable."""
    if not settings.ocr_enabled:
        return None
    with _lock:  # one page at a time: the engine already uses every core
        engine = _get_engine()
        if engine is None:
            return None
        try:
            result = engine(_render(page))
        except Exception as exc:
            logger.warning("OCR failed on page %d: %s", page.number + 1, exc)
            return None
    if not result.txts:
        return ""
    return _join_rows(result.boxes, result.txts)
