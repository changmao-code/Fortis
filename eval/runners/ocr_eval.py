"""Scanned-PDF ingestion evaluation: how much of a scanned security document
reaches the index, and are its indicators read exactly?

Each document in eval/datasets/ocr_docs.json is typeset, turned into page
images at four quality levels and saved as an image-only PDF, so the true text
is known. The PDFs then go through core.ingestion.extract_text, the same path
as an upload, with OCR off and on. No LLM is involved.

  CER             character error rate (edit distance / true length)
  IOC recall      share of true indicators (IP, domain, hash, CVE, ATT&CK id)
                  found character for character
  Misread IOCs    indicator-shaped strings in the output that are not in the
                  document. For a SOC a wrong IP is worse than a missing one,
                  because it can be blocked or hunted for.

Usage:
  python -m eval.runners.ocr_eval --out eval/runs/ocr
"""
import argparse
import io
import json
import os
import random
import re
import time

import pymupdf
from PIL import Image, ImageChops, ImageFilter

from core import ingestion
from core.config import settings

DATASET = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "datasets", "ocr_docs.json"
)
PAGE_W, PAGE_H = 595, 842  # A4 in points
SEED = 1337

# name -> (dpi, rotation in degrees, blur radius, noise sigma, 1-bit, JPEG quality)
CONDITIONS = {
    "clean 200 dpi": (200, 0.0, 0.0, 0, False, 90),
    "office scan 200 dpi": (200, 0.7, 0.6, 14, False, 60),
    "phone photo 150 dpi": (150, 2.0, 0.9, 18, False, 50),
    "fax 100 dpi": (100, 0.5, 0.0, 10, True, 90),
}

IOC_RE = re.compile(
    r"\b\d{1,3}(?:\.\d{1,3}){3}\b"
    r"|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.example\.(?:com|net|org)\b"
    r"|\bCVE-\d{4}-\d{4,7}\b|\bT\d{4}(?:\.\d{3})?\b"
    r"|\b[0-9a-fA-F]{28,64}\b",
)


def render_scan(doc, condition):
    """One dataset document -> bytes of an image-only PDF."""
    dpi, angle, blur, noise, one_bit, quality = CONDITIONS[condition]
    src = pymupdf.open()
    page = src.new_page(width=PAGE_W, height=PAGE_H)
    y = 70
    for line in doc["lines"]:
        for x, cell in zip((60, 130, 420), line.split("\t")):
            page.insert_text((x, y), cell, fontname=doc["font"], fontsize=doc["size"])
        y += doc["size"] * 1.7
    pix = page.get_pixmap(dpi=dpi, colorspace=pymupdf.csGRAY)
    img = Image.frombytes("L", (pix.width, pix.height), pix.samples)
    if angle:
        img = img.rotate(angle, resample=Image.Resampling.BICUBIC, fillcolor=255)
    if blur:
        img = img.filter(ImageFilter.GaussianBlur(blur))
    if noise:
        rng = random.Random("%d/%s/%s" % (SEED, doc["id"], condition))
        grain = Image.frombytes("L", img.size, bytes(
            min(255, max(0, int(rng.gauss(128, noise)))) for _ in range(img.width * img.height)))
        img = ImageChops.add(img, grain, scale=1, offset=-128)
    if one_bit:
        img = img.point(lambda v: 255 if v > 150 else 0)
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=quality)
    out = pymupdf.open()
    out_page = out.new_page(width=PAGE_W, height=PAGE_H)
    out_page.insert_image(out_page.rect, stream=buf.getvalue())
    return out.tobytes()


def edit_distance(a, b):
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[-1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def normalise(text):
    text = ingestion._PAGE_MARKER_RE.sub(" ", text)
    return " ".join(text.split())


def score(doc, extracted):
    truth = normalise("\n".join(doc["lines"]))
    got = normalise(extracted)
    found = set(IOC_RE.findall(got))
    wanted = set(doc["iocs"])
    return {
        "cer": round(min(1.0, edit_distance(truth, got) / len(truth)), 4),
        "ioc_total": len(wanted),
        "ioc_found": len(wanted & found),
        "ioc_missed": sorted(wanted - found),
        "ioc_misread": sorted(found - wanted),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out", default=os.path.join("eval", "runs", "ocr"))
    args = parser.parse_args(argv)
    with open(DATASET, encoding="utf-8") as fh:
        docs = json.load(fh)["docs"]
    os.makedirs(args.out, exist_ok=True)

    rows = []
    for condition in CONDITIONS:
        for doc in docs:
            name = "%s_%s.pdf" % (doc["id"], condition.replace(" ", "-"))
            path = os.path.join(args.out, name)
            with open(path, "wb") as fh:
                fh.write(render_scan(doc, condition))
            for enabled in (False, True):
                settings.ocr_enabled = enabled
                start = time.time()
                text = ingestion.extract_text(path)
                row = {"condition": condition, "doc": doc["id"], "ocr": enabled,
                       "seconds": round(time.time() - start, 2), "text": text}
                row.update(score(doc, text))
                rows.append(row)

    print("| Scan quality | OCR | CER | IOC recall | Misread IOCs | s/page |")
    print("|---|---|---|---|---|---|")
    for condition in CONDITIONS:
        for enabled in (False, True):
            part = [r for r in rows if r["condition"] == condition and r["ocr"] == enabled]
            print("| %s | %s | %.1f%% | %d/%d (%.0f%%) | %d | %.1f |" % (
                condition, "on" if enabled else "off",
                100 * sum(r["cer"] for r in part) / len(part),
                sum(r["ioc_found"] for r in part), sum(r["ioc_total"] for r in part),
                100 * sum(r["ioc_found"] for r in part) / sum(r["ioc_total"] for r in part),
                sum(len(r["ioc_misread"]) for r in part),
                sum(r["seconds"] for r in part) / len(part)))
    for r in rows:
        if r["ocr"] and (r["ioc_missed"] or r["ioc_misread"]):
            print("%s / %s: missed %s, misread %s" % (
                r["condition"], r["doc"], r["ioc_missed"], r["ioc_misread"]))
    with open(os.path.join(args.out, "results.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(rows, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    print("wrote", os.path.join(args.out, "results.json"))


if __name__ == "__main__":
    main()
