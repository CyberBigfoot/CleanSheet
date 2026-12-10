"""Run against a disposable local deployment with python tests/smoke.py."""

import os
import time

import requests

base = os.environ.get("CLEAN_URL", "http://127.0.0.1:10400")
session = requests.Session()
if os.getenv("APP_PASSWORD"):
    session.auth = ("cleansheet", os.environ["APP_PASSWORD"])


def exercise(name, content, ocr=False):
    response = session.post(
        base + "/api/jobs",
        files={"file": (name, content)},
        data={"ocr": "on" if ocr else "off"},
        timeout=15,
    )
    response.raise_for_status()
    url = base + "/api/jobs/" + response.json()["id"]
    for _ in range(240):
        response = session.get(url, timeout=10)
        response.raise_for_status()
        report = response.json()
        if report["state"] in ("ready", "failed"):
            break
        time.sleep(1)
    print(name, report, flush=True)
    assert report["state"] == "ready" and report["validated"]
    assert report["source_pages"] == report["output_pages"]
    assert report["original_scan"]["state"] == report["output_scan"]["state"] == "skipped"
    response = session.post(url + "/download", timeout=45)
    response.raise_for_status()
    assert response.content.startswith(b"%PDF-")
    assert session.post(url + "/download", timeout=10).status_code == 404
    return response.content


def verify_disarm():
    """Exercise both containers with inert test markers. No external submission."""
    from io import BytesIO

    from pypdf import PdfReader, PdfWriter
    from pypdf.actions import JavaScript
    from pypdf.generic import NameObject
    from reportlab.pdfgen.canvas import Canvas

    draft = BytesIO()
    c = Canvas(draft, pagesize=(360, 180))
    c.setFont("Helvetica", 24)
    c.drawString(18, 115, "Visible sample")
    hidden = c.beginText(18, 75)
    hidden.setTextRenderMode(3)
    hidden.textOut("PRIVATEHIDDEN")
    c.drawText(hidden)
    c.linkURL("https://example.invalid/private-link", (10, 100, 300, 145))
    c.showPage()
    c.save()
    writer = PdfWriter()
    writer.add_page(PdfReader(draft).pages[0])
    writer.add_metadata({"/Author": "PRIVATEAUTHOR"})
    writer.add_attachment("private.txt", b"PRIVATEATTACHMENT")
    writer.add_open_action(JavaScript("void(0)"))
    # Exercise both the JavaScript name tree and a catalog open action.
    named_action = writer.root_object["/Names"]["/JavaScript"]["/Names"][1]
    writer.root_object[NameObject("/OpenAction")] = named_action
    original = BytesIO()
    writer.write(original)
    source = PdfReader(original)
    assert source.attachments and "/OpenAction" in source.root_object
    assert "/JavaScript" in source.root_object["/Names"]
    assert "PRIVATEHIDDEN" in source.pages[0].extract_text()
    assert "/Annots" in source.pages[0] and source.metadata.author == "PRIVATEAUTHOR"
    for ocr in (False, True):
        data = exercise("markers.pdf", original.getvalue(), ocr)
        doc = PdfReader(BytesIO(data), strict=True)
        page = doc.pages[0]
        assert len(doc.pages) == 1 and not doc.metadata and not doc.attachments
        assert set(doc.root_object) == {"/Type", "/Pages"}
        assert "/Annots" not in page and not doc.get_fields()
        assert len(page.images) == 1
        assert all(
            marker not in data
            for marker in (
                b"PRIVATE",
                b"/JavaScript",
                b"/OpenAction",
                b"/EmbeddedFile",
                b"private-link",
            )
        )
        text = page.extract_text()
        assert "PRIVATEHIDDEN" not in text
        if ocr:
            assert "visible sample" in text.lower()
        else:
            assert not text
    print(
        "Rebuild removed the test action, link, attachment, metadata and hidden text with OCR off and on."
    )


if __name__ == "__main__":
    pdf = exercise("example.rtf", rb"{\rtf1\ansi\fs48 CleanSheet sample document\par}", True)
    if os.environ.get("VERIFY_OCR"):
        from io import BytesIO

        from pypdf import PdfReader

        assert "sample document" in PdfReader(BytesIO(pdf)).pages[0].extract_text().lower()
        verify_disarm()
    exercise("example.pdf", pdf)
