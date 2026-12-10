"""Offline PDF builder. Accepts bounded raw RGB pages only."""

import hashlib
import io
import math
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image
from pypdf import PdfReader, PdfWriter
from pypdf.filters import decode_stream_data
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen.canvas import Canvas

from protocol import COUNT, MAX_OUTPUT, PAGE, RESULT, dimensions, exact, pages


def add_ocr(canvas, image, width, height):
    # Only use words recognized from the visible pixels. Never import source text.
    ppm = io.BytesIO()
    image.save(ppm, format="PPM")
    result = subprocess.run(
        ["tesseract", "stdin", "stdout", "-l", "eng", "tsv"],
        input=ppm.getvalue(),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=60,
        check=True,
    )
    sx, sy = width / image.width, height / image.height
    for line in result.stdout.decode("utf8", "replace").splitlines()[1:]:
        fields = line.split("\t", 11)
        if len(fields) != 12 or fields[0] != "5":
            continue
        word = fields[-1].encode("cp1252", "replace").decode("cp1252").strip()
        if not word:
            continue
        x, y, w, h = map(int, fields[6:10])
        size = max(1, h * sy)
        text = canvas.beginText(x * sx, height - (y + h) * sy)
        text.setTextRenderMode(3)
        text.setFont("Helvetica", size)
        text.setHorizScale(100 * w * sx / max(1, canvas.stringWidth(word, "Helvetica", size)))
        text.textOut(word + " ")
        canvas.drawText(text)


FORBIDDEN = set(
    (
        "/AA /A /OpenAction /AcroForm /Annots /Names /EmbeddedFiles /EF "
        "/JavaScript /JS /Launch /RichMedia /XFA /Metadata /AF /URI /Filespec "
        "/AdditionalActions /Collection /Outlines /OCProperties"
    ).split()
)


def check_tree(obj, seen):
    if isinstance(obj, IndirectObject):
        if obj.idnum in seen:
            return
        seen.add(obj.idnum)
        obj = obj.get_object()
    if isinstance(obj, DictionaryObject):
        if FORBIDDEN.intersection(obj) or obj.get("/Type") in (
            "/Action",
            "/Filespec",
            "/EmbeddedFile",
        ):
            raise ValueError("Unexpected active content")
        for value in obj.values():
            check_tree(value, seen)
    elif isinstance(obj, ArrayObject):
        for value in obj:
            check_tree(value, seen)


def check_drawing(page, image_name, ocr):
    """Accept just the page painting operations emitted by our pinned PDF writer."""
    content = page.get_contents()
    if content is None:
        raise ValueError("Missing page content")
    operations = content.operations
    prefix = [b"cm", b"BT", b"Tf", b"TL", b"ET", b"q", b"cm", b"Do", b"Q"]
    if [op for _, op in operations[: len(prefix)]] != prefix:
        raise ValueError("Unexpected page drawing")
    if operations[0][0] != [1, 0, 0, 1, 0, 0] or operations[7][0] != [image_name]:
        raise ValueError("Page does not paint the expected image")
    box = page.mediabox
    matrix = operations[6][0]
    expected = [float(box.width), 0, 0, float(box.height), 0, 0]
    if len(matrix) != 6 or not all(
        math.isclose(float(a), b, abs_tol=0.01) for a, b in zip(matrix, expected, strict=True)
    ):
        raise ValueError("Page image does not cover the page")
    tail = operations[len(prefix) :]
    if tail and not ocr:
        raise ValueError("Unexpected content on an image-only page")
    word = [b"BT", b"Tm", b"Tr", b"Tf", b"TL", b"Tz", b"Tj", b"ET"]
    for start in range(0, len(tail), len(word)):
        group = tail[start : start + len(word)]
        if [op for _, op in group] != word or group[2][0] != [3]:
            raise ValueError("Unexpected OCR drawing")


def validate_output(path, expected=None, *, rasters=None, ocr=False):
    """Validate our own freshly generated format, never arbitrary renderer PDFs."""
    with open(path, "rb") as f:
        reader = PdfReader(f, strict=True)
        count = pages(len(reader.pages))
        if expected is not None and count != len(expected):
            raise ValueError("Page count mismatch")
        if reader.is_encrypted or reader.metadata or set(reader.root_object) - {"/Type", "/Pages"}:
            raise ValueError("Unexpected document structure")
        check_tree(reader.trailer, set())
        for i, page in enumerate(reader.pages):
            if (
                page.rotation
                or page.mediabox.left
                or page.mediabox.bottom
                or set(page)
                - {"/Type", "/Parent", "/Contents", "/MediaBox", "/Resources", "/Rotate", "/Trans"}
                or page.get("/Trans")
            ):
                raise ValueError("Unexpected page structure")
            if expected is not None and any(
                abs(float(a) - b) > 0.01
                for a, b in zip(
                    (page.mediabox.width, page.mediabox.height), expected[i], strict=True
                )
            ):
                raise ValueError("Page size mismatch")
            objects = page["/Resources"]["/XObject"]
            if len(objects) != 1:
                raise ValueError("Missing page image")
            name = next(iter(objects))
            check_drawing(page, name, ocr)
            image = objects[name]
            if (
                image.get("/Subtype") != "/Image"
                or image.get("/ColorSpace") != "/DeviceRGB"
                or image.get("/BitsPerComponent") != 8
                or set(image)
                - {
                    "/Type",
                    "/Subtype",
                    "/Width",
                    "/Height",
                    "/BitsPerComponent",
                    "/ColorSpace",
                    "/Filter",
                }
                or image.get("/Filter") != ["/ASCII85Decode", "/FlateDecode"]
            ):
                raise ValueError("Unexpected image type")
            w, h = image["/Width"], image["/Height"]
            dimensions(w, h, float(page.mediabox.width), float(page.mediabox.height), 0)
            # Decode without retaining a second uncompressed copy of every page.
            pixels = decode_stream_data(image)
            if len(pixels) != 3 * w * h or (
                rasters is not None and (w, h, hashlib.sha256(pixels).digest()) != rasters[i]
            ):
                raise ValueError("Rebuilt pixels differ from renderer output")
            del pixels
        return count


def build(source, out, ocr=False):
    count = pages(COUNT.unpack(exact(source, COUNT.size))[0])
    out.write(b"N" + COUNT.pack(count))
    out.flush()
    with tempfile.TemporaryDirectory() as tmp:
        final = Path(tmp) / "final.pdf"
        writer = PdfWriter()
        sizes = []
        rasters = []
        total = 0
        encoded_size = 0
        for index in range(count):
            w, h, width, height = PAGE.unpack(exact(source, PAGE.size))
            total = dimensions(w, h, width, height, total)
            sizes.append((width, height))
            raw = exact(source, 3 * w * h)
            rasters.append((w, h, hashlib.sha256(raw).digest()))
            # A separate canvas per page prevents image reuse when two rasters
            # have identical byte sequences but different widths and heights.
            draft = io.BytesIO()
            canvas = Canvas(draft, pagesize=(width, height), invariant=True, pageCompression=1)
            with Image.frombytes("RGB", (w, h), raw) as image:
                del raw
                canvas.drawImage(ImageReader(image), 0, 0, width, height)
                if ocr:
                    add_ocr(canvas, image, width, height)
                canvas.showPage()
                canvas.save()
            encoded_size += draft.tell()
            if encoded_size > MAX_OUTPUT:
                raise ValueError("Output too large")
            reader = PdfReader(draft, strict=True)
            writer.add_page(reader.pages[0])
            writer.reset_translation(reader)
            reader.close()
            draft.close()
            out.write(b"P" + COUNT.pack(index + 1))
            out.flush()
        if source.read(1):
            raise ValueError("Unexpected trailing data")
        writer.metadata = None
        writer.write(str(final))
        writer.close()
        validate_output(final, sizes, rasters=rasters, ocr=ocr)
        size = final.stat().st_size
        if not 0 < size <= MAX_OUTPUT:
            raise ValueError("Output size")
        out.write(b"F" + RESULT.pack(count, size))
        with final.open("rb") as f:
            while chunk := f.read(65536):
                out.write(chunk)
        out.flush()


if __name__ == "__main__":
    build(sys.stdin.buffer, sys.stdout.buffer, "--ocr" in sys.argv)
