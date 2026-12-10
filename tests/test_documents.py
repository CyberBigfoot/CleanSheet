import io

import pytest
from PIL import Image, ImageChops, ImageStat
from pypdf import PdfReader, PdfWriter
from reportlab.pdfgen.canvas import Canvas

import builder
import worker
from protocol import COUNT, PAGE, RESULT, exact


def fixture(path):
    c = Canvas(str(path), pagesize=(420, 240))
    c.setAuthor("PRIVATE AUTHOR")
    c.drawString(30, 185, "Filled registration")
    c.acroForm.textfield(name="name", value="Example", x=20, y=100, width=120, height=25)
    c.linkURL("https://example.org", (20, 170, 170, 200))
    c.showPage()
    c.setPageSize((200, 320))
    c.drawString(15, 200, "Portrait page")
    c.showPage()
    c.save()


def roundtrip(path, count):
    raw = io.BytesIO()
    worker.render(path, 120, raw)
    raw.seek(0)
    result = io.BytesIO()
    builder.build(raw, result)
    result.seek(0)
    assert result.read(5) == b"N" + COUNT.pack(count)
    for n in range(1, count + 1):
        assert result.read(5) == b"P" + COUNT.pack(n)
    assert result.read(1) == b"F"
    pages, size = RESULT.unpack(exact(result, RESULT.size))
    assert pages == count
    final = path.parent / "final.pdf"
    final.write_bytes(exact(result, size))
    assert not result.read()
    return final


def pixels(path):
    raw = io.BytesIO()
    worker.render(path, 120, raw)
    raw.seek(COUNT.size)
    w, h, _, _ = PAGE.unpack(exact(raw, PAGE.size))
    return Image.frombytes("RGB", (w, h), exact(raw, 3 * w * h))


def test_form_and_mixed_sizes(tmp_path):
    source = tmp_path / "input.pdf"
    fixture(source)
    final = roundtrip(source, 2)
    doc = PdfReader(final)
    assert not doc.metadata and not doc.get_fields()
    assert b"PRIVATE AUTHOR" not in final.read_bytes()
    assert all("/Annots" not in p for p in doc.pages)
    assert builder.validate_output(final, [(420, 240), (200, 320)]) == 2
    before, after = pixels(source), pixels(final)
    assert ImageStat.Stat(ImageChops.difference(before, after)).mean[0] < 3
    # The left side of the field contains dark glyphs, beyond the border.
    assert after.crop((39, 198, 130, 227)).getextrema()[0][0] < 100
    with pytest.raises(ValueError):
        builder.validate_output(final, [(420, 240)])


def test_png_alpha(tmp_path):
    path = tmp_path / "input.png"
    Image.new("RGBA", (90, 70), (255, 0, 0, 0)).save(path)
    assert pixels(roundtrip(path, 1)).getpixel((20, 20)) == (255, 255, 255)


def test_equal_bytes_in_different_page_shapes_remain_distinct():
    shapes = [(10, 6), (6, 10)]
    raw = bytes(range(180))
    stream = COUNT.pack(2) + b"".join(PAGE.pack(w, h, w, h) + raw for w, h in shapes)
    result = io.BytesIO()
    builder.build(io.BytesIO(stream), result)
    result.seek(5 + 5 * len(shapes) + 1 + RESULT.size)
    doc = PdfReader(io.BytesIO(result.read()))
    for page, shape in zip(doc.pages, shapes, strict=True):
        image = next(iter(page["/Resources"]["/XObject"].values())).get_object()
        assert (image["/Width"], image["/Height"]) == shape
        assert image.get_data() == raw


def test_reject_extra_hidden_text_and_wrong_pixels(tmp_path):
    from pypdf.generic import DecodedStreamObject, NameObject

    source = tmp_path / "input.png"
    Image.new("RGB", (100, 100), "white").save(source)
    final = roundtrip(source, 1)
    with pytest.raises(ValueError, match="pixels differ"):
        builder.validate_output(final, rasters=[(100, 100, b"wrong digest")])
    writer = PdfWriter()
    page = writer.add_page(PdfReader(final).pages[0])
    content = DecodedStreamObject()
    content.set_data(page.get_contents().get_data() + b"\nBT /F1 12 Tf 3 Tr (hidden) Tj ET")
    page[NameObject("/Contents")] = writer._add_object(content)
    writer.metadata = None
    altered = tmp_path / "altered.pdf"
    writer.write(str(altered))
    for ocr in (False, True):
        with pytest.raises(ValueError, match="Unexpected"):
            builder.validate_output(altered, ocr=ocr)


def test_rotated_page_preserves_visible_orientation(tmp_path):
    source = tmp_path / "rotated.pdf"
    fixture(source)
    writer = PdfWriter()
    writer.add_page(PdfReader(source).pages[1]).rotate(90)
    rotated = tmp_path / "landscape.pdf"
    writer.write(str(rotated))
    final = roundtrip(rotated, 1)
    assert builder.validate_output(final, [(320, 200)]) == 1
    assert ImageStat.Stat(ImageChops.difference(pixels(rotated), pixels(final))).mean[0] < 3


@pytest.mark.parametrize("kind", ["empty", "attachment", "javascript", "blank"])
def test_reject_unexpected_documents(tmp_path, kind):
    writer = PdfWriter()
    if kind != "empty":
        writer.add_blank_page(width=80, height=100)
    if kind == "attachment":
        writer.add_attachment("note.txt", b"example")
    if kind == "javascript":
        from pypdf.actions import JavaScript

        writer.add_open_action(JavaScript("void(0)"))
    path = tmp_path / "unexpected.pdf"
    writer.write(str(path))
    with pytest.raises((ValueError, KeyError)):
        builder.validate_output(path)


@pytest.mark.parametrize(
    "payload",
    [
        COUNT.pack(0),
        COUNT.pack(251),
        COUNT.pack(1) + PAGE.pack(90000, 30, 1, 1),
        COUNT.pack(1) + PAGE.pack(2, 2, float("nan"), 1),
        COUNT.pack(1) + PAGE.pack(1, 1, 1, 1) + b"x",
        COUNT.pack(1) + PAGE.pack(1, 1, 1, 1) + b"abcd",
    ],
)
def test_wire_rejects_invalid_dimensions_and_lengths(payload):
    with pytest.raises(ValueError):
        builder.build(io.BytesIO(payload), io.BytesIO())
