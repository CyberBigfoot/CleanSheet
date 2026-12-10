"""Untrusted renderer. Runs offline in a disposable container."""

import argparse
import math
import shutil
import subprocess
import sys
import tempfile
import warnings
from pathlib import Path

import pypdfium2 as pdfium
from PIL import Image, ImageOps

from protocol import COUNT, DPI, EXTENSIONS, MAX_PIXELS, PAGE, dimensions, pages


def send_image(out, image, width, height):
    out.write(PAGE.pack(*image.size, width, height))
    out.write(image.tobytes())
    out.flush()


def render_image(path, out):
    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    warnings.simplefilter("error", Image.DecompressionBombWarning)
    with Image.open(path, formats=["PNG", "JPEG"]) as source:
        if getattr(source, "n_frames", 1) != 1:
            raise ValueError("Animated image")
        dpi = source.info.get("dpi", (96, 96))[0]
        if not 36 <= dpi <= 1200:
            dpi = 96
        rgba = ImageOps.exif_transpose(source).convert("RGBA")
        rgb = Image.new("RGB", rgba.size, "white")
        rgb.paste(rgba, mask=rgba.getchannel("A"))
        width, height = [n * 72 / dpi for n in rgb.size]
        dimensions(*rgb.size, width, height, 0)
        out.write(COUNT.pack(1))
        send_image(out, rgb, width, height)


def render_pdf(path, dpi, out):
    with pdfium.PdfDocument(path) as doc:
        # Initialize before opening pages so visible widget values are painted.
        doc.init_forms()
        out.write(COUNT.pack(pages(len(doc))))
        total = 0
        scale = dpi / 72
        for index in range(len(doc)):
            page = doc[index]
            try:
                width, height = page.get_size()
                dimensions(
                    math.ceil(width * scale), math.ceil(height * scale), width, height, total
                )
                bitmap = page.render(scale=scale, draw_annots=True, may_draw_forms=True)
                try:
                    image = bitmap.to_pil().convert("RGB")
                    total = dimensions(*image.size, width, height, total)
                    send_image(out, image, width, height)
                    image.close()
                finally:
                    bitmap.close()
            finally:
                page.close()


def render(path, dpi, out):
    ext = path.suffix[1:]
    if ext in {"png", "jpg", "jpeg"}:
        return render_image(path, out)
    if ext != "pdf":
        profile = (path.parent / "profile").as_uri()
        subprocess.run(
            [
                "libreoffice",
                "-env:UserInstallation=" + profile,
                "--headless",
                "--norestore",
                "--convert-to",
                "pdf",
                "--outdir",
                str(path.parent),
                str(path),
            ],
            timeout=90,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        path = path.with_suffix(".pdf")
    render_pdf(path, dpi, out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("extension", choices=sorted(EXTENSIONS))
    parser.add_argument("dpi", type=int, choices=DPI)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / ("source." + args.extension)
        with path.open("wb") as target:
            shutil.copyfileobj(sys.stdin.buffer, target)
        render(path, args.dpi, sys.stdout.buffer)
