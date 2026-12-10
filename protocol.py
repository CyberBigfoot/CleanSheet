"""Small, bounded binary protocol. No filenames, serialized objects or PDF cross
the renderer-to-builder boundary. All dimensions are independently checked.
"""

import math
import struct

EXTENSIONS = frozenset("pdf png jpg jpeg doc docx xls xlsx ppt pptx odt rtf".split())
DPI = (120, 200, 300)
MAX_PAGES = 250
MAX_PIXELS = 25_000_000
MAX_TOTAL = 600_000_000
MAX_OUTPUT = 200 * 1024**2
COUNT = struct.Struct(">I")
PAGE = struct.Struct(">IIdd")  # raster width/height, page width/height in points
RESULT = struct.Struct(">II")  # page count, byte count


def exact(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("Incomplete stream")
    return data


def pages(count):
    if not 1 <= count <= MAX_PAGES:
        raise ValueError("Invalid page count")
    return count


def dimensions(w, h, width, height, total):
    if not (
        1 <= w <= 16000
        and 1 <= h <= 16000
        and w * h <= MAX_PIXELS
        and total + w * h <= MAX_TOTAL
        and 1 <= width <= 14400
        and 1 <= height <= 14400
        and math.isfinite(width + height)
    ):
        raise ValueError("Page size limit")
    return total + w * h
