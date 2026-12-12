"""One-process bounded queue. Documents live in anonymous temporary files."""

import http.client
import os
import secrets
import socket
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from protocol import COUNT, MAX_OUTPUT, RESULT, exact, pages
from services import scans

BROKER = os.environ.get("BROKER_SOCKET", "/run/cleansheet/broker.sock")
TTL = int(os.environ.get("RESULT_TTL", "300"))
WORKERS = int(os.environ.get("WORKERS", "2"))
CAPACITY = int(os.environ.get("MAX_JOBS", "8"))
if os.environ.get("REQUIRE_OUTPUT_SCAN", "0") not in {"0", "1"}:
    raise ValueError("REQUIRE_OUTPUT_SCAN must be 0 or 1")
REQUIRE_SCAN = os.environ.get("REQUIRE_OUTPUT_SCAN", "0") == "1"
if not (1 <= WORKERS <= CAPACITY <= 64 and 15 <= TTL <= 3600):
    raise ValueError("Invalid job limits")


class BrokerConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(450)
        self.sock.connect(BROKER)


def rebuild(source, target, ext, dpi, ocr, update):
    size = source.seek(0, 2)
    source.seek(0)
    connection = BrokerConnection("localhost")
    try:
        connection.request(
            "POST",
            f"/render/{ext}/{dpi}/{int(ocr)}",
            body=source,
            headers={"Content-Length": str(size), "Connection": "close"},
        )
        with connection.getresponse() as stream:
            if stream.status != 200:
                raise ConnectionError("Worker unavailable")
            if exact(stream, 1) != b"N":
                raise ValueError("Missing page count")
            count = pages(COUNT.unpack(exact(stream, COUNT.size))[0])
            update("Rendering and rebuilding pages", stage="pages", source_pages=count)
            for index in range(1, count + 1):
                if exact(stream, 1) != b"P" or COUNT.unpack(exact(stream, COUNT.size))[0] != index:
                    raise ValueError("Incomplete page")
                if index == count:
                    update("Assembling and validating the PDF", stage="validation", processed=index)
                else:
                    update("Rendering and rebuilding pages", processed=index)
            if exact(stream, 1) != b"F":
                raise ValueError("Missing result")
            actual, size = RESULT.unpack(exact(stream, RESULT.size))
            if actual != count or not 0 < size <= MAX_OUTPUT:
                raise ValueError("Invalid result")
            update("Receiving the PDF and confirming worker exit", stage="workers")
            remaining = size
            while remaining:
                chunk = exact(stream, min(65536, remaining))
                target.write(chunk)
                remaining -= len(chunk)
            if exact(stream, 2) != b"OK" or stream.read(1):
                raise ValueError("Worker did not commit")
            target.flush()
            update("PDF structure validated", output_pages=actual, bytes=size, validated=True)
    finally:
        connection.close()


@dataclass
class Job:
    token: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    info: dict = field(
        default_factory=lambda: dict(state="queued", stage="queued", message="Waiting for a worker")
    )
    output: object = None
    expires: float = float("inf")
    done: threading.Event = field(default_factory=threading.Event)


class Queue:
    def __init__(self):
        self.lock = threading.RLock()
        self.records = {}
        self.totals = Counter()
        self.pool = ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="render")
        self.slots = threading.BoundedSemaphore(CAPACITY)
        self.started = False

    def sweep(self):
        with self.lock:
            for token, job in list(self.records.items()):
                if job.expires <= time.monotonic():
                    if job.output is not None:
                        job.output.close()
                        self.slots.release()
                        self.totals["expired"] += 1
                    del self.records[token]

    def maintenance(self):
        while True:
            time.sleep(5)
            self.sweep()

    def submit(self, source, ext, dpi, ocr, mode):
        job = Job()
        job.info.update(scan_mode=mode, dpi=dpi, ocr=ocr)
        with self.lock:
            if not self.started:
                threading.Thread(target=self.maintenance, daemon=True).start()
                self.started = True
            self.records[job.token] = job
            # Failed jobs hold no file descriptor. Bound their status history too.
            if len(self.records) > CAPACITY + 256:
                oldest = next(
                    (key for key, item in self.records.items() if item.info["state"] == "failed"),
                    None,
                )
                if oldest:
                    del self.records[oldest]
            try:
                self.pool.submit(self.process, job, source, ext, dpi, ocr, mode)
            except Exception:
                del self.records[job.token]
                raise
        return job

    def process(self, job, source, ext, dpi, ocr, mode):
        def update(message, **values):
            with self.lock:
                job.info.update(state="running", message=message, **values)

        target = None
        failure = "Processing failed. Check the format, password protection and size, or retry at a lower resolution."
        success = False
        try:
            with source:
                if mode != "off":
                    update("Checking the original with VirusTotal", stage="original_scan")
                before = scans.scan_file(source, mode, update, "." + ext)
                update(
                    "Starting isolated workers and opening the document",
                    stage="isolation",
                    original_scan=before,
                )
                target = tempfile.TemporaryFile()
                rebuild(source, target, ext, dpi, ocr, update)
            if mode != "off":
                update("Checking the rebuilt PDF with VirusTotal", stage="output_scan")
            after = scans.scan_file(target, mode, update, ".pdf")
            update("Checking download policy", stage="release", output_scan=after)
            if after["state"] == "flagged":
                failure = "The rebuilt PDF was flagged. The download was withheld."
                return
            if REQUIRE_SCAN and after["state"] != "completed":
                failure = "This server requires a completed external report. The result was inconclusive, so the PDF was discarded."
                return
            target.seek(0)
            success = True
        except (ConnectionError, TimeoutError, FileNotFoundError, http.client.HTTPException):
            failure = "The processing service was unavailable or timed out. Retry shortly."
        except OSError:
            failure = "Temporary storage or processing resources were unavailable. Retry with a smaller file."
        except Exception:
            # Record only a category, never parser errors, URLs or document data.
            with self.lock:
                self.totals["processing_errors"] += 1
        finally:
            with self.lock:
                if success:
                    job.output = target
                    job.info.update(
                        state="ready", message="PDF rebuilt and structurally validated."
                    )
                else:
                    if target is not None:
                        target.close()
                    self.slots.release()
                    job.info.update(state="failed", message=failure)
                job.expires = time.monotonic() + TTL
                self.totals[job.info["state"]] += 1
                job.done.set()

    def status(self, token):
        self.sweep()
        with self.lock:
            job = self.records.get(token)
            return dict(job.info) if job else None

    def claim(self, token):
        self.sweep()
        with self.lock:
            job = self.records.get(token)
            if job is None or job.output is None:
                return None
            del self.records[token]
            return job


queue = Queue()
