"""CleanSheet HTTP API. Run one threaded process per instance."""

import hmac
import os
import secrets
import tempfile
import threading
import time
from collections import Counter, OrderedDict, deque
from urllib.parse import urlsplit

from flask import Flask, Response, abort, jsonify, render_template, request
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename

from protocol import DPI, EXTENSIONS
from services import reputation, scans
from services.jobs import REQUIRE_SCAN, TTL, queue

app = Flask(__name__)
LIMIT = int(os.getenv("MAX_FILE_SIZE", "104857600"))
PASSWORD = os.getenv("APP_PASSWORD", "")
if not 1 <= LIMIT <= 500 * 1024**2:
    raise ValueError("Invalid MAX_FILE_SIZE")
app.config.update(
    TRUSTED_HOSTS=["localhost", "127.0.0.1"]
    + [host.strip() for host in os.getenv("EXTRA_HOSTS", "").split(",") if host.strip()],
    MAX_CONTENT_LENGTH=LIMIT + 65536,
    MAX_FORM_MEMORY_SIZE=256 * 1024,
    MAX_FORM_PARTS=8,
)
lock = threading.Lock()
buckets = OrderedDict()
salt = secrets.token_bytes(32)
counts = Counter()


def allow(group, limit):
    # Short-lived keyed identifiers only. Never trust client-supplied forwarding headers.
    key = (group, hmac.digest(salt, (request.remote_addr or "").encode(), "sha256"))
    now = time.monotonic()
    with lock:
        while buckets and next(iter(buckets.values()))[-1] < now - 60:
            buckets.popitem(last=False)
        hits = buckets.setdefault(key, deque())
        while hits and hits[0] < now - 60:
            hits.popleft()
        if len(hits) >= limit:
            return False
        hits.append(now)
        buckets.move_to_end(key)
        if len(buckets) > 4096:
            buckets.popitem(last=False)
        return True


@app.before_request
def guard():
    if request.path == "/health":
        return
    if not allow("all", 360):
        abort(429)
    if PASSWORD:
        auth = request.authorization
        if (
            not auth
            or auth.type != "basic"
            or auth.username != "cleansheet"
            or not hmac.compare_digest((auth.password or "").encode(), PASSWORD.encode())
        ):
            return Response(
                "Authentication required",
                401,
                {"WWW-Authenticate": 'Basic realm="CleanSheet", charset="UTF-8"'},
            )
    if request.method == "POST":
        if request.headers.get("Sec-Fetch-Site") in {"cross-site", "same-site"}:
            abort(403)
        origin = request.headers.get("Origin")
        if origin and urlsplit(origin).netloc.lower() != request.host.lower():
            abort(403)
        if request.endpoint != "take" and not allow("submit", 30):
            abort(429)
        if request.path not in ("/", "/api/jobs"):
            request.max_content_length = 131072


@app.after_request
def privacy(response):
    response.headers.update(
        {
            "Cache-Control": "private, no-store",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        }
    )
    with lock:
        counts[str(response.status_code)] += 1
    return response


@app.errorhandler(Exception)
def error(exc):
    code = exc.code if isinstance(exc, HTTPException) else 500
    message = {
        400: "Check the input and try again.",
        403: "Request origin rejected.",
        404: "Unavailable or expired.",
        405: "Method unavailable.",
        413: "Request too large.",
        415: "Unsupported file or request format.",
        429: "Busy or rate limited. Retry shortly.",
        503: "The queue is full. Retry shortly.",
    }.get(code, "The request could not be completed.")
    return jsonify(error=message), code


@app.get("/health")
def health():
    return {"status": "up"}


@app.get("/api/metrics")
def metrics():
    if not PASSWORD:
        abort(404)
    with lock, queue.lock:
        return {
            "http_status_counts": dict(counts),
            "totals": dict(queue.totals),
            "jobs": dict(Counter(j.info["state"] for j in queue.records.values())),
        }


@app.get("/")
def home():
    return render_template(
        "index.html",
        limit=LIMIT,
        extensions=sorted(EXTENSIONS),
        available=bool(scans.KEY),
        ttl=TTL,
        strict=REQUIRE_SCAN,
    )


def matches(ext, head):
    if ext == "pdf":
        return b"%PDF-" in head[:1024]
    if ext == "png":
        return head.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in ("jpg", "jpeg"):
        return head.startswith(b"\xff\xd8\xff")
    if ext == "rtf":
        return head.lstrip().startswith(b"{\\rtf")
    if ext in ("doc", "xls", "ppt"):
        return head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
    return head.startswith(b"PK\x03\x04")


def enqueue():
    if not queue.slots.acquire(False):
        abort(503)
    source = None
    accepted = False
    try:
        if request.mimetype != "multipart/form-data":
            abort(415)
        if (
            request.content_length is not None
            and request.content_length > app.config["MAX_CONTENT_LENGTH"]
        ):
            abort(413)
        files = request.files.getlist("file")
        if (
            len(files) != 1
            or set(request.files) != {"file"}
            or set(request.form) - {"scan", "consent", "dpi", "ocr"}
            or any(len(request.form.getlist(key)) != 1 for key in request.form)
        ):
            abort(400)
        upload = files[0]
        name = upload.filename or ""
        ext = name.rpartition(".")[2].lower()
        if "." not in name or ext not in EXTENSIONS:
            abort(415)
        mode = request.form.get("scan", "off")
        if mode not in {"off", "hash", "submit"}:
            abort(400)
        if mode != "off" and not scans.KEY:
            abort(400)
        if REQUIRE_SCAN and mode == "off":
            abort(400)
        if mode == "submit" and request.form.get("consent") != "yes":
            abort(400)
        dpi = request.form.get("dpi", "200")
        if dpi not in {str(v) for v in DPI}:
            abort(400)
        source = tempfile.TemporaryFile()
        while chunk := upload.stream.read(65536):
            if source.tell() + len(chunk) > LIMIT:
                abort(413)
            source.write(chunk)
        upload.close()
        source.seek(0)
        if not matches(ext, source.read(1024)):
            abort(415)
        job = queue.submit(source, ext, int(dpi), request.form.get("ocr") == "on", mode)
        accepted = True
        return job, secure_filename(name.rsplit(".", 1)[0])[:100] or "document"
    finally:
        if not accepted:
            if source is not None:
                source.close()
            queue.slots.release()


@app.post("/api/jobs")
def start():
    job, _ = enqueue()
    return jsonify(id=job.token), 202


@app.get("/api/jobs/<token>")
def status(token):
    return queue.status(token) or abort(404)


def download(token, name="document"):
    job = queue.claim(token)
    if job is None:
        abort(404)
    stream = job.output
    released = False

    def close():
        nonlocal released
        if not released:
            released = True
            stream.close()
            queue.slots.release()

    def chunks():
        try:
            while chunk := stream.read(65536):
                yield chunk
        finally:
            close()

    response = Response(chunks(), mimetype="application/pdf")
    response.call_on_close(close)
    response.content_length = job.info["bytes"]
    response.headers["Content-Disposition"] = f'attachment; filename="sanitized_{name}.pdf"'
    response.headers["X-Prescan-Result"] = job.info["original_scan"]["state"]
    response.headers["X-Postscan-Result"] = job.info["output_scan"]["state"]
    return response


@app.post("/api/jobs/<token>/download")
def take(token):
    return download(token)


@app.post("/")
def synchronous():
    job, name = enqueue()
    if not job.done.wait(900):
        return jsonify(id=job.token), 202
    if job.info["state"] != "ready":
        return jsonify(error=job.info["message"]), 422
    return download(job.token, name)


def field(name, limit=2048):
    data = request.get_json()
    if not isinstance(data, dict):
        abort(400)
    value = data.get(name)
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        abort(400)
    return value.strip()


@app.post("/api/check-url")
def url():
    try:
        value = reputation.normalize_url(field("url"))
        data = request.get_json()
        if data.get("consent") is not True:
            abort(400)
        report = scans.check_url(value, data.get("submit") is True)
        if data.get("registration") is True:
            report["registration"] = reputation.registration(urlsplit(value).hostname)
        return report
    except (ValueError, UnicodeError):
        abort(400)


@app.post("/api/analysis")
def analysis():
    return scans.analysis(field("id", 512))


@app.post("/api/check-domain")
def domain():
    try:
        host = reputation.domain(field("domain", 253))
        report = scans.lookup("domains", host)
        if request.get_json().get("registration") is True:
            report["registration"] = reputation.registration(host)
        return report
    except (ValueError, UnicodeError):
        abort(400)


@app.post("/api/check-ip")
def ip():
    try:
        return reputation.ip_check(field("ip", 64))
    except ValueError:
        abort(400)


@app.post("/api/check-email")
def email():
    try:
        return reputation.email_check(field("email", 254))
    except (ValueError, UnicodeError):
        abort(400)


@app.post("/api/analyze-headers")
def headers():
    try:
        return reputation.headers_check(field("headers", 65536))
    except (ValueError, IndexError):
        abort(400)


if __name__ == "__main__":
    from werkzeug.serving import WSGIRequestHandler, run_simple

    class LocalHandler(WSGIRequestHandler):
        def log_request(self, *args, **kwargs):
            # Job URLs contain bearer tokens.
            return

    run_simple("127.0.0.1", 10400, app, threaded=True, request_handler=LocalHandler)
