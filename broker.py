"""Private, fixed-purpose Docker broker. Never accept Docker options from HTTP."""

import os
import secrets
import subprocess
import tempfile
import threading

from flask import Flask, Response, abort, request

from protocol import DPI, EXTENSIONS

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = int(os.getenv("MAX_FILE_SIZE", "104857600"))
slots = threading.BoundedSemaphore(int(os.getenv("WORKERS", "2")))
LABEL = "cleansheet.owner=" + os.environ.get("STACK", "cleansheet")
DEADLINE = 420


def docker_args(name, image):
    return [
        "docker",
        "run",
        "--rm",
        "-i",
        "--pull=never",
        "--name",
        name,
        "--label",
        LABEL,
        "--network=none",
        "--read-only",
        "--user=65532:65532",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=128",
        "--memory=2g",
        "--memory-swap=2g",
        "--cpus=1",
        "--log-driver=none",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=1g,mode=1777",
        "--env=HOME=/tmp",
        "--env=XDG_CACHE_HOME=/tmp/cache",
        image,
    ]


def remove(names):
    if names:
        subprocess.run(
            ["docker", "rm", "-f", *names],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=20,
            check=False,
        )


def reap_previous():
    # Single broker per Compose project. Recover only our orphaned containers.
    ids = subprocess.check_output(
        ["docker", "ps", "-aq", "--filter", "label=" + LABEL], timeout=15, text=True
    ).split()
    remove(ids)


def pipeline(source, ext, dpi, ocr):
    token = secrets.token_hex(16)
    names = ["cs-read-" + token, "cs-write-" + token]
    processes = []
    expired = threading.Event()

    def stop():
        expired.set()
        for proc in list(processes):
            if proc.poll() is None:
                proc.kill()
        remove(names)

    timer = threading.Timer(DEADLINE, stop)
    timer.daemon = True
    timer.start()
    try:
        read = subprocess.Popen(
            docker_args(names[0], "cleansheet-render:local")
            + ["python", "worker.py", ext, str(dpi)],
            stdin=source,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        processes.append(read)
        write = subprocess.Popen(
            docker_args(names[1], "cleansheet-build:local")
            + ["python", "builder.py"]
            + (["--ocr"] if ocr else []),
            stdin=read.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        processes.append(write)
        read.stdout.close()
        while chunk := write.stdout.read1(65536):
            yield chunk
        if write.wait() == 0 and read.wait() == 0 and not expired.is_set():
            yield b"OK"  # Commit only after both isolated processes exit successfully.
    finally:
        timer.cancel()
        if expired.is_set() or len(processes) != 2 or any(p.poll() != 0 for p in processes):
            stop()
        for proc in processes:
            proc.stdout.close()
            proc.wait(timeout=10)


@app.post("/render/<ext>/<int:dpi>/<int:ocr>")
def render(ext, dpi, ocr):
    if ext not in EXTENSIONS or dpi not in DPI or ocr not in (0, 1):
        abort(400)
    if not slots.acquire(False):
        abort(429)
    source = None
    released = False

    def cleanup():
        nonlocal released
        if not released:
            released = True
            if source is not None:
                source.close()
            slots.release()

    try:
        source = tempfile.TemporaryFile()
        while chunk := request.stream.read(65536):
            source.write(chunk)
        if not source.tell():
            abort(400)
        source.seek(0)
        response = Response(pipeline(source, ext, dpi, ocr), mimetype="application/octet-stream")
        response.call_on_close(cleanup)
        return response
    except Exception:
        cleanup()
        raise
