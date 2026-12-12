import io
import time
from unittest.mock import MagicMock, Mock

import pytest
import requests

import app
import broker
from protocol import COUNT, RESULT
from services import jobs, reputation, scans


@pytest.fixture
def client(monkeypatch):
    queue = jobs.Queue()
    monkeypatch.setattr(app, "queue", queue)
    monkeypatch.setattr(app, "PASSWORD", "")
    monkeypatch.setattr(app, "REQUIRE_SCAN", False)
    monkeypatch.setattr(jobs, "REQUIRE_SCAN", False)
    monkeypatch.setattr(scans, "KEY", "fake")
    monkeypatch.setattr(
        scans, "call", Mock(side_effect=AssertionError("No external calls allowed"))
    )
    app.buckets.clear()

    def rebuild(source, target, ext, dpi, ocr, update):
        target.write(b"%PDF-result")
        update("done", source_pages=1, output_pages=1, bytes=11, validated=True)

    monkeypatch.setattr(jobs, "rebuild", rebuild)
    yield app.app.test_client()
    queue.pool.shutdown()
    for job in queue.records.values():
        job.expires = 0
    queue.sweep()


def data(**extra):
    return {"file": (io.BytesIO(b"%PDF-example"), "sample.pdf"), **extra}


def start(client, **extra):
    response = client.post("/api/jobs", data=data(**extra))
    assert response.status_code == 202
    token = response.json["id"]
    job = app.queue.records[token]
    assert job.done.wait(3)
    return "/api/jobs/" + token, job


def test_scan_control_visible_with_and_without_key(client, monkeypatch):
    monkeypatch.setattr(scans, "KEY", "")
    page = client.get("/").get_data(as_text=True)
    assert "Include VirusTotal Scan" in page and "VIRUSTOTAL_API_KEY" in page
    assert "disabled" in page.split('id="scan"', 1)[1].split(">", 1)[0]
    assert client.post("/api/jobs", data=data(scan="hash")).status_code == 400
    monkeypatch.setattr(scans, "KEY", "private-test-key")
    monkeypatch.setattr(app, "REQUIRE_SCAN", True)
    page = client.get("/").get_data(as_text=True)
    control = page.split('id="scan"', 1)[1].split(">", 1)[0]
    assert "private-test-key" not in page
    assert "required" in control and "checked" not in control and "disabled" not in control
    scans.call.assert_not_called()


def test_progress_through_broker_and_scans(monkeypatch):
    queue = jobs.Queue()
    job = jobs.Job()
    queue.records[job.token] = job
    observed = []

    def observe():
        status = queue.status(job.token)
        observed.append((status["stage"], status.get("processed", 0)))

    def scan(stream, mode, progress, suffix):
        progress("Waiting for an external analysis result")
        observe()
        return {"state": "completed"}

    class Stream(io.BytesIO):
        status = 200

        def read(self, size):
            if size == 1:
                observe()
            return super().read(size)

    stream = Stream(
        b"N"
        + COUNT.pack(2)
        + b"P"
        + COUNT.pack(1)
        + b"P"
        + COUNT.pack(2)
        + b"F"
        + RESULT.pack(2, 3)
        + b"pdfOK"
    )
    connection = MagicMock()
    connection.return_value.getresponse.return_value = stream
    monkeypatch.setattr(jobs, "BrokerConnection", connection)
    monkeypatch.setattr(scans, "scan_file", scan)
    observe()
    queue.process(job, io.BytesIO(), "pdf", 200, False, "submit")
    observe()
    assert job.info["state"] == "ready"
    job.output.close()
    assert observed == [
        ("queued", 0),
        ("original_scan", 0),
        ("isolation", 0),
        ("pages", 0),
        ("pages", 1),
        ("validation", 2),
        ("workers", 2),
        ("output_scan", 2),
        ("release", 2),
    ]


def test_no_consent_no_external_calls_and_one_shot_cleanup(client):
    path, job = start(client)
    assert client.get(path).json["output_scan"]["state"] == "skipped"
    response = client.post(path + "/download", buffered=True)
    assert response.data == b"%PDF-result"
    response.close()
    assert job.output.closed
    assert client.post(path + "/download").status_code == 404
    scans.call.assert_not_called()


def test_early_disconnect_and_expiry(client):
    path, job = start(client)
    client.post(path + "/download", buffered=False).close()
    assert job.output.closed
    path, job = start(client)
    job.expires = time.monotonic() - 1
    app.queue.sweep()
    assert job.output.closed and client.get(path).status_code == 404


def test_bad_inputs(client, monkeypatch):
    for extra in (
        dict(job_id="../outside"),
        dict(scan="submit"),
        dict(scan="other"),
        dict(vt_scan="on"),
        dict(dpi="600"),
        dict(file=(io.BytesIO(b"invalid"), "x.pdf")),
    ):
        assert client.post("/api/jobs", data=data(**extra)).status_code in (400, 415)
    monkeypatch.setattr(app, "LIMIT", 4)
    assert client.post("/api/jobs", data=data()).status_code == 413
    monkeypatch.setitem(app.app.config, "MAX_CONTENT_LENGTH", 128)
    assert client.post("/api/jobs", data=data()).status_code == 413


def test_failure_closes_both_files(client, monkeypatch):
    files = []

    def fail(source, target, *args):
        files.extend([source, target])
        raise RuntimeError("private detail")

    monkeypatch.setattr(jobs, "rebuild", fail)
    path, job = start(client)
    assert job.info["state"] == "failed" and "private detail" not in str(job.info)
    assert client.get(path).json["stage"] == "isolation"
    assert all(f.closed for f in files)
    assert client.post(path + "/download").status_code == 404


def response(code, payload=None):
    return Mock(status_code=code, json=lambda: payload)


def test_hash_only_and_unknown(client, monkeypatch):
    call = Mock(return_value=response(404))
    monkeypatch.setattr(scans, "call", call)
    path, job = start(client, scan="hash")
    assert job.info["original_scan"]["state"] == job.info["output_scan"]["state"] == "unknown"
    assert [c.args[0] for c in call.call_args_list] == ["GET", "GET"]


def test_explicit_submission_and_pending(client, monkeypatch):
    calls = []

    def call(method, path, **kwargs):
        calls.append(method)
        if method == "POST":
            assert b"sample.pdf" not in kwargs["data"].to_string()
            return response(200, {"data": {"id": "test"}})
        if path.startswith("/analyses"):
            return response(200, {"data": {"attributes": {"status": "queued"}}})
        return response(404)

    monkeypatch.setattr(scans, "call", call)
    monkeypatch.setattr(scans, "time", Mock())
    _, job = start(client, scan="submit", consent="yes")
    assert calls.count("POST") == 2
    assert job.info["output_scan"]["state"] == "pending"


def test_flagged_output_blocked(client, monkeypatch):
    stats = {"malicious": 0, "suspicious": 1}
    monkeypatch.setattr(
        scans,
        "call",
        Mock(return_value=response(200, {"data": {"attributes": {"last_analysis_stats": stats}}})),
    )
    path, job = start(client, scan="hash")
    assert job.info["state"] == "failed" and job.info["output_scan"]["state"] == "flagged"
    assert client.get(path).json["stage"] == "release"
    assert client.post(path + "/download").status_code == 404


def test_no_false_clean_results(client, monkeypatch):
    assert scans.verdict({"malicious": 1})["state"] == "flagged"
    monkeypatch.setattr(scans, "call", Mock(return_value=response(429)))
    assert scans.lookup("files", "test")["state"] == "unavailable"
    monkeypatch.setattr(scans, "call", Mock(side_effect=requests.Timeout))
    assert scans.lookup("files", "test")["state"] == "unavailable"
    monkeypatch.setattr(scans, "KEY", "")
    assert scans.lookup("files", "test")["state"] == "unavailable"
    assert scans.verdict({"malicious": 0, "suspicious": 0})["state"] == "unavailable"
    assert (
        scans.verdict({"malicious": 0, "suspicious": 0, "undetected": 12})["state"] == "completed"
    )


def test_headers_and_authentication(client):
    text = "Subject: dkim=pass\nAuthentication-Results: mx.test; spf=fail (dkim=pass);\n dkim=pass; dmarc=fail\nReceived: from <em>example</em>"
    result = client.post("/api/analyze-headers", json={"headers": text}).json
    assert result["reported_authentication"] == [
        dict(reported_by="mx.test", spf=["fail"], dkim=["pass"], dmarc=["fail"])
    ]
    assert "overall_trust" not in result
    assert "innerHTML" not in client.get("/static/app.js").get_data(as_text=True)
    assert "default-src 'self'" in client.get("/").headers["Content-Security-Policy"]


def test_reputation_privacy(client, monkeypatch):
    assert client.post("/api/check-url", json={"url": "https://example.com"}).status_code == 400
    assert client.post("/api/check-ip", json={"ip": "127.0.0.1"}).status_code == 400
    assert reputation.normalize_url("example.com/path#token") == "https://example.com/path"
    call = Mock(return_value=response(429))
    monkeypatch.setattr(scans, "call", call)
    assert (
        client.post(
            "/api/check-url", json={"url": "example.com", "consent": True, "submit": True}
        ).json["state"]
        == "unavailable"
    )
    assert call.call_count == 1
    assert client.post("/api/check-ip", json={"ip": "2606:4700:4700::1111"}).status_code == 200
    monkeypatch.setattr(reputation.dns.resolver, "resolve", lambda *a, **k: [Mock(exchange=".")])
    report = client.post("/api/check-email", json={"email": "user@example.com"}).json
    assert "declines" in report["mail"] and "trust_score" not in report


def test_auth_limits_and_origin(client, monkeypatch):
    assert (
        client.post("/api/jobs", data=data(), headers={"Origin": "https://other.test"}).status_code
        == 403
    )
    monkeypatch.setattr(app, "PASSWORD", "test")
    assert client.get("/").status_code == 401
    assert client.get("/", auth=("cleansheet", "test")).status_code == 200
    assert client.get("/api/metrics", auth=("cleansheet", "test")).status_code == 200
    monkeypatch.setattr(app, "allow", lambda *a: False)
    assert client.get("/").status_code == 429


def test_broker_limits():
    args = broker.docker_args("test", "image")
    assert {
        "--read-only",
        "--network=none",
        "--cap-drop=ALL",
        "--user=65532:65532",
        "--pull=never",
    } <= set(args)
    assert "--volume" not in args and "--mount" not in args
    assert broker.app.test_client().post("/render/exe/200/0").status_code == 400


def test_missing_commit_rejected(monkeypatch):
    stream = b"N" + COUNT.pack(1) + b"P" + COUNT.pack(1) + b"F" + RESULT.pack(1, 3) + b"pdf"
    connection = MagicMock()
    response = io.BytesIO(stream)
    response.status = 200
    connection.return_value.getresponse.return_value = response
    monkeypatch.setattr(jobs, "BrokerConnection", connection)
    with pytest.raises(ValueError):
        jobs.rebuild(io.BytesIO(), io.BytesIO(), "pdf", 200, False, lambda *a, **k: None)


def test_strict_mode_never_silently_enables_uploads(client, monkeypatch):
    monkeypatch.setattr(app, "REQUIRE_SCAN", True)
    monkeypatch.setattr(jobs, "REQUIRE_SCAN", True)
    assert client.post("/api/jobs", data=data()).status_code == 400
    monkeypatch.setattr(scans, "call", Mock(return_value=response(404)))
    path, job = start(client, scan="hash")
    assert job.info["state"] == "failed"
    assert client.post(path + "/download").status_code == 404
    assert all(c.args[0] == "GET" for c in scans.call.call_args_list)


def test_capacity_returns_after_download(client, monkeypatch):
    import threading

    monkeypatch.setattr(app.queue, "slots", threading.BoundedSemaphore(1))
    path, _ = start(client)
    assert client.post("/api/jobs", data=data()).status_code == 503
    client.post(path + "/download", buffered=True).close()
    assert client.post("/", data=data(), buffered=True).status_code == 200


def test_cancel_before_first_chunk(client):
    _, job = start(client)
    with app.app.test_request_context():
        response = app.download(job.token)
        response.close()
        response.close()
    assert job.output.closed


def test_url_pending_then_completed(client, monkeypatch):
    call = Mock(
        side_effect=[
            response(404),
            response(202, {"data": {"id": "example"}}),
            response(
                200,
                {
                    "data": {
                        "attributes": {
                            "status": "completed",
                            "stats": {"malicious": 0, "suspicious": 0, "harmless": 1},
                        }
                    }
                },
            ),
        ]
    )
    monkeypatch.setattr(scans, "call", call)
    report = client.post(
        "/api/check-url", json={"url": "example.com", "consent": True, "submit": True}
    ).json
    assert report["state"] == "pending"
    result = client.post("/api/analysis", json={"id": report["analysis_id"]}).json
    assert result["state"] == "completed"


def test_compose_only_broker_can_access_docker():
    from pathlib import Path

    import yaml

    services = yaml.safe_load((Path(__file__).parents[1] / "docker-compose.yml").read_text())[
        "services"
    ]
    assert [name for name, spec in services.items() if "docker.sock" in str(spec)] == ["broker"]
    assert services["broker"]["network_mode"] == "none"
    assert all(spec["read_only"] and "ALL" in spec["cap_drop"] for spec in services.values())
    assert services["cleansheet"]["ports"] == ["127.0.0.1:10400:10400"]


def test_host_and_ambiguous_consent_rejected(client):
    assert client.get("/", headers={"Host": "untrusted.example"}).status_code == 400
    for fields in (
        {"scan": ["submit", "off"], "consent": "yes"},
        {"scan": "submit", "consent": ["yes", "no"]},
    ):
        assert client.post("/api/jobs", data=data(**fields)).status_code == 400
    scans.call.assert_not_called()


def test_international_names_and_nonpublic_url_targets(client):
    assert reputation.normalize_url("https://faß.de/") == "https://xn--fa-hia.de/"
    for host in ["127.1", "0x7f.0.0.1", "224.0.0.1", "[::1]", "user:password@example.com"]:
        response = client.post("/api/check-url", json={"url": "https://" + host, "consent": True})
        assert response.status_code == 400
    scans.call.assert_not_called()


def test_concurrent_download_claims_are_exclusive(client):
    from concurrent.futures import ThreadPoolExecutor

    path, job = start(client)

    def claim(_):
        with app.app.test_client() as c:
            return c.post(path + "/download", buffered=True).status_code

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(claim, range(2))) == [200, 404]
    assert job.output.closed
