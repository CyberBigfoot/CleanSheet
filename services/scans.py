"""VirusTotal operations. Only explicit submission mode can send file bytes."""

import base64
import hashlib
import os
import re
import time

import requests
from requests_toolbelt.multipart.encoder import MultipartEncoder

BASE = "https://www.virustotal.com/api/v3"
KEY = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
if KEY.lower() in {"your-api-key-here", "your_key_here"}:
    KEY = ""


def result(state, message, **extra):
    return dict(state=state, message=message, **extra)


def verdict(stats):
    if isinstance(stats, dict) and any(
        type(stats.get(key)) is int and stats[key] > 0 for key in ("malicious", "suspicious")
    ):
        return result("flagged", "One or more engines reported a concern.", engines=stats)
    if not isinstance(stats, dict) or not {"malicious", "suspicious"} <= stats.keys():
        return result("unavailable", "Incomplete engine results.")
    if any(type(n) is not int or n < 0 for n in stats.values()):
        return result("unavailable", "Invalid engine counts.")
    if not (stats.get("harmless", 0) + stats.get("undetected", 0)):
        return result("unavailable", "No usable engine verdicts.", engines=stats)
    return result("completed", "No detections reported by responding engines.", engines=stats)


def call(method, path, **kwargs):
    headers = {"x-apikey": KEY, **kwargs.pop("headers", {})}
    return requests.request(
        method, BASE + path, headers=headers, timeout=(5, 35), allow_redirects=False, **kwargs
    )


def failure(status):
    if status == 429:
        return result("unavailable", "VirusTotal rate limit reached.")
    return result("unavailable", "VirusTotal could not complete this check.")


def lookup(kind, identifier):
    if not KEY:
        return result("unavailable", "VirusTotal is not configured.")
    try:
        response = call("GET", f"/{kind}/{identifier}")
        if response.status_code == 404:
            return result("unknown", "No existing report was found.")
        if response.status_code != 200:
            return failure(response.status_code)
        data = response.json()["data"]["attributes"]
        answer = verdict(data.get("last_analysis_stats"))
        answer["analyzed_at"] = data.get("last_analysis_date")
        if kind == "ip_addresses":
            answer.update(
                {k: data.get(k) for k in ("asn", "as_owner", "country", "reputation", "tags")}
            )
        return answer
    except (requests.RequestException, KeyError, TypeError, ValueError, AttributeError):
        return failure(0)


def analysis(identifier):
    if not KEY or not re.fullmatch(r"[a-zA-Z0-9_=-]{1,512}", identifier):
        return failure(0)
    try:
        response = call("GET", "/analyses/" + identifier)
        if response.status_code != 200:
            return failure(response.status_code)
        data = response.json()["data"]["attributes"]
        report = verdict(data.get("stats"))
        if data["status"] == "completed" or report["state"] == "flagged":
            return report
        if data["status"] not in {"queued", "in-progress"}:
            return failure(0)
        return result("pending", "Analysis has not finished.", analysis_id=identifier)
    except (requests.RequestException, KeyError, ValueError, TypeError, AttributeError):
        return failure(0)


def submitted(response):
    if response.status_code not in (200, 201, 202):
        return failure(response.status_code)
    return result(
        "pending",
        "Analysis submitted. Results are pending.",
        analysis_id=response.json()["data"]["id"],
    )


def scan_file(stream, mode, progress, suffix):
    if mode == "off":
        return result("skipped", "External scanning disabled.")
    if mode not in ("hash", "submit"):
        raise ValueError("Invalid scan policy")
    stream.seek(0)
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
    report = lookup("files", digest)
    if mode != "submit" or report["state"] != "unknown":
        return report
    # Never forward credentials to a redirected or provider-supplied upload URL.
    if stream.seek(0, 2) > 32 * 1024**2:
        return result("unavailable", "File exceeds the 32 MiB external submission limit.")
    try:
        stream.seek(0)
        body = MultipartEncoder(
            fields={"file": ("document" + suffix, stream, "application/octet-stream")}
        )
        report = submitted(
            call("POST", "/files", data=body, headers={"Content-Type": body.content_type})
        )
        for delay in (6, 15, 25):
            if report["state"] != "pending":
                break
            progress("Waiting for an external analysis result")
            time.sleep(delay)
            report = analysis(report["analysis_id"])
        return report
    except (requests.RequestException, KeyError, TypeError, ValueError):
        return failure(0)


def check_url(url, submit):
    identifier = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    report = lookup("urls", identifier)
    if submit and report["state"] == "unknown":
        try:
            return submitted(call("POST", "/urls", data={"url": url}))
        except (requests.RequestException, KeyError, TypeError, ValueError):
            return failure(0)
    return report
