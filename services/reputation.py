"""Report observations without claiming identity or authenticity."""

import ipaddress
import re
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from urllib.parse import urlsplit, urlunsplit

import dns.exception
import dns.resolver
import idna
import whois
from disposable_email_domains import blocklist

from services import scans


def domain(value):
    # Match modern browsers for international names such as faß.de.
    host = idna.encode(value.rstrip("."), uts46=True).decode("ascii").lower()
    if (
        len(host) > 253
        or "." not in host
        or re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]*)", host.rsplit(".", 1)[-1])
        or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split(".")
        )
    ):
        raise ValueError("Invalid domain")
    return host


def normalize_url(value):
    if any(c.isspace() or ord(c) < 32 for c in value) or "\\" in value:
        raise ValueError("Invalid URL")
    parsed = urlsplit(value if "://" in value else "https://" + value)
    if parsed.scheme not in ("https", "http") or not parsed.hostname or parsed.username is not None:
        raise ValueError("Invalid URL")
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        host = domain(parsed.hostname)
    else:
        if not public_address(address) or "%" in parsed.hostname:
            raise ValueError("Private address")
        host = f"[{address}]" if address.version == 6 else str(address)
    if parsed.port is not None:
        if not parsed.port:
            raise ValueError("Invalid port")
        host += ":" + str(parsed.port)
    return urlunsplit((parsed.scheme, host, parsed.path or "/", parsed.query, ""))


def registration(host):
    try:
        host = domain(host)
        info = whois.whois(host, quiet=True, timeout=4, flags=whois.NICClient.WHOIS_QUICK)

        def display(value):
            if isinstance(value, list):
                value = value[0] if value else None
            return str(value)[:256] if value else "Unknown"

        return {
            key: display(info.get(key))
            for key in (
                "domain_name",
                "registrar",
                "creation_date",
                "expiration_date",
                "country",
                "org",
            )
        }
    except Exception:
        return {"status": "Registration data unavailable"}


def email_check(value):
    local, sep, host = value.rpartition("@")
    if (
        not sep
        or len(value) > 254
        or len(local) > 64
        or not re.fullmatch(r"[a-zA-Z0-9.!#$%&'*+/=?^_{}|~-]+", local)
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
    ):
        raise ValueError("Invalid email")
    host = domain(host)
    parts = host.split(".")
    listed = any(".".join(parts[i:]) in blocklist for i in range(len(parts) - 1))
    report = dict(
        domain=host,
        format="Common address syntax accepted",
        disposable="Listed" if listed else "No match in local list",
        message="DNS cannot verify a mailbox or establish sender identity.",
    )
    try:
        answers = dns.resolver.resolve(host + ".", "MX", lifetime=5, search=False)
        hosts = [str(item.exchange) for item in answers]
        report.update(
            mail="Domain declines email" if hosts == ["."] else "MX records found", mx=hosts
        )
    except dns.resolver.NXDOMAIN:
        report["mail"] = "Domain does not exist"
    except dns.resolver.NoAnswer:
        report["mail"] = "No explicit MX records. Address records may be used."
    except dns.exception.DNSException:
        report["mail"] = "DNS unavailable"
    return report


def clauses(value):
    # Ignore quoted strings, escaped characters and nested comments when
    # separating methods. A semicolon inside a comment cannot add a verdict.
    quote = escape = False
    depth = 0
    current = []
    for ch in value:
        if escape:
            escape = False
        elif ch == "\\" and (depth or quote):
            escape = True
        elif depth:
            depth += int(ch == "(") - int(ch == ")")
        elif ch == '"':
            quote = not quote
            current.append(" ")
        elif quote:
            continue
        elif ch == "(":
            depth = 1
            current.append(" ")
        elif ch == ";":
            yield "".join(current).strip()
            current = []
        else:
            current.append(ch)
    if not (quote or depth or escape):
        yield "".join(current).strip()


def headers_check(value):
    msg = Parser(policy=policy.default).parsestr(value, headersonly=True)
    reports = []
    for raw in msg.get_all("Authentication-Results", [])[:30]:
        items = iter(clauses(str(raw)))
        report = {"reported_by": next(items, "Unknown"), "spf": [], "dkim": [], "dmarc": []}
        for item in items:
            m = re.match(r"^(spf|dkim|dmarc)(?:/\d+)?\s*=\s*([a-z]+)(?=\s|$)", item, re.I)
            if m:
                report[m[1].lower()].append(m[2].lower())
        reports.append(report)
    sender = parseaddr(str(msg.get("From", "")))[1]
    reply = parseaddr(str(msg.get("Return-Path", "")))[1]
    warnings = []
    if sender and reply and sender.split("@")[-1].lower() != reply.split("@")[-1].lower():
        warnings.append(
            "From and envelope domains differ. Forwarding and mailing lists can cause this."
        )
    return dict(
        message="Pasted results can be forged. Verify the receiving server and original message independently.",
        sender=sender,
        return_path=reply,
        reported_authentication=reports or "No Authentication-Results headers",
        observations=warnings,
        routing=[str(h)[:512] for h in msg.get_all("Received", [])[:50]],
    )


def public_address(addr):
    return addr.is_global and not (addr.is_multicast or addr.is_reserved or addr.is_unspecified)


def ip_check(value):
    addr = ipaddress.ip_address(value)
    if not public_address(addr) or "%" in value:
        raise ValueError("Use a public IP")
    return scans.lookup("ip_addresses", str(addr))
