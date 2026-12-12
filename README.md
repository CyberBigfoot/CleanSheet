# CleanSheet

**Read a static PDF copy without opening the original attachment.** CleanSheet is a self-hosted web app that rebuilds PDFs, Office documents and images. Drop a batch of files into your browser or submit them through the HTTP API. Each successful job produces a separate PDF and a downloadable processing report.

[Download the latest release](https://github.com/CyberBigfoot/CleanSheet/releases/latest) · [Install](#installation) · [Supported formats](#supported-formats) · [HTTP API](#http-api)

![CleanSheet document upload screen with VirusTotal, offline OCR and PDF quality controls](docs/cleansheet.png)

## Overview

CleanSheet uses **Content Disarm and Reconstruction (CDR)**. One offline container renders the visible pages. A second builds a new PDF from the page images and checks the result. The original macros, PDF JavaScript, file attachments and document metadata stay out of the rebuilt file.

For example, you can read the figures in a spreadsheet without carrying its formulas or macros into the PDF. Enable offline English optical character recognition (OCR) to search the text. Document rebuilding and OCR both work without a VirusTotal key.

**Keep your originals.** Rebuilding changes the document. Forms become static, digital signatures lose their validity and some annotations may look different. Misleading instructions, sensitive text, links and QR codes can remain visible. Review the result before sharing it.

## Features

| Tool | What you can do |
| --- | --- |
| **Sanitize** | Rebuild files, follow a live ten-step checklist with page counts, and save a PDF and JSON report for each job. |
| **Check URL** | Look up a link in VirusTotal, optionally submit an unknown URL for analysis, and request WHOIS registration details. |
| **Check domain** | Review domain reputation and look up the registrar, creation date and expiration date when available. |
| **Check IP** | Check a public IPv4 or IPv6 address for security verdicts, network owner, ASN, country and reputation tags. |
| **Check email** | Check address syntax, look up mail exchange (MX) records and compare the domain with a local disposable email list. |
| **Analyze headers** | Read reported SPF, DKIM and DMARC results, trace mail routing and compare the sender and return-path domains. |

URL, domain and IP reputation checks use VirusTotal. File scanning is optional and off by default. [See what each check sends](#external-lookups-and-consent).

## Installation

### Prerequisites

Use Docker Compose v2 and a Linux Docker daemon with the standard Unix socket. Docker Desktop can provide this environment in Linux container mode. The first build needs internet access to download images and dependencies.

### Start CleanSheet

[Download the release ZIP](https://github.com/CyberBigfoot/CleanSheet/releases/latest), extract it and open a terminal in the folder containing `docker-compose.yml`. If you prefer Git, clone the repository instead.

```sh
git clone https://github.com/CyberBigfoot/CleanSheet.git
cd CleanSheet
```

From the project folder, build and start the services.

```sh
docker compose up -d --build
docker compose ps -a
```

Open [http://127.0.0.1:10400](http://127.0.0.1:10400) **on the Docker host**. The `render-image` and `builder-image` services should exit successfully after setup. The `broker` and `cleansheet` services stay running.

If Docker runs on another machine, [see remote access](#remote-access). To stop the stack, run `docker compose down` after saving any results you need.

### Enable VirusTotal (optional)

1. If you do not already have a `.env` file, copy `.env.example` to `.env` in the project folder.
2. Set `VIRUSTOTAL_API_KEY` in `.env` to your own key. Keep the file out of version control.
3. Run `docker compose up -d --force-recreate cleansheet` and refresh the page.

After you configure a key, **Include VirusTotal Scan** becomes available. The first checkbox requests fingerprint lookups. A second checkbox authorizes uploads of files with no existing report.

### Upgrading an existing installation

- Save pending downloads before restarting. Preserve your existing `.env` and custom port or proxy settings.
- Update the files on the machine running Docker, then run `docker compose up -d --build`. The web image includes the HTML, JavaScript and CSS. Restarting an old image alone leaves its interface unchanged.
- If a reverse proxy forwards a public hostname, add it to `EXTRA_HOSTS` before starting the new version.
- When migrating from older releases, move keys out of Compose, rotate any exposed credentials and review old `uploads/` and `output/` directories. The current stack leaves those directories untouched. Older versions may have submitted rebuilt files externally even with scanning unchecked.
- Update API clients that used client-supplied job IDs, `vt_scan` or the progress event stream to use the [current job API](#http-api).

## Sanitize a document

1. Open **Sanitize** and drag in one or more files. The browser processes a batch in order.
2. Choose **PDF rendering quality** for PDF and Office pages. Use 120 DPI for smaller files, 200 DPI for the default balance or 300 DPI for more detail. Image uploads keep their original pixel dimensions.
3. Enable **Searchable text (OCR)** for an English text layer. Check names and numbers carefully because recognition can introduce errors. Without OCR, the PDF contains page images only.
4. Choose whether to **Include VirusTotal Scan**, then select **Sanitize documents**.
5. Follow the checklist from upload through rendering, reconstruction, validation and download approval. Rendering and reconstruction run together, page by page. The checklist marks disabled scans as **Skipped**.
6. Review the results. Choose **Download PDF** to save the rebuilt file and **Download report** to save the JSON report. Save both before dismissing the result or leaving the page.

### Supported formats

| Input | Extensions |
| --- | --- |
| PDF | `.pdf` |
| Documents | `.doc`, `.docx`, `.odt`, `.rtf` |
| Spreadsheets | `.xls`, `.xlsx` |
| Presentations | `.ppt`, `.pptx` |
| Images | `.png`, `.jpg`, `.jpeg` |

The default upload limit is **100 MiB per file**. Each output can contain up to 250 pages and 200 MiB. Damaged, encrypted, animated or oversized inputs may fail. Office page breaks depend on LibreOffice and the available fonts.

## External lookups and consent

| Document mode | What CleanSheet sends to VirusTotal |
| --- | --- |
| `off` (default) | Nothing for either file |
| `hash` | SHA-256 fingerprints of the original file and rebuilt PDF |
| `submit` with explicit consent | Both fingerprints, plus the contents of each unknown file up to 32 MiB |

A fingerprint can identify a known document. VirusTotal may retain or share uploaded files. A rebuilt PDF can still show confidential information. Only authorize uploads when you have permission to share the contents.

### Reading scan results

- **Original file** — A detection triggers a warning. CleanSheet still attempts to rebuild the document.
- **Rebuilt PDF** — A malicious or suspicious verdict blocks the download. A completed report with no detections describes the responding engines at the time of analysis. Reports can be stale and cannot guarantee safety.
- **No report, unavailable or pending** — By default, a structurally validated PDF remains available. Set `REQUIRE_OUTPUT_SCAN=1` to require a completed output report with no detections. This requires a configured key and an explicit scan choice.
- **Pending analysis** — Use **Recheck** when available to refresh the result and JSON report. A later flag withdraws the PDF link from the page. Copies already saved remain on your device.

### Other tools

| Check | Data sent and limitations |
| --- | --- |
| URL | With your consent, VirusTotal receives the URL including its query in reversible form. Fragments are omitted. Remove private links and tokens first. Submitting an unknown URL requires separate consent. |
| Domain and IP | VirusTotal receives the public domain or IP address you enter. |
| WHOIS | An optional registration lookup shares the domain with the registry service. Some records are incomplete or unavailable. |
| Email | DNS receives the domain for the MX lookup. Syntax and mail records cannot verify an individual mailbox or sender. |
| Headers | The server parses pasted headers locally. Anyone can forge them. Verify the receiving server before trusting the reported results. |

## How document processing works

```mermaid
flowchart TD
    A[Upload and validate file] --> B[Queue job]
    B --> C[Check original if enabled]
    C --> D[Broker starts two offline containers]
    subgraph Workers [Per-document workers]
        E[Render visible pages] -->|RGB pixels and page dimensions| F[Rebuild PDF with optional OCR]
        F --> G[Validate PDF structure and page images]
    end
    D --> E
    G --> H[Confirm both workers exited successfully]
    H --> I[Check rebuilt PDF if enabled]
    I --> J{Download allowed?}
    J -->|Yes| K[Offer PDF and report]
    J -->|No| L[Withhold PDF and show reason]
```

1. **Web service.** Flask checks file size, extension and initial bytes. It queues the job under a random ID and handles external checks. The web container has no Docker socket.
2. **Broker.** The web service sends fixed conversion options through a private Unix socket. Only the broker can access the Docker daemon. It starts a fresh pair of workers for each document.
3. **Renderer.** LibreOffice converts Office files with macro execution disabled. PDFium renders PDF pages and Pillow reads supported images. The renderer passes page counts, dimensions and raw RGB pixels through a bounded pipe.
4. **PDF builder.** ReportLab and pypdf assemble a fresh PDF. Optional Tesseract OCR adds invisible searchable text. The builder checks the page structure, drawing instructions, dimensions and decoded image hashes against the pixels it received.
5. **Delivery.** Both workers must exit successfully. The server applies the selected scan policy before releasing the PDF. The browser fetches the result once and provides a manual save link.

Validation checks that the rebuilt pages match what the renderer produced. It cannot establish that every element of the original appeared correctly.

### Isolation and resource limits

Workers run as non-root users without network access, Linux capabilities, host directories or shared document volumes. Each uses a read-only root filesystem, memory-backed scratch space, a process limit, one CPU and a 2 GiB memory limit. The broker disables runtime image pulls and enforces a 420-second deadline for the worker pair.

Rendering is limited to 25 million pixels per page and 600 million pixels per job. Memory and scratch space may run out sooner. If resources are tight, lower the rendering resolution or set `WORKERS=1`.

### Temporary files and downloads

The Compose stack uses anonymous temporary files on memory-backed storage. The server closes input files after conversion or failure and discards failed outputs. Each finished PDF can be claimed once. The server closes it when streaming finishes or disconnects. Unclaimed results expire after five minutes by default, with a cleanup check every five seconds.

Interrupted transfers require resubmission. Restarting the web service loses queued jobs and pending results. Browser downloads, backups, swap, proxy logs and external services have separate lifetimes.

## Configuration

Set these variables in `.env` beside `docker-compose.yml`. Run `docker compose up -d` to apply changes after saving any results you need.

| Variable | Default | Meaning |
| --- | --- | --- |
| `VIRUSTOTAL_API_KEY` | empty | Enables external reputation features. Leave empty for local document processing. |
| `APP_PASSWORD` | empty | Optional shared HTTP Basic password for username `cleansheet`. Use TLS outside localhost. |
| `EXTRA_HOSTS` | empty | Comma-separated additional trusted hostnames without schemes or ports. Localhost and 127.0.0.1 are always accepted. |
| `REQUIRE_OUTPUT_SCAN` | `0` | Set to `1` to require a completed external output report with no detections. |
| `MAX_FILE_SIZE` | `104857600` | Per-file limit in bytes, up to 500 MiB. Multipart request allowance adds 64 KiB. |
| `WORKERS` | `2` | Maximum simultaneous conversion jobs. Each can start two containers. |
| `MAX_JOBS` | `8` | Capacity including queued, processing, unclaimed and streaming jobs. Must cover WORKERS and be at most 64. |
| `RESULT_TTL` | `300` | Unclaimed result lifetime in seconds, from 15 to 3600. |

### Remote access

By default, Compose publishes port 10400 only on the Docker host's loopback address. `EXTRA_HOSTS` controls the hostnames Flask accepts. Changing it alone does not publish the port on your network.

For personal access to a remote server, open an SSH tunnel from your computer. Replace `user@server` with your SSH login and leave the session open.

```sh
ssh -L 10400:127.0.0.1:10400 user@server
```

Then open [CleanSheet](http://127.0.0.1:10400) on your computer.

For shared access, use a TLS reverse proxy with individual accounts, host validation, per-client throttling, body limits and request deadlines. Forward the original Host header and add the hostname to `EXTRA_HOSTS`. The built-in shared password provides no per-user identities. Set the proxy body limit above the file limit to accommodate multipart overhead.

### Operating the service

- Run on a dedicated, patched host. Containers share the host kernel. Treat the Docker broker and its image supply chain as host-privileged. Restrict Docker administrator access and protect `.env`.
- Keep one threaded Gunicorn web process and one broker per deployment. Job state and rate limits live in memory. A client can make up to 360 requests and 30 submissions per minute. Users behind a reverse proxy may share the same allowance.
- The default configuration disables web access logs and worker container logs. Operational errors can still appear in service logs. The app keeps aggregate counts and short-lived keyed client identifiers for rate limiting. Exclude credentials, job URLs and document bodies from proxy logs and caches. Disable disk buffering where required.
- Separate deployments on a single Docker daemon share worker image tags. Use separate daemons when running different versions.

## HTTP API

Use the asynchronous job API for automation. Treat a job ID as a secret. It grants access to status and a single download, subject to any configured HTTP authentication. Add `-u cleansheet` to each curl command if you set `APP_PASSWORD`.

**1. Submit a file.** The response includes a server-generated `id`.

```sh
curl -fsS -F file=@example.pdf -F scan=off -F dpi=200 -F ocr=off http://127.0.0.1:10400/api/jobs
```

**2. Check progress.** Replace `JOB_ID` with the returned ID. Repeat until `state` is `ready` or `failed`. Save the final report before claiming the PDF.

```sh
curl -fsS http://127.0.0.1:10400/api/jobs/JOB_ID
```

**3. Download once.** Run this only when the job is ready.

```sh
curl -fsS -X POST http://127.0.0.1:10400/api/jobs/JOB_ID/download -o rebuilt.pdf
```

Use multipart fields `file`, `dpi` (120, 200 or 300), `ocr` (on or off) and `scan` (off, hash or submit). File submission to VirusTotal also requires `consent=yes`. Missing, expired or consumed IDs return 404. Rate limits return 429 and a full queue returns 503.

For a single synchronous request, send the same fields to `POST /`. Check the status and content type before saving the response. A long-running job can return HTTP 202 with an ID. A PDF response includes `X-Prescan-Result` and `X-Postscan-Result`.

### Other endpoints

| Method and path | Request or purpose |
| --- | --- |
| `POST /api/check-url` | JSON with `url` and `consent: true`. Optional booleans `submit` and `registration`. |
| `POST /api/check-domain` | JSON with `domain` and optional `registration`. |
| `POST /api/check-ip` | JSON with `ip`. |
| `POST /api/check-email` | JSON with `email`. |
| `POST /api/analyze-headers` | JSON with `headers`. |
| `POST /api/analysis` | JSON with the VirusTotal analysis `id` for a pending report. |
| `GET /health` | Check whether the web service responds. |
| `GET /api/metrics` | Read aggregate counters. Requires a configured password and authentication. |

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| The browser cannot connect | Run `docker compose ps -a` and check `curl -fsS http://127.0.0.1:10400/health` on the Docker host. From another machine, use the [SSH tunnel](#remote-access). |
| The previous interface still appears | Confirm the updated files are in the Docker host's project folder, then run `docker compose up -d --build` there. |
| VirusTotal is unavailable | Check the key in `.env` and recreate the web container. If the service reports a rate limit, wait before retrying. |
| A document fails to rebuild | Try a smaller file at 120 DPI. Check for encryption, damage or unsupported formats. Review `docker compose logs --tail=50 broker cleansheet` and verify that the broker can access the Docker socket. |
| A download is missing | Check the output verdict and `REQUIRE_OUTPUT_SCAN`. Resubmit if a one-time download expired or the connection dropped. |

When reporting problems, omit confidential documents, API keys, passwords and job URLs.

## Development and verification

The web routes live in [app.py](app.py). The [services](services/) package manages jobs, reputation checks and VirusTotal requests. [broker.py](broker.py) starts the [renderer](worker.py) and [builder](builder.py), which share a [binary protocol](protocol.py). The interface lives in [templates](templates/) and [static](static/).

Use Python 3.13 in a virtual environment and Node.js for the JavaScript syntax check. Run the following commands against a disposable local deployment with external scans off.

```sh
python -m pip install -r requirements-dev.txt
python -m pytest -q
ruff check .
ruff format --check .
node --check static/app.js
docker compose config -q
docker compose up -d --build
VERIFY_OCR=1 python tests/smoke.py
```

The unit tests use synthetic documents and mocked external services. The Docker smoke test exercises Office conversion, OCR, PDF reconstruction, one-time downloads and cleanup. It also checks that an inert script, attachment, hidden text, link and source metadata do not carry over. [GitHub Actions](.github/workflows/test.yml) runs both suites.

## License and credits

Created by [CyberBigfoot](https://github.com/CyberBigfoot) and inspired by [Dangerzone](https://dangerzone.rocks/). CleanSheet is distributed under the [MIT License](LICENSE).

[Project website](https://onlycyber.net/) · [Support the project](https://buymeacoffee.com/onlycyber)
