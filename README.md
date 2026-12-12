# CleanSheet

CleanSheet rebuilds documents as static PDFs. Each job renders the source in one offline container and builds a new PDF from page pixels in another. The web interface also checks URLs, domains, IP addresses, email delivery records and pasted mail headers.

**Keep your originals and inspect the result.** Rebuilding reduces exposure to active document content. Visible scams, QR codes, misleading instructions, sensitive text and rendering errors can survive. A scan with no detections cannot guarantee safety.

## Run locally

Use a Linux Docker daemon with the standard Unix socket and Docker Compose v2. Docker Desktop in Linux container mode can also provide that socket. The runtime needs enough memory for both workers per active job. For smaller hosts start with `WORKERS=1`.

```sh
# Optional. Set credentials and limits in .env before starting.
cp .env.example .env
docker compose up -d --build
docker compose ps -a
```

On PowerShell use `Copy-Item .env.example .env` for the optional configuration step. Preserve an existing configuration when upgrading.

Open [CleanSheet](http://127.0.0.1:10400). The two image preparation services should exit successfully. The broker and web service stay running. Use `docker compose down` to stop them. Rebuild with `docker compose up -d --build` after source or dependency changes.

### Upgrading an existing installation

- Stop the previous service before switching. Move any API key out of the old Compose file and into the protected environment. Rotate keys that were committed or shared.
- The new deployment never mounts the previous `uploads/` or `output/` folders. Review and securely handle any old documents there, including backups. Upgrading leaves these directories untouched.
- Existing HTTP clients must migrate from client-provided job IDs, `vt_scan` and the progress event stream to the API below.
- If a reverse proxy forwards a public hostname, add that hostname to `EXTRA_HOSTS` before upgrading. For example, use `EXTRA_HOSTS=cleansheet.example.org`. Unrecognized Host headers are rejected.
- Old deployments may have submitted rebuilt PDFs when scanning was unchecked. Local cleanup cannot recall third-party submissions.

## Rebuild a document

1. Choose one or more files. A batch runs sequentially in the browser. Each file produces its own PDF.
2. Select 120, 200 or 300 DPI for PDF and Office pages. Higher resolutions consume more memory. Image uploads keep their original pixel dimensions.
3. Optionally enable offline English OCR. Recognized words form an invisible searchable layer. Verify OCR before relying on it.
4. Leave **Include VirusTotal Scan** unchecked to keep both files and their hashes local. Check it to look up both SHA-256 fingerprints. The second checkbox separately authorizes sending unknown files up to 32 MiB each. If scanning is unavailable, set `VIRUSTOTAL_API_KEY` in the server's `.env` and run `docker compose up -d --force-recreate cleansheet`.
5. Select **Sanitize documents**. Each file has a checklist showing both VirusTotal results, isolated processing, page counts, validation, worker exit and download eligibility. Rendering and reconstruction run together. Save the PDF or JSON processing report before leaving the page. Dismiss releases the browser's download links.

Supported inputs are PDF, PNG, JPEG, DOC, DOCX, XLS, XLSX, PPT, PPTX, ODT and RTF. File extensions and initial bytes are checked. Parsing happens in isolation. Password-protected, damaged, animated and oversized documents may be rejected.

The PDF keeps rendered page dimensions and orientation. Office pagination depends on LibreOffice and available fonts. Forms and annotations are painted when supported. Interactive controls, original signatures, attachments and original metadata are discarded. Signature images may remain visible and have no verification value. Review redactions and unusual forms carefully. OCR is optional and can introduce mistakes. Without it, text is generally neither selectable nor accessible to screen readers.

## External lookups and consent

| Document mode | What leaves the server |
| --- | --- |
| `off` (default) | No VirusTotal requests for either file |
| `hash` | SHA-256 fingerprints of the original and rebuilt files |
| `submit` with explicit consent | Both fingerprints, plus the contents of unknown files up to 32 MiB each |

Fingerprints can identify known documents. Full submissions use generic filenames and may be retained or shared externally. Only opt in when authorized. A rebuilt file still contains visible information. The 32 MiB limit is a local submission policy.

The original report is informational. A flagged output is withheld. Even one suspicious detection counts as flagged. A completed report means responding engines reported no detections at the indicated analysis time. Cached reports can be stale. Skipped, unknown, pending and unavailable are distinct outcomes. By default a structurally validated PDF can be downloaded with an inconclusive external result. Set `REQUIRE_OUTPUT_SCAN=1` to withhold those downloads too. Strict mode requires a configured key and an explicit scan choice. It never opts users in automatically.

New submissions are polled for a bounded time. A pending report is a snapshot. Use the recheck button when available. Rechecking refreshes the displayed and downloadable reports. A later flag on the rebuilt PDF withdraws its browser download link. Previously saved copies cannot be recalled.

| Tool | Disclosure and limitations |
| --- | --- |
| URL | Requires lookup consent. The URL including its query is reversibly encoded for VirusTotal. Fragments are removed. Separate consent allows submission of unknown URLs. Remove credentials, private tokens and sensitive links. |
| Domain and IP | Sends the specified domain or public IPv4/IPv6 address to VirusTotal for reputation lookup. |
| Registration | Optional WHOIS lookup discloses the domain. Registry responses can be incomplete or unavailable. |
| Email | Checks common syntax, queries DNS for MX records and consults a local disposable domain list. No mailbox verification or sender trust score. Refresh the list by updating its pinned dependency and rebuilding. |
| Headers | Parses pasted Authentication-Results and routing fields locally. Reports are grouped by the claimed receiving server. Forged headers can contain convincing results. No cryptographic verification occurs. |

## Processing and retention

- The unprivileged web process accepts bounded uploads, creates random bearer tokens, queues jobs, performs opted-in reputation checks and serves one-shot downloads. It has no Docker socket.
- A networkless broker accepts only fixed conversion options over a private Unix socket. It alone has access to the Docker daemon. Treat the broker and its image supply chain as host-privileged. Run on a dedicated, patched host. Containers share the host kernel.
- Each job gets two disposable non-root containers, with no network, host directories, shared document volumes or Linux capabilities. They use read-only root filesystems, memory-backed scratch space, no new privileges, process limits, one CPU and a 2 GiB memory limit each. Runtime image pulling is disabled.
- The renderer uses LibreOffice with macro execution explicitly disabled for Office files, PDFium for PDF pages and Pillow for images. A bounded binary pipe carries page counts, dimensions and raw RGB bytes. The builder optionally runs Tesseract and creates a new PDF. It verifies the page structure, rejects unexpected drawing instructions and checks that each page paints its image. It compares the dimensions and SHA-256 digest of each decoded image with the pixels received from the renderer. Only the optional OCR workflow permits invisible text drawing. Both containers must exit successfully.
- These checks establish agreement with the renderer. They cannot prove that the renderer displayed every element correctly or guarantee safety against every parser vulnerability. Some viewers automatically make visible URLs clickable. Image pixels can also carry hidden information. Review content before sharing.
- Limits include 250 pages, 25 million pixels per page, 600 million pixels per job, a 200 MiB output cap and a 420-second container deadline. Memory or scratch limits may be reached earlier. Pages are rasterized individually. Compressed PDF resources still consume memory during assembly.
- The Compose deployment uses anonymous temporary files on memory-backed storage. Inputs close after conversion or failure. Failed outputs close on failure. A completed output is claimed once and closed when streaming finishes or disconnects. Unclaimed outputs expire after the configured interval, with a sweep every five seconds. Interrupted transfers require resubmission. Restarting the web process loses queued and completed jobs.
- The browser fetches the completed PDF into a local blob and offers a manual save link. Browser memory, downloads, saved reports, swap, host snapshots, crash dumps, proxies and external services have independent retention. This project makes no secure-erasure or zero-logging guarantee.
- Default production access logging is off. Worker Docker logging is disabled. Service startup and operational errors can appear in container logs. The app keeps aggregate counters and short-lived keyed client identifiers for rate limiting. Configure the proxy to exclude request paths, bodies, credentials and job tokens from logs and caches.

## Configuration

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

Protect the environment file and restrict Docker administrator access. Environment values are visible to host administrators. The app binds to loopback by default. Before wider exposure, put a TLS reverse proxy with authentication, host validation, body limits, request deadlines and per-client throttling in front of it. Preserve the original Host header. Disable proxy upload and response buffering to disk where confidentiality requires it. Set the proxy body limit to the file limit plus multipart overhead. Use individual identities at the proxy for team deployments. The built-in shared password provides no per-user access control.

Keep one threaded Gunicorn web process and one broker per deployment. Job state and throttling are process-local. The app limits direct peers to 360 requests and 30 submissions per minute. One-shot downloads count only against the general request limit. A reverse proxy may share one application allowance across clients. Use the asynchronous API for long conversions. Run separate versions on separate daemons because the worker image tags are shared.

## HTTP API

Treat the returned job ID as a secret. Possession permits status access and a single download, subject to any configured HTTP authentication. With Basic authentication add `-u cleansheet` to curl and enter the password when prompted.

```sh
curl -f -F file=@example.pdf -F scan=off -F dpi=200 http://127.0.0.1:10400/api/jobs
curl -f http://127.0.0.1:10400/api/jobs/JOB_ID
curl -f -X POST http://127.0.0.1:10400/api/jobs/JOB_ID/download -o rebuilt.pdf
```

Wait for `state=ready` before downloading. Save the status JSON first if you need a report. Failed jobs include a bounded message. A missing, expired or consumed ID returns 404. Busy queues return 503. Throttled requests return 429.

The multipart fields are `file`, optional `dpi`, `ocr=on`, and `scan=off|hash|submit`. Full submission additionally requires `consent=yes`. For a single synchronous conversion, POST the same fields to `/`. A successful PDF response includes `X-Prescan-Result` and `X-Postscan-Result`. Check the HTTP status and content type before saving. A long wait can return 202 with a job ID instead.

JSON POST endpoints include `/api/check-url` (url, consent, optional submit and registration), `/api/check-domain` (domain, optional registration), `/api/check-ip` (ip), `/api/check-email` (email), `/api/analyze-headers` (headers) and `/api/analysis` (id). Consent flags are JSON booleans. GET `/health` checks web liveness. GET `/api/metrics` returns aggregate status counts when password protection is enabled.

## Development and verification

Use Python 3.13 in an isolated environment. Run the smoke test against a disposable default deployment with external scans off.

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

Unit tests use synthetic documents and mocked external services. The smoke test exercises Office conversion, PDF rebuilding and one-shot downloads. With `VERIFY_OCR=1` it also checks searchable text and processes a PDF containing an inert script, an open action, an attachment, a link, metadata and invisible source text. It checks the result with OCR both disabled and enabled. The included GitHub Actions workflow runs both suites. Rebuild and retest regularly when updating base images, document parsers and the disposable domain list.

If conversion fails, check `docker compose ps -a`, verify that both image preparation services succeeded and inspect broker startup errors. Confirm the Docker socket is available to the broker. Try a smaller document or a lower DPI for resource failures. Never attach confidential input files or job URLs to public issue reports.

## Credits

Created by Grant. Inspired by [Dangerzone](https://dangerzone.rocks/). See [LICENSE](LICENSE) for the MIT license. [Project website](https://onlycyber.net/) · [Support the project](https://buymeacoffee.com/onlycyber)
