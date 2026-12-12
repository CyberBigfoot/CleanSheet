"use strict";
const $ = (id) => document.getElementById(id);
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
function element(tag, value, cls) {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = String(value);
  if (cls) node.className = cls;
  return node;
}
const states = new Set([
  "flagged",
  "pending",
  "unknown",
  "unavailable",
  "failed",
]);
const headings = {
  registration: "Domain information (WHOIS)",
  reported_authentication: "Authentication results",
  routing: "Routing path",
  spf: "SPF",
  dkim: "DKIM",
  dmarc: "DMARC",
  asn: "ASN",
  mx: "MX records",
};
function describe(data) {
  const list = element("dl");
  for (const [key, value] of Object.entries(data)) {
    if (key === "analysis_id" || value == null) continue;
    const term = element("dt", headings[key] || key.replaceAll("_", " "));
    const detail = element("dd");
    if (Array.isArray(value)) {
      if (!value.length) detail.textContent = "None reported";
      for (const part of value)
        detail.append(
          typeof part === "object" && part
            ? describe(part)
            : element("div", part),
        );
    } else if (typeof value === "object") {
      detail.append(describe(value));
    } else {
      detail.textContent =
        key === "analyzed_at"
          ? new Date(value * 1000).toLocaleString()
          : String(value);
      if (key === "state" && states.has(value)) detail.className = value;
    }
    list.append(term, detail);
  }
  return list;
}
async function request(path, options) {
  const response = await fetch(path, options);
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new Error(data.error || "Request failed (" + response.status + ").");
  }
  return response;
}
async function post(path, data) {
  return (
    await request(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data),
    })
  ).json();
}
function link(blob, name, label, urls) {
  const a = element("a", label, "download");
  a.href = URL.createObjectURL(blob);
  urls.push(a.href);
  a.download = name;
  return a;
}
function reportLink(data, urls) {
  const blob = new Blob(
    [
      JSON.stringify(
        data,
        (key, value) => (key === "analysis_id" ? undefined : value),
        2,
      ),
    ],
    { type: "application/json" },
  );
  return link(blob, "cleansheet-report.json", "Download report", urls);
}
function pendingCheck(scanResult, label, container, update) {
  if (scanResult?.state !== "pending" || !scanResult.analysis_id) return;
  const button = element("button", "Recheck " + label);
  const latest = element("div");
  button.onclick = async () => {
    button.disabled = true;
    try {
      const updated = await post("/api/analysis", {
        id: scanResult.analysis_id,
      });
      if (!button.isConnected) return;
      latest.textContent = updated.message;
      update(updated);
      if (["flagged", "completed"].includes(updated.state)) button.remove();
    } catch (error) {
      latest.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  };
  container.append(button, latest);
}
for (const tab of document.querySelectorAll("nav button")) {
  tab.onclick = () => {
    for (const other of document.querySelectorAll("nav button")) {
      other.setAttribute("aria-pressed", String(other === tab));
      $(other.dataset.panel).hidden = other !== tab;
    }
  };
}
const form = $("upload"),
  drop = $("drop"),
  files = $("files"),
  scan = $("scan");
function policyChanged() {
  if (scan.disabled) scan.checked = false;
  scan.setAttribute("aria-describedby", scan.checked ? "hashInfo" : "privacy");
  $("privacy").hidden = scan.checked;
  $("scanOptions").hidden = !scan.checked;
  $("consent").checked = false;
}
scan.onchange = policyChanged;
policyChanged();
files.onchange = () => {
  $("chosen").textContent = files.files.length
    ? Array.from(files.files, (f) => f.name).join(", ")
    : "Choose documents";
  $("consent").checked = false;
};
for (const type of ["dragenter", "dragleave", "drop"]) {
  drop.addEventListener(type, () =>
    drop.classList.toggle("over", type === "dragenter"),
  );
}
const scanLabels = {
  completed: "No detections",
  flagged: "Flagged",
  pending: "Pending",
  unavailable: "Unavailable",
  unknown: "No report",
  skipped: "Skipped",
};
function processingSteps(row, settings) {
  const list = element("ol", undefined, "steps");
  list.setAttribute("aria-label", "Sanitization steps");
  // Rendering and reconstruction run together, page by page.
  const steps = [
    ["upload", "Upload document"],
    ["queued", "Wait for a worker"],
    ["original_scan", "Check original with VirusTotal"],
    ["isolation", "Start isolated containers and open document"],
    ["pages", "Render visible pages to pixels (CDR)"],
    ["pages", "Rebuild PDF pages" + (settings.ocr === "on" ? " with OCR" : "")],
    ["validation", "Validate PDF structure and page pixels"],
    ["workers", "Receive PDF and confirm both containers exited"],
    ["output_scan", "Check rebuilt PDF with VirusTotal"],
    ["release", "Check download policy"],
  ].map(([stage, label]) => {
    const item = element("li");
    const value = element("span");
    item.append(element("span", label), value);
    list.append(item);
    return { stage, item, value };
  });
  row.append(list);
  return (report, interrupted = false) => {
    const current = steps.findIndex((step) => step.stage === report.stage);
    const finished = report.state === "ready" || report.state === "flagged";
    steps.forEach(({ stage, item, value }, index) => {
      let state = "waiting";
      let text = "Waiting";
      if (stage.endsWith("_scan") && settings.scan === "off") {
        text = "Skipped";
      } else if (stage.endsWith("_scan") && report[stage]) {
        state = report[stage].state;
        text = scanLabels[state];
      } else if (stage === "release" && report.state === "flagged") {
        state = "flagged";
        text = "Withdrawn";
      } else if (finished || index < current) {
        state = "completed";
        text = "Done";
      } else if (stage === report.stage) {
        if (report.state === "failed" || interrupted) {
          state = "failed";
          text = stage === "release" ? "Blocked" : "Failed";
          if (interrupted) text = "Interrupted";
        } else {
          state = "active";
          text =
            stage === "pages"
              ? (report.processed || 0) + " / " + report.source_pages
              : "In progress";
        }
      } else if (report.state === "failed" || interrupted) {
        text = interrupted ? "Unconfirmed" : "Not run";
      }
      item.className = state;
      if (value.textContent !== text) value.textContent = text;
    });
  };
}
async function processFile(file, settings) {
  const row = element("article"),
    status = element("p", "Uploading…");
  const bar = element("progress");
  bar.setAttribute("aria-label", "Pages rebuilt");
  row.append(element("h2", file.name), status, bar);
  const updateSteps = processingSteps(row, settings);
  let report = { stage: "upload" };
  updateSteps(report);
  $("results").prepend(row);
  row.scrollIntoView({ block: "nearest" });
  const urls = [];
  try {
    if (file.size > Number(form.dataset.limit))
      throw new Error("File exceeds the size limit.");
    const data = new FormData();
    data.set("file", file);
    for (const [key, value] of Object.entries(settings)) data.set(key, value);
    const { id } = await (
      await request("/api/jobs", { method: "POST", body: data })
    ).json();
    const path = "/api/jobs/" + encodeURIComponent(id);
    report = { stage: "queued" };
    updateSteps(report);
    let failures = 0;
    while (true) {
      try {
        report = await (await request(path)).json();
        failures = 0;
      } catch (error) {
        if (++failures > 2) throw error;
        await pause(1500);
        continue;
      }
      updateSteps(report);
      const text =
        report.message +
        (report.source_pages
          ? " · " +
            (report.processed || 0) +
            " / " +
            report.source_pages +
            " pages"
          : "");
      if (status.textContent !== text) status.textContent = text;
      if (report.source_pages) {
        bar.max = report.source_pages;
        bar.value = report.processed || 0;
      }
      if (["ready", "failed"].includes(report.state)) break;
      await pause(1500);
    }
    bar.remove();
    const details = element("details");
    details.append(element("summary", "Processing details"), describe(report));
    let reportButton = reportLink(report, urls);
    row.append(reportButton, details);
    if (report.state === "failed") throw new Error(report.message);
    status.textContent = "Fetching the validated PDF…";
    const pdf = await (
      await request(path + "/download", { method: "POST" })
    ).blob();
    if (pdf.type !== "application/pdf" || pdf.size !== report.bytes)
      throw new Error("Download incomplete. Retry the document.");
    const name = "sanitized_" + file.name.replace(/\.[^.]+$/, "") + ".pdf";
    const download = link(pdf, name, "Download PDF", urls);
    const warnings = element("div");
    row.insertBefore(download, reportButton);
    row.insertBefore(warnings, status);
    function showVerdict() {
      warnings.replaceChildren();
      if (report.original_scan.state === "flagged")
        warnings.append(
          element(
            "p",
            "The original was flagged. Treat the rebuilt document with caution.",
            "warn",
          ),
        );
      if (report.output_scan.state === "flagged") {
        report.state = "flagged";
        report.message =
          "A later scan flagged the rebuilt PDF. The download was withdrawn. Avoid opening any saved copy.";
        status.textContent = report.message;
        status.className = "warn";
        updateSteps(report);
        URL.revokeObjectURL(download.href);
        download.remove();
        return;
      }
      status.textContent =
        report.output_pages +
        " of " +
        report.source_pages +
        " pages rebuilt and checked. Save the PDF before closing this page.";
      if (report.output_scan.state !== "completed")
        warnings.append(
          element(
            "p",
            "No completed external scan for this PDF. Review the report before opening it.",
            "warn",
          ),
        );
    }
    showVerdict();
    for (const [key, label] of [
      ["original_scan", "original"],
      ["output_scan", "rebuilt PDF"],
    ]) {
      pendingCheck(report[key], label, row, (updated) => {
        report[key] = updated;
        updateSteps(report);
        showVerdict();
        details.lastElementChild.replaceWith(describe(report));
        URL.revokeObjectURL(reportButton.href);
        const next = reportLink(report, urls);
        reportButton.replaceWith(next);
        reportButton = next;
      });
    }
  } catch (error) {
    bar.remove();
    if (!report.state || report.state === "running" || report.state === "queued")
      updateSteps(report, true);
    status.textContent =
      error.message + " Select the file and submit again to retry.";
    status.className = "warn";
    const retry = element("button", "Select for retry");
    retry.onclick = () => {
      if (files.disabled) return;
      const selected = new DataTransfer();
      selected.items.add(file);
      files.files = selected.files;
      files.onchange();
      files.focus();
    };
    row.append(retry);
  }
  const clear = element("button", "Dismiss");
  clear.onclick = () => {
    urls.forEach((url) => URL.revokeObjectURL(url));
    row.remove();
  };
  row.append(clear);
}
form.onsubmit = async (event) => {
  event.preventDefault();
  const selected = Array.from(files.files);
  const settings = {
    scan: !scan.checked ? "off" : $("consent").checked ? "submit" : "hash",
    dpi: form.elements.dpi.value,
    ocr: form.elements.ocr.checked ? "on" : "off",
    consent: $("consent").checked ? "yes" : "no",
  };
  const controls = Array.from(form.elements).filter(
    (control) => !control.disabled,
  );
  controls.forEach((control) => (control.disabled = true));
  try {
    for (const file of selected) await processFile(file, settings);
  } finally {
    controls.forEach((control) => (control.disabled = false));
    policyChanged();
  }
};
for (const lookup of document.querySelectorAll(".lookup")) {
  const urls = [];
  const key = lookup.dataset.key;
  const field = lookup.elements.namedItem("value");
  const consent = lookup.elements.namedItem("consent");
  const submitUrl = lookup.elements.namedItem("submitUrl");
  field.oninput = () => {
    if (consent) consent.checked = false;
    if (submitUrl) submitUrl.checked = false;
  };
  lookup.onsubmit = async (event) => {
    event.preventDefault();
    const result = lookup.nextElementSibling;
    urls.splice(0).forEach((url) => URL.revokeObjectURL(url));
    result.textContent = "Checking…";
    const controls = Array.from(lookup.elements);
    controls.forEach((control) => (control.disabled = true));
    try {
      const payload = {
        [key]: field.value,
        consent: !!consent?.checked,
        submit: !!submitUrl?.checked,
        registration: !!lookup.elements.namedItem("registration")?.checked,
      };
      let report = await post(
        key === "headers" ? "/api/analyze-headers" : "/api/check-" + key,
        payload,
      );
      for (let i = 0; report.state === "pending" && i < 6; i++) {
        result.textContent = "Analysis pending. Checking again in 15 seconds…";
        await pause(15000);
        report = {
          ...(await post("/api/analysis", { id: report.analysis_id })),
          registration: report.registration,
        };
      }
      const summary = element("div");
      summary.append(describe(report), reportLink(report, urls));
      result.replaceChildren(summary);
      pendingCheck(report, "URL", result, (updated) => {
        const current = { ...updated, registration: report.registration };
        urls.splice(0).forEach((url) => URL.revokeObjectURL(url));
        summary.replaceChildren(describe(current), reportLink(current, urls));
      });
    } catch (error) {
      result.textContent = error.message;
    } finally {
      controls.forEach((control) => (control.disabled = false));
      if (consent) consent.checked = false;
      if (submitUrl) submitUrl.checked = false;
    }
  };
}
