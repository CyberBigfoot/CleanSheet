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
function describe(data) {
  const list = element("dl");
  for (const [key, value] of Object.entries(data)) {
    if (key === "analysis_id" || value == null) continue;
    const term = element("dt", key.replaceAll("_", " "));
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
const defaultPrivacy = $("privacy").textContent;
function policyChanged() {
  const submit = scan.value === "submit";
  scan.setCustomValidity(
    form.dataset.strict === "yes" && scan.value === "off"
      ? "Choose an external scanning option to continue."
      : "",
  );
  $("consentRow").hidden = !submit;
  $("consent").required = submit;
  $("consent").checked = false;
  $("privacy").textContent =
    scan.value === "off"
      ? defaultPrivacy
      : "VirusTotal receives fingerprints of both files. " +
        (submit
          ? "Unknown files up to 32 MiB may also be sent in full."
          : "File contents stay on this server.");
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
async function processFile(file, settings) {
  const row = element("article"),
    status = element("p", "Uploading…");
  const bar = element("progress");
  bar.setAttribute("aria-label", "Pages rebuilt");
  row.append(element("h2", file.name), status, bar);
  $("results").append(row);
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
    let report,
      failures = 0;
    while (true) {
      try {
        report = await (await request(path)).json();
        failures = 0;
      } catch (error) {
        if (++failures > 2) throw error;
        await pause(1500);
        continue;
      }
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
    scan: scan.value,
    dpi: form.elements.dpi.value,
    ocr: form.elements.ocr.checked ? "on" : "off",
    consent: $("consent").checked ? "yes" : "no",
  };
  const controls = Array.from(form.elements);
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
