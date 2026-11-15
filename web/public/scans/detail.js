const defaultApi = "http://localhost:8000";
const apiBaseInput = document.getElementById("apiBase");
const apiStatus = document.getElementById("apiStatus");
const saveApiBaseButton = document.getElementById("saveApiBase");
const scanDetails = document.getElementById("scanDetails");
const detailHint = document.getElementById("detailHint");
const scanLoadProgress = document.getElementById("scanLoadProgress");
const scanLoadProgressLabel = document.getElementById("scanLoadProgressLabel");
const deleteScanButton = document.getElementById("deleteScan");
const stopScanButton = document.getElementById("stopScan");
const logCache = new Map();
const logFetches = new Map();
const logOpenState = new Map();
const fileGroupOpenState = new Map();
const fileSearchTerms = new Map();
let loadInFlight = false;

const progressStageLabels = {
  starting: "Starting",
  mode_started: "Starting scan",
  preflight_check: "Checking connectivity",
  loading_top_charts: "Loading top charts",
  top_charts_failed: "Top charts unavailable",
  top_charts_empty: "Top charts exhausted",
  selecting_from_top_charts: "Selecting app from top charts",
  searching_play_store: "Searching Play Store",
  search_failed: "Search attempt failed",
  downloading_apk: "Downloading APK",
  pulling_apks: "Pulling APKs from device",
  apk_pull_completed: "Device APK pull completed",
  extracting_targets: "Extracting targets",
  targets_extracted: "Targets extracted",
  scanning_firebase: "Scanning Firebase services",
  firebase_scan_completed: "Firebase scan completed",
  scanning_secrets: "Scanning secrets",
  secrets_scan_completed: "Secrets scan completed",
  completed: "Scan completed",
  failed: "Scan failed",
  stopped: "Scan stopped",
};

function normalizeApiBase(value) {
  const url = new URL(String(value || defaultApi));
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("Use an HTTP(S) API address.");
  return url.href.replace(/\/$/, "");
}

function getApiBase() {
  try {
    return normalizeApiBase(localStorage.getItem("apiBase") || defaultApi);
  } catch (err) {
    localStorage.removeItem("apiBase");
    return defaultApi;
  }
}

function setApiBase(value) {
  const normalized = normalizeApiBase(value);
  localStorage.setItem("apiBase", normalized);
  return normalized;
}

async function checkApi() {
  const base = getApiBase();
  apiBaseInput.value = base;
  try {
    const resp = await fetch(`${base}/health`);
    if (!resp.ok) {
      throw new Error("API not reachable");
    }
    const data = await resp.json();
    apiStatus.textContent = `Online (v${data.version || "?"})`;
    apiStatus.classList.add("online");
    apiStatus.classList.remove("offline");
  } catch (err) {
    apiStatus.textContent = "Offline";
    apiStatus.classList.add("offline");
    apiStatus.classList.remove("online");
    console.error("API health check failed", err);
  }
}

function formatDate(iso) {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? String(iso || "-") : date.toLocaleString();
}

function isPackageName(value) {
  if (!value) return false;
  return /^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+$/.test(String(value));
}

function getScanSource(job) {
  if (job.scan_source) return job.scan_source;
  if (job.package_name) return "aurora";
  if (job.apk_path) return "local";
  if (job.output_root) return "project";
  return "unknown";
}

function getEffectiveStatus(job) {
  const baseStatus = job.status || "running";
  if (["failed", "completed", "stopped"].includes(baseStatus)) {
    return baseStatus;
  }
  const status = job.progress_status || baseStatus;
  return ["running", "completed", "failed", "stopped", "downloaded"].includes(status)
    ? status
    : "running";
}

function formatSourceLabel(source) {
  const map = {
    aurora: "Store app",
    aurora_random: "Automated discovery",
    search: "Keyword search",
    local: "Local APK",
    project: "Firebase project",
    apk_dir: "APK folder",
    device: "ADB device",
    download: "Download",
    unknown: "Unknown",
  };
  return map[source] || String(source || "Unknown");
}

function formatSize(bytes) {
  if (!bytes && bytes !== 0) return "-";
  const mb = bytes / (1024 * 1024);
  return `${mb.toFixed(2)} MB`;
}

function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderSummaryBlocks(summary) {
  if (!summary || Object.keys(summary).length === 0) {
    return "<p class=\"hint\">No summary yet.</p>";
  }
  const blocks = [];
  for (const [mode, summaries] of Object.entries(summary)) {
    blocks.push(`<div class="summary-block"><h4>${escapeHtml(mode.toUpperCase())}</h4></div>`);
    if (Array.isArray(summaries) && summaries.length) {
      summaries.forEach((item) => {
        const rows = Object.entries(item.counts || {})
          .map(([key, value]) => `<li>${escapeHtml(key)}: ${escapeHtml(value)}</li>`)
          .join("");
        blocks.push(`<div class="summary-block"><h4>${escapeHtml(item.title)}</h4><ul>${rows}</ul></div>`);
      });
    }
  }
  return blocks.join("");
}

function renderApkActions(job, apk) {
  const canRestore = getScanSource(job) === "aurora" && Boolean(job.package_name);
  const hint = apk
    ? "APK is available to download."
    : canRestore
      ? "APK was removed after the scan. Download it again to keep a copy."
      : "Re-download is only available for store app scans.";
  return `
    <div class="detail-actions">
      <button class="secondary" id="apkRestore" ${canRestore ? "" : "disabled"}>
        Download APK again
      </button>
      <div class="hint" id="apkRestoreHint">${escapeHtml(hint)}</div>
    </div>
  `;
}

function resolveDownloadUrl(base, url) {
  if (!url) return "";
  if (url.startsWith("http://") || url.startsWith("https://")) {
    return url;
  }
  return `${base}${url.startsWith("/") ? "" : "/"}${url}`;
}

function wireApkRestore(job, base) {
  const button = scanDetails.querySelector("#apkRestore");
  if (!button) return;
  const hint = scanDetails.querySelector("#apkRestoreHint");
  if (button.hasAttribute("disabled")) return;

  button.addEventListener("click", async () => {
    const originalLabel = button.textContent;
    button.disabled = true;
    button.textContent = "Preparing...";
    if (hint) hint.textContent = "Preparing APK download...";
    try {
      const resp = await fetch(`${base}/jobs/${encodeURIComponent(job.id)}/apk/restore`, {
        method: "POST",
      });
      if (!resp.ok) {
        let detail = "Failed to restore APK.";
        try {
          const data = await resp.json();
          if (data && data.detail) detail = data.detail;
        } catch (e) {
        }
        throw new Error(detail);
      }
      const data = await resp.json();
      const downloadUrl = resolveDownloadUrl(base, data.download_url);
      if (hint) hint.textContent = "APK ready. It will be kept after scan.";
      if (downloadUrl) {
        window.location.href = downloadUrl;
      }
    } catch (err) {
      console.error("Failed to restore APK", err);
      if (hint) hint.textContent = err.message || "Failed to restore APK.";
      alert(err.message || "Failed to restore APK.");
    } finally {
      button.disabled = false;
      button.textContent = originalLabel;
    }
  });
}

function escapeAttr(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function wireDeleteScan(job, base) {
  if (!deleteScanButton) return;
  const status = getEffectiveStatus(job);
  deleteScanButton.disabled = status === "running";
  deleteScanButton.onclick = async () => {
    const automated = getScanSource(job) === "aurora_random";
    const label = job.package_name ? ` ${job.package_name}` : "";
    const message = automated
      ? `Delete automated scan job${label}? This removes all results from this automated run.`
      : `Delete scan${label}? This removes all results.`;
    if (!confirm(message)) return;
    deleteScanButton.disabled = true;
    try {
      const resp = await fetch(`${base}/jobs/${encodeURIComponent(job.id)}`, { method: "DELETE" });
      if (!resp.ok) {
        const data = await resp.json().catch(() => ({}));
        throw new Error(data.detail || "Failed to delete scan.");
      }
      window.location.href = "/scans/";
    } catch (err) {
      alert(err.message || "Failed to delete scan.");
      deleteScanButton.disabled = false;
    }
  };
}

function wireStopScan(job, base) {
  if (!stopScanButton) return;
  const status = getEffectiveStatus(job);
  stopScanButton.disabled = status !== "running";
  stopScanButton.onclick = async () => {
    if (!confirm("Stop this scan?")) return;
    stopScanButton.disabled = true;
    try {
      const resp = await fetch(`${base}/jobs/${encodeURIComponent(job.id)}/stop`, { method: "POST" });
      if (!resp.ok) {
        const data = await resp.json().catch(() => ({}));
        throw new Error(data.detail || "Failed to stop scan.");
      }
      await loadScan();
    } catch (err) {
      alert(err.message || "Failed to stop scan.");
      stopScanButton.disabled = false;
    }
  };
}

function formatProgressStage(stage, mode) {
  if (!stage) return "";
  const raw = String(stage);
  let label = progressStageLabels[raw];
  if (!label) {
    const dynamicPrefixes = [
      ["searching_play_store", "Searching Play Store"],
      ["search_failed", "Search attempt failed"],
      ["top_charts_loaded", "Top charts loaded"],
    ];
    const matched = dynamicPrefixes.find(([prefix]) => raw === prefix || raw.startsWith(`${prefix} (`));
    if (matched) {
      label = `${matched[1]}${raw.slice(matched[0].length)}`;
    } else {
      label = raw.replace(/_/g, " ");
    }
  }
  if (mode) {
    return `${label} (${mode})`;
  }
  return label;
}

function renderStatusProgress(statusRaw, progress, stage, mode) {
  const status = (statusRaw || "running").toLowerCase();
  const labelParts = [];
  const stageLabel = formatProgressStage(stage, mode);
  if (status === "completed") {
    labelParts.push("Scan completed");
  } else if (status === "failed") {
    labelParts.push("Scan failed");
  } else if (status === "stopped") {
    labelParts.push("Scan stopped");
  } else {
    labelParts.push("Scan running");
  }
  if (typeof progress === "number" && !Number.isNaN(progress)) {
    labelParts.push(`${Math.min(100, Math.max(0, Math.round(progress)))}%`);
  }
  if (stageLabel) {
    labelParts.push(stageLabel);
  }
  const label = escapeHtml(labelParts.join(" · "));

  if (status === "completed") {
    return `
      <div class="progress-row status-progress">
        <div class="progress-label">${label}</div>
        <div class="progress-bar is-complete" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="100">
          <div class="progress-fill" style="width: 100%"></div>
        </div>
      </div>
    `;
  }
  if (status === "failed") {
    return `
      <div class="progress-row status-progress">
        <div class="progress-label">${label}</div>
        <div class="progress-bar is-failed" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="100">
          <div class="progress-fill" style="width: 100%"></div>
        </div>
      </div>
    `;
  }
  if (status === "stopped") {
    return `
      <div class="progress-row status-progress">
        <div class="progress-label">${label}</div>
        <div class="progress-bar is-stopped" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="100">
          <div class="progress-fill" style="width: 100%"></div>
        </div>
      </div>
    `;
  }

  if (typeof progress === "number" && !Number.isNaN(progress)) {
    const clamped = Math.min(99, Math.max(0, Math.round(progress)));
    return `
      <div class="progress-row status-progress">
        <div class="progress-label">${label}</div>
        <div class="progress-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${clamped}">
          <div class="progress-fill" style="width: ${clamped}%"></div>
        </div>
      </div>
    `;
  }

  return `
    <div class="progress-row status-progress">
      <div class="progress-label">${label}</div>
      <div class="progress-bar is-indeterminate" role="progressbar" aria-valuemin="0" aria-valuemax="100"></div>
    </div>
  `;
}

function renderFiles(files, jobId) {
  if (!files || files.length === 0) {
    return "<p class=\"hint\">No files yet.</p>";
  }
  const base = getApiBase();
  const normalized = files.map((file) => {
    let mode = file && file.mode ? String(file.mode) : "run";
    let name = file && file.name ? String(file.name) : "output";
    const path = file && file.path ? String(file.path) : "";
    if (!file || !file.mode) {
      const match = name.match(/^([a-z0-9_-]+)\s+-\s+(.+)$/i);
      if (match) {
        mode = match[1];
        name = match[2];
      }
    }
    return { mode, name, path };
  });
  const groups = new Map();
  normalized.forEach((file) => {
    const mode = file.mode || "run";
    if (!groups.has(mode)) {
      groups.set(mode, []);
    }
    groups.get(mode).push(file);
  });
  const totalCount = normalized.length;
  const searchValue = fileSearchTerms.get(jobId) || "";
  const controls = `
    <div class="files-controls">
      <input class="file-search" data-job-id="${escapeAttr(jobId)}" type="search" placeholder="Search files" value="${escapeAttr(searchValue)}" aria-label="Search files" />
      <div class="file-count" data-job-id="${escapeAttr(jobId)}">${totalCount} files</div>
    </div>
  `;
  const groupHtml = Array.from(groups.entries())
    .map(([mode, group]) => {
      const key = `${jobId}:${mode}`;
      const isOpen = fileGroupOpenState.get(key) === true;
      const rows = group
        .map((file) => {
          const name = file.name || "output";
          const pathRaw = file.path || "";
          const path = encodeURIComponent(pathRaw);
          const displayPath = pathRaw && pathRaw !== name ? pathRaw : "";
          return `
            <div class="file-row" data-job-id="${escapeAttr(jobId)}" data-mode="${escapeAttr(mode)}" data-name="${escapeAttr(
              name
            )}" data-path="${escapeAttr(pathRaw)}">
              <div class="file-meta">
                <div class="file-name">${escapeHtml(name)}</div>
                ${displayPath ? `<div class="file-path">${escapeHtml(displayPath)}</div>` : ""}
              </div>
              <div class="file-actions">
                <a class="file-link" href="${base}/jobs/${encodeURIComponent(jobId)}/files?path=${path}">Download</a>
              </div>
            </div>
          `;
        })
        .join("");
      return `
        <div class="file-group" data-job-id="${escapeAttr(jobId)}" data-mode="${escapeAttr(mode)}">
          <button class="file-group-header" type="button" data-job-id="${escapeAttr(jobId)}" data-mode="${escapeAttr(
            mode
          )}" aria-expanded="${isOpen ? "true" : "false"}">
            <span class="file-group-title">${escapeHtml(mode.toUpperCase())}</span>
            <span class="file-group-meta">${group.length} files</span>
          </button>
          <div class="file-group-body" ${isOpen ? "" : "hidden"}>
            ${rows}
          </div>
        </div>
      `;
    })
    .join("");
  return `
    ${controls}
    <div class="files-scroll" data-job-id="${escapeAttr(jobId)}">
      <div class="files-empty hint" data-job-id="${escapeAttr(jobId)}" hidden>No matching files.</div>
      ${groupHtml}
    </div>
  `;
}

function renderRunnerLog(job, base) {
  if (!job.output_root) return "";
  const logPath = `${job.output_root}/runner.log`;
  const logUrl = `${base}/jobs/${encodeURIComponent(job.id)}/files?path=${encodeURIComponent(logPath)}`;
  const isOpen = logOpenState.get(job.id) === true;
  return `
    <div class="log-entry" data-job-id="${escapeAttr(job.id)}" data-log-url="${escapeAttr(logUrl)}">
      <div class="log-header">
        <div class="log-title">Runner Log</div>
        <div class="log-actions">
          <button class="secondary log-toggle" type="button">${isOpen ? "Hide log" : "View log"}</button>
          <a class="log-download" href="${logUrl}">Download</a>
        </div>
      </div>
      <pre class="log-body" ${isOpen ? "" : "hidden"}></pre>
      <p class="hint log-hint" ${isOpen ? "" : "hidden"}>Loading...</p>
    </div>
  `;
}

async function fetchRunnerLog(jobId, url) {
  if (logCache.has(jobId)) return logCache.get(jobId);
  if (logFetches.has(jobId)) return logFetches.get(jobId);
  const fetchPromise = fetch(url)
    .then((resp) => {
      if (!resp.ok) throw new Error("Failed to fetch runner log");
      return resp.text();
    })
    .then((text) => {
      logCache.set(jobId, text);
      return text;
    })
    .finally(() => {
      logFetches.delete(jobId);
    });
  logFetches.set(jobId, fetchPromise);
  return fetchPromise;
}

function wireRunnerLog(job) {
  const entry = scanDetails.querySelector(".log-entry");
  if (!entry) return;
  const jobId = entry.dataset.jobId;
  const logUrl = entry.dataset.logUrl;
  const button = entry.querySelector(".log-toggle");
  const body = entry.querySelector(".log-body");
  const hint = entry.querySelector(".log-hint");

  const showLog = async () => {
    body.removeAttribute("hidden");
    button.textContent = "Hide log";
    logOpenState.set(jobId, true);
    if (logCache.has(jobId)) {
      body.textContent = logCache.get(jobId);
      hint.setAttribute("hidden", "");
      return;
    }
    hint.removeAttribute("hidden");
    try {
      const text = await fetchRunnerLog(jobId, logUrl);
      body.textContent = text;
    } catch (err) {
      body.textContent = err.message || "Failed to load runner log.";
    } finally {
      hint.setAttribute("hidden", "");
    }
  };

  const hideLog = () => {
    body.setAttribute("hidden", "");
    hint.setAttribute("hidden", "");
    button.textContent = "View log";
    logOpenState.set(jobId, false);
  };

  button.addEventListener("click", () => {
    const isOpen = !body.hasAttribute("hidden");
    if (isOpen) {
      hideLog();
    } else {
      showLog();
    }
  });

  if (logOpenState.get(jobId) === true) {
    showLog();
  } else {
    hideLog();
  }
}

function applyFileFilter(jobId, query) {
  const container = scanDetails.querySelector(`.files-scroll[data-job-id="${jobId}"]`);
  if (!container) return;
  const term =
    query !== undefined
      ? String(query).trim().toLowerCase()
      : String(fileSearchTerms.get(jobId) || "").trim().toLowerCase();
  const rows = Array.from(container.querySelectorAll(`.file-row[data-job-id="${jobId}"]`));
  let visibleCount = 0;
  rows.forEach((row) => {
    const haystack = `${row.dataset.name || ""} ${row.dataset.path || ""} ${row.dataset.mode || ""}`.toLowerCase();
    const match = !term || haystack.includes(term);
    row.toggleAttribute("hidden", !match);
    if (match) visibleCount += 1;
  });

  const groups = Array.from(container.querySelectorAll(`.file-group[data-job-id="${jobId}"]`));
  groups.forEach((group) => {
    const groupRows = Array.from(group.querySelectorAll(".file-row"));
    const visibleInGroup = groupRows.filter((row) => !row.hasAttribute("hidden")).length;
    const hasMatches = visibleInGroup > 0;
    group.toggleAttribute("hidden", !hasMatches);

    const meta = group.querySelector(".file-group-meta");
    if (meta) {
      meta.textContent = term ? `${visibleInGroup} of ${groupRows.length} files` : `${groupRows.length} files`;
    }

    const body = group.querySelector(".file-group-body");
    const header = group.querySelector(".file-group-header");
    if (body && header) {
      if (term) {
        body.removeAttribute("hidden");
        header.setAttribute("aria-expanded", "true");
      } else {
        const key = `${jobId}:${group.dataset.mode || ""}`;
        const isOpen = fileGroupOpenState.get(key) === true;
        body.toggleAttribute("hidden", !isOpen);
        header.setAttribute("aria-expanded", isOpen ? "true" : "false");
      }
    }
  });

  const count = scanDetails.querySelector(`.file-count[data-job-id="${jobId}"]`);
  if (count) {
    count.textContent = term ? `Showing ${visibleCount} of ${rows.length}` : `${rows.length} files`;
  }

  const empty = scanDetails.querySelector(`.files-empty[data-job-id="${jobId}"]`);
  if (empty) {
    empty.toggleAttribute("hidden", visibleCount !== 0);
  }
}

function wireFileGroups(jobId) {
  const headers = scanDetails.querySelectorAll(`.file-group-header[data-job-id="${jobId}"]`);
  headers.forEach((header) => {
    const mode = header.dataset.mode || "";
    const key = `${jobId}:${mode}`;
    header.addEventListener("click", () => {
      const group = header.closest(".file-group");
      if (!group) return;
      const body = group.querySelector(".file-group-body");
      if (!body) return;
      const isOpen = !body.hasAttribute("hidden");
      if (isOpen) {
        body.setAttribute("hidden", "");
        header.setAttribute("aria-expanded", "false");
        fileGroupOpenState.set(key, false);
      } else {
        body.removeAttribute("hidden");
        header.setAttribute("aria-expanded", "true");
        fileGroupOpenState.set(key, true);
      }
      applyFileFilter(jobId);
    });
  });
}

function wireFileSearch(jobId) {
  const input = scanDetails.querySelector(`.file-search[data-job-id="${jobId}"]`);
  if (!input) return;
  const applySearch = () => {
    fileSearchTerms.set(jobId, input.value || "");
    applyFileFilter(jobId, input.value || "");
  };
  input.addEventListener("input", applySearch);
  applyFileFilter(jobId, input.value || "");
}

function renderTargetList(title, items) {
  if (!items || items.length === 0) {
    return `
      <div class="detail-section">
        <h4>${escapeHtml(title)}</h4>
        <p class="hint">None</p>
      </div>
    `;
  }
  const rows = items.map((item) => `<li>${escapeHtml(item)}</li>`).join("");
  return `
    <div class="detail-section">
      <h4>${escapeHtml(title)}</h4>
      <ul class="detail-list">${rows}</ul>
    </div>
  `;
}

function renderApiKeys(targets) {
  const details = targets.api_key_details;
  if (Array.isArray(details) && details.length) {
    const rows = details
      .map((item) => {
        const kinds = (item.kinds || []).length
          ? item.kinds.map((kind) => kind.replace(/_/g, " ")).join(", ")
          : "unknown";
        const sources = (item.sources || []).join(", ");
        const resources = (item.resources || []).join(", ");
        const detectors = (item.detectors || []).length
          ? item.detectors.map((det) => det.replace(/_/g, " ")).join(", ")
          : "";
        const metaParts = [];
        if (kinds) metaParts.push(`type: ${kinds}`);
        if (resources) metaParts.push(`resource: ${resources}`);
        if (sources) metaParts.push(`source: ${sources}`);
        if (detectors) metaParts.push(`detected by: ${detectors}`);
        const meta = metaParts.join(" · ");
        return `
          <li class="key-row">
            <div class="key-value">${escapeHtml(item.key)}</div>
            ${meta ? `<div class="key-meta">${escapeHtml(meta)}</div>` : ""}
          </li>
        `;
      })
      .join("");
    return `
      <div class="detail-section">
        <h4>API Keys</h4>
        <ul class="detail-list api-keys">${rows}</ul>
      </div>
    `;
  }
  return renderTargetList("API Keys", targets.api_keys);
}

function section(title, bodyHtml) {
  return `
    <div class="detail-section">
      <h4>${escapeHtml(title)}</h4>
      ${bodyHtml}
    </div>
  `;
}

function badge(label, kind) {
  const cls = kind ? ` cell-${kind}` : "";
  return `<span class="cell-badge${cls}">${escapeHtml(label)}</span>`;
}

function readBadge(check) {
  if (check.read === true) return badge("Yes", "bad");
  if (check.auth_read === true) return badge("Auth only", "warn");
  if (check.read === false) return badge("No", "ok");
  return "-";
}

function writeBadge(check) {
  if (check.write === true) return badge("Yes", "bad");
  if (check.auth_write === true) return badge("Auth only", "warn");
  if (check.write === false) return badge("No", "ok");
  return badge("Not tested", "muted");
}

function statusText(...codes) {
  const parts = codes.filter((code) => code !== null && code !== undefined && code !== "");
  return parts.length ? parts.join(" / ") : "-";
}

function renderTable(headers, rows) {
  if (!rows || rows.length === 0) return "";
  const head = headers.map((label) => `<th>${escapeHtml(label)}</th>`).join("");
  const body = rows
    .map((cells) => {
      const tds = cells
        .map((cell) => {
          const obj = cell && typeof cell === "object" ? cell : { text: cell };
          const cls = obj.className ? ` class="${escapeAttr(obj.className)}"` : "";
          const content = obj.html !== undefined ? obj.html : escapeHtml(obj.text ?? "-");
          return `<td${cls}>${content}</td>`;
        })
        .join("");
      return `<tr>${tds}</tr>`;
    })
    .join("");
  return `<div class="table-scroll"><table class="report-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
}

function renderServiceChecks(title, checks) {
  if (!checks || checks.length === 0) {
    return section(title, `<p class="hint">No targets were checked.</p>`);
  }
  const rows = checks.map((check) => {
    const notes = [];
    if (check.read_reason) notes.push(String(check.read_reason).replace(/_/g, " "));
    if (check.error) notes.push(String(check.error));
    return [
      { text: check.target ?? "-", className: "cell-target" },
      { html: readBadge(check) },
      { html: writeBadge(check) },
      statusText(check.read_status, check.write_status),
      notes.join(" · ") || "-",
    ];
  });
  return section(title, renderTable(["Target", "Read", "Write", "Status", "Notes"], rows));
}

function renderFirestoreChecks(firestore) {
  const checks = firestore.checks || [];
  const writeChecks = firestore.write_checks || [];
  if (!checks.length && !writeChecks.length) {
    return section("Firestore", `<p class="hint">No collections were checked.</p>`);
  }
  let html = "";
  if (checks.length) {
    const rows = checks.map((check) => {
      const collection = check.fuzzed ? `${check.collection} (guessed)` : check.collection;
      const hasData =
        check.has_data === true ? "Yes" : check.has_data === false ? "No" : "-";
      return [
        { text: check.target ?? "-", className: "cell-target" },
        collection ?? "-",
        { html: readBadge(check) },
        hasData,
        statusText(check.read_status, check.auth_read_status),
        check.error ? String(check.error) : "-",
      ];
    });
    html += renderTable(
      ["Project", "Collection", "Read", "Has data", "Status", "Notes"],
      rows
    );
  }
  if (writeChecks.length) {
    const rows = writeChecks.map((check) => [
      { text: check.target ?? "-", className: "cell-target" },
      { html: writeBadge(check) },
      statusText(check.write_status, check.auth_write_status),
      check.error ? String(check.error) : "-",
    ]);
    html += `<div class="table-subtitle">Write checks</div>`;
    html += renderTable(["Project", "Write", "Status", "Notes"], rows);
  }
  return section("Firestore", html);
}

const REMOTE_CONFIG_ACCESS = {
  PUBLIC: { label: "Public", kind: "bad" },
  PROTECTED: { label: "Protected", kind: "ok" },
  NO_CONFIG: { label: "No template", kind: "muted" },
  NO_TEMPLATE: { label: "No template", kind: "muted" },
  MISSING_CONFIG: { label: "Missing config", kind: "muted" },
  NOT_FOUND: { label: "Not found", kind: "muted" },
  RATE_LIMITED: { label: "Rate limited", kind: "warn" },
  ERROR: { label: "Error", kind: "warn" },
  UNKNOWN: { label: "Unknown", kind: "warn" },
};

function renderRemoteConfig(remoteConfig) {
  const checks = remoteConfig.checks || [];
  if (!checks.length) {
    return section("Remote Config", `<p class="hint">No projects were checked.</p>`);
  }
  const rows = checks.map((check) => {
    const access = REMOTE_CONFIG_ACCESS[check.security] || {
      label: check.security || "-",
      kind: "",
    };
    return [
      { text: check.target ?? "-", className: "cell-target" },
      { html: badge(access.label, access.kind) },
      statusText(check.status),
      check.error ? String(check.error) : "-",
    ];
  });
  return section("Remote Config", renderTable(["Project", "Access", "Status", "Notes"], rows));
}

function renderSecrets(secrets) {
  if (!secrets || secrets.enabled === false) {
    return section("Secrets", `<p class="hint">Secret detection was turned off for this scan.</p>`);
  }
  if (secrets.error) {
    return section("Secrets", `<p class="hint">${escapeHtml(secrets.error)}</p>`);
  }
  const findings = secrets.findings || [];
  if (findings.length === 0) {
    return section("Secrets", `<p class="hint">No secrets detected.</p>`);
  }
  const rows = findings.map((item) => [
    item.detector || "-",
    item.type || "-",
    item.severity || "-",
    { html: item.verified ? badge("Yes", "bad") : badge("No", "ok") },
    item.file || "-",
    item.line ?? "-",
    { text: item.redacted || "-", className: "cell-mono" },
  ]);
  const truncated = secrets.truncated
    ? `<p class="hint">Showing the first ${findings.length} of ${escapeHtml(secrets.count)} findings.</p>`
    : "";
  return section(
    "Secrets",
    `${truncated}${renderTable(
      ["Detector", "Type", "Severity", "Verified", "File", "Line", "Match"],
      rows
    )}`
  );
}

async function loadModeDetails(job, mode, packageName) {
  const files = job.files || [];
  let file = null;
  if (packageName) {
    file = files.find(
      (item) => item.mode === mode && item.name === `${packageName}/scan.json`
    );
    if (!file) {
      file = files.find((item) => {
        if (item.mode !== mode || !item.path) return false;
        return item.path.includes(`/${packageName}/`) && item.path.endsWith("/scan.json");
      });
    }
  }
  if (!file) {
    file = files.find((item) => item.mode === mode && item.name === "scan.json");
  }
  if (!file) {
    return `
      <div class="mode-block">
        <h3>${escapeHtml(mode.toUpperCase())}</h3>
        <p class="hint">Scan results not available yet.</p>
      </div>
    `;
  }
  const base = getApiBase();
  const resp = await fetch(`${base}/jobs/${encodeURIComponent(job.id)}/files?path=${encodeURIComponent(file.path)}`);
  if (!resp.ok) {
    return `
      <div class="mode-block">
        <h3>${escapeHtml(mode.toUpperCase())}</h3>
        <p class="hint">Failed to load scan.json.</p>
      </div>
    `;
  }
  const scan = await resp.json();
  const targets = scan.targets || {};
  const auth = scan.auth || {};
  const services = scan.services || {};
  const rtdb = services.rtdb || {};
  const firestore = services.firestore || {};
  const storage = services.storage || {};
  const secrets = scan.secrets || {};

  const authError = auth.error
    ? `<div><span>Error</span><strong>${escapeHtml(auth.error)}</strong></div>`
    : "";

  return `
    <div class="mode-block">
      <h3>${escapeHtml(mode.toUpperCase())}</h3>
      <div class="detail-section">
        <h4>Authentication</h4>
        <div class="detail-meta-grid">
          <div><span>Enabled</span><strong>${auth.enabled ? "Yes" : "No"}</strong></div>
          <div><span>Succeeded</span><strong>${auth.success ? "Yes" : "No"}</strong></div>
          ${authError}
        </div>
      </div>
      ${renderTargetList("Project IDs", targets.project_ids)}
      ${renderApiKeys(targets)}
      ${renderTargetList("App IDs", targets.app_ids)}
      ${renderTargetList("Database URLs", targets.database_urls)}
      ${renderTargetList("Storage buckets", targets.storage_buckets)}
      ${renderServiceChecks("Realtime Database", rtdb.checks)}
      ${renderFirestoreChecks(firestore)}
      ${renderServiceChecks("Storage", storage.checks)}
      ${services.remote_config ? renderRemoteConfig(services.remote_config) : ""}
      ${renderSecrets(secrets)}
    </div>
  `;
}

function getScanId() {
  const url = new URL(window.location.href);
  return url.searchParams.get("id");
}

function getPackageParam() {
  const url = new URL(window.location.href);
  const value = url.searchParams.get("package");
  return isPackageName(value) ? value : null;
}

function getModeParam() {
  const url = new URL(window.location.href);
  return url.searchParams.get("mode");
}

async function loadScan() {
  if (loadInFlight) return;
  loadInFlight = true;
  const id = getScanId();
  if (!id) {
    detailHint.textContent = "Missing scan ID. Use the Scans page to open a scan.";
    loadInFlight = false;
    return;
  }
  const selectedPackage = getPackageParam();
  const selectedMode = getModeParam();
  const base = getApiBase();
  if (scanLoadProgress) {
    scanLoadProgress.removeAttribute("hidden");
    if (scanLoadProgressLabel) {
      scanLoadProgressLabel.textContent = "Loading scan details...";
    }
    const bar = scanLoadProgress.querySelector(".progress-bar");
    if (bar) {
      bar.classList.remove("is-failed", "is-complete");
      bar.classList.add("is-indeterminate");
      const fill = bar.querySelector(".progress-fill");
      if (fill) fill.remove();
    }
  }
  try {
    const [jobResp, apksResp] = await Promise.all([
      fetch(`${base}/jobs/${encodeURIComponent(id)}`),
      fetch(`${base}/apks`),
    ]);
    if (!jobResp.ok) {
      throw new Error("Failed to fetch scan details");
    }
    const job = await jobResp.json();
    const apkData = apksResp.ok ? await apksResp.json() : [];
    const apks = Array.isArray(apkData) ? apkData : [];
    const apk = apks.find((item) => item.job_id === job.id);

    if (selectedPackage && ["aurora_random", "search"].includes(getScanSource(job))) {
      let foundEntry = false;
      const baseStatus = job.status || "running";
      const jobRunning = !["failed", "completed", "stopped"].includes(baseStatus);
      try {
        const batchResp = await fetch(`${base}/jobs/${encodeURIComponent(job.id)}/batch`);
        if (batchResp.ok) {
          const batch = await batchResp.json();
          const entries = (batch || []).filter((item) => {
            if (!item || item.package_name !== selectedPackage) return false;
            if (selectedMode && item.mode && item.mode !== selectedMode) return false;
            return true;
          });
          if (entries.length) {
            foundEntry = true;
            const summaryByMode = {};
            const prefixes = [];
            const outputRoot = job.output_root ? String(job.output_root).replace(/\/+$/, "") : "";
            entries.forEach((entry) => {
              const mode = entry.mode || "unauth";
              summaryByMode[mode] = entry.summary || [];
              if (entry.results_dir) {
                let resolved = String(entry.results_dir);
                if (!resolved.startsWith("/") && outputRoot) {
                  resolved = `${outputRoot}/${resolved}`;
                }
                prefixes.push(resolved.replace(/\/+$/, "") + "/");
              }
            });
            job.package_name = selectedPackage;
            job.summary = summaryByMode;
            const allFiles = job.files || [];
            if (prefixes.length) {
              const filtered = allFiles.filter((file) => {
                const path = file.path || "";
                return prefixes.some((prefix) => path.startsWith(prefix));
              });
              if (filtered.length) {
                job.files = filtered;
              }
            }
            if (!job.files || job.files.length === 0) {
              const token = `/${selectedPackage}/`;
              job.files = allFiles.filter((file) => {
                const path = file.path || "";
                return path.includes(token);
              });
            }
          }
        }
      } catch (err) {
        console.error("Failed to load batch entry", err);
      }
      if (jobRunning && foundEntry) {
        const currentPackage = isPackageName(job.progress_item) ? job.progress_item : "";
        if (currentPackage && currentPackage === selectedPackage) {
          job.status = "running";
        } else {
          job.status = "completed";
        }
      }
      if (!foundEntry) {
        job.package_name = selectedPackage;
      }
    }

    detailHint.textContent = job.progress_message || "";
    const status = getEffectiveStatus(job);
    const source = getScanSource(job);
    if (status === "failed") {
      console.error("Scan failed", job.error || "No error message provided.");
    } else if (job.error) {
      console.error("Scan reported error", job.error);
    }
    const filesHtml = renderFiles(job.files || [], job.id);
    const summaryHtml = renderSummaryBlocks(job.summary);
    const statusProgressHtml = renderStatusProgress(
      status,
      job.progress,
      job.progress_stage,
      job.progress_mode
    );
    const logHtml = renderRunnerLog(job, base);
    const apkActionsHtml = renderApkActions(job, apk);

    let modes = Array.from(
      new Set(
        (job.files || [])
          .map((file) => file.mode)
          .filter((mode) => mode)
      )
    );
    if (selectedMode) {
      modes = [selectedMode];
    } else if (selectedPackage && modes.length === 0) {
      modes = ["unauth"];
    }
    const modeBlocks = await Promise.all(
      (modes.length ? modes : ["unauth"]).map((mode) =>
        loadModeDetails(job, mode, selectedPackage)
      )
    );

    scanDetails.innerHTML = `
      <div class="details-card">
        <div class="details-title">
          <div>
            <h3>${escapeHtml(job.package_name || job.apk_path || "Job")}</h3>
            <div class="hint">${escapeHtml(job.id)}</div>
          </div>
          <span class="status ${status}">${escapeHtml(status)}</span>
        </div>
        <div class="details-meta">
          <div><span>Created</span><strong>${escapeHtml(formatDate(job.created_at))}</strong></div>
          <div><span>Source</span><strong>${escapeHtml(formatSourceLabel(source))}</strong></div>
          <div><span>Auth Scan</span><strong>${job.auth_enabled ? "Yes" : "No"}</strong></div>
          <div><span>Write Tests</span><strong>${job.write_enabled ? "Yes" : "No"}</strong></div>
          <div><span>Scan rate</span><strong>${escapeHtml(job.scan_rate ?? "-")}</strong></div>
        </div>
        ${job.error ? `<p class="hint" style="color: var(--danger);">Error: ${escapeHtml(job.error)}</p>` : ""}
        <div class="details-meta">
          <div><span>APK Size</span><strong>${apk ? formatSize(apk.size) : "-"}</strong></div>
          <div><span>APK Modified</span><strong>${apk ? escapeHtml(formatDate(apk.modified_at)) : "-"}</strong></div>
          <div><span>APK File</span><strong>${apk ? escapeHtml(apk.name) : "-"}</strong></div>
        </div>
        <div class="summary">${summaryHtml}</div>
        ${apkActionsHtml}
        <div class="files">
          <div class="files-list">
            ${logHtml}
            ${filesHtml}
          </div>
        </div>
        ${statusProgressHtml}
      </div>
      ${modeBlocks.join("")}
    `;
    if (scanLoadProgress) {
      scanLoadProgress.setAttribute("hidden", "");
    }
    wireRunnerLog(job);
    wireApkRestore(job, base);
    wireDeleteScan(job, base);
    wireStopScan(job, base);
  } catch (err) {
    console.error("Failed to load scan details", err);
    scanDetails.innerHTML = `<p class="hint">Failed to load scan details.</p>`;
    if (scanLoadProgress) {
      if (scanLoadProgressLabel) {
        scanLoadProgressLabel.textContent = "Failed to load scan details.";
      }
      const bar = scanLoadProgress.querySelector(".progress-bar");
      if (bar) {
        bar.classList.remove("is-indeterminate");
        bar.classList.add("is-failed");
        if (!bar.querySelector(".progress-fill")) {
          const fill = document.createElement("div");
          fill.className = "progress-fill";
          fill.style.width = "100%";
          bar.appendChild(fill);
        }
      }
    }
  } finally {
    loadInFlight = false;
  }
}

saveApiBaseButton.addEventListener("click", () => {
  const value = apiBaseInput.value.trim();
  if (value) {
    try {
      apiBaseInput.value = setApiBase(value);
      checkApi();
      loadScan();
    } catch (err) {
      apiStatus.textContent = "Invalid API address";
      apiStatus.classList.add("offline");
    }
  }
});

checkApi();
loadScan();
setInterval(() => {
  loadScan();
}, 15000);
