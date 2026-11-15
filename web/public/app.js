const defaultApi = "http://localhost:8000";
const apiBaseInput = document.getElementById("apiBase");
const apiStatus = document.getElementById("apiStatus");
const saveApiBaseButton = document.getElementById("saveApiBase");
const auroraForm = document.getElementById("auroraForm");
const searchForm = document.getElementById("searchForm");
const randomForm = document.getElementById("randomForm");
const localForm = document.getElementById("localForm");
const projectForm = document.getElementById("projectForm");
const deviceForm = document.getElementById("deviceForm");
const scanOptionsForm = document.getElementById("scanOptions");
const apksList = document.getElementById("apksList");
const refreshApksButton = document.getElementById("refreshApks");
const startScanButton = document.getElementById("startScan");
const downloadApkButton = document.getElementById("downloadApk");
const downloadResult = document.getElementById("downloadResult");
const stopRandomScanButton = document.getElementById("stopRandomScan");
const deepScanPresetButton = document.getElementById("deepScanPreset");
const testTopChartsButton = document.getElementById("testTopCharts");
const testTopChartsResult = document.getElementById("testTopChartsResult");
const scanProgress = document.getElementById("scanProgress");
const scanProgressLabel = document.getElementById("scanProgressLabel");
const scanProgressBar = document.getElementById("scanProgressBar");
const scanProgressAction = document.getElementById("scanProgressAction");
const scanProgressDetail = document.getElementById("scanProgressDetail");
const scanProgressLog = document.getElementById("scanProgressLog");
const scanType = document.getElementById("scanType");
const appNotice = document.getElementById("appNotice");
const tabButtons = Array.from(document.querySelectorAll(".tab"));
const tabPanels = Array.from(document.querySelectorAll(".tab-panel"));
let progressPoll = null;
let activeRandomJobId = localStorage.getItem("randomJobId") || null;
let scanInFlight = false;
let progressLog = [];
let lastProgressKey = null;
let currentScanDescription = "";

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

const progressStatusLabels = {
  running: "Running",
  completed: "Completed",
  failed: "Failed",
  stopped: "Stopped",
};

function formatProgressStage(stage, mode) {
  if (!stage) return "Running";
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
  return mode ? `${label} (${mode})` : label;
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

function normalizeApiBase(value) {
  const url = new URL(String(value || defaultApi));
  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new Error("API address must use http or https.");
  }
  return url.href.replace(/\/$/, "");
}

function showNotice(message, isError = false) {
  if (!appNotice) return;
  appNotice.textContent = message || "";
  appNotice.classList.toggle("error", isError);
  appNotice.toggleAttribute("hidden", !message);
}

function describeError(err, fallback) {
  if (err && err.name === "TypeError") {
    return "Cannot reach the API. Check that it is running and that the API address is correct.";
  }
  return (err && err.message) || fallback;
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

function formToPayload(form) {
  if (!form) return {};
  const formData = new FormData(form);
  const payload = {};
  for (const [key, value] of formData.entries()) {
    if (value === "") continue;
    payload[key] = value;
  }

  [
    "auth_enabled",
    "write_enabled",
    "fast_extract",
    "use_jadx",
    "extract_signatures",
    "secrets_scan",
    "read_config",
    "fuzz_collections",
    "adb_scan",
    "aurora_random",
    "random_continuous",
    "keep_apk",
  ].forEach((name) => {
    const input = form.querySelector(`input[name="${name}"]`);
    if (!input) return;
    payload[name] = input.type === "checkbox" ? input.checked : input.value === "true";
  });

  if (payload.scan_rate) payload.scan_rate = parseFloat(payload.scan_rate);
  if (payload.processes) payload.processes = parseInt(payload.processes, 10);
  if (payload.timeout_minutes) payload.timeout_minutes = parseInt(payload.timeout_minutes, 10);
  if (payload.jadx_timeout_minutes) {
    payload.jadx_timeout_minutes = parseInt(payload.jadx_timeout_minutes, 10);
  }
  if (payload.random_count) payload.random_count = parseInt(payload.random_count, 10);
  if (payload.random_attempts) payload.random_attempts = parseInt(payload.random_attempts, 10);
  if (payload.random_chart_limit) payload.random_chart_limit = parseInt(payload.random_chart_limit, 10);
  if (payload.search_limit) payload.search_limit = parseInt(payload.search_limit, 10);
  return payload;
}

function getActivePanel() {
  return tabPanels.find((panel) => panel.classList.contains("active"));
}

function buildPayload(activeForm) {
  const options = formToPayload(scanOptionsForm);
  const primary = formToPayload(activeForm);
  return { ...options, ...primary };
}

function setActiveTab(tabId) {
  tabButtons.forEach((button) => {
    button.classList.toggle("active", button.dataset.tab === tabId);
  });
  tabPanels.forEach((panel) => {
    panel.classList.toggle("active", panel.dataset.tab === tabId);
  });
  if (scanType && scanType.value !== tabId) {
    scanType.value = tabId;
  }
  if (stopRandomScanButton) {
    stopRandomScanButton.toggleAttribute("hidden", tabId !== "random");
  }
  if (downloadApkButton) {
    downloadApkButton.toggleAttribute("hidden", tabId !== "aurora");
  }
}

function formatSize(bytes) {
  if (!bytes && bytes !== 0) return "-";
  const mb = bytes / (1024 * 1024);
  return `${mb.toFixed(2)} MB`;
}

function formatDate(iso) {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? String(iso || "-") : date.toLocaleString();
}

function renderApks(apks) {
  if (!apks || apks.length === 0) {
    return "<p class=\"hint\">No APKs yet.</p>";
  }
  return apks
    .map((apk) => {
      const title = apk.package_name || apk.name;
      const source = apk.aurora_mode ? String(apk.aurora_mode).toUpperCase() : "LOCAL";
      return `
        <div class="list-item">
          <div class="meta">
            <div class="title">${escapeHtml(title)}</div>
            <div>${escapeHtml(source)} · ${escapeHtml(formatSize(apk.size))} · ${escapeHtml(formatDate(apk.modified_at))}</div>
          </div>
          <div class="list-actions">
            <button class="secondary use-apk" data-path="${escapeHtml(apk.path)}">Use</button>
            <button class="scan-apk" data-path="${escapeHtml(apk.path)}">Scan</button>
          </div>
        </div>
      `;
    })
    .join("");
}

function setScanProgress(visible, label) {
  if (!scanProgress) return;
  if (visible) {
    const wasHidden = scanProgress.hasAttribute("hidden");
    scanProgress.removeAttribute("hidden");
    if (scanProgressLabel && label) {
      scanProgressLabel.textContent = label;
    }
    if (scanProgressBar) {
      scanProgressBar.classList.remove("is-complete", "is-failed", "is-stopped");
      scanProgressBar.classList.add("is-indeterminate");
      const fill = scanProgressBar.querySelector(".progress-fill");
      if (fill) fill.remove();
      scanProgressBar.removeAttribute("aria-valuenow");
    }
    if (scanProgressAction) {
      scanProgressAction.innerHTML = "";
    }
    if (wasHidden) {
      resetVerboseOutput();
    }
  } else {
    scanProgress.setAttribute("hidden", "");
    resetVerboseOutput();
  }
}

function updateProgressBar(status, progress, stage, mode) {
  if (!scanProgressBar || !scanProgressLabel) return;
  const normalizedStatus = String(status || "running").toLowerCase();
  const labelParts = [progressStatusLabels[normalizedStatus] || normalizedStatus];
  if (stage) {
    labelParts.push(formatProgressStage(stage, mode));
  }
  const hasProgress = progress !== null && progress !== undefined && progress !== "";
  const progressValue = hasProgress ? Number(progress) : Number.NaN;
  scanProgressBar.classList.remove("is-indeterminate", "is-complete", "is-failed", "is-stopped");
  let fill = scanProgressBar.querySelector(".progress-fill");

  if (normalizedStatus === "completed" || normalizedStatus === "failed" || normalizedStatus === "stopped") {
    const className =
      normalizedStatus === "completed"
        ? "is-complete"
        : normalizedStatus === "failed"
          ? "is-failed"
          : "is-stopped";
    labelParts.push("100%");
    scanProgressBar.classList.add(className);
    if (!fill) {
      fill = document.createElement("div");
      fill.className = "progress-fill";
      scanProgressBar.appendChild(fill);
    }
    fill.style.width = "100%";
    scanProgressBar.setAttribute("aria-valuenow", "100");
  } else if (Number.isFinite(progressValue)) {
    const clamped = Math.min(99, Math.max(0, Math.round(progressValue)));
    labelParts.push(`${clamped}%`);
    if (!fill) {
      fill = document.createElement("div");
      fill.className = "progress-fill";
      scanProgressBar.appendChild(fill);
    }
    fill.style.width = `${clamped}%`;
    scanProgressBar.setAttribute("aria-valuenow", String(clamped));
  } else {
    scanProgressBar.classList.add("is-indeterminate");
    if (fill) fill.remove();
    scanProgressBar.removeAttribute("aria-valuenow");
  }
  scanProgressLabel.textContent = labelParts.join(" · ");
}

function resetVerboseOutput() {
  if (scanProgressDetail) {
    scanProgressDetail.textContent = "";
  }
  if (scanProgressLog) {
    scanProgressLog.innerHTML = "";
  }
  progressLog = [];
  lastProgressKey = null;
  currentScanDescription = "";
}

function appendProgressLog(message) {
  if (!scanProgressLog) return;
  const time = new Date().toLocaleTimeString();
  progressLog.push({ time, message });
  if (progressLog.length > 6) {
    progressLog = progressLog.slice(progressLog.length - 6);
  }
  scanProgressLog.innerHTML = progressLog
    .map(
      (entry) =>
        `<div class="log-entry"><span class="log-time">${escapeHtml(entry.time)}</span><span>${escapeHtml(
          entry.message
        )}</span></div>`
    )
    .join("");
}

function setProgressDetail(message) {
  if (!scanProgressDetail) return;
  scanProgressDetail.textContent = message || "";
}

function describeScanPayload(payload) {
  if (payload.aurora_random) {
    return "Automated discovery";
  }
  if (payload.search_query) {
    return `Keyword search: ${payload.search_query}`;
  }
  if (payload.adb_scan) {
    return payload.adb_serial ? `ADB device (${payload.adb_serial})` : "ADB device";
  }
  if (payload.apk_dir) {
    return `APK folder: ${payload.apk_dir}`;
  }
  if (payload.project_id) return `Firebase project IDs: ${payload.project_id}`;
  if (payload.project_id_file) return `Project ID file: ${payload.project_id_file}`;
  if (payload.dns_file) return `DNS export: ${payload.dns_file}`;
  if (payload.resume_path) return `Previous result: ${payload.resume_path}`;
  if (payload.apk_path) {
    return `Local APK: ${payload.apk_path}`;
  }
  if (payload.package_name) {
    return `Store app: ${payload.package_name}`;
  }
  return "Scan";
}

function updateVerboseProgress(job) {
  if (!job) return;
  const status = job.progress_status || job.status || "running";
  const stageLabel = formatProgressStage(job.progress_stage || status, job.progress_mode);
  const item = job.progress_item ? ` · ${job.progress_item}` : "";
  const prefix = currentScanDescription ? `${currentScanDescription} · ` : "";
  const detail = job.progress_message || `${prefix}${stageLabel}${item}`;
  setProgressDetail(detail);
  const key = `${status}|${job.progress_stage || ""}|${job.progress_mode || ""}|${job.progress_item || ""}`;
  if (key !== lastProgressKey) {
    appendProgressLog(`${status} · ${detail}`);
    lastProgressKey = key;
  }
  const error = job.progress_error || job.error;
  if (status === "failed" && error) {
    appendProgressLog(`Error: ${error}`);
    setProgressDetail(`Error: ${error}`);
  }
}

function setOptionChecked(name, checked) {
  if (!scanOptionsForm) return;
  const input = scanOptionsForm.querySelector(`input[name="${name}"]`);
  if (input && input.type === "checkbox") {
    input.checked = checked;
  }
}

function applyDeepScanPreset() {
  setOptionChecked("fast_extract", false);
  [
    "use_jadx",
    "jadx_auto_install",
    "extract_signatures",
    "secrets_scan",
    "read_config",
    "fuzz_collections",
  ].forEach((name) => setOptionChecked(name, true));
}

async function testTopCharts() {
  if (!randomForm || !testTopChartsButton) return;
  const base = getApiBase();
  const payload = formToPayload(randomForm);
  const request = {
    chart: payload.random_chart || "TOP_SELLING_FREE",
    chart_type: payload.random_chart_type || "APPLICATION",
    chart_limit: payload.random_chart_limit || 10,
    dispenser_url: payload.dispenser_url,
    device_props: payload.device_props,
    locale: payload.locale,
  };
  if (testTopChartsResult) {
    testTopChartsResult.textContent = "Checking top charts...";
  }
  testTopChartsButton.disabled = true;
  try {
    const resp = await fetch(`${base}/aurora/top-charts`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(request),
    });
    if (!resp.ok) {
      const data = await resp.json().catch(() => ({}));
      throw new Error(data.detail || "Failed to load top charts.");
    }
    const data = await resp.json();
    const packages = Array.isArray(data.packages) ? data.packages : [];
    if (testTopChartsResult) {
      if (packages.length === 0) {
        testTopChartsResult.textContent = "Top charts returned no packages.";
      } else {
        testTopChartsResult.textContent = `Top charts OK: ${packages.slice(0, 5).join(", ")}${packages.length > 5 ? "..." : ""}`;
      }
    }
  } catch (err) {
    if (testTopChartsResult) {
      testTopChartsResult.textContent = describeError(err, "Top charts test failed.");
    }
  } finally {
    testTopChartsButton.disabled = false;
  }
}

async function pollJobProgress(jobId) {
  if (progressPoll) {
    clearInterval(progressPoll);
  }
  const base = getApiBase();
  const detailUrl = `/scans/detail.html?id=${encodeURIComponent(jobId)}`;
  if (scanProgressAction) {
    scanProgressAction.innerHTML = `<a href="${detailUrl}">View Scan</a>`;
  }

  const tick = async () => {
    try {
      const resp = await fetch(`${base}/jobs/${jobId}`);
      if (!resp.ok) {
        throw new Error("Failed to fetch job status");
      }
      const job = await resp.json();
      const status = job.progress_status || job.status || "running";
      updateProgressBar(status, job.progress, job.progress_stage, job.progress_mode);
      updateVerboseProgress(job);

      if (status === "completed" || status === "failed" || status === "stopped") {
        if (progressPoll) clearInterval(progressPoll);
        progressPoll = null;
        startScanButton.disabled = false;
        startScanButton.textContent = "Start scan";
        scanInFlight = false;
        appendProgressLog(`Scan ${status}.`);
        if (activeRandomJobId === jobId) {
          localStorage.removeItem("randomJobId");
          activeRandomJobId = null;
        }
        return true;
      }
    } catch (err) {
      console.error("Failed to poll job progress", err);
    }
    return false;
  };

  const finished = await tick();
  if (!finished) {
    progressPoll = setInterval(tick, 2500);
  }
}

async function submitScan(payload, resetForm) {
  if (scanInFlight) {
    showNotice("A scan is already running.", true);
    return;
  }
  scanInFlight = true;
  const base = getApiBase();
  const originalLabel = startScanButton.textContent;
  startScanButton.disabled = true;
  startScanButton.textContent = "Starting...";
  resetVerboseOutput();
  setScanProgress(true, "Submitting scan...");
  const scanDescription = describeScanPayload(payload);
  currentScanDescription = scanDescription;
  setProgressDetail(scanDescription);
  appendProgressLog(`Submitting ${scanDescription}...`);
  try {
    const resp = await fetch(`${base}/jobs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      const errorData = await resp.json().catch(() => ({}));
      throw new Error(errorData.detail || "Failed to create job");
    }
    const job = await resp.json();
    showNotice("");
    if (resetForm) resetForm.reset();
    setScanProgress(true, "Scan started. Tracking progress...");
    appendProgressLog(`Job created: ${job.id}`);
    appendProgressLog("Scan started. Tracking progress...");
    if (payload.aurora_random) {
      activeRandomJobId = job.id;
      localStorage.setItem("randomJobId", job.id);
    }
    await pollJobProgress(job.id);
  } catch (err) {
    console.error("Start scan failed", err);
    const message = describeError(err, "Failed to start scan.");
    showNotice(message, true);
    setScanProgress(true, "Scan failed to start");
    updateProgressBar("failed", 100, "request_failed");
    setProgressDetail(message);
    appendProgressLog(`Error: ${message}`);
    startScanButton.disabled = false;
    startScanButton.textContent = originalLabel;
    scanInFlight = false;
  }
}

async function startScan() {
  const activePanel = getActivePanel();
  if (!activePanel) {
    showNotice("Choose a scan source.", true);
    return;
  }
  if (!activePanel.reportValidity()) return;
  const payload = buildPayload(activePanel);
  const source = activePanel.dataset.tab;
  const requiredBySource = {
    aurora: ["package_name"],
    search: ["search_query"],
    local: ["apk_path", "apk_dir"],
    project: ["project_id", "project_id_file", "dns_file", "resume_path"],
  };
  const requiredKeys = requiredBySource[source] || [];
  if (requiredKeys.length && !requiredKeys.some((key) => payload[key])) {
    showNotice("Add one target before starting the scan.", true);
    return;
  }
  if (payload.auth_enabled && (!payload.auth_email || !payload.auth_password)) {
    showNotice("Authenticated checks need a test account email and password. Add them in Scan settings.", true);
    return;
  }
  showNotice("");
  await submitScan(payload, activePanel);
}

async function startDownload() {
  if (scanInFlight) {
    showNotice("A scan is already running.", true);
    return;
  }
  const activePanel = getActivePanel();
  if (!activePanel || !activePanel.classList.contains("active") || activePanel.dataset.tab !== "aurora") {
    showNotice("Choose Store app to download an APK.", true);
    return;
  }
  const payload = formToPayload(auroraForm);
  if (!payload.package_name) {
    showNotice("Package ID or app name is required.", true);
    return;
  }
  payload.aurora_mode = "anonymous";

  const base = getApiBase();
  const originalLabel = downloadApkButton ? downloadApkButton.textContent : "Download only";
  if (downloadApkButton) {
    downloadApkButton.disabled = true;
    downloadApkButton.textContent = "Downloading...";
  }
  if (downloadResult) {
    downloadResult.textContent = "Starting download...";
  }
  setScanProgress(true, "Downloading APK...");
  setProgressDetail(`Downloading ${payload.package_name}...`);
  appendProgressLog(`Submitting APK download for ${payload.package_name}...`);
  scanInFlight = true;

  try {
    const resp = await fetch(`${base}/downloads`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      const errorData = await resp.json().catch(() => ({}));
      throw new Error(errorData.detail || "Failed to download APK");
    }
    const job = await resp.json();
    const downloadUrl = `${base}/apks/${job.id}/download`;
    if (downloadResult) {
      downloadResult.innerHTML = `Ready: <a class="btn-link" href="${downloadUrl}">Download APK</a>`;
    }
    if (scanProgressAction) {
      scanProgressAction.innerHTML = `<a href="${downloadUrl}">Download APK</a>`;
    }
    appendProgressLog(`APK ready: ${downloadUrl}`);
    window.location.href = downloadUrl;
    updateProgressBar("completed", 100, "download_completed");
  } catch (err) {
    console.error("Download failed", err);
    const message = describeError(err, "Download failed.");
    if (downloadResult) {
      downloadResult.textContent = message;
    }
    updateProgressBar("failed", 100, "download_failed");
    setProgressDetail(message);
    appendProgressLog(`Error: ${message}`);
    showNotice(message, true);
  } finally {
    if (downloadApkButton) {
      downloadApkButton.disabled = false;
      downloadApkButton.textContent = originalLabel;
    }
    scanInFlight = false;
  }
}

async function stopRandomScan() {
  const base = getApiBase();
  const jobId = activeRandomJobId || localStorage.getItem("randomJobId");
  if (!jobId) {
    showNotice("No active automated scan was found.", true);
    return;
  }
  if (stopRandomScanButton) {
    stopRandomScanButton.disabled = true;
    stopRandomScanButton.textContent = "Stopping...";
  }
  try {
    const resp = await fetch(`${base}/jobs/${jobId}/stop`, { method: "POST" });
    if (!resp.ok) {
      const data = await resp.json().catch(() => ({}));
      throw new Error(data.detail || "Failed to stop random scan.");
    }
  } catch (err) {
    showNotice(err.message || "Failed to stop automated scan.", true);
  } finally {
    if (stopRandomScanButton) {
      stopRandomScanButton.textContent = "Stop automated scan";
      stopRandomScanButton.disabled = false;
    }
  }
}

async function loadApks() {
  const base = getApiBase();
  try {
    const resp = await fetch(`${base}/apks`);
    if (!resp.ok) {
      throw new Error("Failed to fetch apks");
    }
    const data = await resp.json();
    const apks = Array.isArray(data) ? data : [];
    apksList.innerHTML = renderApks(apks);
    document.querySelectorAll(".use-apk").forEach((button) => {
      button.addEventListener("click", () => {
        setActiveTab("local");
        const path = button.dataset.path;
        const input = localForm.querySelector('input[name="apk_path"]');
        if (input) input.value = path;
      });
    });
    document.querySelectorAll(".scan-apk").forEach((button) => {
      button.addEventListener("click", () => {
        const path = button.dataset.path;
        if (!path) return;
        const payload = {
          ...formToPayload(scanOptionsForm),
          apk_path: path,
          aurora_mode: "local",
        };
        submitScan(payload, null);
      });
    });
  } catch (err) {
    console.error("Failed to load APKs", err);
    apksList.innerHTML = `<p class="hint">Failed to load APKs.</p>`;
  }
}

refreshApksButton.addEventListener("click", loadApks);
if (deepScanPresetButton) {
  deepScanPresetButton.addEventListener("click", () => {
    applyDeepScanPreset();
    appendProgressLog("Deep scan preset enabled.");
  });
}
if (testTopChartsButton) {
  testTopChartsButton.addEventListener("click", () => {
    testTopCharts();
  });
}
saveApiBaseButton.addEventListener("click", () => {
  const value = apiBaseInput.value.trim();
  if (value) {
    try {
      apiBaseInput.value = setApiBase(value);
      showNotice("");
      checkApi();
      loadApks();
    } catch (err) {
      showNotice(err.message, true);
    }
  }
});

startScanButton.addEventListener("click", (event) => {
  event.preventDefault();
  startScan();
});

if (downloadApkButton) {
  downloadApkButton.addEventListener("click", (event) => {
    event.preventDefault();
    startDownload();
  });
}

if (stopRandomScanButton) {
  stopRandomScanButton.addEventListener("click", (event) => {
    event.preventDefault();
    stopRandomScan();
  });
}

tabButtons.forEach((button) => {
  button.addEventListener("click", () => {
    setActiveTab(button.dataset.tab);
  });
});

if (scanType) {
  scanType.addEventListener("change", () => setActiveTab(scanType.value));
}

[auroraForm, searchForm, randomForm, localForm, projectForm, deviceForm].forEach((form) => {
  if (!form) return;
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    startScan();
  });
});

if (scanOptionsForm) {
  scanOptionsForm.addEventListener("submit", (event) => {
    event.preventDefault();
  });
}

const activeTab = tabButtons.find((button) => button.classList.contains("active"));
setActiveTab(scanType?.value || activeTab?.dataset.tab || "aurora");

checkApi();
loadApks();
setInterval(() => {
  loadApks();
}, 15000);
