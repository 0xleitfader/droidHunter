const defaultApi = "http://localhost:8000";
const apiBaseInput = document.getElementById("apiBase");
const apiStatus = document.getElementById("apiStatus");
const saveApiBaseButton = document.getElementById("saveApiBase");
const apksList = document.getElementById("apksList");
const apkSearch = document.getElementById("apkSearch");
const refreshApksButton = document.getElementById("refreshApks");

let currentApks = [];
let loadInFlight = false;

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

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

function formatSize(bytes) {
  if (!bytes && bytes !== 0) return "-";
  const mb = bytes / (1024 * 1024);
  return `${mb.toFixed(2)} MB`;
}

function renderRow(apk) {
  const title = apk.package_name || apk.name;
  const source = apk.aurora_mode ? String(apk.aurora_mode).toUpperCase() : "LOCAL";
  const viewLink = apk.job_id ? `/scans/detail.html?id=${encodeURIComponent(apk.job_id)}` : null;
  return `
    <div class="apk-row">
      <div class="apk-main">
        <div class="scan-title">${escapeHtml(title)}</div>
        <div class="scan-meta">${escapeHtml(apk.name)}</div>
        <div class="scan-meta">${escapeHtml(source)} · ${escapeHtml(formatSize(apk.size))} · ${escapeHtml(formatDate(apk.modified_at))}</div>
      </div>
      <div class="scan-actions">
        ${viewLink ? `<a class="btn-link" href="${viewLink}">View Scan</a>` : ""}
      </div>
    </div>
  `;
}

function renderList() {
  const query = (apkSearch.value || "").trim().toLowerCase();
  const filtered = currentApks.filter((apk) => {
    if (!query) return true;
    const haystack = `${apk.package_name || ""} ${apk.name || ""}`.toLowerCase();
    return haystack.includes(query);
  });

  if (filtered.length === 0) {
    apksList.innerHTML = `<p class="hint">No APKs match the filter.</p>`;
    return;
  }

  apksList.innerHTML = filtered.map(renderRow).join("");
}

async function loadApks() {
  if (loadInFlight) return;
  loadInFlight = true;
  const base = getApiBase();
  try {
    const resp = await fetch(`${base}/apks`);
    if (!resp.ok) {
      throw new Error("Failed to fetch apks");
    }
    const data = await resp.json();
    currentApks = Array.isArray(data) ? data : [];
    renderList();
  } catch (err) {
    console.error("Failed to load APKs", err);
    apksList.innerHTML = `<p class="hint">Failed to load APKs. Check API URL.</p>`;
  } finally {
    loadInFlight = false;
  }
}

apkSearch.addEventListener("input", renderList);
refreshApksButton.addEventListener("click", loadApks);
saveApiBaseButton.addEventListener("click", () => {
  const value = apiBaseInput.value.trim();
  if (value) {
    try {
      apiBaseInput.value = setApiBase(value);
      checkApi();
      loadApks();
    } catch (err) {
      apiStatus.textContent = "Invalid API address";
      apiStatus.classList.add("offline");
    }
  }
});

checkApi();
loadApks();
setInterval(() => {
  loadApks();
}, 15000);
