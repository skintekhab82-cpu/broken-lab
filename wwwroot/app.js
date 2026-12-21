let currentApp = null;
let currentSdk = "cpp";
let activeTab = "overview";

const $ = (id) => document.getElementById(id);

function showToast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.add("hidden"), 2200);
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && !url.startsWith("/api/auth/")) {
    showLogin();
    throw new Error("Session expired");
  }
  if (!res.ok) throw new Error(data.message || "Request failed");
  return data;
}

function showLogin() {
  $("appView").classList.add("hidden");
  $("loginView").classList.remove("hidden");
}

function showApp() {
  $("loginView").classList.add("hidden");
  $("appView").classList.remove("hidden");
}

function renderSdkSnippet() {
  if (!currentApp) return;
  const key = currentApp.appKey;
  const ver = currentApp.version;
  const origin = window.location.origin;
  const snippets = {
    cpp: `#include "AuthlyX.h"\n\nAuthlyX app(\n    "${key}",\n    "${ver}"\n);\n\nauto init = app.initialize().get();\nif (init.ok()) {\n    auto login = app.deviceLogin().get();\n}`,
    cs: `using AuthlyXSDK;\n\npublic static AuthlyX app = new AuthlyX(\n    appKey: "${key}",\n    version: "${ver}"\n);`,
    py: `from authlyx_api import AuthlyX\n\napp = AuthlyX("${key}", "${ver}")\napp.initialize(lambda r: print(r.message))`,
    curl: `# Initialize\ncurl -X POST ${origin}/v3/initialize \\\n  -H "Content-Type: application/json" \\\n  -d '{"appKey":"${key}","version":"${ver}"}'\n\n# Device login\ncurl -X POST ${origin}/v3/login \\\n  -H "Content-Type: application/json" \\\n  -d '{"type":"device","appKey":"${key}","version":"${ver}","sid":"S-1-5-21-..."}'\n\n# Plain SID list\ncurl ${origin}/raw/sid/${key}`
  };
  $("sdkSnippet").textContent = snippets[currentSdk] || snippets.cpp;
}

function makeCell(text, className) {
  const td = document.createElement("td");
  if (className) td.className = className;
  td.textContent = text;
  return td;
}

function makeBadge(text, kind) {
  const td = document.createElement("td");
  const span = document.createElement("span");
  span.className = `badge badge-${kind}`;
  span.textContent = text;
  td.appendChild(span);
  return td;
}

function makeActionBtn(label, cls, onClick) {
  const btn = document.createElement("button");
  btn.className = `btn btn-sm ${cls || ""}`;
  btn.style.marginRight = "6px";
  btn.textContent = label;
  btn.addEventListener("click", onClick);
  return btn;
}

async function loadOverview() {
  const data = await api("/api/admin/overview");
  currentApp = data.app;
  $("statApproved").textContent = data.stats.approvedDevices;
  $("statPending").textContent = data.stats.pendingDevices;
  $("statLicenses").textContent = data.stats.activeLicenses;
  $("statUsers").textContent = data.stats.totalUsers;

  $("credOwnerId").value = data.app.ownerId;
  $("credAppName").value = data.app.appName;
  $("credVersion").value = data.app.version;
  $("credSecret").value = data.app.appSecret;
  $("credAppKey").value = data.app.appKey;

  $("setAppName").value = data.app.appName;
  $("setVersion").value = data.app.version;
  $("setWebhookUrl").value = data.app.webhookUrl || "";
  $("setDownloadUrl").value = data.app.downloadUrl || "";
  $("setEnforceVer").checked = !!data.app.enforceVersion;
  $("setAutoDevice").checked = !!data.app.allowDeviceAutoCreate;

  renderSdkSnippet();
}

async function loadDevices() {
  const data = await api("/api/admin/devices");
  const body = $("devicesBody");
  body.innerHTML = "";
  for (const d of data.devices) {
    const tr = document.createElement("tr");
    tr.appendChild(makeCell(d.sid, "mono"));
    tr.appendChild(makeCell(d.label || "-"));
    tr.appendChild(makeCell(d.plan || "Standard"));
    const badgeKind = d.status === "approved" ? "green" : d.status === "pending" ? "amber" : "red";
    tr.appendChild(makeBadge(d.status, badgeKind));
    tr.appendChild(makeCell(d.lastIp || "-", "mono"));
    const act = document.createElement("td");
    if (d.status !== "approved") {
      act.appendChild(makeActionBtn("Approve", "", async () => {
        await api(`/api/admin/devices/${d.id}`, { method: "PATCH", body: JSON.stringify({ status: "approved" }) });
        showToast("Device approved");
        loadDevices();
      }));
    }
    if (d.status !== "banned") {
      act.appendChild(makeActionBtn("Ban", "", async () => {
        await api(`/api/admin/devices/${d.id}`, { method: "PATCH", body: JSON.stringify({ status: "banned" }) });
        showToast("Device banned");
        loadDevices();
      }));
    }
    act.appendChild(makeActionBtn("Delete", "btn-danger", async () => {
      await api(`/api/admin/devices/${d.id}`, { method: "DELETE" });
      showToast("Device deleted");
      loadDevices();
    }));
    tr.appendChild(act);
    body.appendChild(tr);
  }
}

async function loadLicenses() {
  const data = await api("/api/admin/licenses");
  const body = $("licensesBody");
  body.innerHTML = "";
  for (const l of data.licenses) {
    const tr = document.createElement("tr");
    tr.appendChild(makeCell(l.key, "mono"));
    tr.appendChild(makeCell(l.plan));
    tr.appendChild(makeCell(l.isLifetime ? "Lifetime" : `${l.durationDays}d`));
    tr.appendChild(makeCell(`${(l.boundSids || []).length} / ${l.deviceLimit}`));
    tr.appendChild(makeBadge(l.banned ? "banned" : "active", l.banned ? "red" : "green"));
    const act = document.createElement("td");
    act.appendChild(makeActionBtn("Copy", "", () => {
      navigator.clipboard.writeText(l.key);
      showToast("License copied");
    }));
    act.appendChild(makeActionBtn("Reset HWID", "", async () => {
      await api(`/api/admin/licenses/${l.id}`, { method: "PATCH", body: JSON.stringify({ resetSid: true }) });
      showToast("HWID reset");
      loadLicenses();
    }));
    act.appendChild(makeActionBtn(l.banned ? "Unban" : "Ban", "", async () => {
      await api(`/api/admin/licenses/${l.id}`, { method: "PATCH", body: JSON.stringify({ banned: !l.banned }) });
      showToast(l.banned ? "License unbanned" : "License banned");
      loadLicenses();
    }));
    act.appendChild(makeActionBtn("Delete", "btn-danger", async () => {
      await api(`/api/admin/licenses/${l.id}`, { method: "DELETE" });
      showToast("License deleted");
      loadLicenses();
    }));
    tr.appendChild(act);
    body.appendChild(tr);
  }
}

async function loadUsers() {
  const data = await api("/api/admin/users");
  const body = $("usersBody");
  body.innerHTML = "";
  for (const u of data.users) {
    const tr = document.createElement("tr");
    tr.appendChild(makeCell(u.username));
    tr.appendChild(makeCell(u.plan));
    tr.appendChild(makeCell(u.boundSid || "Unbound", "mono"));
    tr.appendChild(makeBadge(u.banned ? "banned" : "active", u.banned ? "red" : "green"));
    const act = document.createElement("td");
    act.appendChild(makeActionBtn("Reset SID", "", async () => {
      await api(`/api/admin/users/${u.id}`, { method: "PATCH", body: JSON.stringify({ resetSid: true }) });
      showToast("User SID reset");
      loadUsers();
    }));
    act.appendChild(makeActionBtn(u.banned ? "Unban" : "Ban", "", async () => {
      await api(`/api/admin/users/${u.id}`, { method: "PATCH", body: JSON.stringify({ banned: !u.banned }) });
      showToast(u.banned ? "User unbanned" : "User banned");
      loadUsers();
    }));
    act.appendChild(makeActionBtn("Delete", "btn-danger", async () => {
      await api(`/api/admin/users/${u.id}`, { method: "DELETE" });
      showToast("User deleted");
      loadUsers();
    }));
    tr.appendChild(act);
    body.appendChild(tr);
  }
}

async function loadLogs() {
  const data = await api("/api/admin/logs");
  const body = $("logsBody");
  body.innerHTML = "";
  for (const log of data.logs) {
    const tr = document.createElement("tr");
    tr.appendChild(makeCell(new Date(log.timestamp).toLocaleString()));
    tr.appendChild(makeCell(log.eventType, "mono"));
    tr.appendChild(makeCell(log.actor || "-", "mono"));
    tr.appendChild(makeCell(log.ip || "-", "mono"));
    tr.appendChild(makeBadge(log.success ? "ok" : "fail", log.success ? "green" : "red"));
    tr.appendChild(makeCell(log.detail || ""));
    body.appendChild(tr);
  }
}

async function loadVariables() {
  const data = await api("/api/admin/variables");
  const body = $("varsBody");
  body.innerHTML = "";
  for (const v of data.variables) {
    const tr = document.createElement("tr");
    tr.appendChild(makeCell(v.name, "mono"));
    tr.appendChild(makeCell(v.value, "mono"));
    tr.appendChild(makeCell(new Date(v.updatedAt).toLocaleString()));
    const act = document.createElement("td");
    act.appendChild(makeActionBtn("Delete", "btn-danger", async () => {
      await api(`/api/admin/variables/${encodeURIComponent(v.name)}`, { method: "DELETE" });
      showToast("Variable deleted");
      loadVariables();
    }));
    tr.appendChild(act);
    body.appendChild(tr);
  }
}

async function loadFeatures() {
  const data = await api("/api/admin/features");
  const body = $("featsBody");
  body.innerHTML = "";
  for (const f of data.features) {
    const tr = document.createElement("tr");
    tr.appendChild(makeCell(f.name, "mono"));
    tr.appendChild(makeBadge(f.enabled ? "enabled" : "disabled", f.enabled ? "green" : "red"));
    tr.appendChild(makeCell(f.value === null || f.value === undefined ? "-" : (typeof f.value === "string" ? f.value : JSON.stringify(f.value)), "mono"));
    const act = document.createElement("td");
    act.appendChild(makeActionBtn(f.enabled ? "Disable" : "Enable", "", async () => {
      await api("/api/admin/features", { method: "POST", body: JSON.stringify({ name: f.name, enabled: !f.enabled, value: f.value }) });
      showToast("Feature updated");
      loadFeatures();
    }));
    act.appendChild(makeActionBtn("Delete", "btn-danger", async () => {
      await api(`/api/admin/features/${encodeURIComponent(f.name)}`, { method: "DELETE" });
      showToast("Feature deleted");
      loadFeatures();
    }));
    tr.appendChild(act);
    body.appendChild(tr);
  }
}

async function loadMetadata() {
  const data = await api("/api/admin/metadata");
  const body = $("metaBody");
  body.innerHTML = "";
  for (const [k, v] of Object.entries(data.metadata || {})) {
    const tr = document.createElement("tr");
    tr.appendChild(makeCell(k, "mono"));
    tr.appendChild(makeCell(typeof v === "string" ? v : JSON.stringify(v), "mono"));
    const act = document.createElement("td");
    act.appendChild(makeActionBtn("Delete", "btn-danger", async () => {
      await api(`/api/admin/metadata/${encodeURIComponent(k)}`, { method: "DELETE" });
      showToast("Metadata deleted");
      loadMetadata();
    }));
    tr.appendChild(act);
    body.appendChild(tr);
  }
}

async function loadScripts() {
  const data = await api("/api/admin/scripts");
  const body = $("scriptsBody");
  body.innerHTML = "";
  for (const s of data.scripts) {
    const tr = document.createElement("tr");
    tr.appendChild(makeCell(s.name, "mono"));
    tr.appendChild(makeCell(String(s.revision), "mono"));
    tr.appendChild(makeCell(String(s.minimumRevision), "mono"));
    tr.appendChild(makeCell(String((s.content || "").length) + " chars", "mono"));
    const act = document.createElement("td");
    act.appendChild(makeActionBtn("Edit", "", () => {
      $("scriptName").value = s.name;
      $("scriptRev").value = String(s.revision + 1);
      $("scriptMinRev").value = String(s.minimumRevision);
      $("scriptContent").value = s.content || "";
    }));
    act.appendChild(makeActionBtn("Delete", "btn-danger", async () => {
      await api(`/api/admin/scripts/${encodeURIComponent(s.name)}`, { method: "DELETE" });
      showToast("Script deleted");
      loadScripts();
    }));
    tr.appendChild(act);
    body.appendChild(tr);
  }
}

async function loadSdkFiles() {
  const data = await api("/api/admin/sdk/files");
  const body = $("sdkFilesBody");
  body.innerHTML = "";
  if (data.keys) {
    $("sdkRespKeyId").value = data.keys.response?.keyId || "";
    $("sdkOffKeyId").value = data.keys.offline?.keyId || "";
    $("sdkScrKeyId").value = data.keys.script?.keyId || "";
  }
  for (const f of data.files || []) {
    const tr = document.createElement("tr");
    tr.appendChild(makeCell(f.path, "mono"));
    tr.appendChild(makeCell(f.size >= 1024 ? `${(f.size / 1024).toFixed(1)} KB` : `${f.size} B`, "mono"));
    const act = document.createElement("td");
    act.appendChild(makeActionBtn("View", "", async () => {
      const res = await fetch(`/api/admin/sdk/download/${encodeURIComponent(f.path)}?preview=1`);
      if (!res.ok) return showToast("Failed to load file");
      const text = await res.text();
      $("sdkPreviewTitle").textContent = f.path;
      $("sdkPreviewSub").textContent = `${f.size} bytes`;
      $("sdkPreviewCode").textContent = text;
      $("sdkPreviewCard").classList.remove("hidden");
    }));
    act.appendChild(makeActionBtn("Copy", "", async () => {
      const res = await fetch(`/api/admin/sdk/download/${encodeURIComponent(f.path)}?preview=1`);
      if (!res.ok) return showToast("Failed to load file");
      await navigator.clipboard.writeText(await res.text());
      showToast(`Copied ${f.name}`);
    }));
    act.appendChild(makeActionBtn("Download", "btn-primary", () => {
      window.location.href = `/api/admin/sdk/download/${encodeURIComponent(f.path)}`;
    }));
    tr.appendChild(act);
    body.appendChild(tr);
  }
}

async function refreshActiveTab() {
  if (activeTab === "overview" || activeTab === "settings") await loadOverview();
  if (activeTab === "devices") await loadDevices();
  if (activeTab === "licenses") await loadLicenses();
  if (activeTab === "users") await loadUsers();
  if (activeTab === "variables") await loadVariables();
  if (activeTab === "features") await loadFeatures();
  if (activeTab === "metadata") await loadMetadata();
  if (activeTab === "scripts") await loadScripts();
  if (activeTab === "sdk") await loadSdkFiles();
  if (activeTab === "logs") await loadLogs();
}

function switchTab(tab, label) {
  activeTab = tab;
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${tab}`));
  $("pageTitle").textContent = label;
  refreshActiveTab().catch((e) => showToast(e.message));
}

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab, btn.textContent));
});

document.querySelectorAll(".tab-pill").forEach((btn) => {
  btn.addEventListener("click", () => {
    currentSdk = btn.dataset.sdk;
    document.querySelectorAll(".tab-pill").forEach((p) => p.classList.toggle("active", p.dataset.sdk === currentSdk));
    renderSdkSnippet();
  });
});

document.querySelectorAll(".copy-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const val = $(btn.dataset.target).value;
    navigator.clipboard.writeText(val);
    showToast("Copied to clipboard");
  });
});

document.querySelectorAll(".toggle-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const input = $(btn.dataset.target);
    const hidden = input.type === "password";
    input.type = hidden ? "text" : "password";
    btn.textContent = hidden ? "Hide" : "Show";
  });
});

$("rotateKeyBtn").addEventListener("click", async () => {
  await api("/api/admin/app/rotate-key", { method: "POST" });
  showToast("AppKey rotated");
  await loadOverview();
});

$("refreshBtn").addEventListener("click", () => refreshActiveTab().then(() => showToast("Refreshed")));

$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("loginError").textContent = "";
  try {
    await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username: $("loginUser").value, password: $("loginPass").value })
    });
    showApp();
    await loadOverview();
  } catch (err) {
    $("loginError").textContent = err.message;
  }
});

$("logoutBtn").addEventListener("click", async () => {
  await api("/api/auth/logout", { method: "POST" });
  showLogin();
});

$("deviceForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  await api("/api/admin/devices", {
    method: "POST",
    body: JSON.stringify({
      sid: $("devSid").value,
      label: $("devLabel").value,
      plan: $("devPlan").value,
      status: $("devStatus").value,
      isLifetime: true
    })
  });
  $("devSid").value = "";
  $("devLabel").value = "";
  showToast("Device saved");
  loadDevices();
});

$("licenseForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const days = parseInt($("licDays").value || "0", 10);
  await api("/api/admin/licenses", {
    method: "POST",
    body: JSON.stringify({
      count: parseInt($("licCount").value || "1", 10),
      prefix: $("licPrefix").value,
      plan: $("licPlan").value,
      days: days,
      isLifetime: days === 0,
      deviceLimit: parseInt($("licLimit").value || "1", 10)
    })
  });
  showToast("License(s) generated");
  loadLicenses();
});

$("userForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const days = parseInt($("usrDays").value || "0", 10);
  await api("/api/admin/users", {
    method: "POST",
    body: JSON.stringify({
      username: $("usrName").value,
      password: $("usrPass").value,
      plan: $("usrPlan").value,
      days: days,
      isLifetime: days === 0
    })
  });
  $("usrName").value = "";
  $("usrPass").value = "";
  showToast("User created");
  loadUsers();
});

$("downloadAllSdkBtn").addEventListener("click", () => {
  window.location.href = "/api/admin/sdk/download-zip";
});

$("copySdkPreviewBtn").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("sdkPreviewCode").textContent || "");
  showToast("Copied file contents");
});

$("clearLogsBtn").addEventListener("click", async () => {
  await api("/api/admin/logs", { method: "DELETE" });
  showToast("Logs cleared");
  loadLogs();
});

$("varForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  await api("/api/admin/variables", {
    method: "POST",
    body: JSON.stringify({ name: $("varName").value, value: $("varValue").value })
  });
  $("varName").value = "";
  $("varValue").value = "";
  showToast("Variable saved");
  loadVariables();
});

$("featForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  let val = $("featVal").value.trim();
  if (val) { try { val = JSON.parse(val); } catch {} } else { val = null; }
  await api("/api/admin/features", {
    method: "POST",
    body: JSON.stringify({ name: $("featName").value, enabled: $("featEnabled").checked, value: val })
  });
  $("featName").value = "";
  $("featVal").value = "";
  showToast("Feature saved");
  loadFeatures();
});

$("metaForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  let val = $("metaVal").value.trim();
  try { val = JSON.parse(val); } catch {}
  await api("/api/admin/metadata", {
    method: "POST",
    body: JSON.stringify({ key: $("metaKey").value, value: val })
  });
  $("metaKey").value = "";
  $("metaVal").value = "";
  showToast("Metadata saved");
  loadMetadata();
});

$("scriptForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const rev = parseInt($("scriptRev").value || "0", 10);
  const minRev = parseInt($("scriptMinRev").value || "1", 10);
  await api("/api/admin/scripts", {
    method: "POST",
    body: JSON.stringify({
      name: $("scriptName").value,
      revision: rev > 0 ? rev : null,
      minimumRevision: minRev,
      content: $("scriptContent").value
    })
  });
  showToast("Script saved & signed");
  loadScripts();
});

$("settingsForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  await api("/api/admin/app", {
    method: "PUT",
    body: JSON.stringify({
      appName: $("setAppName").value,
      version: $("setVersion").value,
      webhookUrl: $("setWebhookUrl").value,
      downloadUrl: $("setDownloadUrl").value,
      enforceVersion: $("setEnforceVer").checked,
      allowDeviceAutoCreate: $("setAutoDevice").checked
    })
  });
  showToast("Settings saved");
  loadOverview();
});

(async () => {
  try {
    const me = await api("/api/auth/me");
    if (me.authenticated) {
      showApp();
      await loadOverview();
    } else {
      showLogin();
    }
  } catch {
    showLogin();
  }
})();
