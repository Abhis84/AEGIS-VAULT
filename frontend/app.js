/* ==========================================================================
   AEGIS VAULT — Frontend Application Logic
   ========================================================================== */

const TOKEN_KEY = "aegis_vault_token";

const DATA_TYPES = [
  { id: "text", label: "Plain Text", icon: "📝", mode: "text", desc: "Messages & snippets" },
  { id: "note", label: "Secure Note", icon: "🗒️", mode: "text", desc: "Private journals & memos" },
  { id: "credentials", label: "Credentials / .env", icon: "🔑", mode: "text", desc: "API keys, logins, env vars" },
  { id: "json", label: "JSON / Config", icon: "🧩", mode: "text", desc: "Structured payloads" },
  { id: "document", label: "Document", icon: "📄", mode: "file", desc: "PDF, DOCX, CSV, TXT" },
  { id: "image", label: "Image", icon: "🖼️", mode: "file", desc: "PNG, JPG, WEBP, SVG" },
  { id: "audio", label: "Audio", icon: "🎵", mode: "file", desc: "MP3, WAV, OGG, FLAC" },
  { id: "video", label: "Video", icon: "🎬", mode: "file", desc: "MP4, WEBM, MOV" },
  { id: "archive", label: "Archive", icon: "📦", mode: "file", desc: "ZIP, TAR, GZ, 7Z" },
  { id: "binary", label: "Any File / Binary", icon: "💾", mode: "file", desc: "Arbitrary binary blobs" },
];

const state = {
  token: sessionStorage.getItem(TOKEN_KEY) || "",
  user: null,
  keys: [],
  vaultItems: [],
  selectedEncryptType: "text",
  encryptFile: null,
  lastEncryptedResult: null,
  wbFileBytesB64: null,
  wbDecryptedResult: null,
  modalItemId: null,
  modalDecryptedResult: null,
};

// ==================== HELPERS ====================
function $(id) {
  return document.getElementById(id);
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatBytes(bytes) {
  if (!bytes || bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

function showToast(message, type = "info") {
  const box = document.createElement("div");
  box.className = `toast ${type}`;
  box.textContent = message;
  $("toast-container").appendChild(box);
  setTimeout(() => box.remove(), 3800);
}

async function apiFetch(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (state.token) {
    headers["Authorization"] = `Bearer ${state.token}`;
  }
  if (options.body && typeof options.body === "object" && !(options.body instanceof FormData)) {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(options.body);
  }
  const res = await fetch(path, { ...options, headers });
  if (res.status === 401 && !path.startsWith("/api/auth/login")) {
    handleForceLogout();
    throw new Error("Session expired. Please log in again.");
  }
  const contentType = res.headers.get("Content-Type") || "";
  if (contentType.includes("application/json")) {
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Request failed");
    return data;
  }
  if (!res.ok) throw new Error("Request failed");
  return res;
}

function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = reader.result;
      const commaIdx = result.indexOf(",");
      resolve(commaIdx >= 0 ? result.slice(commaIdx + 1) : result);
    };
    reader.onerror = () => reject(new Error("Failed to read file."));
    reader.readAsDataURL(file);
  });
}

function base64ToUint8Array(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function triggerDownloadFromBytes(bytes, filename, mime = "application/octet-stream") {
  const blob = new Blob([bytes], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename || "download";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

// ==================== AUTH FLOW ====================
function setupAuthUI() {
  $("tab-login").addEventListener("click", () => {
    $("tab-login").classList.add("active");
    $("tab-register").classList.remove("active");
    $("login-form").classList.remove("hidden");
    $("register-form").classList.add("hidden");
  });

  $("tab-register").addEventListener("click", () => {
    $("tab-register").classList.add("active");
    $("tab-login").classList.remove("active");
    $("register-form").classList.remove("hidden");
    $("login-form").classList.add("hidden");
  });

  document.querySelectorAll(".toggle-vis").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = $(btn.dataset.target);
      target.type = target.type === "password" ? "text" : "password";
    });
  });

  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const data = await apiFetch("/api/auth/login", {
        method: "POST",
        body: {
          identifier: $("login-identifier").value.trim(),
          password: $("login-password").value,
        },
      });
      state.token = data.token;
      sessionStorage.setItem(TOKEN_KEY, data.token);
      state.user = data.user;
      $("login-password").value = "";
      showToast(`Welcome back, ${data.user.username}!`, "success");
      await enterApp();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("register-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const data = await apiFetch("/api/auth/register", {
        method: "POST",
        body: {
          username: $("reg-username").value.trim(),
          email: $("reg-email").value.trim(),
          password: $("reg-password").value,
        },
      });
      state.token = data.token;
      sessionStorage.setItem(TOKEN_KEY, data.token);
      state.user = data.user;
      $("reg-password").value = "";
      showToast("Personal vault & Master Key initialized!", "success");
      await enterApp();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("admin-setup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const data = await apiFetch("/api/auth/setup-admin", {
        method: "POST",
        body: {
          username: $("setup-username").value.trim(),
          email: $("setup-email").value.trim(),
          password: $("setup-password").value,
        },
      });
      state.token = data.token;
      sessionStorage.setItem(TOKEN_KEY, data.token);
      state.user = data.user;
      $("setup-password").value = "";
      $("admin-setup-form").classList.add("hidden");
      $("auth-tabs").classList.remove("hidden");
      $("login-form").classList.remove("hidden");
      showToast("Administrator account initialized!", "success");
      await enterApp();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("logout-btn").addEventListener("click", async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST", body: {} });
    } catch (_) {
      // ignore
    }
    handleForceLogout();
    showToast("Vault locked and signed out.", "info");
  });
}

function handleForceLogout() {
  state.token = "";
  state.user = null;
  state.keys = [];
  state.vaultItems = [];
  sessionStorage.removeItem(TOKEN_KEY);
  $("nav-admin-section").classList.add("hidden");
  $("app-shell").classList.add("hidden");
  $("auth-screen").classList.remove("hidden");
}

async function enterApp() {
  $("auth-screen").classList.add("hidden");
  $("app-shell").classList.remove("hidden");
  $("user-display-name").textContent = state.user.username;
  $("user-avatar").textContent = state.user.username.slice(0, 1).toUpperCase();
  const isAdmin = state.user.role === "admin";
  $("nav-admin-section").classList.toggle("hidden", !isAdmin);
  await refreshAllData();
  switchView("dashboard");
}

// ==================== NAVIGATION ====================
const VIEW_META = {
  dashboard: ["Vault Overview", "Real-time status of your encrypted data & key safe"],
  encrypt: ["Encrypt & Save", "Protect any text, media, document, or binary with AES-256-GCM"],
  vault: ["Encrypted Data Vault", "Browse, preview, download, and decrypt your stored items"],
  keysafe: ["Hardware-Grade Key Safe", "Safely store, generate, and manage all decryption keys"],
  decrypt: ["Decrypt Workbench", "Decrypt external .enc files or Base64 AESGCMv1 blobs"],
  audit: ["Security Audit Log", "Chronological trail of vault & key safe operations"],
  admin: ["Admin Command Portal", "Global system monitoring, user governance, and escrow access"],
};

function switchView(viewId) {
  document.querySelectorAll(".view-pane").forEach((v) => v.classList.add("hidden"));
  $(`view-${viewId}`).classList.remove("hidden");

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === viewId);
  });

  const [title, sub] = VIEW_META[viewId] || ["AEGIS VAULT", ""];
  $("view-title").textContent = title;
  $("view-subtitle").textContent = sub;

  if (viewId === "audit") loadAuditLogs();
  if (viewId === "admin") loadAdminAll();
}

function setupNavigation() {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  $("quick-encrypt-btn").addEventListener("click", () => switchView("encrypt"));
  document.querySelectorAll("[data-jump]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.jump));
  });
}

// ==================== DATA REFRESH ====================
async function refreshAllData() {
  await Promise.all([loadStats(), loadKeys(), loadVaultItems()]);
}

async function loadStats() {
  const data = await apiFetch("/api/stats");
  const s = data.stats;
  $("stat-total-items").textContent = s.total_items;
  $("stat-total-keys").textContent = s.total_keys;
  $("stat-total-bytes").textContent = formatBytes(s.total_orig_bytes);
  $("nav-vault-count").textContent = s.total_items;
  $("nav-key-count").textContent = s.total_keys;

  // Render supported data types on dashboard
  const dtGrid = $("dashboard-datatypes");
  dtGrid.innerHTML = DATA_TYPES.map((dt) => {
    const count = s.by_type[dt.id] || 0;
    return `
      <button type="button" class="datatype-tile" data-pick-type="${dt.id}">
        <div class="dt-icon">${dt.icon}</div>
        <div class="dt-name">${dt.label}</div>
        <div class="dt-count">${count} saved • ${dt.desc}</div>
      </button>
    `;
  }).join("");

  dtGrid.querySelectorAll("[data-pick-type]").forEach((tile) => {
    tile.addEventListener("click", () => {
      selectEncryptDataType(tile.dataset.pickType);
      switchView("encrypt");
    });
  });

  // Recent logs
  const logBox = $("dashboard-recent-logs");
  if (!data.recent_logs.length) {
    logBox.innerHTML = `<div class="muted">No activity recorded yet.</div>`;
  } else {
    logBox.innerHTML = data.recent_logs
      .map(
        (l) => `
      <div class="log-row">
        <div>
          <span class="log-action">${escapeHtml(l.action)}</span>
          <span> — ${escapeHtml(l.target)}</span>
        </div>
        <span class="muted">${escapeHtml(l.created_at.replace("T", " ").replace("Z", ""))}</span>
      </div>
    `
      )
      .join("");
  }
}

async function loadKeys() {
  const data = await apiFetch("/api/keys");
  state.keys = data.keys || [];
  populateKeySelects();
  renderKeySafe();
}

function populateKeySelects() {
  const selects = ["enc-safe-select", "wb-safe-select", "modal-safe-select"];
  const opts = state.keys.length
    ? state.keys.map((k) => `<option value="${k.id}">${escapeHtml(k.label)} [${k.fingerprint}]</option>`).join("")
    : `<option value="">-- No keys in Key Safe yet --</option>`;
  selects.forEach((id) => {
    const el = $(id);
    if (el) el.innerHTML = opts;
  });
}

async function loadVaultItems() {
  const filterType = $("vault-filter-type").value || "all";
  const data = await apiFetch(`/api/vault?type=${encodeURIComponent(filterType)}`);
  state.vaultItems = data.items || [];
  renderVaultList();
}

// ==================== ENCRYPT & SAVE ====================
function selectEncryptDataType(typeId) {
  state.selectedEncryptType = typeId;
  document.querySelectorAll("#encrypt-type-selector .type-chip").forEach((c) => {
    c.classList.toggle("active", c.dataset.type === typeId);
  });
  const dt = DATA_TYPES.find((d) => d.id === typeId) || DATA_TYPES[0];
  if (dt.mode === "text") {
    $("enc-text-panel").classList.remove("hidden");
    $("enc-file-panel").classList.add("hidden");
    $("enc-text-label").textContent = `${dt.icon} ${dt.label} Content`;
  } else {
    $("enc-text-panel").classList.add("hidden");
    $("enc-file-panel").classList.remove("hidden");
  }
}

function setupEncryptView() {
  document.querySelectorAll("#encrypt-type-selector .type-chip").forEach((chip) => {
    chip.addEventListener("click", () => selectEncryptDataType(chip.dataset.type));
  });

  $("enc-key-source").addEventListener("change", (e) => {
    const isSafe = e.target.value === "safe";
    $("enc-manual-key-group").classList.toggle("hidden", isSafe);
    $("enc-safe-key-group").classList.toggle("hidden", !isSafe);
  });

  $("enc-save-key-check").addEventListener("change", (e) => {
    $("enc-key-label-wrap").classList.toggle("hidden", !e.target.checked);
  });

  $("enc-gen-key-btn").addEventListener("click", async () => {
    try {
      const data = await apiFetch("/api/keys/generate", {
        method: "POST",
        body: { mode: "passphrase" },
      });
      $("enc-key-source").value = "manual";
      $("enc-manual-key-group").classList.remove("hidden");
      $("enc-safe-key-group").classList.add("hidden");
      $("enc-password").value = data.generated_key;
      $("enc-password").type = "text";
      showToast(`Generated strong key (${data.fingerprint})`, "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  // Dropzone
  const dz = $("enc-dropzone");
  const fi = $("enc-file-input");
  dz.addEventListener("click", () => fi.click());
  dz.addEventListener("dragover", (e) => {
    e.preventDefault();
    dz.classList.add("dragover");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    if (e.dataTransfer.files.length) handleEncryptFilePicked(e.dataTransfer.files[0]);
  });
  fi.addEventListener("change", () => {
    if (fi.files.length) handleEncryptFilePicked(fi.files[0]);
  });

  $("encrypt-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const dt = DATA_TYPES.find((d) => d.id === state.selectedEncryptType) || DATA_TYPES[0];
    const title = $("enc-title").value.trim();
    const tags = $("enc-tags").value.trim();
    const saveToVault = $("enc-save-vault-check").checked;
    const keySource = $("enc-key-source").value;

    const payload = {
      title,
      data_type: dt.id,
      tags,
      save_to_vault: saveToVault,
    };

    if (dt.mode === "text") {
      const txt = $("enc-plaintext").value;
      if (!txt) return showToast("Please enter data to encrypt.", "error");
      payload.plaintext = txt;
      payload.mime_type = dt.id === "json" ? "application/json" : "text/plain; charset=utf-8";
      payload.original_filename = `${title.replace(/\s+/g, "_")}.${dt.id === "json" ? "json" : "txt"}`;
    } else {
      if (!state.encryptFile) return showToast("Please select a file to encrypt.", "error");
      payload.content_b64 = await fileToBase64(state.encryptFile);
      payload.original_filename = state.encryptFile.name;
      payload.mime_type = state.encryptFile.type || "application/octet-stream";
    }

    if (keySource === "safe") {
      const kid = $("enc-safe-select").value;
      if (!kid) return showToast("Please add a key to your Key Safe first.", "error");
      payload.key_safe_id = Number(kid);
    } else {
      const pw = $("enc-password").value;
      if (!pw) return showToast("Please enter or generate an encryption key.", "error");
      payload.password = pw;
      payload.save_key_to_safe = $("enc-save-key-check").checked;
      payload.key_label = $("enc-key-label").value.trim() || `Key for ${title}`;
    }

    try {
      const res = await apiFetch("/api/encrypt", { method: "POST", body: payload });
      state.lastEncryptedResult = { ...res, filename: (payload.original_filename || title) + ".enc" };
      $("enc-result-box").classList.remove("hidden");
      $("enc-result-meta").textContent = `Original: ${formatBytes(res.original_size)} → Encrypted: ${formatBytes(res.encrypted_size)} • Key Fingerprint: ${res.key_fingerprint}`;
      $("enc-result-b64").value = res.encrypted_b64;
      showToast(saveToVault ? "Encrypted & saved to Data Vault!" : "Encrypted successfully!", "success");
      await refreshAllData();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("enc-copy-b64-btn").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("enc-result-b64").value);
    showToast("Encrypted Base64 copied to clipboard.", "info");
  });

  $("enc-download-btn").addEventListener("click", () => {
    if (!state.lastEncryptedResult) return;
    const bytes = base64ToUint8Array(state.lastEncryptedResult.encrypted_b64);
    triggerDownloadFromBytes(bytes, state.lastEncryptedResult.filename);
  });
}

function handleEncryptFilePicked(file) {
  state.encryptFile = file;
  $("enc-file-label").innerHTML = `Selected: <strong>${escapeHtml(file.name)}</strong>`;
  $("enc-file-meta").textContent = `${formatBytes(file.size)} • ${file.type || "application/octet-stream"}`;
  if (!$("enc-title").value.trim()) {
    $("enc-title").value = file.name;
  }
}

// ==================== DATA VAULT ====================
function setupVaultView() {
  $("vault-search").addEventListener("input", renderVaultList);
  $("vault-filter-type").addEventListener("change", loadVaultItems);
}

function renderVaultList() {
  const query = $("vault-search").value.trim().toLowerCase();
  const items = state.vaultItems.filter((item) => {
    if (!query) return true;
    return (
      item.title.toLowerCase().includes(query) ||
      (item.original_filename || "").toLowerCase().includes(query) ||
      (item.tags || "").toLowerCase().includes(query)
    );
  });

  const container = $("vault-list");
  if (!items.length) {
    container.innerHTML = `<div class="muted">No encrypted items match your filter. Use "Encrypt &amp; Save" to store data.</div>`;
    return;
  }

  container.innerHTML = items
    .map((item) => {
      const dt = DATA_TYPES.find((d) => d.id === item.data_type) || { icon: "📦", label: item.data_type };
      return `
      <div class="vault-card">
        <div class="card-top">
          <span class="type-pill">${dt.icon} ${escapeHtml(dt.label)}</span>
          <span class="card-meta">${formatBytes(item.original_size)}</span>
        </div>
        <div class="card-title">${escapeHtml(item.title)}</div>
        <div class="card-meta">
          ${item.original_filename ? `File: ${escapeHtml(item.original_filename)}<br/>` : ""}
          Key: ${item.key_label ? `🗝️ ${escapeHtml(item.key_label)}` : "Manual / External"}<br/>
          Saved: ${escapeHtml(item.created_at.replace("T", " ").replace("Z", ""))}
        </div>
        <div class="fp-plate">FP: ${escapeHtml(item.key_fingerprint || "N/A")}</div>
        <div class="row-actions">
          <button type="button" class="tactile-btn btn-primary btn-xs" data-decrypt-id="${item.id}">🔓 Decrypt</button>
          <button type="button" class="tactile-btn btn-xs" data-dl-enc-id="${item.id}">⬇️ .enc</button>
          <button type="button" class="tactile-btn btn-danger btn-xs" data-del-vault-id="${item.id}">🗑️</button>
        </div>
      </div>
    `;
    })
    .join("");

  container.querySelectorAll("[data-decrypt-id]").forEach((btn) => {
    btn.addEventListener("click", () => openDecryptModal(Number(btn.dataset.decryptId)));
  });

  container.querySelectorAll("[data-dl-enc-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const res = await apiFetch(`/api/vault/${btn.dataset.dlEncId}/download`);
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `vault_item_${btn.dataset.dlEncId}.enc`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1500);
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });

  container.querySelectorAll("[data-del-vault-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await apiFetch(`/api/vault/${btn.dataset.delVaultId}`, { method: "DELETE" });
        showToast("Item deleted from vault.", "info");
        await refreshAllData();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });
}

// ==================== KEY SAFE ====================
function setupKeySafeView() {
  document.querySelectorAll(".gen-mode-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const data = await apiFetch("/api/keys/generate", {
          method: "POST",
          body: { mode: btn.dataset.mode, length: 24 },
        });
        $("ks-secret").value = data.generated_key;
        $("ks-secret").type = "text";
        showToast(`Generated ${btn.dataset.mode} key`, "success");
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });

  $("add-key-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/keys", {
        method: "POST",
        body: {
          label: $("ks-label").value.trim(),
          category: $("ks-category").value,
          secret_key: $("ks-secret").value,
          notes: $("ks-notes").value.trim(),
        },
      });
      $("add-key-form").reset();
      showToast("Decryption key locked safely into Key Safe!", "success");
      await refreshAllData();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("export-keyring-btn").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/keys/export");
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${state.user.username}_keyring_backup.json`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1500);
      showToast("Encrypted keyring backup downloaded.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });
}

function renderKeySafe() {
  const container = $("keysafe-list");
  if (!state.keys.length) {
    container.innerHTML = `<div class="muted">Your Key Safe is empty. Add or generate a decryption key on the left.</div>`;
    return;
  }

  container.innerHTML = state.keys
    .map(
      (k) => `
    <div class="key-card" id="key-card-${k.id}">
      <div class="card-top">
        <span class="type-pill">🗝️ ${escapeHtml(k.category)}</span>
        <span class="card-meta">${k.linked_items} linked item(s)</span>
      </div>
      <div class="card-title">${escapeHtml(k.label)}</div>
      <div class="fp-plate">SHA-256: ${escapeHtml(k.fingerprint)}</div>
      ${k.notes ? `<div class="card-meta">${escapeHtml(k.notes)}</div>` : ""}
      <div id="revealed-box-${k.id}" class="revealed-secret hidden"></div>
      <div class="row-actions">
        <button type="button" class="tactile-btn btn-primary btn-xs" data-reveal-key="${k.id}">👁 Reveal Key</button>
        <button type="button" class="tactile-btn btn-xs" data-copy-key="${k.id}">📋 Copy</button>
        <button type="button" class="tactile-btn btn-danger btn-xs" data-del-key="${k.id}">🗑️</button>
      </div>
    </div>
  `
    )
    .join("");

  container.querySelectorAll("[data-reveal-key]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const kid = btn.dataset.revealKey;
      const box = $(`revealed-box-${kid}`);
      if (!box.classList.contains("hidden")) {
        box.classList.add("hidden");
        box.textContent = "";
        return;
      }
      try {
        const res = await apiFetch(`/api/keys/${kid}/reveal`, { method: "POST", body: {} });
        box.textContent = res.secret_key;
        box.classList.remove("hidden");
        setTimeout(() => {
          box.classList.add("hidden");
          box.textContent = "";
        }, 15000);
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });

  container.querySelectorAll("[data-copy-key]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const res = await apiFetch(`/api/keys/${btn.dataset.copyKey}/reveal`, { method: "POST", body: {} });
        await navigator.clipboard.writeText(res.secret_key);
        showToast("Decryption key copied to clipboard!", "success");
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });

  container.querySelectorAll("[data-del-key]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await apiFetch(`/api/keys/${btn.dataset.delKey}`, { method: "DELETE" });
        showToast("Key removed from Key Safe.", "info");
        await refreshAllData();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });
}

// ==================== DECRYPT MODAL & PREVIEW ====================
function renderDecryptedPreview(targetEl, res) {
  const bytes = base64ToUint8Array(res.plaintext_b64);
  const mime = (res.mime_type || "").toLowerCase();

  if (mime.startsWith("image/")) {
    const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
    targetEl.innerHTML = `<img src="${url}" alt="${escapeHtml(res.title)}" />`;
    return;
  }
  if (mime.startsWith("audio/")) {
    const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
    targetEl.innerHTML = `<audio controls src="${url}"></audio>`;
    return;
  }
  if (mime.startsWith("video/")) {
    const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
    targetEl.innerHTML = `<video controls src="${url}"></video>`;
    return;
  }
  if (res.text_preview !== null && res.text_preview !== undefined) {
    let text = res.text_preview;
    if (res.data_type === "json" || mime.includes("json")) {
      try {
        text = JSON.stringify(JSON.parse(text), null, 2);
      } catch (_) {
        // keep raw
      }
    }
    targetEl.innerHTML = `<pre>${escapeHtml(text)}</pre>`;
    return;
  }

  targetEl.innerHTML = `
    <div class="muted">
      Binary file decrypted (${formatBytes(res.size)}, ${escapeHtml(res.mime_type)}).
      Click <strong>Download Decrypted</strong> above to save <code>${escapeHtml(res.original_filename)}</code>.
    </div>
  `;
}

function openDecryptModal(itemId) {
  const item = state.vaultItems.find((i) => i.id === itemId);
  if (!item) return;
  state.modalItemId = itemId;
  state.modalDecryptedResult = null;

  $("modal-item-title").textContent = item.title;
  $("modal-item-meta").textContent = `${item.data_type.toUpperCase()} • ${formatBytes(item.original_size)} • FP: ${item.key_fingerprint}`;
  $("modal-unlock-section").classList.remove("hidden");
  $("modal-preview-section").classList.add("hidden");
  $("modal-password").value = "";

  if (item.key_safe_id && state.keys.some((k) => k.id === item.key_safe_id)) {
    $("modal-key-source").value = "safe";
    $("modal-safe-select").value = String(item.key_safe_id);
    $("modal-safe-group").classList.remove("hidden");
    $("modal-manual-group").classList.add("hidden");
  } else if (state.keys.length) {
    $("modal-key-source").value = "safe";
    $("modal-safe-group").classList.remove("hidden");
    $("modal-manual-group").classList.add("hidden");
  } else {
    $("modal-key-source").value = "manual";
    $("modal-safe-group").classList.add("hidden");
    $("modal-manual-group").classList.remove("hidden");
  }

  $("decrypt-modal").classList.remove("hidden");
}

function setupModal() {
  $("modal-close-btn").addEventListener("click", () => $("decrypt-modal").classList.add("hidden"));
  $("decrypt-modal").addEventListener("click", (e) => {
    if (e.target === $("decrypt-modal")) $("decrypt-modal").classList.add("hidden");
  });

  $("modal-key-source").addEventListener("change", (e) => {
    const isSafe = e.target.value === "safe";
    $("modal-safe-group").classList.toggle("hidden", !isSafe);
    $("modal-manual-group").classList.toggle("hidden", isSafe);
  });

  $("modal-decrypt-btn").addEventListener("click", async () => {
    const body = { vault_item_id: state.modalItemId };
    if ($("modal-key-source").value === "safe") {
      body.key_safe_id = Number($("modal-safe-select").value);
    } else {
      body.password = $("modal-password").value;
    }
    try {
      const res = await apiFetch("/api/decrypt", { method: "POST", body });
      state.modalDecryptedResult = res;
      $("modal-preview-section").classList.remove("hidden");
      renderDecryptedPreview($("modal-preview-content"), res);
      showToast("Decryption verified & unlocked!", "success");
      loadStats();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("modal-download-plain-btn").addEventListener("click", () => {
    const res = state.modalDecryptedResult;
    if (!res) return;
    triggerDownloadFromBytes(base64ToUint8Array(res.plaintext_b64), res.original_filename, res.mime_type);
  });
}

// ==================== DECRYPT WORKBENCH ====================
function setupDecryptWorkbench() {
  const dz = $("wb-dropzone");
  const fi = $("wb-file-input");
  dz.addEventListener("click", () => fi.click());
  dz.addEventListener("dragover", (e) => {
    e.preventDefault();
    dz.classList.add("dragover");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", async (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    if (e.dataTransfer.files.length) {
      const f = e.dataTransfer.files[0];
      state.wbFileBytesB64 = await fileToBase64(f);
      $("wb-file-label").innerHTML = `Loaded: <strong>${escapeHtml(f.name)}</strong> (${formatBytes(f.size)})`;
    }
  });
  fi.addEventListener("change", async () => {
    if (fi.files.length) {
      const f = fi.files[0];
      state.wbFileBytesB64 = await fileToBase64(f);
      $("wb-file-label").innerHTML = `Loaded: <strong>${escapeHtml(f.name)}</strong> (${formatBytes(f.size)})`;
    }
  });

  $("wb-key-source").addEventListener("change", (e) => {
    const isSafe = e.target.value === "safe";
    $("wb-safe-group").classList.toggle("hidden", !isSafe);
    $("wb-manual-group").classList.toggle("hidden", isSafe);
  });

  $("workbench-decrypt-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const encB64 = $("wb-b64-input").value.trim() || state.wbFileBytesB64;
    if (!encB64) return showToast("Provide a .enc file or Base64 ciphertext.", "error");

    const body = { encrypted_b64: encB64 };
    if ($("wb-key-source").value === "safe") {
      body.key_safe_id = Number($("wb-safe-select").value);
    } else {
      body.password = $("wb-password").value;
    }

    try {
      const res = await apiFetch("/api/decrypt", { method: "POST", body });
      // Try UTF-8 preview if printable
      if (res.text_preview === null) {
        try {
          const decoded = new TextDecoder("utf-8", { fatal: true }).decode(base64ToUint8Array(res.plaintext_b64));
          res.text_preview = decoded;
        } catch (_) {
          // binary
        }
      }
      state.wbDecryptedResult = res;
      $("wb-result-box").classList.remove("hidden");
      renderDecryptedPreview($("wb-preview-area"), res);
      showToast("Payload decrypted successfully!", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("wb-download-btn").addEventListener("click", () => {
    const res = state.wbDecryptedResult;
    if (!res) return;
    triggerDownloadFromBytes(base64ToUint8Array(res.plaintext_b64), res.original_filename || "decrypted.bin", res.mime_type);
  });
}

// ==================== AUDIT LOG ====================
async function loadAuditLogs() {
  try {
    const data = await apiFetch("/api/audit");
    const box = $("audit-log-table");
    if (!data.logs.length) {
      box.innerHTML = `<div class="muted">No audit events recorded yet.</div>`;
      return;
    }
    box.innerHTML = data.logs
      .map(
        (l) => `
      <div class="log-row">
        <div>
          <span class="log-action">${escapeHtml(l.action)}</span>
          <strong>${escapeHtml(l.target)}</strong>
          <span class="muted"> — ${escapeHtml(l.details)}</span>
        </div>
        <span class="muted">${escapeHtml(l.created_at.replace("T", " ").replace("Z", ""))}</span>
      </div>
    `
      )
      .join("");
  } catch (err) {
    showToast(err.message, "error");
  }
}

// ==================== ADMIN PORTAL ====================
const adminState = {
  users: [],
  vaultItems: [],
  keys: [],
  logs: [],
};

function setupAdminPortal() {
  document.querySelectorAll("[data-admin-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.adminTab;
      document.querySelectorAll("[data-admin-tab]").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll(".admin-tab-pane").forEach((p) => p.classList.add("hidden"));
      $(`admin-tab-${tab}`).classList.remove("hidden");
    });
  });

  $("admin-refresh-all-btn").addEventListener("click", loadAdminAll);

  $("admin-create-user-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/admin/users", {
        method: "POST",
        body: {
          username: $("adm-new-username").value.trim(),
          email: $("adm-new-email").value.trim(),
          password: $("adm-new-password").value,
          role: $("adm-new-role").value,
        },
      });
      $("admin-create-user-form").reset();
      showToast("User account provisioned!", "success");
      await loadAdminAll();
    } catch (err) {
      showToast(err.message, "error");
    }
  });

  $("adm-vault-user-filter").addEventListener("change", loadAdminVault);
  $("adm-vault-type-filter").addEventListener("change", loadAdminVault);
  $("adm-keys-user-filter").addEventListener("change", loadAdminKeys);
  $("adm-audit-user-filter").addEventListener("change", loadAdminAudit);
  $("adm-audit-search").addEventListener("input", renderAdminAudit);
}

async function loadAdminAll() {
  if (!state.user || state.user.role !== "admin") return;
  try {
    const ov = await apiFetch("/api/admin/overview");
    const s = ov.stats;
    adminState.users = ov.users || [];

    $("adm-stat-users").textContent = s.total_users;
    $("adm-stat-users-sub").textContent = `${s.active_users} active • ${s.total_admins} admin(s)`;
    $("adm-stat-items").textContent = s.total_items;
    $("adm-stat-keys").textContent = s.total_keys;
    $("adm-stat-bytes").textContent = formatBytes(s.total_orig_bytes);
    $("adm-stat-logs").textContent = `${s.total_logs} audit events`;

    $("adm-type-breakdown").innerHTML = DATA_TYPES.map((dt) => {
      const info = s.by_type[dt.id] || { count: 0, bytes: 0 };
      return `
        <div class="datatype-tile" style="cursor:default;">
          <div class="dt-icon">${dt.icon}</div>
          <div class="dt-name">${dt.label}</div>
          <div class="dt-count">${info.count} items • ${formatBytes(info.bytes)}</div>
        </div>
      `;
    }).join("");

    populateAdminUserFilters();
    renderAdminUsers();
    await Promise.all([loadAdminVault(), loadAdminKeys(), loadAdminAudit()]);
  } catch (err) {
    showToast(err.message, "error");
  }
}

function populateAdminUserFilters() {
  const opts = `<option value="">All Users</option>` + adminState.users.map(
    (u) => `<option value="${u.id}">${escapeHtml(u.username)} (${escapeHtml(u.role)})</option>`
  ).join("");
  ["adm-vault-user-filter", "adm-keys-user-filter", "adm-audit-user-filter"].forEach((id) => {
    const el = $(id);
    if (el) {
      const prev = el.value;
      el.innerHTML = opts;
      if (prev) el.value = prev;
    }
  });
}

function renderAdminUsers() {
  const wrap = $("adm-users-list");
  if (!adminState.users.length) {
    wrap.innerHTML = `<div class="muted">No users found.</div>`;
    return;
  }
  wrap.innerHTML = `
    <table class="admin-table">
      <thead>
        <tr>
          <th>ID</th>
          <th>User</th>
          <th>Role</th>
          <th>Status</th>
          <th>Vault Items</th>
          <th>Keys</th>
          <th>Volume</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody>
        ${adminState.users.map((u) => {
          const isSelf = u.id === state.user.id;
          return `
            <tr>
              <td>#${u.id}</td>
              <td><strong>${escapeHtml(u.username)}</strong><br/><span class="muted">${escapeHtml(u.email)}</span></td>
              <td><span class="role-pill ${u.role === "admin" ? "role-admin" : "role-user"}">${escapeHtml(u.role)}</span></td>
              <td><span class="${u.is_active ? "status-active" : "status-suspended"}">${u.is_active ? "Active" : "Suspended"}</span></td>
              <td>${u.item_count}</td>
              <td>${u.key_count}</td>
              <td>${formatBytes(u.total_bytes)}</td>
              <td>
                <div class="row-actions">
                  ${!isSelf ? `
                    <button type="button" class="tactile-btn btn-xs" data-adm-role="${u.id}" data-next-role="${u.role === "admin" ? "user" : "admin"}">
                      ${u.role === "admin" ? "Demote" : "Make Admin"}
                    </button>
                    <button type="button" class="tactile-btn btn-xs" data-adm-active="${u.id}" data-next-active="${u.is_active ? 0 : 1}">
                      ${u.is_active ? "Suspend" : "Activate"}
                    </button>
                    <button type="button" class="tactile-btn btn-danger btn-xs" data-adm-del-user="${u.id}">🗑️</button>
                  ` : `<span class="muted">Current Session</span>`}
                </div>
              </td>
            </tr>
          `;
        }).join("")}
      </tbody>
    </table>
  `;

  wrap.querySelectorAll("[data-adm-role]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await apiFetch(`/api/admin/users/${btn.dataset.admRole}`, {
          method: "PATCH",
          body: { role: btn.dataset.nextRole },
        });
        showToast("User role updated.", "success");
        await loadAdminAll();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });

  wrap.querySelectorAll("[data-adm-active]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await apiFetch(`/api/admin/users/${btn.dataset.admActive}`, {
          method: "PATCH",
          body: { is_active: Number(btn.dataset.nextActive) },
        });
        showToast("Account status updated.", "info");
        await loadAdminAll();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });

  wrap.querySelectorAll("[data-adm-del-user]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await apiFetch(`/api/admin/users/${btn.dataset.admDelUser}`, { method: "DELETE" });
        showToast("User & all associated vault data deleted.", "info");
        await loadAdminAll();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });
}

async function loadAdminVault() {
  const uid = $("adm-vault-user-filter").value;
  const dtype = $("adm-vault-type-filter").value || "all";
  const qs = new URLSearchParams();
  if (uid) qs.set("user_id", uid);
  if (dtype) qs.set("type", dtype);
  const data = await apiFetch(`/api/admin/vault?${qs.toString()}`);
  adminState.vaultItems = data.items || [];
  renderAdminVault();
}

function renderAdminVault() {
  const container = $("adm-vault-list");
  if (!adminState.vaultItems.length) {
    container.innerHTML = `<div class="muted">No vault items found across selected filters.</div>`;
    return;
  }
  container.innerHTML = adminState.vaultItems.map((item) => {
    const dt = DATA_TYPES.find((d) => d.id === item.data_type) || { icon: "📦", label: item.data_type };
    return `
      <div class="vault-card">
        <div class="card-top">
          <span class="type-pill">${dt.icon} ${escapeHtml(dt.label)}</span>
          <span class="role-pill role-user">👤 ${escapeHtml(item.owner_username)}</span>
        </div>
        <div class="card-title">${escapeHtml(item.title)}</div>
        <div class="card-meta">
          Size: ${formatBytes(item.original_size)} → ${formatBytes(item.encrypted_size)}<br/>
          ${item.has_admin_escrow ? "🛡️ Admin Escrow Available" : "🔑 Manual Key Only"}<br/>
          Saved: ${escapeHtml(item.created_at.replace("T", " ").replace("Z", ""))}
        </div>
        <div class="fp-plate">FP: ${escapeHtml(item.key_fingerprint || "N/A")}</div>
        <div class="row-actions">
          <button type="button" class="tactile-btn btn-primary btn-xs" data-adm-decrypt="${item.id}" data-escrow="${item.has_admin_escrow}">🔓 Decrypt</button>
          <button type="button" class="tactile-btn btn-xs" data-adm-dl="${item.id}">⬇️ .enc</button>
          <button type="button" class="tactile-btn btn-danger btn-xs" data-adm-del-vault="${item.id}">🗑️</button>
        </div>
      </div>
    `;
  }).join("");

  container.querySelectorAll("[data-adm-decrypt]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const vid = Number(btn.dataset.admDecrypt);
      const hasEscrow = btn.dataset.escrow === "1";
      let body = { use_escrow: hasEscrow };
      if (!hasEscrow) {
        const pw = prompt("This item has no Admin Escrow key. Enter its decryption password:");
        if (!pw) return;
        body = { password: pw };
      }
      try {
        const res = await apiFetch(`/api/admin/vault/${vid}/decrypt`, { method: "POST", body });
        state.modalDecryptedResult = res;
        $("modal-item-title").textContent = `[ADMIN] ${res.title} (${res.owner_username})`;
        $("modal-item-meta").textContent = `${res.data_type.toUpperCase()} • ${formatBytes(res.size)}`;
        $("modal-unlock-section").classList.add("hidden");
        $("modal-preview-section").classList.remove("hidden");
        renderDecryptedPreview($("modal-preview-content"), res);
        $("decrypt-modal").classList.remove("hidden");
        showToast("Decrypted via Admin Portal!", "success");
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });

  container.querySelectorAll("[data-adm-dl]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const res = await apiFetch(`/api/admin/vault/${btn.dataset.admDl}/download`);
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `admin_vault_${btn.dataset.admDl}.enc`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1500);
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });

  container.querySelectorAll("[data-adm-del-vault]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await apiFetch(`/api/admin/vault/${btn.dataset.admDelVault}`, { method: "DELETE" });
        showToast("Vault item deleted by admin.", "info");
        await loadAdminAll();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });
}

async function loadAdminKeys() {
  const uid = $("adm-keys-user-filter").value;
  const qs = uid ? `?user_id=${encodeURIComponent(uid)}` : "";
  const data = await apiFetch(`/api/admin/keys${qs}`);
  adminState.keys = data.keys || [];
  renderAdminKeys();
}

function renderAdminKeys() {
  const container = $("adm-keys-list");
  if (!adminState.keys.length) {
    container.innerHTML = `<div class="muted">No saved keys found.</div>`;
    return;
  }
  container.innerHTML = adminState.keys.map((k) => `
    <div class="key-card">
      <div class="card-top">
        <span class="type-pill">🗝️ ${escapeHtml(k.category)}</span>
        <span class="role-pill role-user">👤 ${escapeHtml(k.owner_username)}</span>
      </div>
      <div class="card-title">${escapeHtml(k.label)}</div>
      <div class="fp-plate">SHA-256: ${escapeHtml(k.fingerprint)}</div>
      <div class="card-meta">${k.linked_items} linked item(s) • ${k.has_admin_escrow ? "Escrow Active" : "No Escrow"}</div>
      <div id="adm-revealed-${k.id}" class="revealed-secret hidden"></div>
      <div class="row-actions">
        <button type="button" class="tactile-btn btn-primary btn-xs" data-adm-rev-key="${k.id}">👁 Reveal</button>
        <button type="button" class="tactile-btn btn-xs" data-adm-copy-key="${k.id}">📋 Copy</button>
        <button type="button" class="tactile-btn btn-danger btn-xs" data-adm-del-key="${k.id}">🗑️</button>
      </div>
    </div>
  `).join("");

  container.querySelectorAll("[data-adm-rev-key]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const kid = btn.dataset.admRevKey;
      const box = $(`adm-revealed-${kid}`);
      if (!box.classList.contains("hidden")) {
        box.classList.add("hidden");
        box.textContent = "";
        return;
      }
      try {
        const res = await apiFetch(`/api/admin/keys/${kid}/reveal`, { method: "POST", body: {} });
        box.textContent = res.secret_key;
        box.classList.remove("hidden");
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });

  container.querySelectorAll("[data-adm-copy-key]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const res = await apiFetch(`/api/admin/keys/${btn.dataset.admCopyKey}/reveal`, { method: "POST", body: {} });
        await navigator.clipboard.writeText(res.secret_key);
        showToast("Escrowed key copied to clipboard!", "success");
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });

  container.querySelectorAll("[data-adm-del-key]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        await apiFetch(`/api/admin/keys/${btn.dataset.admDelKey}`, { method: "DELETE" });
        showToast("Key deleted by admin.", "info");
        await loadAdminAll();
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });
}

async function loadAdminAudit() {
  const uid = $("adm-audit-user-filter").value;
  const qs = uid ? `?user_id=${encodeURIComponent(uid)}` : "";
  const data = await apiFetch(`/api/admin/audit${qs}`);
  adminState.logs = data.logs || [];
  renderAdminAudit();
}

function renderAdminAudit() {
  const q = $("adm-audit-search").value.trim().toLowerCase();
  const logs = adminState.logs.filter((l) => {
    if (!q) return true;
    return (
      l.action.toLowerCase().includes(q) ||
      l.target.toLowerCase().includes(q) ||
      l.details.toLowerCase().includes(q) ||
      l.owner_username.toLowerCase().includes(q)
    );
  });
  const box = $("adm-audit-list");
  if (!logs.length) {
    box.innerHTML = `<div class="muted">No audit events match filter.</div>`;
    return;
  }
  box.innerHTML = logs.map((l) => `
    <div class="log-row">
      <div>
        <span class="role-pill role-user" style="margin-right:6px;">${escapeHtml(l.owner_username)}</span>
        <span class="log-action">${escapeHtml(l.action)}</span>
        <strong>${escapeHtml(l.target)}</strong>
        <span class="muted"> — ${escapeHtml(l.details)}</span>
      </div>
      <span class="muted">${escapeHtml(l.created_at.replace("T", " ").replace("Z", ""))}</span>
    </div>
  `).join("");
}

async function checkAdminSetupStatus() {
  try {
    const res = await apiFetch("/api/auth/setup-status");
    const needsSetup = Boolean(res.needs_admin_setup);
    $("admin-setup-form").classList.toggle("hidden", !needsSetup);
    $("auth-tabs").classList.toggle("hidden", needsSetup);
    $("login-form").classList.toggle("hidden", needsSetup);
    $("register-form").classList.add("hidden");
  } catch (_) {
    // ignore
  }
}

// ==================== BOOTSTRAP ====================
async function init() {
  setupAuthUI();
  setupNavigation();
  setupEncryptView();
  setupVaultView();
  setupKeySafeView();
  setupModal();
  setupDecryptWorkbench();
  setupAdminPortal();
  $("refresh-audit-btn").addEventListener("click", loadAuditLogs);

  if (state.token) {
    try {
      const me = await apiFetch("/api/auth/me");
      state.user = me.user;
      await enterApp();
      return;
    } catch (_) {
      handleForceLogout();
    }
  }
  await checkAdminSetupStatus();
}

document.addEventListener("DOMContentLoaded", init);
