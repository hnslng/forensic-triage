const $ = (id) => document.getElementById(id);

// ---------------------------------------------------------------------------
// Alpha 87 web unlock: every /api request carries the session cookie; state
// changing requests add the session-bound CSRF header and JSON type. While the
// interface is locked, API calls wait for the unlock instead of failing.
// ---------------------------------------------------------------------------
const nativeFetch = window.fetch.bind(window);
const authState = { unlocked: false, csrf: "" };
let authWaiters = [];
const lockedGets = new Map();
// Only real operation of the dashboard keeps a session alive; polling alone does not.
const ACTIVITY_WINDOW_MS = 60000;
const LOCK_NOTICE_KEY = "triagebox-lock-notice";
let lastOperatorInput = Date.now();
["pointerdown", "keydown", "wheel", "touchstart", "pointermove"].forEach((type) =>
  window.addEventListener(type, () => { lastOperatorInput = Date.now(); }, { capture: true, passive: true }));
function operatorIsActive() { return Date.now() - lastOperatorInput < ACTIVITY_WINDOW_MS; }
function lockNotice() {
  try { return JSON.parse(window.sessionStorage.getItem(LOCK_NOTICE_KEY) || "null"); } catch (_) { return null; }
}
function setLockNotice(value) {
  try {
    if (value) window.sessionStorage.setItem(LOCK_NOTICE_KEY, JSON.stringify(value));
    else window.sessionStorage.removeItem(LOCK_NOTICE_KEY);
  } catch (_) { /* private mode: the lock screen still works without the notice */ }
}
function setBackgroundInert(locked) {
  const shell = document.querySelector("main.shell");
  if (shell) shell.inert = locked;
}
function apiPathOf(input) {
  try {
    const url = new URL(typeof input === "string" ? input : input.url, window.location.href);
    return url.origin === window.location.origin && url.pathname.startsWith("/api/") ? url.pathname : null;
  } catch (_) { return null; }
}
function waitForUnlock() {
  return authState.unlocked ? Promise.resolve() : new Promise((resolve) => authWaiters.push(resolve));
}
function showUnlock(message = "", isError = false) {
  const overlay = $("unlockOverlay");
  if (!overlay) return;
  document.querySelectorAll("dialog[open]").forEach((dialog) => dialog.close());
  setBackgroundInert(true);
  overlay.hidden = false;
  $("unlockMessage").textContent = message;
  $("unlockMessage").classList.toggle("error", isError);
  $("unlockSubmit").disabled = false;
  window.setTimeout(() => $("unlockPassphrase")?.focus(), 0);
}
function markUnlocked(csrf) {
  authState.unlocked = true;
  authState.csrf = csrf || "";
  if (typeof evaluationContext !== "undefined" && evaluationContext) evaluationContext.csrf_token = authState.csrf;
  const overlay = $("unlockOverlay");
  if (overlay) overlay.hidden = true;
  setBackgroundInert(false);
  setLockNotice(null);
  const waiters = authWaiters;
  authWaiters = [];
  waiters.forEach((resolve) => resolve());
}
function markLocked(message = "", isError = false, manual = false) {
  const hadData = authState.unlocked;
  authState.unlocked = false;
  authState.csrf = "";
  if (!hadData) { showUnlock(message, isError); return; }
  // Case data must not stay in the page behind the lock screen: reload it empty.
  setLockNotice({ message, isError, manual });
  document.documentElement.style.visibility = "hidden";
  window.location.reload();
}
async function guardedFetch(input, init = {}) {
  const path = apiPathOf(input);
  if (!path || path.startsWith("/api/auth/")) return nativeFetch(input, init);
  const method = String(init.method || "GET").toUpperCase();
  if (!authState.unlocked) {
    if (method === "GET") {
      const key = String(typeof input === "string" ? input : input.url);
      if (!lockedGets.has(key)) {
        lockedGets.set(key, waitForUnlock().then(() => { lockedGets.delete(key); return guardedFetch(input, init); }));
      }
      return lockedGets.get(key).then((response) => response.clone());
    }
    // An action requested while locked is dropped, never executed later.
    return new Response(JSON.stringify({ error: "TRIAGE//BOX ist gesperrt. Aktion nicht ausgeführt.", auth_required: true }),
      { status: 401, headers: { "Content-Type": "application/json" } });
  }
  const headers = new Headers(init.headers || {});
  if (operatorIsActive()) headers.set("X-Triage-Activity", "1");
  let options = { ...init, headers, credentials: "same-origin" };
  if (method !== "GET" && method !== "HEAD") {
    if (!headers.has("X-Triage-CSRF")) headers.set("X-Triage-CSRF", authState.csrf);
    if (!headers.has("Content-Type")) headers.set("Content-Type", "application/json");
    if (init.body === undefined || init.body === null) options = { ...options, body: "{}" };
  }
  const response = await nativeFetch(input, options);
  if (response.status === 401) {
    const data = await response.clone().json().catch(() => ({}));
    if (data.auth_required) {
      markLocked(data.auth_state === "expired" ? "Sitzung abgelaufen." : "", data.auth_state === "expired");
      if (method === "GET") return guardedFetch(input, init);
    }
  }
  return response;
}
window.fetch = guardedFetch;
async function initAuth() {
  try {
    const response = await nativeFetch("/api/auth/status", { cache: "no-store", credentials: "same-origin" });
    const data = await response.json();
    const notice = lockNotice();
    // A manual lock stays locked even if the logout request did not reach the box.
    if (response.ok && data.authenticated && !notice?.manual) { markUnlocked(data.csrf_token); return; }
    if (data.configured === false) markLocked("Web-Entsperrung ist am Gerät noch nicht eingerichtet.", true);
    else markLocked(notice?.message || "", Boolean(notice?.isError));
  } catch (_) {
    markLocked("TRIAGE//BOX nicht erreichbar.", true);
  }
}
async function submitUnlock(event) {
  event.preventDefault();
  const input = $("unlockPassphrase");
  if (!input.value) { showUnlock("Passphrase eingeben.", true); return; }
  $("unlockSubmit").disabled = true;
  $("unlockMessage").textContent = "PRÜFE …";
  $("unlockMessage").classList.remove("error");
  try {
    const response = await nativeFetch("/api/auth/login", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ passphrase: input.value }),
    });
    const data = await response.json().catch(() => ({}));
    input.value = "";
    if (!response.ok) throw new Error(data.error || "Entsperrung fehlgeschlagen.");
    markUnlocked(data.csrf_token);
  } catch (error) {
    showUnlock(error.message, true);
  }
}
async function lockSession() {
  try { await guardedFetch("/api/auth/logout", { method: "POST" }); } catch (_) { /* locked locally anyway */ }
  markLocked("Oberfläche gesperrt.", false, true);
}
setBackgroundInert(true);
document.addEventListener("DOMContentLoaded", () => {
  $("unlockForm")?.addEventListener("submit", submitUnlock);
  $("lockSession")?.addEventListener("click", lockSession);
});
initAuth();
let analysisData = null;
let analysisRecord = null;
let selectedEvaluation = "";
let analysisRevision = 0;
let evaluationContext = null;
let evaluationContextPromise = null;
const SVG_ICONS = {
  settings: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`,
  power: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/></svg>`,
  refresh: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21.5 2v6h-6M2.5 22v-6h6M2 11.5a10 10 0 0 1 18.8-4.3M22 12.5a10 10 0 0 1-18.8 4.3"/></svg>`,
  start: `<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><polygon points="5 3 19 12 5 21 5 3"/></svg>`,
  stop: `<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><rect x="6" y="6" width="12" height="12"/></svg>`,
  eject: `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 15V3m0 0L5 10m7-7l7 7M3 21h18"/></svg>`,
  bolt: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>`,
  plus: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>`,
};
const ICON_TEXT = (svg) => `<span class="icon-text" aria-hidden="true">${svg}</span>`;
let devices = [];
let deviceDiscoveryError = "";
const deviceStates = new Map();
const deviceErrors = new Map();
const runningPaths = new Set();
const cancelStates = new Map(); // device path -> "armed" | "requested"
let quarantinedPaths = new Set();
let savingPaths = new Set();  // sightings whose partial result is being stored
let batchTotal = 0;
let batchDone = 0;
let autoStartTimer = null;
let currentCaseMedia = [];
let currentCaseAttempts = [];
let currentQuality = "unknown";
let currentMediaId = null;
let currentDecision = null;
let currentIsPhone = false;
let confirmedOnlineSerials = new Set();
let devicePresenceInitialized = false;
let decisionQueueTimer = null;
let decisionQueueDeferred = false;
let returnToDecisionQueue = false;
let inventoryTreeMediaId = null;
let inventoryListState = null;
let mediaViewRevision = 0;
let inventoryViewRevision = 0;
let caseLoadRevision = 0;
const inventoryRequests = new WeakMap();
let caseHistorySignature = "";
let knownCases = [];
let activeCaseNumber = null;
let activeCasePeriod = null;
let periodFieldsCase = null;
let periodLoadError = false;
let deleteTargetCaseNumber = null;
let activeOperator = "";
let profileKeywords = [];
let selectedKeywords = new Set();
let profileReady = false;
let availableProfiles = [];
const profileDetails = new Map();
const selectedByProfile = new Map();
let activeProfileIds = new Set();
let profilesInitialized = false;
let keywordDraft = [];
let draftSelectedKeywords = new Set();
let profileEditorId = "default";
let profileDetailId = null;
let profileDetailDraft = [];
let profileDetailSelected = new Set();
let profileDetailDirty = false;
let catalogState = null;
let catalogDefaults = null;
let catalogBusy = false;
let catalogDirty = false;
let catalogSelectedCategory = null;
let catalogDetailDraftName = "";
let catalogDetailDraftExtensions = "";
let catalogDetailDirty = false;
let settingsRevision = 0;
let cryptoState = null;
let bundledCryptoRules = { app_rules: [], file_rules: [], backup_rules: [] };
let cryptoDirty = false;
let cryptoBusy = false;
let detectionState = null;
let detectionDirty = false;
let detectionBusy = false;
let detectionSection = "crypto";
let detectionSelectedRuleId = null;
let detectionEditedRule = null;
let detectionDeletedRuleIds = new Set();
let detectionPendingEditorRule = null;
const detectionSectionLabels = {
  crypto: "KRYPTO-APPS",
  banking: "BANKING & FINANZEN",
  backups: "GERÄTE-BACKUPS",
  files: "DATEIHINWEISE",
};
const detectionKindForSection = {
  crypto: "app_rules",
  banking: "app_rules",
  backups: "backup_rules",
  files: "file_rules",
};

// Tooltip registry: maps help text to the trigger element and global tooltip layer.
let activeTooltipTrigger = null;
let activeTooltipText = "";

function showTooltip(trigger, text) {
  activeTooltipTrigger = trigger;
  activeTooltipText = text;
  const layer = $("settingsTooltipLayer");
  if (!layer) return;
  layer.textContent = text;
  layer.classList.add("visible");
  positionTooltip();
  layer.setAttribute("aria-hidden", "false");
}

function hideTooltip() {
  activeTooltipTrigger = null;
  activeTooltipText = "";
  const layer = $("settingsTooltipLayer");
  if (!layer) return;
  layer.classList.remove("visible");
  layer.setAttribute("aria-hidden", "true");
}

function positionTooltip() {
  const layer = $("settingsTooltipLayer");
  if (!layer || !activeTooltipTrigger) return;
  const rect = activeTooltipTrigger.getBoundingClientRect();
  const layerRect = layer.getBoundingClientRect();
  const margin = 8;
  let top = rect.top - layerRect.height - margin;
  let below = false;
  if (top < margin) {
    top = rect.bottom + margin;
    below = true;
  }
  let left = rect.left + rect.width / 2 - layerRect.width / 2;
  left = Math.max(margin, Math.min(left, window.innerWidth - layerRect.width - margin));
  layer.style.top = `${top}px`;
  layer.style.left = `${left}px`;
  layer.classList.toggle("tooltip-below", below);
}

function tooltip(text) {
  return `<button type="button" class="info-tooltip" aria-label="Hilfe" data-tooltip="${escapeHtml(text)}">?</button>`;
}

function initTooltips(root) {
  for (const trigger of root.querySelectorAll("[data-tooltip]")) {
    trigger.addEventListener("mouseenter", () => showTooltip(trigger, trigger.dataset.tooltip));
    trigger.addEventListener("mouseleave", hideTooltip);
    trigger.addEventListener("focus", () => showTooltip(trigger, trigger.dataset.tooltip));
    trigger.addEventListener("blur", hideTooltip);
    trigger.addEventListener("click", (event) => {
      event.preventDefault();
      if (activeTooltipTrigger === trigger) {
        hideTooltip();
      } else {
        showTooltip(trigger, trigger.dataset.tooltip);
      }
    });
  }
}
const appCategoryLabels = {
  wallet: "SELF-CUSTODY WALLETS", hardware_wallet: "HARDWARE-WALLETS",
  exchange: "KRYPTOBÖRSEN / BROKER", portfolio: "STEUER / PORTFOLIO",
  payment: "KRYPTO-ZAHLUNGSDIENSTE", market: "KURSE / MARKT",
  messenger: "MESSENGER", cloud: "CLOUDSPEICHER", banking: "BANKING / FINANZEN",
  other: "SONSTIGE APPS",
};
const cryptoCategories = new Set(["wallet", "hardware_wallet", "exchange", "portfolio", "payment", "market"]);
let updateState = { state: "unknown", message: "UPDATE NOCH NICHT GEPRÜFT" };
let updateActionInProgress = null;
const UPDATE_DIALOG_RESTORE_KEY = "triagebox-update-dialog";
let powerState = { state: "unknown", label: "STROMSTATUS UNBEKANNT" };
let pendingPowerAction = null;
let powerActionInProgress = false;
let serverActiveCase = null;
let caseSessionTransition = false;
let startOverlayReady = false;
const wait = (milliseconds) => new Promise((resolve) => window.setTimeout(resolve, milliseconds));
const rememberUpdateDialog = () => sessionStorage.setItem(UPDATE_DIALOG_RESTORE_KEY, "1");
const forgetUpdateDialog = () => sessionStorage.removeItem(UPDATE_DIALOG_RESTORE_KEY);
const isUpdateBusy = () => Boolean(updateActionInProgress) || ["checking", "installing"].includes(updateState.state);
const formatReleaseVersion = (value) => {
  const match = String(value || "").match(/^(\d+\.\d+\.\d+)a(\d+)$/);
  return match ? `v${match[1]}-alpha.${match[2]}` : String(value || "—");
};
const formatBytes = (bytes) => {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = Number(bytes || 0), unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
  return `${value.toLocaleString("de-AT", { maximumFractionDigits: 1 })} ${units[unit]}`;
};
const escapeHtml = (value) => String(value ?? "").replace(/[&<>'"]/g, (char) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;",
}[char]));

function setSystemState(text, state = activeCaseNumber ? "ready" : "locked") {
  $("systemState").textContent = text;
  $("systemStatus").classList.remove("locked", "error", "busy");
  if (state !== "ready") $("systemStatus").classList.add(state);
}

function updateStartOverlay() {
  const overlay = $("startOverlay");
  if (!overlay) return;
  const hasCase = Boolean(activeCaseNumber || serverActiveCase?.case_number);
  if (hasCase) {
    startOverlayReady = true;
    overlay.hidden = true;
    return;
  }
  // Wait until the first server status has been loaded so the overlay does not
  // flash briefly when the page reloads with an active case on the server.
  overlay.hidden = !startOverlayReady;
}

function powerBlockedReason() {
  const activeCase = activeCaseNumber || serverActiveCase?.case_number;
  if (runningPaths.size) return "LAUFENDEN SCAN ZUERST ABSCHLIESSEN";
  if (updateActionInProgress || ["checking", "installing"].includes(updateState.state)) return "LAUFENDES UPDATE ZUERST ABSCHLIESSEN";
  if (activeCase) return `FALL ${activeCase} ZUERST BEENDEN`;
  return "";
}

function renderPowerState(value = {}) {
  powerState = { ...powerState, ...value };
  const state = ["ok", "warning", "danger"].includes(powerState.state) ? powerState.state : "unknown";
  const label = powerState.label || "STROMSTATUS UNBEKANNT";
  const health = $("powerHealth");
  health.className = `power-health ${state}`;
  health.hidden = !["warning", "danger"].includes(state);
  health.innerHTML = SVG_ICONS.bolt;
  health.title = state === "danger"
    ? `${label} · Stromversorgung jetzt prüfen`
    : `${label} · seit dem letzten Systemstart gespeichert`;
  health.setAttribute("aria-label", `Warnung Stromversorgung: ${health.title}`);
  const blocked = powerBlockedReason();
  for (const button of $("powerActions").querySelectorAll("button")) button.disabled = Boolean(blocked) || powerActionInProgress;
  if (!pendingPowerAction && !powerActionInProgress) $("powerMessage").textContent = blocked;
}

function openPowerDialog() {
  pendingPowerAction = null;
  $("powerConfirmation").hidden = true;
  $("powerActions").hidden = false;
  renderPowerState(powerState);
  if (!$("powerModal").open) $("powerModal").showModal();
}

function choosePowerAction(action) {
  const blocked = powerBlockedReason();
  if (blocked || powerActionInProgress) {
    $("powerMessage").textContent = blocked;
    return;
  }
  pendingPowerAction = action;
  const shutdown = action === "poweroff";
  $("powerConfirmation").classList.toggle("shutdown", shutdown);
  $("powerConfirmationText").textContent = shutdown
    ? "TRIAGE//BOX WIRKLICH HERUNTERFAHREN?"
    : "TRIAGE//BOX WIRKLICH NEU STARTEN?";
  $("confirmPowerAction").textContent = shutdown ? "JA, HERUNTERFAHREN" : "JA, NEU STARTEN";
  $("powerActions").hidden = true;
  $("powerConfirmation").hidden = false;
  $("powerMessage").textContent = "";
}

async function confirmPowerAction() {
  if (!pendingPowerAction || powerActionInProgress) return;
  const action = pendingPowerAction;
  powerActionInProgress = true;
  $("confirmPowerAction").disabled = true;
  $("cancelPowerAction").disabled = true;
  $("powerMessage").textContent = action === "poweroff"
    ? "SYSTEM WIRD SICHER HERUNTERGEFAHREN …"
    : "SYSTEM WIRD NEU GESTARTET …";
  try {
    const response = await fetch("/api/system/power", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action, confirmation: action }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Systemaktion nicht möglich");
    $("powerConfirmation").hidden = true;
    $("powerMessage").textContent = action === "poweroff"
      ? "HERUNTERFAHREN GESTARTET · NACH DEM ABSCHALTEN KANN DIE STROMVERSORGUNG GETRENNT WERDEN"
      : "NEUSTART GESTARTET · OBERFLÄCHE IST GLEICH KURZ NICHT ERREICHBAR";
  } catch (error) {
    powerActionInProgress = false;
    pendingPowerAction = null;
    $("confirmPowerAction").disabled = false;
    $("cancelPowerAction").disabled = false;
    $("powerConfirmation").hidden = true;
    $("powerActions").hidden = false;
    $("powerMessage").textContent = `FEHLER: ${error.message}`;
    renderPowerState(powerState);
  }
}

function renderUpdateState(value = {}) {
  updateState = { ...updateState, ...value };
  const state = updateState.state || "unknown";
  const available = updateState.available_version || "";
  const statusLabels = {
    current: "✓ AKTUELL",
    installed: "✓ AKTUELL",
    checking: "PRÜFUNG LÄUFT …",
    installing: "UPDATE WIRD INSTALLIERT …",
    error: "UPDATE FEHLGESCHLAGEN",
    unknown: "NOCH NICHT GEPRÜFT",
  };
  $("updateStatus").textContent = state === "available" && available
    ? `UPDATE VERFÜGBAR · ${formatReleaseVersion(available)}`
    : statusLabels[state] || updateState.message || "NOCH NICHT GEPRÜFT";
  $("updateCurrentVersion").textContent = formatReleaseVersion(updateState.current_version);
  $("systemVersion").textContent = formatReleaseVersion(updateState.current_version);
  $("updateCheckedAt").textContent = updateState.updated_at
    ? new Date(updateState.updated_at).toLocaleString("de-AT")
    : "—";
  // The status line is fully state-driven: after a finished install it simply
  // returns to "AKTUELL". No permanent historic success banner is kept.
  $("settingsUpdatesTab").classList.toggle("update-available", state === "available");
  const installAction = state === "available" || state === "installing" || updateActionInProgress === "install";
  $("updateCheck").hidden = installAction;
  $("updateInstall").hidden = !installAction;
  $("updateCheckLabel").textContent = state === "checking" || updateActionInProgress === "check" ? "PRÜFE …" : "JETZT PRÜFEN";
  $("updateInstall").textContent = state === "installing" || updateActionInProgress === "install"
    ? "INSTALLIERE …"
    : available ? `UPDATE INSTALLIEREN · ${formatReleaseVersion(available)}` : "UPDATE INSTALLIEREN";
  const activeCase = activeCaseNumber || serverActiveCase?.case_number;
  const actionRunning = isUpdateBusy();
  $("updateModal").classList.toggle("update-busy", actionRunning);
  $("closeSettings").disabled = actionRunning || catalogBusy;
  $("updateProgress").hidden = !actionRunning;
  $("updateProgress").classList.toggle("checking", state === "checking");
  $("updateProgressLabel").textContent = state === "checking" ? "FREIGEGEBENE VERSION WIRD GEPRÜFT …"
    : updateActionInProgress === "offline" ? "PAKET WIRD ÜBERTRAGEN UND GEPRÜFT …" : "UPDATE WIRD VORBEREITET UND GETESTET …";
  $("updateInstall").disabled = Boolean(activeCase) || runningPaths.size > 0 || actionRunning || caseSessionTransition;
  $("updateStopCase").hidden = !activeCase && !caseSessionTransition;
  $("updateStopCase").disabled = runningPaths.size > 0 || actionRunning || caseSessionTransition;
  $("updateStopCase").textContent = caseSessionTransition ? "FALL WIRD BEENDET …" : `FALL ${activeCase || ""} BEENDEN`;
  $("updateCheck").disabled = actionRunning;
  $("offlineUpdateFile").disabled = Boolean(activeCase) || runningPaths.size > 0 || actionRunning || caseSessionTransition;
  $("offlineUpdateInstall").disabled = $("offlineUpdateFile").disabled || !$("offlineUpdateFile").files.length;
  if (["installed", "current"].includes(state) && $("offlineUpdateMessage").textContent.startsWith("FEHLER:")) {
    $("offlineUpdateMessage").textContent = "";
  }
  if (!updateActionInProgress) {
    if (caseSessionTransition) {
      $("updateActionMessage").textContent = "FALL WIRD BEENDET …";
    } else if (state === "error") {
      // Keep the concrete failure text set by the requesting action.
    } else if (activeCase && runningPaths.size > 0) {
      $("updateActionMessage").textContent = "FALL KANN NACH ABSCHLUSS DES LAUFENDEN SCANS BEENDET WERDEN";
    } else if (state === "available" && activeCase) {
      $("updateActionMessage").textContent = `FALL ${activeCase} ZUERST BEENDEN`;
    } else if (state === "available" && runningPaths.size > 0) {
      $("updateActionMessage").textContent = "LAUFENDEN SCAN ZUERST ABSCHLIESSEN";
    } else {
      $("updateActionMessage").textContent = "";
    }
  }
}

async function waitForUpdateResult(action) {
  const startedAt = Date.now();
  const timeout = action === "check" ? 30000 : 15 * 60 * 1000;
  let workerObserved = false;
  while (Date.now() - startedAt < timeout) {
    await wait(action === "check" ? 700 : 1000);
    try {
      const response = await fetch("/api/updates", { cache: "no-store" });
      if (!response.ok) continue;
      const data = await response.json();
      const state = data.update?.state || "unknown";
      const workerRunning = Boolean(data.jobs?.[action]);
      const stateRunning = state === "checking" || state === "installing";
      workerObserved ||= workerRunning || stateRunning;
      if (workerRunning || stateRunning) {
        renderUpdateState(data.update || {});
        $("updateActionMessage").textContent = action === "check"
          ? "FREIGEGEBENE VERSION WIRD GEPRÜFT …"
          : "UPDATE WIRD SICHER VORBEREITET · DIENSTSTART ABWARTEN …";
        continue;
      }
      // systemctl starts asynchronously. Do not accept a stale previous result
      // before the worker has had a chance to write its new state.
      if (!workerObserved && Date.now() - startedAt < 2500) continue;
      renderUpdateState(data.update || {});
      $("updateActionMessage").textContent = "";
      return state;
    } catch (_) {
      // During installation the web service restarts briefly. Keep polling.
    }
  }
  throw new Error(action === "check"
    ? "PRÜFUNG DAUERT LÄNGER ALS 30 SEKUNDEN"
    : "INSTALLATION HAT INNERHALB VON 15 MINUTEN KEIN ERGEBNIS GELIEFERT");
}

async function requestUpdate(action) {
  if (updateActionInProgress || caseSessionTransition) return;
  const activeCase = activeCaseNumber || serverActiveCase?.case_number;
  if (action === "install" && activeCase) {
    $("updateActionMessage").textContent = `FALL ${activeCase} ZUERST BEENDEN`;
    return;
  }
  if (action === "install" && runningPaths.size > 0) {
    $("updateActionMessage").textContent = "LAUFENDEN SCAN ZUERST ABSCHLIESSEN";
    return;
  }
  if (action === "install" && !window.confirm("Update jetzt installieren? Der Dienst wird kurz neu gestartet.")) return;
  if (action === "install") rememberUpdateDialog();
  const previousUpdateState = { ...updateState };
  updateActionInProgress = action;
  renderUpdateState({
    state: action === "check" ? "checking" : "installing",
    message: action === "check" ? "UPDATE WIRD GEPRÜFT" : "UPDATE WIRD VORBEREITET",
  });
  $("updateActionMessage").textContent = action === "check"
    ? "PRÜFUNG WIRD GESTARTET …"
    : "INSTALLATION WIRD GESTARTET …";
  try {
    const response = await fetch(`/api/updates/${action}`, {
      method: "POST",
      body: JSON.stringify(action === "install" ? { confirmation: "install" } : {}),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Update-Aktion nicht möglich");
    const result = await waitForUpdateResult(action);
    if (action === "install" && result === "installed") {
      $("updateActionMessage").textContent = "UPDATE INSTALLIERT · OBERFLÄCHE WIRD NEU GELADEN …";
      await wait(1000);
      window.location.reload();
    }
  } catch (error) {
    if (action === "install") forgetUpdateDialog();
    renderUpdateState({ ...previousUpdateState, state: "error" });
    $("updateActionMessage").textContent = `FEHLER: ${error.message}`;
  } finally {
    updateActionInProgress = null;
    renderUpdateState(updateState);
  }
}

function uploadOfflinePackage(file) {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest();
    request.open("POST", "/api/updates/offline");
    request.setRequestHeader("Content-Type", "application/octet-stream");
    request.setRequestHeader("X-Triage-CSRF", authState.csrf);
    request.setRequestHeader("X-Triage-Activity", "1");
    request.setRequestHeader("X-Triage-Confirm", "offline-update");
    request.upload.addEventListener("progress", (event) => {
      if (!event.lengthComputable) return;
      const percent = Math.min(100, Math.round((event.loaded / event.total) * 100));
      $("offlineUpdateMessage").textContent = `PAKET WIRD ÜBERTRAGEN · ${percent} %`;
      $("updateProgressLabel").textContent = `PAKET WIRD ÜBERTRAGEN · ${percent} %`;
    });
    request.addEventListener("load", () => {
      let data = {};
      try { data = JSON.parse(request.responseText || "{}"); } catch (_) { /* handled below */ }
      if (request.status < 200 || request.status >= 300) {
        reject(new Error(data.error || `UPLOAD FEHLGESCHLAGEN (${request.status})`));
      } else {
        resolve(data);
      }
    });
    request.addEventListener("error", () => reject(new Error("VERBINDUNG BEIM UPLOAD UNTERBROCHEN")));
    request.addEventListener("abort", () => reject(new Error("UPLOAD ABGEBROCHEN")));
    request.send(file);
  });
}

async function installOfflineUpdate() {
  if (updateActionInProgress || caseSessionTransition) return;
  const file = $("offlineUpdateFile").files[0];
  const activeCase = activeCaseNumber || serverActiveCase?.case_number;
  if (!file) return;
  if (activeCase) { $("offlineUpdateMessage").textContent = `FALL ${activeCase} ZUERST BEENDEN`; return; }
  if (runningPaths.size) { $("offlineUpdateMessage").textContent = "LAUFENDEN SCAN ZUERST ABSCHLIESSEN"; return; }
  if (!file.name.toLowerCase().endsWith(".tbu")) {
    $("offlineUpdateMessage").textContent = "BITTE EIN .TBU-UPDATEPAKET AUSWÄHLEN";
    return;
  }
  if (!window.confirm("Signiertes Offline-Update hochladen und installieren? Der Dienst wird kurz neu gestartet.")) return;
  rememberUpdateDialog();
  const previousUpdateState = { ...updateState };
  updateActionInProgress = "offline";
  renderUpdateState({ state: "installing", message: "OFFLINE-UPDATE WIRD ÜBERTRAGEN" });
  $("offlineUpdateMessage").textContent = "PAKET WIRD ÜBERTRAGEN · 0 %";
  try {
    await uploadOfflinePackage(file);
    $("offlineUpdateMessage").textContent = "SIGNATUR, VERSION UND SELBSTTEST WERDEN GEPRÜFT …";
    const result = await waitForUpdateResult("offline");
    if (result !== "installed") throw new Error(updateState.message || "OFFLINE-UPDATE NICHT INSTALLIERT");
    $("offlineUpdateMessage").textContent = "OFFLINE-UPDATE INSTALLIERT · OBERFLÄCHE WIRD NEU GELADEN …";
    await wait(1000);
    window.location.reload();
  } catch (error) {
    forgetUpdateDialog();
    renderUpdateState({ ...previousUpdateState, state: "error" });
    $("offlineUpdateMessage").textContent = `FEHLER: ${error.message}`;
  } finally {
    updateActionInProgress = null;
    renderUpdateState(updateState);
  }
}

function openAuftrag() {
  if (!$("auftragModal").open) $("auftragModal").showModal();
}

const nestedAuftragDialogs = ["caseArchiveModal", "deleteModal"];

function syncAuftragBackdrop() {
  const nestedOpen = nestedAuftragDialogs.some((id) => $(id).open);
  $("auftragModal").classList.toggle("nested-open", $("auftragModal").open && nestedOpen);
  $("caseArchiveModal").classList.toggle("nested-open", $("caseArchiveModal").open && $("deleteModal").open);
  $("settingsModal").classList.toggle("nested-open", false);
}

function openNestedAuftragDialog(id) {
  const dialog = $(id);
  if (!dialog.open) dialog.showModal();
  syncAuftragBackdrop();
}

function updateKeywordSummary() {
  const uniqueKeywords = (values) => {
    const seen = new Set();
    return values.filter((value) => {
      const key = value.toLocaleLowerCase("de");
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  };
  profileKeywords = uniqueKeywords([...activeProfileIds].flatMap((id) => profileDetails.get(id)?.keywords || []));
  selectedKeywords = new Set(uniqueKeywords([...activeProfileIds].flatMap((id) => [...(selectedByProfile.get(id) || new Set(profileDetails.get(id)?.keywords || []))])));
  $("keywordSelectionCount").textContent = `${selectedKeywords.size} AKTIV`;
  $("dockKeywordCount").textContent = `${selectedKeywords.size} STICHWÖRTER`;
  const names = [...activeProfileIds].map((id) => profileDetails.get(id)?.name).filter(Boolean);
  $("dockProfiles").textContent = names.length ? names.join(" + ").toUpperCase() : "KEIN SUCHPROFIL";
}

function keywordSearchQuery() {
  const input = $("profileDetailSearch");
  return input ? input.value.trim().toLocaleLowerCase("de") : "";
}

// Renders only the visible keyword table. Filtering is a pure UI filter over
// the current draft; it never changes stored data or the scan selection.
function renderKeywordOptions() {
  const container = $("profileDetailOptions");
  if (!container) return;
  const query = keywordSearchQuery();
  const visible = query
    ? keywordDraft.filter((keyword) => keyword.toLocaleLowerCase("de").includes(query))
    : keywordDraft;
  container.innerHTML = visible.map((keyword) => `<label class="keyword-option">
    <input type="checkbox" value="${escapeHtml(keyword)}" ${draftSelectedKeywords.has(keyword) ? "checked" : ""} />
    <span>${escapeHtml(keyword.toUpperCase())}</span>
    <button class="keyword-remove" type="button" data-remove-keyword="${escapeHtml(keyword)}" aria-label="${escapeHtml(keyword)} entfernen">×</button>
  </label>`).join("") || `<p class="keyword-empty-row">${query ? "KEIN PASSENDER BEGRIFF" : "NOCH KEINE STICHWÖRTER"}</p>`;
}

function updateProfileDetailCount() {
  const active = keywordDraft.reduce((sum, keyword) => draftSelectedKeywords.has(keyword) ? sum + 1 : sum, 0);
  $("profileDetailCount").textContent = `${active} / ${keywordDraft.length} AKTIV`;
}

function renderProfileList() {
  $("profileList").innerHTML = availableProfiles.map((profile) => `<label class="profile-list-item">
    <input type="checkbox" value="${escapeHtml(profile.id)}" ${activeProfileIds.has(profile.id) ? "checked" : ""} />
    <span class="profile-list-copy"><strong>${escapeHtml(profile.name.toUpperCase())}</strong><small>V${escapeHtml(profile.version)} · ${Number(profile.keyword_count)} STICHWÖRTER</small></span>
  </label>`).join("");
  $("settingsProfilesList").innerHTML = availableProfiles.map((profile) => {
    const selected = profileDetailId && profile.id === profileDetailId;
    return `<button type="button" class="settings-profile-row${selected ? " selected" : ""}" data-select-profile="${escapeHtml(profile.id)}">
      <span class="profile-row-name">${escapeHtml(profile.name)}</span>
      <span class="profile-row-meta">${Number(profile.keyword_count)}</span>
      <span class="profile-row-meta profile-row-version">${escapeHtml(profile.version)}</span>
    </button>`;
  }).join("") || '<p class="settings-empty-row">Noch keine Profile vorhanden.</p>';
}

function selectSettingsPane(pane = "profiles") {
  // Defensive lookups: a missing pane must not abort pane switching.
  for (const name of ["Profiles", "Filetypes", "Crypto", "Updates", "Diagnose"]) {
    const active = name.toLowerCase() === pane.toLowerCase();
    const paneElement = $(`settings${name}Pane`);
    const tabElement = $(`settings${name}Tab`);
    if (paneElement) paneElement.hidden = !active;
    if (tabElement) tabElement.setAttribute("aria-pressed", String(active));
  }
  if (pane.toLowerCase() === "diagnose") diagOnActivate();
}

async function openSettings(initialPane = "profiles") {
  if ($("auftragModal").open) $("auftragModal").close();
  if (!$("settingsModal").open) $("settingsModal").showModal();
  selectSettingsPane(initialPane);
  resetProfileDetail();
  const revision = ++settingsRevision;
  catalogState = null; catalogDirty = false;
  catalogSelectedCategory = null;
  catalogDetailDirty = false;
  renderFiletypeDetail();
  $("catalogRows").innerHTML = "";
  $("catalogSave").disabled = true;
  $("catalogReset").disabled = true;
  $("catalogAddCategory").disabled = true;
  $("catalogMessage").textContent = "DATEITYPEN WERDEN GELADEN …";
  $("detectionMessage").textContent = "REGELN WERDEN GELADEN …";
  loadProfiles();
  loadDetectionRules(revision);
  try {
    const response = await fetch("/api/settings/filetypes");
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Katalog nicht verfügbar");
    if (revision !== settingsRevision || !$("settingsModal").open) return;
    catalogState = data.catalog; catalogDefaults = data.defaults;
    catalogSelectedCategory = null;
    catalogDetailDirty = false;
    $("catalogSearch").value = "";
    renderCatalog(catalogState.categories);
    renderFiletypeDetail();
    $("catalogVersion").textContent = `KATALOG V${catalogState.version}`;
    $("catalogMessage").textContent = "";
    $("catalogReset").disabled = false;
    $("catalogAddCategory").disabled = false;
  } catch (error) {
    if (revision === settingsRevision) $("catalogMessage").textContent = `FEHLER: ${error.message}`;
  }
}

function renderCatalog(categories) {
  const entries = Object.entries(categories);
  $("catalogRows").innerHTML = entries.map(([name, extensions]) => {
    const selected = catalogSelectedCategory && name === catalogSelectedCategory;
    return `<button type="button" class="catalog-row${selected ? " selected" : ""}" data-category="${escapeHtml(name)}" data-extensions="${escapeHtml(extensions.join(", "))}" role="option" aria-selected="${selected ? "true" : "false"}">
      <span class="catalog-row-name">${escapeHtml(name)}</span>
      <span class="catalog-row-count">${extensions.length}</span>
    </button>`;
  }).join("") || '<p class="filetypes-empty-row">Noch keine Kategorien vorhanden.</p>';
  filterCatalog();
}

function catalogDraft() {
  if (!catalogState) return {};
  return Object.fromEntries(Object.entries(catalogState.categories).map(([name, extensions]) => [name,
    extensions.map(value => String(value).replace(/^\./, "").toLowerCase()).filter(Boolean)]));
}

function filterCatalog() {
  const search = $("catalogSearch").value.trim().toLocaleLowerCase("de").replace(/^\./, "");
  for (const row of $("catalogRows").children) {
    if (row.classList.contains("filetypes-empty-row")) continue;
    row.hidden = !`${row.dataset.category} ${row.dataset.extensions}`.toLocaleLowerCase("de").includes(search);
  }
}

function canSwitchFiletypeDetail() {
  if (!catalogDetailDirty) return true;
  return window.confirm("Ungespeicherte Änderungen an der Kategorie verwerfen?");
}

function selectFiletypeCategory(name) {
  if (!canSwitchFiletypeDetail()) return;
  catalogSelectedCategory = name || null;
  catalogDetailDirty = false;
  renderFiletypeDetail();
  renderCatalog(catalogState.categories);
}

function renderFiletypeDetail() {
  const empty = $("filetypesDetailEmpty");
  const form = $("filetypesDetailForm");
  if (!empty || !form) return;
  if (!catalogSelectedCategory || !catalogState) {
    empty.hidden = false;
    form.hidden = true;
    return;
  }
  const extensions = catalogState.categories[catalogSelectedCategory] || [];
  catalogDetailDraftName = catalogSelectedCategory;
  catalogDetailDraftExtensions = extensions.join(", ");
  $("filetypesDetailName").value = catalogDetailDraftName;
  $("filetypesDetailExtensions").value = catalogDetailDraftExtensions;
  renderFiletypeDetailHead();
  // Frisch angelegte Kategorien starten direkt im Namens-Editiermodus.
  const startRename = catalogStartRename;
  catalogStartRename = false;
  setFiletypeNameEditing(startRename);
  $("filetypesDetailDelete").disabled = !catalogSelectedCategory;
  empty.hidden = true;
  form.hidden = false;
}

let catalogStartRename = false;

function renderFiletypeDetailHead() {
  const name = $("filetypesDetailName").value.trim();
  $("filetypesDetailTitleName").textContent = name || "NEUE KATEGORIE";
}

let filetypeNameBeforeEdit = "";
function setFiletypeNameEditing(editing) {
  $("filetypeNameEdit").hidden = !editing;
  $("filetypesDetailTitleName").hidden = editing;
  $("filetypesDetailEdit").hidden = editing;
  if (editing) {
    filetypeNameBeforeEdit = $("filetypesDetailName").value;
    $("filetypesDetailName").focus();
  }
}

function markCatalogDetailDirty() {
  catalogDetailDirty = true;
  $("catalogMessage").textContent = "UNGESPEICHERTE ÄNDERUNGEN IM EDITOR";
}

function resetFiletypeDetail() {
  catalogDetailDirty = false;
  renderFiletypeDetail();
  $("catalogMessage").textContent = "";
}

function applyFiletypeDetail() {
  if (!catalogState || !catalogSelectedCategory) return;
  const newName = $("filetypesDetailName").value.trim();
  if (!newName) {
    $("catalogMessage").textContent = "KATEGORIENAME ERFORDERLICH";
    $("filetypesDetailName").focus();
    return;
  }
  const normalized = $("filetypesDetailExtensions").value.split(/[,;\s]+/).map(value => value.replace(/^\./, "").toLowerCase()).filter(Boolean);
  const categories = { ...catalogState.categories };
  delete categories[catalogSelectedCategory];
  if (Object.prototype.hasOwnProperty.call(categories, newName) && newName !== catalogSelectedCategory) {
    $("catalogMessage").textContent = "KATEGORIE EXISTIERT BEREITS";
    $("filetypesDetailName").focus();
    return;
  }
  categories[newName] = normalized;
  catalogState = { ...catalogState, categories };
  catalogSelectedCategory = newName;
  catalogDetailDirty = false;
  markCatalogDirty();
  renderCatalog(catalogState.categories);
  renderFiletypeDetail();
  $("catalogMessage").textContent = "KATEGORIE IM ENTWURF ÜBERNOMMEN";
}

function deleteFiletypeCategory() {
  if (!catalogState || !catalogSelectedCategory) return;
  if (!window.confirm(`Kategorie „${catalogSelectedCategory}" aus dem Entwurf entfernen?`)) return;
  const categories = { ...catalogState.categories };
  delete categories[catalogSelectedCategory];
  catalogState = { ...catalogState, categories };
  catalogSelectedCategory = null;
  catalogDetailDirty = false;
  markCatalogDirty();
  renderCatalog(catalogState.categories);
  renderFiletypeDetail();
}

function addFiletypeCategory() {
  if (!catalogState || catalogBusy) return;
  if (!canSwitchFiletypeDetail()) return;
  let name = "Neue Kategorie";
  let suffix = 1;
  while (Object.prototype.hasOwnProperty.call(catalogState.categories, name)) {
    name = `Neue Kategorie ${suffix}`;
    suffix += 1;
  }
  catalogState = { ...catalogState, categories: { ...catalogState.categories, [name]: [] } };
  catalogSelectedCategory = name;
  catalogDetailDirty = false;
  catalogStartRename = true;
  markCatalogDirty();
  renderCatalog(catalogState.categories);
  renderFiletypeDetail();
}

function markCatalogDirty() {
  catalogDirty = true;
  $("catalogSave").disabled = catalogBusy || !catalogState;
  $("catalogMessage").textContent = "UNGESPEICHERTE ÄNDERUNGEN";
}

async function saveCatalog() {
  if (!catalogState || catalogBusy) return;
  const categories = catalogDraft();
  catalogBusy = true;
  $("catalogSave").disabled = true;
  $("closeSettings").disabled = true;
  for (const element of $("settingsFiletypesPane").querySelectorAll("input, textarea, button")) element.disabled = true;
  $("catalogMessage").textContent = "KATALOG WIRD GESPEICHERT …";
  try {
    const response = await fetch("/api/settings/filetypes", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ categories, base_sha256: catalogState.sha256 }) });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Speichern fehlgeschlagen");
    catalogState = data.catalog; catalogDirty = false;
    catalogSelectedCategory = null;
    catalogDetailDirty = false;
    renderCatalog(catalogState.categories);
    renderFiletypeDetail();
    $("catalogVersion").textContent = `KATALOG V${catalogState.version}`;
    $("catalogMessage").textContent = "GESPEICHERT · GILT FÜR NEUE SCANS";
  } catch (error) {
    $("catalogMessage").textContent = `FEHLER: ${error.message}`;
  } finally {
    catalogBusy = false;
    $("closeSettings").disabled = isUpdateBusy();
    for (const element of $("settingsFiletypesPane").querySelectorAll("input, textarea, button")) element.disabled = false;
    $("catalogSave").disabled = !catalogDirty;
  }
}

function splitList(value) {
  return String(value || "").split(/[,;\n]+/).map(item => item.trim()).filter(Boolean);
}

function joinList(value) {
  return (value || []).join(", ");
}

function platformIdStatus(rule, platform, ids) {
  const stored = rule[`${platform}_id_status`];
  if (["verified", "unverified", "not_applicable"].includes(stored)) return stored;
  return ids.length && rule.verified ? "verified" : "unverified";
}

function platformStatusTooltip(rule, platform, ids, status) {
  const label = platform === "ios" ? "IOS" : "ANDROID";
  const idLabel = platform === "ios" ? "Bundle-ID" : "Package-ID";
  const note = rule[`${platform}_id_note`] ? `\n\nNotiz: ${rule[`${platform}_id_note`]}` : "";
  if (status === "verified") {
    const source = rule.source ? `\nQuelle: ${rule.source}` : "";
    const checked = rule.last_verified ? `\nGeprüft: ${rule.last_verified.split("-").reverse().join(".")}` : "";
    return `${label} · ID VERIFIZIERT\n\n${idLabel}:\n${ids.join("\n")}${source}${checked}${note}`;
  }
  if (status === "not_applicable") {
    return `${label} · NICHT ANWENDBAR\n\nFür diese Regel ist keine ${label === "IOS" ? "iOS" : "Android"}-App vorgesehen.${note}`;
  }
  return `${label} · ID NICHT VERIFIZIERT\n\nFür diese App ist derzeit keine verlässlich geprüfte ${platform === "ios" ? "iOS Bundle-ID" : "Android Package-ID"} im Katalog hinterlegt.\n\nDas bedeutet nicht, dass keine ${platform === "ios" ? "iOS" : "Android"}-App existiert. Erkennung erfolgt derzeit über Name/Alias, soweit die Regel dies vorsieht.${note}`;
}

function platformStatusSymbol(status) {
  return status === "verified" ? "✓" : status === "not_applicable" ? "—" : "?";
}

function platformStatusLabel(status) {
  return status === "verified" ? "ID verifiziert" : status === "not_applicable" ? "nicht anwendbar" : "ID noch nicht verifiziert";
}

function platformStatusEditor(rule, platform, ids) {
  const isIos = platform === "ios";
  const status = platformIdStatus(rule, platform, ids);
  const idLabel = isIos ? "IOS BUNDLE-IDS" : "ANDROID PACKAGE-IDS";
  const idField = isIos ? "ios_bundle_ids" : "android_package_ids";
  const idHelp = isIos
    ? "Eindeutige technische Kennung einer iPhone-/iPad-App. Nur aus überprüfbarer Quelle übernehmen."
    : "Eindeutige technische Kennung einer Android-App. Im offiziellen Google-Play-Eintrag häufig in der URL hinter id=. Nicht raten.";
  const statusText = status === "verified" ? "ID VERIFIZIERT" : status === "not_applicable" ? "NICHT ANWENDBAR" : "ID NOCH NICHT VERIFIZIERT";
  const explanation = status === "verified"
    ? `Technische ${isIos ? "Bundle" : "Package"}-ID ist anhand der angegebenen Quelle geprüft.`
    : status === "not_applicable"
      ? "Nur wählen, wenn zuverlässig belegt ist, dass diese Regel für die Plattform nicht zutrifft."
      : `Für diese Plattform ist derzeit keine verlässlich geprüfte ${isIos ? "Bundle" : "Package"}-ID hinterlegt. Das bedeutet nicht, dass dort keine App existiert.`;
  return `<section class="platform-id-editor" data-platform="${platform}">
    <label>${idLabel}${tooltip(idHelp)}<textarea data-field="${idField}" data-platform-ids="${platform}" rows="2" spellcheck="false">${escapeHtml(joinList(ids))}</textarea></label>
    <label>PLATTFORMSTATUS<select data-field="${platform}_id_status">
      <option value="verified" ${status === "verified" ? "selected" : ""}>VERIFIZIERT</option>
      <option value="unverified" ${status === "unverified" ? "selected" : ""}>NOCH NICHT VERIFIZIERT</option>
      <option value="not_applicable" ${status === "not_applicable" ? "selected" : ""}>NICHT ANWENDBAR</option>
    </select></label>
    <p class="platform-id-explanation"><strong>STATUS: ${statusText}</strong>${escapeHtml(explanation)}</p>
    <label class="platform-id-note">PLATTFORMSPEZIFISCHE NOTIZ<textarea data-field="${platform}_id_note" rows="2" maxlength="500" spellcheck="false">${escapeHtml(rule[`${platform}_id_note`] || "")}</textarea></label>
  </section>`;
}

function selectDetectionSection(section) {
  detectionSection = section;
  for (const [key, label] of Object.entries(detectionSectionLabels)) {
    const tab = $(`detection${key[0].toUpperCase()}${key.slice(1)}Tab`);
    if (tab) tab.setAttribute("aria-pressed", String(key === section));
  }
  detectionSelectedRuleId = null;
  detectionEditedRule = null;
  renderDetectionRules();
}

function rulesForSection() {
  if (!detectionState) return [];
  const kind = detectionKindForSection[detectionSection];
  let rules = detectionState[kind] || [];
  if (detectionSection === "crypto") {
    rules = rules.filter(rule => cryptoCategories.has(rule.category));
  } else if (detectionSection === "banking") {
    rules = rules.filter(rule => rule.category === "banking" || rule.category === "messenger" || rule.category === "cloud");
  }
  return rules;
}

function filterDetectionRules() {
  const query = $("detectionSearch").value.trim().toLocaleLowerCase("de");
  const filter = $("detectionFilter").value;
  const rows = $("detectionRows");
  if (!rows) return;
  let visible = 0;
  for (const row of rows.children) {
    const rule = row.dataset;
    const haystack = `${rule.name} ${rule.category} ${rule.aliases} ${rule.ios} ${rule.android}`.toLocaleLowerCase("de");
    const matchesQuery = !query || haystack.includes(query);
    let matchesFilter = true;
    if (filter === "active") matchesFilter = rule.enabled === "true";
    if (filter === "inactive") matchesFilter = rule.enabled === "false";
    if (filter === "legacy") matchesFilter = rule.status === "legacy";
    if (filter === "verified") matchesFilter = rule.verified === "true";
    if (filter === "unverified") matchesFilter = rule.verified === "false";
    if (filter === "missing_ios") matchesFilter = rule.ios === "";
    if (filter === "missing_android") matchesFilter = rule.android === "";
    row.hidden = !(matchesQuery && matchesFilter);
    if (!row.hidden) visible += 1;
  }
  $("detectionCount").textContent = `${visible} REGELN`;
}

function sortDetectionRules() {
  const sort = $("detectionSort").value;
  const rows = $("detectionRows");
  if (!rows) return;
  const items = [...rows.children];
  items.sort((a, b) => {
    if (sort === "name") return (a.dataset.name || "").localeCompare(b.dataset.name || "", "de", { sensitivity: "base" });
    if (sort === "category") return (a.dataset.category || "").localeCompare(b.dataset.category || "", "de");
    if (sort === "status") return (a.dataset.status || "").localeCompare(b.dataset.status || "");
    return 0;
  });
  rows.append(...items);
}

function renderDetectionStats() {
  if (!detectionState) return;
  const total = (detectionState.app_rules?.length || 0) + (detectionState.file_rules?.length || 0) + (detectionState.backup_rules?.length || 0);
  const defaults = bundledCryptoRules;
  const defaultIds = new Set(defaults ? [
    ...defaults.app_rules.map(r => r.id),
    ...defaults.file_rules.map(r => r.id),
    ...defaults.backup_rules.map(r => r.id),
  ] : []);
  const ownRules = total - [...defaultIds].filter(id =>
    detectionState.app_rules?.some(r => r.id === id) ||
    detectionState.file_rules?.some(r => r.id === id) ||
    detectionState.backup_rules?.some(r => r.id === id)
  ).length;
  const changed = [...(detectionState.app_rules || []), ...(detectionState.file_rules || []), ...(detectionState.backup_rules || [])]
    .filter(rule => defaultIds.has(rule.id)).length;
  $("detectionStats").textContent = `GESAMT ${total} · STANDARD ${defaultIds.size} · EIGEN ${Math.max(0, ownRules)}`;
}

function renderDetectionRules() {
  if (!detectionState) return;
  $("detectionVersion").textContent = `REGELSTAND V${detectionState.version}`;
  renderDetectionStats();
  const rules = rulesForSection();
  const kind = detectionKindForSection[detectionSection];
  $("detectionRows").innerHTML = rules.map(rule => {
    const isApp = kind === "app_rules";
    const iosIds = isApp ? (rule.ios_bundle_ids?.length ? rule.ios_bundle_ids : rule.bundle_ids || []) : [];
    const androidIds = isApp ? (rule.android_package_ids || []) : [];
    const iosStatus = isApp ? platformIdStatus(rule, "ios", iosIds) : "";
    const androidStatus = isApp ? platformIdStatus(rule, "android", androidIds) : "";
    const category = appCategoryLabels[rule.category] || rule.category || "—";
    const statusClass = rule.status === "legacy" ? "status-legacy" : "status-active";
    const statusText = rule.status === "legacy" ? "LEGACY" : (rule.enabled ? "AKTIV" : "INAKTIV");
    return `<tr data-id="${escapeHtml(rule.id)}" data-name="${escapeHtml(rule.name)}" data-category="${escapeHtml(category)}" data-status="${escapeHtml(rule.status || "active")}" data-enabled="${rule.enabled}" data-verified="${rule.verified || false}" data-ios="${escapeHtml(isApp ? (iosIds.join(",") || "") : "")}" data-android="${escapeHtml(isApp ? (androidIds.join(",") || "") : "")}" data-aliases="${escapeHtml((rule.aliases || []).concat(rule.former_names || []).join(","))}">
      <td>${escapeHtml(rule.name || rule.id)}</td>
      <td>${escapeHtml(category)}</td>
      <td class="platform-status-cell">${isApp ? `<button type="button" class="platform-id-status info-tooltip status-${iosStatus}" aria-label="iOS: ${platformStatusLabel(iosStatus)}" data-tooltip="${escapeHtml(platformStatusTooltip(rule, "ios", iosIds, iosStatus))}">${platformStatusSymbol(iosStatus)}</button>` : ""}</td>
      <td class="platform-status-cell">${isApp ? `<button type="button" class="platform-id-status info-tooltip status-${androidStatus}" aria-label="Android: ${platformStatusLabel(androidStatus)}" data-tooltip="${escapeHtml(platformStatusTooltip(rule, "android", androidIds, androidStatus))}">${platformStatusSymbol(androidStatus)}</button>` : ""}</td>
      <td class="${statusClass}">${escapeHtml(statusText)}</td>
    </tr>`;
  }).join("") || `<tr><td colspan="5" class="iphone-empty">KEINE REGELN IN DIESEM BEREICH</td></tr>`;
  initTooltips($("detectionRows"));
  filterDetectionRules();
  sortDetectionRules();
  $("detectionRows").querySelectorAll("tr").forEach(row => row.classList.toggle("active", row.dataset.id === detectionSelectedRuleId));
  renderDetectionEditor();
}

function getRuleById(id) {
  for (const kind of ["app_rules", "file_rules", "backup_rules"]) {
    const found = detectionState[kind]?.find(rule => rule.id === id);
    if (found) return { rule: found, kind };
  }
  return null;
}

function cloneRule(rule) {
  return JSON.parse(JSON.stringify(rule));
}

function renderDetectionEditor() {
  const empty = $("detectionEditorEmpty");
  const form = $("detectionEditorForm");
  if (!empty || !form) return;
  if (!detectionEditedRule) {
    empty.hidden = false;
    form.hidden = true;
    return;
  }
  const rule = detectionEditedRule;
  const kind = detectionKindForSection[detectionSection];
  const isApp = kind === "app_rules";
  const isFile = kind === "file_rules";
  const isBackup = kind === "backup_rules";
  $("detectionEditorTitle").textContent = rule.id ? rule.name || rule.id : "NEUE REGEL";
  let fields = `
    <div class="field-row">
      <label>REGEL-ID${tooltip("Eindeutige interne Kennung: Kleinbuchstaben, Zahlen, Bindestrich, Unterstrich. Wird in Scan-Nachweisen protokolliert.")}<input data-field="id" value="${escapeHtml(rule.id || "")}" autocomplete="off" spellcheck="false" /></label>
      <label>NAME${tooltip("Anzeigename der Regel. Bei App-Regeln ist dies der exakte App-Name, über den ebenfalls erkannt wird.")}<input data-field="name" value="${escapeHtml(rule.name || "")}" autocomplete="off" spellcheck="false" /></label>
    </div>
  `;
  if (isApp || isFile) {
    fields += `<div class="field-row">
      <label>KATEGORIE${tooltip("Kategorie des Treffers. Banking, Messenger und Cloud sind immer neutral und erzeugen keinen Krypto-Hinweis.")}<select data-field="category">${Object.entries(appCategoryLabels).filter(([id]) => id !== "other").map(([id, label]) => `<option value="${id}" ${rule.category === id ? "selected" : ""}>${label}</option>`).join("")}</select></label>
      <label>HINWEISSTÄRKE${tooltip("HOCH = Wallet/Börse; MITTEL = Portfolio/Steuer/Zahlung; NIEDRIG = vage Hinweise; NEUTRAL = kein Krypto-Hinweis.")}<select data-field="relevance">${[["high","HOCH"],["medium","MITTEL"],["low","NIEDRIG"],["neutral","NEUTRAL"]].map(([id,label])=>`<option value="${id}" ${rule.relevance===id?"selected":""}>${label}</option>`).join("")}</select></label>
    </div>`;
  }
  if (isApp) {
    const iosIds = rule.ios_bundle_ids || rule.bundle_ids || [];
    const androidIds = rule.android_package_ids || [];
    fields += `
      ${platformStatusEditor(rule, "ios", iosIds)}
      ${platformStatusEditor(rule, "android", androidIds)}
      <label>ALIASSE${tooltip("Alternativer oder früherer Name derselben App. Beispiel: Xumm als früherer Name von Xaman. Quelle: Herstellerseite, Store oder dokumentierte Umbenennung.")}<textarea data-field="aliases" rows="2" spellcheck="false">${escapeHtml(joinList(rule.aliases))}</textarea></label>
      <label>FRÜHERE NAMEN${tooltip("Ehemalige Markennamen derselben App, z. B. BitKeep vor der Umbenennung in Bitget Wallet.")}<textarea data-field="former_names" rows="2" spellcheck="false">${escapeHtml(joinList(rule.former_names))}</textarea></label>
      <label>VORSICHTIGE SUCHBEGRIFFE${tooltip("Zusätzlicher Begriff für eine vorsichtige Erkennung, falls keine eindeutige App-ID greift. Beispiel: metamask. Unscharfe Suchbegriffe können Fehlalarme erzeugen.")}<textarea data-field="terms" rows="2" spellcheck="false">${escapeHtml(joinList(rule.terms))}</textarea></label>
      <div class="field-row">
        <label>STATUS<select data-field="status">${[["active","AKTIV"],["legacy","LEGACY"]].map(([id,label])=>`<option value="${id}" ${(rule.status||"active")===id?"selected":""}>${label}</option>`).join("")}</select></label>
        <label class="checkbox-row"><input data-field="enabled" type="checkbox" ${rule.enabled ? "checked" : ""} /> AKTIV ${tooltip("Nur aktive Regeln werden für neue Scans verwendet.")}</label>
      </div>
      <label>QUELLE DER ID-PRÜFUNG<input data-field="source" value="${escapeHtml(rule.source || "")}" autocomplete="off" /></label>
      <div class="field-row">
        <label>PRÜFDATUM (YYYY-MM-DD)<input data-field="last_verified" value="${escapeHtml(rule.last_verified || "")}" autocomplete="off" /></label>
        <label>REGIONEN (kommagetrennt, z. B. AT,DE)<input data-field="regions" value="${escapeHtml(joinList(rule.regions))}" autocomplete="off" /></label>
      </div>
    `;
  } else if (isFile) {
    fields += `
      <label>EXAKTE DATEINAMEN${tooltip("Dateinamen, die exakt so vorkommen müssen.")}<textarea data-field="filename_equals" rows="2" spellcheck="false">${escapeHtml(joinList(rule.filename_equals))}</textarea></label>
      <label>BEGRIFFE IN NAME / PFAD${tooltip("Begriffe, die im Datei- oder Ordnerpfad vorkommen müssen.")}<textarea data-field="terms" rows="2" spellcheck="false">${escapeHtml(joinList(rule.terms))}</textarea></label>
      <label>ZUSÄTZLICHER KONTEXT (ODER)${tooltip("Wenn angegeben, muss mindestens einer dieser Begriffe ebenfalls im Pfad vorkommen.")}<textarea data-field="context_terms" rows="2" spellcheck="false">${escapeHtml(joinList(rule.context_terms))}</textarea></label>
      <label>ENDUNGEN (LEER = BELIEBIG)${tooltip("Auf diese Endungen einschränken. Leer lassen, um alle Endungen zu prüfen.")}<textarea data-field="extensions" rows="2" spellcheck="false">${escapeHtml(joinList(rule.extensions))}</textarea></label>
      <div class="field-row">
        <label>STATUS<select data-field="status">${[["active","AKTIV"],["legacy","LEGACY"]].map(([id,label])=>`<option value="${id}" ${(rule.status||"active")===id?"selected":""}>${label}</option>`).join("")}</select></label>
        <label class="checkbox-row"><input data-field="enabled" type="checkbox" ${rule.enabled ? "checked" : ""} /> AKTIV</label>
      </div>
    `;
  } else if (isBackup) {
    fields += `
      <label>PLATTFORM${tooltip("Betriebssystem oder Hersteller, auf den sich die Regel bezieht.")}<input data-field="platform" value="${escapeHtml(rule.platform || "")}" autocomplete="off" /></label>
      <label>ERKENNUNGSSICHERHEIT<select data-field="confidence">${[["high","HOCH"],["medium","MITTEL"],["low","NIEDRIG"]].map(([id,label])=>`<option value="${id}" ${(rule.confidence||"medium")===id?"selected":""}>${label}</option>`).join("")}</select></label>
      <label>ERFORDERLICHE PFADE / ORDNER${tooltip("Pfad-Merkmale, die zusammen auftreten müssen. Beispiel: MobileSync/Backup.")}<textarea data-field="required_paths" rows="2" spellcheck="false">${escapeHtml(joinList(rule.required_paths))}</textarea></label>
      <label>ERFORDERLICHE DATEIEN${tooltip("Dateinamen, deren Vorhandensein die Erkennung stützt. Beispiel: Manifest.db, Info.plist.")}<textarea data-field="required_files" rows="2" spellcheck="false">${escapeHtml(joinList(rule.required_files))}</textarea></label>
      <label>ERFORDERLICHE ENDUNGEN${tooltip("Dateiendungen, die zusätzlich vorkommen müssen.")}<textarea data-field="required_extensions" rows="2" spellcheck="false">${escapeHtml(joinList(rule.required_extensions))}</textarea></label>
      <label>TYPISCHE PFADE${tooltip("Beispielpfade zur Orientierung; werden nicht direkt geprüft.")}<textarea data-field="typical_paths" rows="2" spellcheck="false">${escapeHtml(joinList(rule.typical_paths))}</textarea></label>
      <div class="field-row">
        <label>STATUS<select data-field="status">${[["active","AKTIV"],["legacy","LEGACY"]].map(([id,label])=>`<option value="${id}" ${(rule.status||"active")===id?"selected":""}>${label}</option>`).join("")}</select></label>
        <label class="checkbox-row"><input data-field="enabled" type="checkbox" ${rule.enabled ? "checked" : ""} /> AKTIV</label>
      </div>
      <div class="field-row">
        <label>QUELLE<input data-field="source" value="${escapeHtml(rule.source || "")}" autocomplete="off" /></label>
        <label>PRÜFDATUM (YYYY-MM-DD)<input data-field="last_verified" value="${escapeHtml(rule.last_verified || "")}" autocomplete="off" /></label>
      </div>
    `;
  }
  fields += `<label>KOMMENTAR<textarea data-field="comment" rows="2" spellcheck="false">${escapeHtml(rule.comment || "")}</textarea></label>`;
  $("detectionEditorFields").innerHTML = fields;
  initTooltips($("detectionEditorFields"));
  empty.hidden = true;
  form.hidden = false;
  $("detectionApply").disabled = false;
  $("detectionEditorMessage").textContent = "";
}

function readDetectionEditor() {
  if (!detectionEditedRule) return null;
  const rule = { ...detectionEditedRule };
  const kind = detectionKindForSection[detectionSection];
  for (const element of $("detectionEditorFields").querySelectorAll("[data-field]")) {
    const key = element.dataset.field;
    const isCheckbox = element.type === "checkbox";
    const value = isCheckbox ? element.checked : element.value;
    const listFields = ["ios_bundle_ids", "android_package_ids", "aliases", "former_names", "terms", "filename_equals", "context_terms", "extensions", "required_paths", "required_files", "required_extensions", "typical_paths", "regions"];
    if (listFields.includes(key)) {
      rule[key] = splitList(value);
    } else if (["enabled", "verified"].includes(key)) {
      rule[key] = Boolean(value);
    } else {
      rule[key] = value;
    }
  }
  if (kind === "app_rules") {
    rule.bundle_ids = rule.ios_bundle_ids;
    if (!rule.ios_bundle_ids.length && rule.ios_id_status === "verified") rule.ios_id_status = "unverified";
    if (rule.ios_bundle_ids.length && rule.ios_id_status === "not_applicable") rule.ios_id_status = "unverified";
    if (!rule.android_package_ids.length && rule.android_id_status === "verified") rule.android_id_status = "unverified";
    if (rule.android_package_ids.length && rule.android_id_status === "not_applicable") rule.android_id_status = "unverified";
    rule.verified = rule.ios_id_status === "verified" || rule.android_id_status === "verified";
  }
  return rule;
}

function applyDetectionEditor() {
  if (!detectionEditedRule || !detectionState) return;
  const kind = detectionKindForSection[detectionSection];
  const updated = readDetectionEditor();
  if (!updated) return;
  const oldId = detectionSelectedRuleId;
  const idChanged = oldId && updated.id !== oldId;
  detectionState[kind] = detectionState[kind].map(rule => rule.id === oldId ? updated : rule);
  if (idChanged) {
    // Remove old id from tombstones if it was there; new id is treated as user intent.
    detectionDeletedRuleIds.delete(oldId);
    detectionSelectedRuleId = updated.id;
  }
  detectionEditedRule = cloneRule(updated);
  markDetectionDirty();
  renderDetectionRules();
  $("detectionEditorMessage").textContent = "IN ENTWURF ÜBERNOMMEN";
}

function cancelDetectionEditor() {
  detectionEditedRule = null;
  detectionSelectedRuleId = null;
  renderDetectionRules();
}

function detectionDraft() {
  if (!detectionState) return null;
  const draft = {
    app_rules: [...detectionState.app_rules],
    file_rules: [...detectionState.file_rules],
    backup_rules: [...(detectionState.backup_rules || [])],
    deleted_default_rule_ids: [...detectionDeletedRuleIds],
  };
  return draft;
}

function markDetectionDirty() {
  detectionDirty = true;
  $("detectionApply").disabled = false;
  $("detectionSaveAll").disabled = detectionBusy || !detectionState;
  $("detectionStatus").textContent = "UNGESPEICHERTE ÄNDERUNGEN";
  $("detectionEditorMessage").textContent = "UNGESPEICHERTE ÄNDERUNGEN";
}

async function loadDetectionRules(revision) {
  try {
    const response = await fetch("/api/settings/crypto");
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Regeln nicht verfügbar");
    if (revision !== settingsRevision || !$("settingsModal").open) return;
    detectionState = data.rules;
    cryptoState = data.rules;
    bundledCryptoRules = data.defaults || bundledCryptoRules;
    detectionDirty = false;
    detectionSelectedRuleId = null;
    detectionEditedRule = null;
    detectionDeletedRuleIds = new Set(data.rules.deleted_default_rule_ids || []);
    selectDetectionSection(detectionSection);
    $("detectionMessage").textContent = "";
    $("detectionStatus").textContent = "";
    $("detectionSaveAll").disabled = true;
  } catch (error) {
    if (revision === settingsRevision) $("detectionMessage").textContent = `FEHLER: ${error.message}`;
  }
}

async function saveDetectionRules() {
  if (!detectionState || detectionBusy) return;
  detectionBusy = true;
  $("detectionApply").disabled = true;
  $("detectionSaveAll").disabled = true;
  $("closeSettings").disabled = true;
  $("detectionMessage").textContent = "REGELN WERDEN GESPEICHERT …";
  try {
    const response = await fetch("/api/settings/crypto", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ rules: detectionDraft(), base_sha256: detectionState.sha256 }) });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Speichern fehlgeschlagen");
    detectionState = data.rules;
    cryptoState = data.rules;
    bundledCryptoRules = data.defaults || bundledCryptoRules;
    detectionDirty = false;
    detectionSelectedRuleId = null;
    detectionEditedRule = null;
    detectionDeletedRuleIds = new Set(data.rules.deleted_default_rule_ids || []);
    selectDetectionSection(detectionSection);
    $("detectionMessage").textContent = "GESPEICHERT · GILT FÜR NEUE SICHTUNGEN";
    $("detectionStatus").textContent = "";
  } catch (error) {
    $("detectionMessage").textContent = `FEHLER: ${error.message}`;
  } finally {
    detectionBusy = false;
    $("closeSettings").disabled = isUpdateBusy();
    $("detectionApply").disabled = false;
    $("detectionSaveAll").disabled = !detectionDirty;
  }
}

async function loadCryptoRules(revision) {
  await loadDetectionRules(revision);
}

function openDetectionGlossary() {
  const dialog = $("detectionGlossaryDialog");
  if (!dialog) return;
  if (dialog.showModal) dialog.showModal();
  else dialog.open = true;
}

function closeDetectionGlossary() {
  const dialog = $("detectionGlossaryDialog");
  if (!dialog) return;
  if (dialog.close) dialog.close();
  else dialog.open = false;
}

function closeSettings() {
  if (catalogBusy || detectionBusy || isUpdateBusy()) return;
  if (catalogDirty && !window.confirm("Ungespeicherte Änderungen am Dateityp-Katalog verwerfen?")) return;
  if (detectionDirty && !window.confirm("Ungespeicherte Änderungen an den Erkennungsregeln verwerfen?")) return;
  if (profileDetailDirty && !window.confirm("Ungespeicherte Änderungen am Profil verwerfen?")) return;
  ++settingsRevision;
  $("settingsModal").close();
  resetProfileDetail();
}

async function loadProfiles(preferredIds = activeProfileIds) {
  try {
    const response = await fetch("/api/profiles");
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Profile nicht verfügbar");
    availableProfiles = data.profiles || [];
    const details = await Promise.all(availableProfiles.map(async (profile) => {
      const detailResponse = await fetch(`/api/profile?id=${encodeURIComponent(profile.id)}`);
      const detail = await detailResponse.json();
      if (!detailResponse.ok) throw new Error(detail.error || "Profil nicht verfügbar");
      return detail;
    }));
    profileDetails.clear();
    for (const detail of details) {
      profileDetails.set(detail.id, detail);
      if (!selectedByProfile.has(detail.id)) selectedByProfile.set(detail.id, new Set(detail.keywords));
    }
    const validIds = new Set(availableProfiles.map((profile) => profile.id));
    activeProfileIds = profilesInitialized
      ? new Set([...preferredIds].filter((id) => validIds.has(id)))
      : new Set(validIds);
    profilesInitialized = true;
    if (!activeProfileIds.size && availableProfiles[0]) activeProfileIds.add(availableProfiles[0].id);
    profileReady = activeProfileIds.size > 0;
    renderProfileList();
    $("createProfile").disabled = false;
    updateKeywordSummary();
    updateCaseSessionUi();
    if (profileDetailId && !profileDetailDirty) {
      const detail = profileDetails.get(profileDetailId);
      if (detail) {
        keywordDraft = [...detail.keywords];
        draftSelectedKeywords = new Set(selectedByProfile.get(profileDetailId) || keywordDraft);
        $("profileDetailName").value = detail.name;
        renderProfileDetailHead();
        renderKeywordOptions();
        updateProfileDetailCount();
      }
    }
  } catch (error) {
    $("profileList").innerHTML = '<p class="case-start-message warning">PROFILE NICHT VERFÜGBAR</p>';
    $("keywordSelectionCount").textContent = "FEHLER";
    $("createProfile").disabled = true;
    profileReady = false;
    updateCaseSessionUi("SCAN-PROFIL NICHT VERFÜGBAR");
  }
}

// Alpha 88: what the keyword search did not cover must be visible next to the numbers.
function renderScanCoverage(summary) {
  const archives = summary.archive_search || {};
  const objectHits = summary.object_name_hits || [];
  $("scanArchiveNotice").hidden = !summary.scan_archive_notice;
  $("scanArchiveNotice").textContent = summary.scan_archive_notice || "";
  const lines = [];
  (archives.examples || []).forEach(item => lines.push(`ARCHIV · ${containerStateLabel(item.status)} · ${item.path}`));
  if (summary.scan_object_notice) lines.push(summary.scan_object_notice);
  objectHits.forEach(item => lines.push(`NAMENSTREFFER (SYMLINK/SONDEROBJEKT) · ${item.keyword} · ${item.path}`));
  $("scanCoverageDetails").hidden = !lines.length;
  $("scanCoverageTitle").textContent = objectHits.length
    ? `NICHT DURCHSUCHTE ARCHIVE UND SYMLINKS · ${summary.object_name_matches} NAMENSTREFFER IN SYMLINKS/SONDEROBJEKTEN`
    : "NICHT DURCHSUCHTE ARCHIVE UND SYMLINKS";
  $("scanCoverageDetails").open = objectHits.length > 0;
  $("scanCoverageExamples").textContent = lines.join("\n");
}
function containerStateLabel(status) {
  return {
    invalid_or_unsupported: "NICHT LESBAR", encrypted_headers: "NAMEN VERSCHLÜSSELT", incomplete: "UNVOLLSTÄNDIG",
    tool_unavailable: "WERKZEUG FEHLT", access_denied: "ZUGRIFF VERWEIGERT", parser_failed: "PARSER FEHLGESCHLAGEN",
    parser_unavailable: "PARSER NICHT VERFÜGBAR", parser_resource_limit: "PARSERLIMIT", limit_reached: "LIMIT ERREICHT",
    not_reached: "NICHT MEHR ERREICHT",
  }[status] || String(status).toUpperCase();
}

const scanPhaseLabels = {
  inventory: "DATEIINVENTARISIERUNG", classification: "KLASSIFIZIERUNG", keywords: "STICHWORTANALYSE",
  period: "ZEITRAUMAUSWERTUNG", crypto: "KRYPTO-ERKENNUNG", containers: "ARCHIVANALYSE",
};
const scanPhaseStates = {
  complete: "VOLLSTÄNDIG", captured: "NUR ERFASSTE TEILMENGE", partial: "UNVOLLSTÄNDIG",
  not_completed: "NICHT ABGESCHLOSSEN", not_available: "IN DIESEM MODUS NICHT VERFÜGBAR",
  not_configured: "KEIN ZEITRAUM FESTGELEGT",
};

function renderScanInterruption(summary) {
  const interruption = summary.scan_interruption;
  const panel = $("scanInterruption");
  panel.hidden = !interruption;
  $("results").classList.toggle("subset-results", Boolean(interruption));
  if (!interruption) { panel.textContent = ""; return; }
  const number = value => Number(value || 0).toLocaleString("de-AT");
  const lines = [
    `GRUND: ${interruption.reason_label || "Sichtung unterbrochen"}`,
    `ERFASST UND GESPEICHERT: ${number(interruption.captured_files)} Dateien · ${number(interruption.captured_directories)} Ordner · ${number(interruption.captured_objects)} Symlinks/Sonderobjekte`,
    `VOLUMES DURCHLAUFEN: ${number(interruption.partitions_walked)} von ${number(interruption.partitions_total)}`,
    interruption.recovered ? `AUS CHECKPOINT WIEDERHERGESTELLT${interruption.checkpoint_utc ? ` · letzter Stand ${interruption.checkpoint_utc}` : ""}` : "BEIM LAUFENDEN SCAN ABGESCHLOSSEN",
    "Alle Werte unten sind Teilmengen: Dateien, Ordner, Datenvolumen, Kategorien, Stichworttreffer, Krypto-Hinweise, Zeitraum, größte und jüngste Dateien. Die Gesamtzahl auf dem Medium ist unbekannt.",
    ...Object.entries(summary.scan_phases || {}).map(([phase, state]) => `${scanPhaseLabels[phase] || phase}: ${scanPhaseStates[state] || state}`),
  ];
  panel.innerHTML = lines.map(line => `<span>${escapeHtml(line)}</span>`).join("");
}

function renderResults(summary, hits = {}) {
  const status = summary.scan_status || "unknown";
  const incomplete = status !== "complete";
  $("resultScanStatus").textContent = qualityLabel(status);
  $("evidenceScanQuality").textContent = qualityLabel(status);
  $("evidenceScanErrors").textContent = summary.scan_error_count == null ? "NICHT DOKUMENTIERT" : `${summary.scan_error_count} · PARTITIONEN ${(summary.scan_affected_partitions || []).join(", ") || "—"}`;
  const qualityWarning = $("scanQualityWarning");
  qualityWarning.hidden = !incomplete;
  qualityWarning.textContent = incomplete
    ? (summary.scan_interruption ? `${summary.scan_quality_message || ""} ` : "")
      + "ACHTUNG: Nicht alle Bereiche sind verlässlich erfasst. Zahlen und Treffer können unvollständig sein; 0 Dateien belegt keinen leeren Datenträger. "
      + `${summary.scan_error_count ?? "Unbekannte Anzahl"} Inventarisierungsfehler. `
      + (summary.scan_quality_action || "Verbindung prüfen und eine erneute Sichtung in Betracht ziehen.") : "";
  $("scanQualityDetails").hidden = !incomplete;
  $("scanQualityExamples").textContent = (summary.scan_warnings || []).map(item =>
    `Partition ${item.partition_slot || "—"}: ${item.error || "Nicht vollständig erfasst"}\n` +
    (item.read_errors || []).map(error => `${error.access || "Zugriff"} · ${error.path || "."} · ${error.errno ?? "—"}: ${error.error || "Lesefehler"}`).join("\n") +
    (item.read_errors_truncated ? "\nWeitere Fehlerdetails ausgelassen; Gesamtzähler umfasst alle Fehler." : "")
  ).join("\n");
  renderScanInterruption(summary);
  renderScanCoverage(summary);
  const catalog = summary.filetype_catalog;
  $("archiveFiletypeCatalog").textContent = catalog
    ? `V${catalog.version} · SHA-256 ${catalog.sha256} · filetype-catalog.json`
    : "Bei dieser älteren Sichtung noch nicht separat gespeichert";
  $("resultEvidence").textContent = summary.evidence || "SICHTUNG";
  $("resultDuration").textContent = `${Number(summary.duration_seconds || 0).toLocaleString("de-AT")} s`;
  $("fileCount").textContent = summary.scan_inventory_present === false ? "UNBEKANNT" : Number(summary.file_count || 0).toLocaleString("de-AT");
  $("directoryCount").textContent = summary.scan_inventory_present === false ? "UNBEKANNT" : Number(summary.directory_count || 0).toLocaleString("de-AT");
  $("keywordMatches").textContent = summary.scan_inventory_present === false ? "UNBEKANNT" : Number(summary.keyword_matches || 0).toLocaleString("de-AT");
  $("totalBytes").textContent = summary.scan_inventory_present === false ? "UNBEKANNT" : formatBytes(summary.total_file_bytes);
  const largest = (summary.largest_files || [])[0];
  const largestSummary = $("largestFileSummary");
  largestSummary.hidden = !largest;
  const largestName = largest ? String(largest.path || "").split("/").pop() : "";
  largestSummary.textContent = largest ? `GRÖSSTE DATEI: ${formatBytes(largest.size)} · ${largestName}` : "";
  largestSummary.title = largestName;
  renderPeriodSummary(summary);
  const hasPeriodCategories = Boolean(summary.case_period && summary.period_evaluation !== "not_applicable");
  $("categoryLegend").classList.toggle("has-period", hasPeriodCategories);
  $("categoryLegend").hidden = false;
  const categories = Object.entries(summary.categories_by_count || {}).sort((a, b) => b[1] - a[1]);
  const max = Math.max(...categories.map(([, count]) => count), 1);
  const archiveEncryption = summary.archive_encryption || {};
  $("categories").innerHTML = categories.map(([name, count]) => {
    const periodCount = Number(summary.categories_in_period?.[name] || 0);
    const differs = periodCount !== Number(count);
    const periodCell = hasPeriodCategories ? `<span class="bar-period-value${differs ? " differs" : ""}">${periodCount.toLocaleString("de-AT")}</span>` : "";
    return `<button class="bar-row result-filter${hasPeriodCategories ? " has-period" : ""}" type="button" data-inventory-category="${escapeHtml(name)}" aria-pressed="false" title="${escapeHtml(name)} im Dateiverzeichnis anzeigen"><span class="bar-value">${Number(count).toLocaleString("de-AT")}</span>${periodCell}<span class="bar-name" title="${escapeHtml(name)}">${escapeHtml(name.toUpperCase())}</span><span class="bar-track"><span class="bar-fill" style="width:${(count / max) * 100}%"></span></span></button>`;
  }).join("");
  $("archiveStatus").hidden = !Number(archiveEncryption.total || 0);
  $("archiveEncryptedCount").textContent = Number(archiveEncryption.encrypted || 0).toLocaleString("de-AT");
  $("archiveUnknownCount").textContent = Number(archiveEncryption.unknown || 0).toLocaleString("de-AT");
  for (const button of $("archiveStatus").querySelectorAll("button")) {
    button.disabled = !Number(archiveEncryption[button.dataset.inventoryArchiveStatus] || 0);
  }
  $("keywords").innerHTML = Object.entries(hits).filter(([, count]) => count > 0).sort((a, b) => b[1] - a[1]).map(([word, count]) => `
    <button class="keyword-row result-filter" type="button" data-inventory-keyword="${escapeHtml(word)}" aria-pressed="false" title="Trefferpfade für ${escapeHtml(word)} anzeigen"><span>${escapeHtml(word.toUpperCase())}</span><b>${Number(count)}</b></button>
  `).join("");
  $("results").hidden = false;
}

function renderPeriodSummary(summary = {}) {
  const period = summary.case_period;
  const panel = $("periodSummary");
  const configured = Boolean(period?.date_from && period?.date_to);
  panel.dataset.configured = String(configured);
  panel.hidden = true;
  if (!configured) {
    $("categoryPeriodRange").textContent = "";
    $("openTimestampModal").hidden = true;
    $("latestPeriodFiles").innerHTML = "";
    $("latestPeriodPreview").innerHTML = "";
    $("timestampSummary").hidden = true;
    return;
  }
  const formatDate = (value) => new Intl.DateTimeFormat("de-AT", { day: "2-digit", month: "2-digit", year: "numeric" }).format(new Date(`${value}T12:00:00`));
  const periodRange = `${formatDate(period.date_from)} – ${formatDate(period.date_to)}`;
  $("categoryPeriodRange").textContent = periodRange;
  $("periodRange").textContent = periodRange;
  $("periodTimezone").textContent = period.timezone_reproducible === false
    ? `ZEITZONE: ${period.timezone || "lokale Systemzeit"} · keine eindeutige IANA-Zone ermittelt`
    : `ZEITZONE: ${period.timezone || "lokale Systemzeit"}`;
  const phone = summary.period_evaluation === "not_applicable";
  $("periodPhoneContext").hidden = !phone;
  $("periodFileCount").textContent = phone
    ? "ZEITRAUM ALS FALLKONTEXT GESPEICHERT · KEINE DATEIAUSWERTUNG"
    : `${Number(summary.period_file_count || 0).toLocaleString("de-AT")} / ${Number(summary.file_count || 0).toLocaleString("de-AT")} DATEIEN IM ZEITRAUM`;
  const rows = phone ? [] : (summary.latest_period_files || []).slice(0, 10);
  const previewRows = rows.slice(0, 5);
  $("timestampSummary").hidden = phone || rows.length === 0;
  $("openTimestampModal").hidden = phone || rows.length === 0;
  const timezoneContext = period.timezone_reproducible === false
    ? `${period.timezone || "lokale Systemzeit"} · keine eindeutige IANA-Zone ermittelt`
    : (period.timezone && period.timezone !== "local" ? period.timezone : "lokale Systemzeit");
  const countContext = phone ? null : `${Number(summary.period_file_count || 0).toLocaleString("de-AT")} / ${Number(summary.file_count || 0).toLocaleString("de-AT")} DATEIEN IM ZEITRAUM`;
  $("timestampModalContext").textContent = [periodRange, timezoneContext, countContext].filter(Boolean).join(" · ");
  const zone = period.timezone && period.timezone !== "local" ? period.timezone : undefined;
  $("latestPeriodFiles").innerHTML = rows.map((file) => {
    let date = "—", clock = "—";
    const epoch = Number(file.latest_period_timestamp);
    if (Number.isFinite(epoch)) {
      try {
        const parts = new Intl.DateTimeFormat("de-AT", { day: "2-digit", month: "2-digit", year: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23", ...(zone ? { timeZone: zone } : {}) }).formatToParts(new Date(epoch * 1000));
        const part = type => parts.find(item => item.type === type)?.value || "";
        date = `${part("day")}.${part("month")}.${part("year")}`;
        clock = `${part("hour")}:${part("minute")}:${part("second")}`;
      } catch {
        const value = new Date(epoch * 1000);
        date = value.toLocaleDateString("de-AT");
        clock = value.toLocaleTimeString("de-AT");
      }
    }
    const path = String(file.path || "");
    const filename = path.split("/").pop() || path;
    return `<tr><td><time>${escapeHtml(date)}</time></td><td><time>${escapeHtml(clock)}</time></td><td>${escapeHtml(file.category || "Unbekannt")}</td><td><button class="result-detail-file" type="button" data-inventory-file="${escapeHtml(path)}" title="Im Dateiverzeichnis anzeigen: ${escapeHtml(path)}"><strong>${escapeHtml(filename)}</strong><small class="result-detail-path">${escapeHtml(path)}</small></button></td><td class="timestamp-type">${escapeHtml(file.latest_period_timestamp_type || "")}</td></tr>`;
  }).join("");
  $("latestPeriodPreview").innerHTML = previewRows.map((file) => {
    const epoch = Number(file.latest_period_timestamp);
    let date = "—";
    if (Number.isFinite(epoch)) {
      try { date = new Intl.DateTimeFormat("de-AT", { day: "2-digit", month: "2-digit", year: "2-digit", ...(zone ? { timeZone: zone } : {}) }).format(new Date(epoch * 1000)); }
      catch { date = new Date(epoch * 1000).toLocaleDateString("de-AT"); }
    }
    const path = String(file.path || "");
    const filename = path.split("/").pop() || path;
    return `<li><time>${escapeHtml(date)}</time><span>${escapeHtml(file.category || "Unbekannt")}</span><button type="button" data-inventory-file="${escapeHtml(path)}" title="Im Dateiverzeichnis anzeigen: ${escapeHtml(path)}">${escapeHtml(filename)}</button></li>`;
  }).join("");
}

function renderArchive(archive) {
  if (!archive) { $("documentationGrid").hidden = true; return; }
  $("documentationGrid").hidden = false;
  $("archiveCasePath").textContent = archive.case_path || "—";
  $("archiveInventory").textContent = archive.result_path ? `${archive.result_path}/files.csv` : "files.csv";
  $("archiveContainerIndex").textContent = archive.result_path ? `${archive.result_path}/container-index.json` : "container-index.json";
  $("archiveRegister").textContent = archive.media_register || "media-register.csv";
  $("archivePdfReport").textContent = archive.pdf_report || "case-report.pdf";
  $("archiveReport").textContent = archive.case_report || "case-report.txt";
  $("archiveAudit").textContent = archive.audit_log || "audit.log";
  $("archiveManifestCount").textContent = Number(archive.manifest_entries || 0).toLocaleString("de-AT");
}

function renderDeviceEvidence(media = {}, storedDevice = {}) {
  const liveDevice = devices.find((device) => deviceMatchesMedium(device, media)) || {};
  const device = { ...liveDevice, ...storedDevice };
  const model = [media.vendor || device.vendor, media.model || device.model].filter(Boolean).join(" ") || "UNBEKANNT";
  const isIphone = device.media_type === "iphone" || String(media.device_path || "").startsWith("iphone:");
  const isAndroid = device.media_type === "android" || String(media.device_path || "").startsWith("android:");
  const isPhone = isIphone || isAndroid;
  const isOptical = device.type === "rom" || device.media_type === "optical" || String(media.device_path || "").startsWith("/dev/sr");
  const readOnly = isPhone
    ? `${isAndroid ? "ANDROID-PAKETMETADATEN" : "APPLE-APP-METADATEN"} · KEINE DATEISICHTUNG`
    : device.read_only_verified === true
    ? "BEIM SCAN VERIFIZIERT"
    : (device.read_only || device.ro ? "AKTIV" : "NICHT DOKUMENTIERT");
  $("evidenceDeviceModel").textContent = model;
  $("evidenceDeviceSerial").textContent = media.serial || device.serial || "NICHT GEMELDET";
  $("evidenceDeviceCapacity").textContent = Number(media.size || device.size || 0) > 0
    ? formatBytes(media.size || device.size)
    : "NICHT GEMELDET";
  $("evidenceDeviceType").textContent = isIphone ? "IPHONE (APPLE USB-DIENSTE)" : isAndroid ? "ANDROID (FREIGEGEBENE APP-METADATEN)" : isOptical ? "CD/DVD (USB)" : "USB-DATENTRÄGER";
  $("evidenceDevicePath").textContent = media.device_path || device.path || "—";
  $("evidenceDeviceReadOnly").textContent = readOnly;
}

function renderIphoneSummary(phone) {
  $("iphoneSummary").hidden = !phone;
  if (!phone) return;
  const device = phone.device || {};
  const platform = phone.platform || (device.android_version ? "android" : "ios");
  const appHints = phone.app_hints || [];
  const apps = phone.apps || [];
  $("iphoneDevice").textContent = [device.device_name, device.vendor, device.model].filter(Boolean).filter((value, index, all) => all.indexOf(value) === index).join(" · ") || "TELEFON";
  const os = platform === "android" ? `ANDROID ${device.android_version || "UNBEKANNT"}` : `IOS ${device.ios_version || "UNBEKANNT"}`;
  $("iphoneSystem").textContent = `${os} · ${platform === "android" ? "VERBINDUNG FREIGEGEBEN" : device.connection_state === "paired" ? "GEKOPPELT" : String(device.connection_state || "STATUS UNBEKANNT").toUpperCase()}`;
  $("iphoneSerial").textContent = device.serial || "NICHT GEMELDET";
  $("iphoneUdid").textContent = device.udid || device.adb_serial || device.serial || "NICHT GEMELDET";
  $("iphoneHardware").textContent = platform === "android" ? `BUILD ${device.build_version || "NICHT GEMELDET"}` : `MODELLKENNUNG ${device.model_number || device.hardware_model || "NICHT GEMELDET"}`;
  $("iphoneAccessibleFiles").textContent = "NUR APP-LISTE";
  $("iphoneFileStatus").textContent = "KEINE DATEI-, FOTO- ODER MEDIENSICHTUNG";
  const appsComplete = phone.apps_complete ?? phone.apps_status === "complete";
  const uniqueAppHints = [...new Map(appHints.map(item => [item.package_id || item.bundle_id || item.name, item])).values()];
  const highSignals = uniqueAppHints.filter(item => item.relevance === "high").length;
  const triageLevel = uniqueAppHints.length >= 2 || highSignals >= 1 ? "DEUTLICHER KRYPTO-HINWEIS"
    : uniqueAppHints.length ? "KRYPTO-HINWEIS ERKANNT"
      : appsComplete ? "KEIN KRYPTO-HINWEIS IN DER APP-LISTE" : "KEINE VERLÄSSLICHE AUSSAGE";
  const triageText = uniqueAppHints.length
    ? `${uniqueAppHints.length} relevante ${uniqueAppHints.length === 1 ? "App" : "Apps"} erkannt. Für die weitere Beurteilung eine Fachperson hinzuziehen.`
    : appsComplete
      ? "Keine Krypto-Apps in der erfassten Benutzer-App-Liste erkannt. Das schließt Krypto auf dem Telefon nicht aus."
      : "Die App-Liste oder mindestens ein Profil konnte nicht vollständig geprüft werden. Kein verlässlicher Negativbefund.";
  $("iphoneTriageLevel").textContent = triageLevel;
  $("iphoneTriageText").textContent = triageText;
  $("iphoneHintSummary").classList.toggle("has-hints", Boolean(uniqueAppHints.length));
  $("iphoneTriageApps").innerHTML = uniqueAppHints.map(item => `<span>${escapeHtml(item.name || item.package_id || item.bundle_id || "APP")}</span>`).join("");
  $("iphoneAssessment").textContent = phone.assessment || "—";
  $("iphoneCompleteness").textContent = appsComplete ? `${apps.length.toLocaleString("de-AT")} ${apps.length === 1 ? "APP" : "APPS"} ERFASST` : "APP-LISTE UNVOLLSTÄNDIG";
  $("iphoneCompleteness").classList.toggle("incomplete", !appsComplete);
  const incompleteCoverage = (phone.coverage || []).filter(area => area.status !== "complete").length;
  $("iphoneCoverageBrief").textContent = appsComplete && !incompleteCoverage
    ? "BENUTZER-APP-LISTE GEPRÜFT"
    : `${incompleteCoverage || 1} BEREICH${incompleteCoverage === 1 ? "" : "E"} NICHT VOLLSTÄNDIG PRÜFBAR`;
  $("iphoneNotice").textContent = `${phone.notice || ""} APP-LISTE: ${String(phone.apps_status || "unbekannt").toUpperCase()}`;
  const grouped = new Map();
  for (const app of apps) {
    const category = app.matches?.[0]?.category || "other";
    if (platform === "android" && !cryptoCategories.has(category)) continue;
    if (!grouped.has(category)) grouped.set(category, []);
    grouped.get(category).push(app);
  }
  const sortedGroups = [...grouped.entries()].sort((a, b) => Number(a[0] === "other") - Number(b[0] === "other") || b[1].length - a[1].length);
  $("iphoneCategories").innerHTML = sortedGroups.map(([category, entries]) => {
    const label = escapeHtml(appCategoryLabels[category] || "WEITERE APPS");
    const list = `<ul>${entries.map(app => `<li>${escapeHtml(app.name || app.bundle_id || "UNBEKANNT")}</li>`).join("")}</ul>`;
    if (category === "other") return `<details class="iphone-category iphone-category-other"><summary><span>${label}</span><b>${entries.length}</b><em>+ APPS ANZEIGEN</em></summary><div class="iphone-other-body"><label for="iphoneOtherSearch">SONSTIGE APPS DURCHSUCHEN</label><input id="iphoneOtherSearch" type="search" placeholder="APP-NAME SUCHEN …" autocomplete="off" />${list}<p id="iphoneOtherEmpty" hidden>KEINE PASSENDE APP</p></div></details>`;
    return `<details class="iphone-category ${cryptoCategories.has(category) ? "crypto" : ""}"><summary><span>${label}</span><b>${entries.length}</b><em>+ APPS ANZEIGEN</em></summary>${list}</details>`;
  }).join("") || '<p class="iphone-empty">KEINE BENUTZER-APPS ERFASST · NICHT ALS „KEINE INSTALLIERT“ WERTEN</p>';
  $("iphoneOtherSearch")?.addEventListener("input", (event) => {
    const query = event.target.value.trim().toLocaleLowerCase("de");
    let visible = 0;
    for (const row of event.target.parentElement.querySelectorAll("li")) {
      row.hidden = !row.textContent.toLocaleLowerCase("de").includes(query);
      if (!row.hidden) visible += 1;
    }
    $("iphoneOtherEmpty").hidden = visible > 0;
  });
  $("iphoneApps").innerHTML = apps.map((app) => {
    const matches = (app.matches || []).map((match) => `${match.category} (${match.id})`).join(" · ") || "—";
    const context = [app.profile_name, matches].filter(Boolean).join(" · ") || "—";
    return `<tr><td>${escapeHtml(app.name || "—")}</td><td><code>${escapeHtml(app.package_id || app.bundle_id || "—")}</code></td><td>${escapeHtml(app.version || "—")}</td><td>${escapeHtml(context)}</td></tr>`;
  }).join("") || '<tr><td colspan="4">APP-LISTE NICHT VERFÜGBAR ODER LEER</td></tr>';
  $("phoneCoverage").innerHTML = (phone.coverage || []).map((area) => `<div class="iphone-area ${escapeHtml(area.status || "unknown")}"><strong>${area.status === "complete" ? "✓" : "△"} ${escapeHtml(area.label || "BEREICH")}</strong><span>${escapeHtml(area.status === "complete" ? "GEPRÜFT" : "NICHT VOLLSTÄNDIG PRÜFBAR")}</span><small>${escapeHtml(area.message || "")}</small></div>`).join("");
}

function renderCryptoFindings(crypto, isPhone) {
  $("cryptoFindings").hidden = isPhone;
  const apps = crypto?.app_hints || [];
  const files = crypto?.file_hints || [];
  $("cryptoRulesVersion").textContent = crypto?.rules?.version ? `REGELSTAND V${crypto.rules.version}` : "";
  $("cryptoScope").textContent = isPhone
    ? "Hinweise aus Apps und zugänglichen Dateinamen · keine Inhaltsanalyse."
    : "Hinweise nur aus Dateinamen und Pfaden des Grobindex. Keine Inhaltsanalyse und kein Nachweis für Krypto-Vermögenswerte.";
  const groupedFiles = new Map();
  for (const item of files) for (const match of (item.matches || [item])) {
    const category = match.category || "other";
    if (!groupedFiles.has(category)) groupedFiles.set(category, []);
    groupedFiles.get(category).push({ ...item, match });
  }
  const categoryCounts = new Map([...groupedFiles].map(([category, rows]) => [category, rows.length]));
  for (const item of apps) {
    const category = item.category || "other";
    categoryCounts.set(category, (categoryCounts.get(category) || 0) + 1);
  }
  const categorySummary = [...categoryCounts.entries()].sort((a, b) => b[1] - a[1])
    .map(([category, count]) => `<span>${escapeHtml(appCategoryLabels[category] || category.toUpperCase())} <b>${count.toLocaleString("de-AT")}</b></span>`).join("");
  $("cryptoSummary").innerHTML = categorySummary
    ? [...categoryCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([category, count]) => `<span>${escapeHtml(appCategoryLabels[category] || category.toUpperCase())} <b>${count.toLocaleString("de-AT")}</b></span>`).join("")
    : '<span>KEINE KRYPTO-HINWEISE</span>';
  if (crypto?.file_hints_total > files.length) {
    $("cryptoScope").textContent += ` Angezeigt werden ${files.length.toLocaleString("de-AT")} von ${Number(crypto.file_hints_total).toLocaleString("de-AT")} Dateihinweisen; alle stehen im Fallexport.`;
  }
  $("cryptoDetails").hidden = !(apps.length || files.length);
  const appRows = apps.map(item => `<tr><td><span class="result-detail-file result-detail-file-static"><strong>${escapeHtml(item.name || "APP")}</strong><small class="result-detail-path">${escapeHtml(item.package_id || item.bundle_id || "APP-METADATEN")}</small></span></td><td>${escapeHtml(appCategoryLabels[item.category] || item.category || "HINWEIS")}</td><td>${escapeHtml(item.reason || item.id || "REGELTREFFER")}</td><td>APP</td></tr>`);
  const fileRows = [...groupedFiles.values()].flat().map(({ path, match, ...item }) => {
    const reason = match.reason || match.id || "REGELTREFFER";
    const fullPath = String(path || "");
    const filename = fullPath.split("/").pop() || fullPath || "DATEI";
    const term = match.term || match.keyword || match.matched_term;
    const category = appCategoryLabels[match.category] || match.category || "HINWEIS";
    const extension = item.extension || (filename.includes(".") ? `.${filename.split(".").pop()}` : "—");
    return `<tr><td><button class="result-detail-file" type="button" data-inventory-file="${escapeHtml(fullPath)}" title="Im Dateiverzeichnis anzeigen: ${escapeHtml(fullPath)}"><strong>${escapeHtml(filename)}</strong><small class="result-detail-path">${escapeHtml(fullPath)}</small></button></td><td>${escapeHtml(category)}</td><td>${escapeHtml(term || reason)}</td><td>${escapeHtml(extension)}</td></tr>`;
  });
  $("cryptoHintList").innerHTML = appRows.length || fileRows.length
    ? `${appRows.join("")}${fileRows.join("")}`
    : '<tr><td colspan="4" class="result-detail-empty">KEINE KRYPTO-HINWEISE IN DEN ERFASSTEN METADATEN · KEINE AUSSAGE ÜBER NICHT ZUGÄNGLICHE BEREICHE</td></tr>';
}

function renderBackupFindings(backup) {
  const container = $("backupFindings");
  if (!container) return;
  const hints = backup?.backup_hints || [];
  container.hidden = !hints.length;
  if (!hints.length) return;
  $("backupFindingCount").textContent = `${hints.length.toLocaleString("de-AT")} BACKUP-HINWEISE`;
  const items = hints.slice(0, 50).map(hit => `
    <div class="backup-hint">
      <div class="backup-hint-name">${escapeHtml(hit.name || hit.id || "BACKUP")}</div>
      <div class="backup-hint-path">${escapeHtml(hit.path || "—")}</div>
      <div class="backup-hint-confidence ${escapeHtml(hit.confidence || "medium")}">ERKENNUNGSSICHERHEIT: ${escapeHtml((hit.confidence || "medium").toUpperCase())}</div>
      <small>${escapeHtml((hit.matched_indicators || []).join(" · "))} · Inhalt wurde nicht analysiert.</small>
    </div>
  `).join("");
  $("backupFindingList").innerHTML = items;
}

const decisionLabels = {
  open: "ENTSCHEIDUNG OFFEN",
  secure: "ZUR SICHERUNG AUSGEWÄHLT",
  not_selected: "NICHT ZUR SICHERUNG AUSGEWÄHLT",
  specialist_consulted: "FACHPERSON HINZUGEZOGEN",
  specialist_not_consulted: "KEINE FACHPERSON HINZUGEZOGEN",
  review: "ENTSCHEIDUNG OFFEN · ALTER STATUS",
};

function renderDecision(media) {
  if (!media) return;
  currentMediaId = media.id;
  const allowed = currentIsPhone ? ["specialist_consulted", "specialist_not_consulted"] : ["secure", "not_selected"];
  currentDecision = allowed.includes(media.decision) ? media.decision : null;
  $("decisionState").textContent = decisionLabels[media.decision] || decisionLabels.open;
  $("decisionEvidence").value = media.evidence_number || "";
  $("decisionSpecialist").value = media.specialist_name || "";
  updateDecisionFields();
  $("decisionReason").value = media.reason_code || "";
  $("decisionNote").value = media.reason_note || "";
  for (const button of document.querySelectorAll("[data-decision]")) {
    button.classList.toggle("active", button.dataset.decision === currentDecision);
  }
  updateDecisionAvailability();
}

function updateDecisionFields() {
  const secure = currentDecision === "secure";
  const consulted = currentDecision === "specialist_consulted";
  $("decisionEvidenceWrap").hidden = currentIsPhone || !secure;
  $("decisionSpecialistWrap").hidden = !currentIsPhone || !consulted;
  $("decisionReasonWrap").hidden = currentIsPhone || secure;
  $("decisionNoteWrap").hidden = currentIsPhone || secure;
  $("decisionHelp").hidden = !currentIsPhone && secure;
  $("qualityConfirmation").hidden = currentIsPhone || currentDecision !== "not_selected" || currentQuality === "complete";
}

function renderRecord(record) {
  currentQuality = record.summary?.scan_status || record.media?.scan_status || "unknown";
  $("qualityAcknowledged").checked = false;
  renderResults(record.summary, record.hits);
  const phone = record.phone || record.iphone || record.android || null;
  const isPhone = Boolean(phone);
  currentIsPhone = isPhone;
  $("inventoryTitle").textContent = isPhone ? "TECHNISCHE DATEIDETAILS" : "DATEIEN DIESES MEDIUMS";
  $("decisionTitle").textContent = isPhone ? "FACHPERSON DOKUMENTIEREN" : "ENTSCHEIDUNG ZUM DATENTRÄGER";
  $("decisionHelp").innerHTML = isPhone
    ? "Dokumentieren Sie, ob nach dem Krypto-Schnellscan eine <b>Fachperson hinzugezogen</b> wurde. Bei Ja ist deren Name oder Dienststelle erforderlich."
    : "Wählen Sie <b>„Sichern“</b> oder <b>„Nicht sichern“</b>. Eine Beweismittelnummer ist nur bei Sicherung erforderlich; eine Nicht-Sicherung muss nachvollziehbar begründet werden.";
  $("decisionPrimary").dataset.decision = isPhone ? "specialist_consulted" : "secure";
  $("decisionPrimary").textContent = isPhone ? "FACHPERSON HINZUGEZOGEN" : "SICHERN";
  $("decisionSecondary").dataset.decision = isPhone ? "specialist_not_consulted" : "not_selected";
  $("decisionSecondary").textContent = isPhone ? "KEINE FACHPERSON HINZUGEZOGEN" : "NICHT SICHERN";
  $("documentationGrid").classList.toggle("phone-view", isPhone);
  $("classicHome").hidden = isPhone;
  if (isPhone && $("inventoryPanel").dataset.mediaId !== String(record.media?.id ?? "")) $("inventoryPanel").open = false;
  $("inventoryPanel").dataset.mediaId = String(record.media?.id ?? "");
  if (isPhone) {
    $("iphoneSummary").append($("periodSummary"));
    $("periodSummary").hidden = $("periodSummary").dataset.configured !== "true";
    $("iphoneSummary").after($("cryptoFindings"));
    $("cryptoFindings").after($("backupFindings"));
  } else {
    $("categoriesPanel").append($("periodSummary"));
    $("periodSummary").hidden = true;
    $("hintsPanel").append($("backupFindings"));
  }
  renderIphoneSummary(phone);
  renderCryptoFindings(record.crypto || null, isPhone);
  renderBackupFindings(record.backup || null);
  if (record.media) {
    clearInventoryView();
    const connected = devices.some((device) => deviceMatchesMedium(device, record.media));
    $("detailConnectionState").textContent = deviceDiscoveryError ? "STATUS UNBEKANNT" : connected ? "● ONLINE" : "○ OFFLINE";
    $("detailConnectionState").className = connected && !deviceDiscoveryError ? "connected" : "disconnected";
    renderDeviceEvidence(record.media, record.device);
    renderArchive(record.archive);
    renderDecision(record.media);
    loadCase(record.media.case_number);
    $("inventoryPanel").hidden = isPhone;
    if (!isPhone && $("inventoryPanel").open) loadInventoryTree();
  }
  beginAnalysisRecord(record);
}

function qualityLabel(status) {
  return ({complete: "SCAN VOLLSTÄNDIG", partial: "SICHTUNG UNVOLLSTÄNDIG", failed: "SICHTUNG FEHLGESCHLAGEN", unknown: "SCANQUALITÄT NICHT BEWERTBAR"})[status] || "SCANQUALITÄT NICHT BEWERTBAR";
}

function qualityTag(medium) {
  if (String(medium.device_path || "").startsWith("iphone:") || String(medium.device_path || "").startsWith("android:")) return "";
  const status = medium.scan_status || "unknown";
  return `<span class="scan-quality-tag quality-${escapeHtml(status)}">${qualityLabel(status)}${medium.scan_error_count ? ` · ${Number(medium.scan_error_count)} FEHLER` : ""}</span>`;
}

function attemptCard(attempt) {
  return `<article class="media-card scan-attempt">${qualityTag(attempt)}<strong>${escapeHtml(attempt.sighting_number)}</strong><small>${escapeHtml([attempt.vendor, attempt.model].filter(Boolean).join(" ") || "MEDIUM NICHT NÄHER DOKUMENTIERT")}</small><small>${escapeHtml(attempt.scanned_at)}</small><p>Kein auswertbares Dateiinventar erstellt.</p><details><summary>FEHLERDETAILS</summary><p>${escapeHtml(attempt.scan_quality_message || "Abschluss nicht dokumentiert.")}</p><p>${escapeHtml(attempt.scan_quality_action || "Verbindung prüfen.")}</p><pre>${escapeHtml(attempt.error_details || "Keine weiteren Details gespeichert.")}</pre></details></article>`;
}

function statusTag(decision) {
  return `<span class="status-tag status-${decision}">${decisionLabels[decision] || decisionLabels.open}</span>`;
}

function setCaseDownloads(caseNumber = null) {
  const downloads = [
    [$("caseReportDownload"), caseNumber ? `/api/cases/${encodeURIComponent(caseNumber)}/report.pdf` : "#"],
    [$("caseDownload"), caseNumber ? `/api/cases/${encodeURIComponent(caseNumber)}/export.zip` : "#"],
  ];
  for (const [link, href] of downloads) {
    link.classList.toggle("disabled", !caseNumber);
    link.setAttribute("aria-disabled", caseNumber ? "false" : "true");
    link.href = href;
  }
}

async function loadCase(caseNumber) {
  const revision = ++caseLoadRevision;
  if (!caseNumber) {
    currentCaseMedia = [];
    currentCaseAttempts = [];
    renderMediaCards([]);
    $("casePanel").hidden = true;
    setCaseDownloads();
    return;
  }
  try {
    const response = await fetch(`/api/cases/${encodeURIComponent(caseNumber)}`);
    const data = await response.json();
    if (revision !== caseLoadRevision) return;
    if (response.status === 404) {
      currentCaseMedia = [];
      currentCaseAttempts = [];
      renderMediaCards([]);
      $("casePanel").hidden = true;
      setCaseDownloads();
      return;
    }
    if (!response.ok) throw new Error(data.error || "Fallakte nicht verfügbar");
    currentCaseMedia = sortedSightings(data.media || []);
    currentCaseAttempts = data.scan_attempts || [];
    if ($("caseNumber").value.trim().toUpperCase() === data.case.case_number) {
      $("dateFrom").value = data.case.date_from || "";
      $("dateTo").value = data.case.date_to || "";
      periodFieldsCase = data.case.case_number;
    }
    if (data.case.case_number === activeCaseNumber) {
      activeCasePeriod = data.case.date_from ? { date_from: data.case.date_from, date_to: data.case.date_to, timezone: data.case.period_timezone } : null;
    }
    updateCaseSessionUi();
    renderMediaCards(currentCaseMedia);
    renderDevices(devices);
    $("casePanel").hidden = false;
    $("casePanelNumber").textContent = data.case.case_number;
    setCaseDownloads(data.case.case_number);
    $("caseMedia").innerHTML = currentCaseMedia.map((medium) => `
      <tr data-media-id="${Number(medium.id)}"><td>${escapeHtml(medium.sighting_number)}</td><td>${escapeHtml(medium.evidence_number || "—")}</td><td>${escapeHtml([medium.vendor, medium.model].filter(Boolean).join(" ") || medium.device_path)}</td><td>${medium.file_count == null ? "UNBEKANNT" : Number(medium.file_count).toLocaleString("de-AT")}</td><td>${medium.keyword_matches == null ? "UNBEKANNT" : Number(medium.keyword_matches).toLocaleString("de-AT")}</td><td>${qualityTag(medium)}${statusTag(medium.decision)}</td></tr>
    `).join("") + currentCaseAttempts.map(attempt => `<tr class="scan-attempt-row"><td>${escapeHtml(attempt.sighting_number)}</td><td>—</td><td>${escapeHtml(attempt.model || "MEDIUM UNBEKANNT")}<br>${escapeHtml(attempt.scanned_at)}</td><td colspan="2">Kein auswertbares Dateiinventar erstellt.</td><td>${qualityTag(attempt)}<details><summary>FEHLERDETAILS</summary><p>${escapeHtml(attempt.scan_quality_message)}</p><pre>${escapeHtml(attempt.error_details || "Keine Details gespeichert")}</pre></details></td></tr>`).join("");
  } catch (error) {
    if (revision !== caseLoadRevision) return;
    $("decisionMessage").textContent = error.message;
  }
}

async function loadCasePeriodForDraft(caseNumber) {
  periodLoadError = false;
  try {
    const response = await fetch(`/api/cases/${encodeURIComponent(caseNumber)}`);
    if (response.status === 404) {
      // Preserve dates the operator entered for a new case; case-number changes
      // already clear any values inherited from a previously selected case.
      periodFieldsCase = caseNumber;
      updateCaseSessionUi();
      return;
    }
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Fallzeitraum konnte nicht geladen werden");
    if ($("caseNumber").value.trim().toUpperCase() === caseNumber) {
      $("dateFrom").value = data.case.date_from || "";
      $("dateTo").value = data.case.date_to || "";
      periodFieldsCase = caseNumber;
    }
  } catch (error) {
    periodLoadError = true;
    $("caseStartMessage").textContent = `FALLDATEN NICHT GELADEN: ${error.message}`;
  }
  updateCaseSessionUi();
}

function sortedSightings(media) {
  return [...media].sort((left, right) =>
    String(left.sighting_number || "").localeCompare(String(right.sighting_number || ""), "de", { numeric: true })
    || Number(left.id) - Number(right.id));
}

function decisionIsOpen(medium) {
  return !["secure", "not_selected", "specialist_consulted", "specialist_not_consulted"].includes(medium?.decision);
}

function presenceKey(item) {
  const path = String(item?.device_path || item?.path || "");
  if (path.startsWith("iphone:") || path.startsWith("android:")) return path;
  return String(item?.media_identity || item?.serial || path);
}

function deviceMatchesMedium(device, medium) {
  const path = String(medium?.device_path || "");
  if (path.startsWith("iphone:") || path.startsWith("android:")) return device.path === path;
  if (device.media_identity || medium.media_identity) {
    return Boolean(device.media_identity && medium.media_identity && device.media_identity === medium.media_identity);
  }
  // Compatibility for older API records: a recycled /dev name is never
  // proof of identity. Newly discovered block media always carry an ID.
  return Boolean(device.serial && medium.serial && device.serial === medium.serial);
}

function pendingOfflineMedia() {
  return sortedSightings(currentCaseMedia.filter((medium) => decisionIsOpen(medium) && !devices.some(device => deviceMatchesMedium(device, medium))));
}

function renderPendingDecisionState(pending = pendingOfflineMedia()) {
  const count = pending.length;
  $("pendingDecisionBanner").hidden = count === 0;
  $("pendingDecisionCount").textContent = `${count} ${count === 1 ? "ENTSCHEIDUNG" : "ENTSCHEIDUNGEN"} OFFEN`;
  if (!count) {
    returnToDecisionQueue = false;
    if ($("decisionQueueModal").open) $("decisionQueueModal").close();
    return;
  }
  $("decisionQueueTitle").textContent = `${count} ${count === 1 ? "ENTSCHEIDUNG" : "ENTSCHEIDUNGEN"} OFFEN`;
  $("decisionQueueSummary").textContent = `${count} ABGEZOGENE ${count === 1 ? "SICHTUNG" : "SICHTUNGEN"} OHNE ENTSCHEIDUNG`;
  $("decisionQueueList").innerHTML = pending.map((medium, index) => {
    const model = [medium.vendor, medium.model].filter(Boolean).join(" ") || "USB-DATENTRÄGER";
    const isIphone = String(medium.device_path || "").startsWith("iphone:");
    const serial = (isIphone ? String(medium.device_path).slice(7) : medium.serial) || "NICHT GEMELDET";
    const capacity = Number(medium.size || 0) > 0 ? formatBytes(medium.size) : "GRÖSSE NICHT GEMELDET";
    return `<button type="button" class="decision-queue-item" data-queue-media-id="${Number(medium.id)}">
      <span class="decision-queue-position">${index + 1} / ${count}</span>
      <strong>${escapeHtml(medium.sighting_number || `SICHT-${medium.id}`)}</strong>
      <span class="decision-queue-model">${escapeHtml(model)}</span>
      <code title="${escapeHtml(serial)}">${isIphone ? "UDID" : "SERIAL"} ${escapeHtml(serial)}</code>
      <small>${escapeHtml(capacity)} · ${Number(medium.file_count || 0).toLocaleString("de-AT")} DATEIEN · ${Number(medium.keyword_matches || 0).toLocaleString("de-AT")} TREFFER</small>
      <em>SICHTUNG &amp; ENTSCHEIDUNG ÖFFNEN →</em>
    </button>`;
  }).join("");
}

function otherDialogIsOpen() {
  return [...document.querySelectorAll("dialog[open]")].some((dialog) => dialog.id !== "decisionQueueModal");
}

function openDecisionQueue() {
  renderPendingDecisionState();
  if (!pendingOfflineMedia().length || decisionQueueDeferred || otherDialogIsOpen()) return false;
  if (!$("decisionQueueModal").open) $("decisionQueueModal").showModal();
  return true;
}

function scheduleDecisionQueue(delay = 1200) {
  clearTimeout(decisionQueueTimer);
  decisionQueueTimer = setTimeout(() => {
    if (!openDecisionQueue() && !decisionQueueDeferred && pendingOfflineMedia().length) scheduleDecisionQueue(700);
  }, delay);
}

function observeConfirmedDevicePresence(items) {
  if (deviceDiscoveryError) return;
  const nextSerials = new Set((items || []).map(presenceKey).filter(Boolean));
  if (devicePresenceInitialized) {
    const removed = [...confirmedOnlineSerials].filter((serial) => !nextSerials.has(serial));
    const requiresDecision = removed.some((serial) => currentCaseMedia.some((medium) => presenceKey(medium) === serial && decisionIsOpen(medium)));
    if (requiresDecision) {
      decisionQueueDeferred = false;
      scheduleDecisionQueue();
    }
  }
  confirmedOnlineSerials = nextSerials;
  devicePresenceInitialized = true;
}

function renderMediaCards(media) {
  media = sortedSightings(media);
  for (const device of devices) {
    const alreadyRecorded = media.some((medium) => deviceMatchesMedium(device, medium));
    if (alreadyRecorded && deviceStates.get(device.path) === "ready") deviceStates.set(device.path, "complete");
  }
  const renderCard = (medium, connected) => {
    const isIphone = String(medium.device_path || "").startsWith("iphone:");
    const evidenceLabel = medium.evidence_number
      ? `<b>${escapeHtml(medium.evidence_number)}</b>`
      : "";
    const model = [medium.vendor, medium.model].filter(Boolean).join(" ") || medium.device_path;
    const ejectLabel = String(medium.device_path || "").startsWith("/dev/sr")
      ? `${ICON_TEXT(SVG_ICONS.eject)} CD/DVD AUSWERFEN`
      : `${ICON_TEXT(SVG_ICONS.eject)} SICHER AUSWERFEN`;
    return `<div class="media-card-shell${connected ? " online" : " offline"}"><button class="media-card complete${connected ? " online" : " offline"}${Number(medium.id) === currentMediaId ? " active" : ""}" type="button" data-media-id="${Number(medium.id)}">
      <span class="media-card-top">${evidenceLabel}${statusTag(medium.decision)}</span>
      <strong>${escapeHtml(medium.sighting_number)}</strong>
      <small>${escapeHtml(model)}</small>
      ${qualityTag(medium)}
      <span class="media-card-metrics"><i>${medium.file_count == null ? "UNBEKANNT" : Number(medium.file_count).toLocaleString("de-AT")} DATEIEN</i><i>${medium.keyword_matches == null ? "UNBEKANNT" : Number(medium.keyword_matches).toLocaleString("de-AT")} TREFFER</i></span>
      <span class="connection-badge ${connected && !deviceDiscoveryError ? "connected" : "disconnected"}">${deviceDiscoveryError ? "STATUS UNBEKANNT" : connected ? "● ONLINE" : "○ OFFLINE"}</span>
      <em>DETAILS ÖFFNEN →</em>
    </button>${connected && !isIphone ? `<button class="media-eject" type="button" data-eject-device="${escapeHtml(medium.device_path)}" ${deviceDiscoveryError ? "disabled" : ""}>${ejectLabel}</button>` : ""}</div>`;
  };
  const onlineMedia = media.filter((medium) => devices.some((device) => deviceMatchesMedium(device, medium)));
  const offlineMedia = media.filter((medium) => !devices.some((device) => deviceMatchesMedium(device, medium)));
  const pendingOffline = offlineMedia.filter(decisionIsOpen);
  const offlineHistory = offlineMedia.filter((medium) => !decisionIsOpen(medium));
  $("mediaCards").innerHTML = onlineMedia.map((medium) => renderCard(medium, true)).join("");
  $("offlineMediaCards").innerHTML = offlineHistory.map((medium) => renderCard(medium, false)).join("") + currentCaseAttempts.map(attemptCard).join("");
  $("offlineMediaPanel").hidden = offlineHistory.length === 0 && currentCaseAttempts.length === 0;
  $("offlineMediaCount").textContent = `${offlineHistory.length} ${offlineHistory.length === 1 ? "MEDIUM" : "MEDIEN"}`;
  renderPendingDecisionState(pendingOffline);
  updateDashboardState();
}

function updateDashboardState() {
  const online = devices.length;
  if (deviceDiscoveryError) {
    $("deviceCount").textContent = "ERKENNUNG GESTÖRT · LETZTER STAND";
    $("deviceEmptyTitle").textContent = "VERBINDUNG PRÜFEN";
    $("deviceEmptyCopy").textContent = "Geräteerkennung derzeit nicht verfügbar. Bitte aktualisieren.";
    $("deviceEmpty").hidden = online > 0;
    return;
  }
  if (!activeCaseNumber) {
    $("deviceCount").textContent = `${online} ONLINE · WARTET AUF FALL`;
    $("deviceEmptyTitle").textContent = "KEIN FALL AKTIV";
    $("deviceEmptyCopy").textContent = "Fallnummer und Kürzel eingeben, dann „Fall starten“. Erst danach ist Auto-Scan freigeschaltet.";
    $("deviceEmpty").hidden = false;
    return;
  }
  const pending = pendingOfflineMedia().length;
  const offline = currentCaseMedia.filter((medium) => !devices.some((device) => deviceMatchesMedium(device, medium)) && !decisionIsOpen(medium)).length;
  $("deviceCount").textContent = `${online} ONLINE · ${pending} OFFEN · ${offline} OFFLINE`;
  $("deviceEmptyTitle").textContent = "KEIN MEDIUM VERBUNDEN";
  $("deviceEmptyCopy").textContent = "";
  $("deviceEmpty").hidden = online > 0;
}

function updateOrderSummary() {
  $("openAuftragModal").textContent = activeCaseNumber ? "FALL VERWALTEN" : "＋ FALL ANLEGEN / ÖFFNEN";
  $("openAuftragModal").classList.toggle("active-case", Boolean(activeCaseNumber));
  $("autoScanToggle").nextElementSibling.textContent = $("autoScanToggle").checked ? "AUTO-SCAN EIN" : "AUTO-SCAN AUS";
}

function updateCaseSessionUi(message = "") {
  const draftCase = $("caseNumber").value.trim().toUpperCase();
  const draftOperator = $("operator").value.trim().toUpperCase();
  const openRequirements = [];
  if (!draftCase) openRequirements.push("FALLNUMMER FEHLT");
  if (!draftOperator) openRequirements.push("BEARBEITERKÜRZEL FEHLT");
  if (!profileReady) openRequirements.push("SUCHPROFIL FEHLT");
  if (periodLoadError) openRequirements.push("FALLZEITRAUM NICHT GELADEN");
  if (runningPaths.size) openRequirements.push("SCAN LÄUFT");
  const ready = openRequirements.length === 0;
  const dateFrom = $("dateFrom").value || "";
  const dateTo = $("dateTo").value || "";
  const detailedDateError = dateFieldError('dateFrom','dateTo') || validateDateRange(dateFrom, dateTo).error;
  const periodError = (dateFrom && !dateTo ? "ZEITRAUM BIS FEHLT" : !dateFrom && dateTo ? "ZEITRAUM VON FEHLT" : dateFrom && dateTo && dateFrom > dateTo ? "ZEITRAUM VON LIEGT NACH BIS" : "") || detailedDateError;
  const samePeriod = (activeCasePeriod?.date_from || "") === dateFrom && (activeCasePeriod?.date_to || "") === dateTo;
  const sameIdentity = activeCaseNumber === draftCase && activeOperator === draftOperator;
  const sameSession = sameIdentity && samePeriod;
  $("caseStart").disabled = !ready || sameSession || Boolean(periodError);
  const caseStartLabel = sameIdentity && !samePeriod ? " FALLZEITRAUM SPEICHERN" : activeCaseNumber && !sameSession ? " ANDEREN FALL STARTEN" : " FALL STARTEN";
  const caseStartText = $("caseStart").lastChild;
  if (caseStartText && caseStartText.nodeType === Node.TEXT_NODE) caseStartText.textContent = caseStartLabel;
  else $("caseStart").append(caseStartLabel);
  $("caseStop").disabled = !activeCaseNumber || runningPaths.size > 0;
  $("activeCaseDisplay").classList.toggle("locked", !activeCaseNumber);
  $("activeCaseNumber").textContent = activeCaseNumber || "KEIN FALL";
  $("activeCaseOperator").textContent = activeCaseNumber ? `| ${activeOperator}` : "";
  if (periodError && !message) {
    $("caseStartMessage").textContent = periodError;
  } else if (message) {
    $("caseStartMessage").textContent = message;
  } else if (openRequirements.length) {
    $("caseStartMessage").textContent = `OFFEN: ${openRequirements.join(" · ")}`;
  } else if (sameSession) {
    $("caseStartMessage").textContent = "DIESER FALL IST AKTIV";
  } else if (activeCaseNumber) {
    $("caseStartMessage").textContent = `${activeCaseNumber} BLEIBT AKTIV, BIS DER WECHSEL BESTÄTIGT WIRD`;
  } else {
    $("caseStartMessage").textContent = "BEREIT — FALL MUSS AUSDRÜCKLICH GESTARTET WERDEN";
  }
  $("caseStartMessage").className = `case-start-message${openRequirements.length || (ready && !sameSession) ? " warning" : activeCaseNumber ? " ready" : ""}`;
  updateOrderSummary();
  updateScanAvailability();
  updateDecisionAvailability();
  renderUpdateState(updateState);
}

const stateLabels = {
  ready: "BEREIT", scanning: "SCAN LÄUFT", saving: "TEILERGEBNIS WIRD GESPEICHERT", complete: "FERTIG", error: "PRÜFEN",
  timeout: "MEDIUM ANTWORTET NICHT", unavailable: "NICHT BEREIT",
};

function resetDeviceStatesForCase() {
  for (const device of devices) {
    const recorded = activeCaseNumber && currentCaseMedia.some((medium) => deviceMatchesMedium(device, medium));
    if (savingPaths.has(device.path)) deviceStates.set(device.path, "saving");
    else if (runningPaths.has(device.path)) deviceStates.set(device.path, "scanning");
    else if (quarantinedPaths.has(device.path)) deviceStates.set(device.path, "timeout");
    else if (recorded) deviceStates.set(device.path, "complete");
    else deviceStates.set(device.path, device.scan_supported ? "ready" : "unavailable");
  }
}

function renderDevices(items, activePaths = [], blockedPaths = null, reportedSaving = null) {
  const previousDevices = new Map(devices.map(device => [device.path, presenceKey(device)]));
  observeConfirmedDevicePresence(items);
  devices = items || [];
  if (blockedPaths !== null) quarantinedPaths = new Set(blockedPaths);
  if (reportedSaving !== null) savingPaths = new Set(reportedSaving);
  const active = new Set(activePaths);
  const presentPaths = new Set(devices.map((device) => device.path));
  for (const path of deviceStates.keys()) if (!presentPaths.has(path)) deviceStates.delete(path);
  for (const path of deviceErrors.keys()) if (!presentPaths.has(path)) deviceErrors.delete(path);
  for (const device of devices) {
    if (previousDevices.get(device.path) !== presenceKey(device)) {
      deviceStates.delete(device.path);
      deviceErrors.delete(device.path);
    }
    if (savingPaths.has(device.path)) deviceStates.set(device.path, "saving");
    else if (active.has(device.path) || runningPaths.has(device.path)) deviceStates.set(device.path, "scanning");
    else if (quarantinedPaths.has(device.path)) deviceStates.set(device.path, "timeout");
    else if (!device.scan_supported) deviceStates.set(device.path, "unavailable");
    else if (["scanning", "saving"].includes(deviceStates.get(device.path))) deviceStates.set(device.path, "ready");
    else if (deviceStates.get(device.path) === "unavailable") deviceStates.set(device.path, "ready");
    else if (!deviceStates.has(device.path)) deviceStates.set(device.path, device.scan_supported ? "ready" : "unavailable");
  }
  const visibleDevices = devices.filter((device) => !(
    currentCaseMedia.some((medium) => deviceMatchesMedium(device, medium))
  ));
  const dashboardDevices = activeCaseNumber
    ? visibleDevices
    : visibleDevices.filter((device) => ["optical", "android", "iphone"].includes(device.media_type));
  $("deviceList").innerHTML = dashboardDevices.map((device) => {
    const state = deviceStates.get(device.path) || "ready";
    const iphone = device.media_type === "iphone";
    const android = device.media_type === "android";
    const phone = iphone || android;
    const model = iphone
      ? [device.device_name, device.model].filter(Boolean).join(" · ") || "Apple iPhone"
      : [device.vendor, device.model].filter(Boolean).join(" ") || (device.media_type === "optical" ? "CD/DVD-Laufwerk" : "USB-Datenträger");
    const serial = (iphone ? device.udid : device.serial) || "NICHT GEMELDET";
    const type = iphone ? `IPHONE · IOS ${device.ios_version || "?"}` : android ? "ANDROID-TELEFON" : device.media_type === "optical" ? "CD/DVD" : "USB";
    const disabled = deviceDiscoveryError || !device.scan_supported || ["scanning", "saving", "timeout"].includes(state);
    if (state !== "scanning") cancelStates.delete(device.path);
    const cancelState = cancelStates.get(device.path);
    const cancelButton = state === "scanning"
      ? `<button class="device-cancel" type="button" data-cancel-device="${escapeHtml(device.path)}" ${cancelState === "requested" ? "disabled" : ""}>${cancelLabel(cancelState)}</button>`
      : "";
    const stateReason = state === "saving"
      ? "ERFASSUNG BEENDET · NOCH NICHT ABGESCHLOSSEN · UPDATE UND NEUSTART GESPERRT"
      : state === "timeout"
      ? "ABZIEHEN UND NEU VERBINDEN"
      : (deviceErrors.get(device.path) || device.unavailable_reason || "");
    const optical = device.media_type === "optical";
    const visibleState = iphone && state === "ready" && device.connection_state !== "paired"
      ? "IPHONE ENTSPERREN / VERTRAUEN"
      : android && !device.scan_supported
        ? (device.connection_state === "authorization_required"
          ? "USB-DEBUGGING AM TELEFON BESTÄTIGEN"
          : device.connection_state === "debugging_required"
            ? "USB-DEBUGGING IST NOCH NICHT AKTIVIERT"
            : "TELEFON VORBEREITEN")
      : stateLabels[state];
    const guidanceText = device.connection_state === "debugging_required"
      ? "USB-Debugging noch nicht aktiviert"
      : device.connection_state === "support_missing"
        ? "ANDROID-UNTERSTÜTZUNG AUF DER BOX FEHLT"
        : "USB-Debugging am Telefon bestätigen";
    const guidance = android && !device.scan_supported
      ? `<div class="android-guidance-compact"><span>${guidanceText}</span><button type="button" data-open-android-guidance="${escapeHtml(device.path)}">ANLEITUNG ÖFFNEN</button></div>`
      : "";
    const phoneTitle = android && !device.scan_supported ? "ANDROID-TELEFON VERBUNDEN" : android ? "ANDROID VERBUNDEN" : "IPHONE ERKANNT";
    const ejectDisabled = deviceDiscoveryError || ["scanning", "saving", "timeout"].includes(state) || device.mounted;
    return `<article class="device-card" data-state="${state}">
      <span class="device-card-top"><i class="device-led" title="${escapeHtml(visibleState)}"></i><b>${phone ? phoneTitle : optical ? "CD/DVD-LAUFWERK" : "NEUES MEDIUM"}</b><em>${deviceDiscoveryError ? "STATUS UNBEKANNT" : "● ONLINE"}</em></span>
      <div class="device-copy"><strong>${escapeHtml(model)}</strong><span>${escapeHtml(device.path)}${phone ? "" : ` · ${formatBytes(device.size)}`} · ${type}</span><code title="${escapeHtml(serial)}">${phone ? "GERÄTE-ID" : "SERIAL"} ${escapeHtml(serial.length > 22 ? `${serial.slice(0, 22)}…` : serial)}</code></div>
      <div class="device-state"><b>${escapeHtml(visibleState)}</b><small title="${escapeHtml(stateReason)}">${escapeHtml(stateReason)}</small></div>
      ${guidance}
      <div class="device-progress" aria-label="Scanfortschritt"><i></i></div>
      <div class="device-card-actions${optical ? " optical" : ""}">
        <button type="button" data-scan-device="${escapeHtml(device.path)}" ${disabled ? "disabled" : ""}>${state === "complete" ? "ERNEUT SCANNEN" : "SCANNEN"}</button>
        ${cancelButton}
        ${optical ? `<button class="device-eject" type="button" data-eject-device="${escapeHtml(device.path)}" ${ejectDisabled ? "disabled" : ""}>${ICON_TEXT(SVG_ICONS.eject)} CD/DVD AUSWERFEN</button>` : ""}
      </div>
    </article>`;
  }).join("");
  if (!activeCaseNumber) {
    $("mediaCards").innerHTML = "";
    $("offlineMediaPanel").hidden = true;
  }
  renderMediaCards(currentCaseMedia);
  const detailMedium = currentCaseMedia.find((medium) => Number(medium.id) === currentMediaId);
  if (detailMedium) {
    const connected = devices.some((device) => deviceMatchesMedium(device, detailMedium));
    $("detailConnectionState").textContent = deviceDiscoveryError ? "STATUS UNBEKANNT" : connected ? "● ONLINE" : "○ OFFLINE";
    $("detailConnectionState").className = connected && !deviceDiscoveryError ? "connected" : "disconnected";
  }
  updateDashboardState();
  updateScanAvailability();
  scheduleAutoScan(400);
}

function openAndroidGuidance(devicePath) {
  const device = devices.find(item => item.path === devicePath && item.media_type === "android");
  if (!device) return;
  $("androidGuidanceDevice").textContent = [device.vendor, device.model].filter(Boolean).join(" ") || "ANDROID-TELEFON";
  $("androidGuidanceSteps").innerHTML = (device.guidance || []).map(step => `<li>${escapeHtml(step)}</li>`).join("");
  $("androidGuidanceMessage").textContent = "";
  const modal = $("androidGuidanceModal");
  modal.dataset.devicePath = devicePath;
  modal.showModal();
}

async function copyAndroidGuidance() {
  const modal = $("androidGuidanceModal");
  const device = devices.find(item => item.path === modal.dataset.devicePath);
  const lines = [$("androidGuidanceDevice").textContent, "", ...(device?.guidance || [])];
  try {
    await navigator.clipboard.writeText(lines.join("\n"));
    $("androidGuidanceMessage").textContent = "ANLEITUNG KOPIERT";
  } catch (_) {
    $("androidGuidanceMessage").textContent = "ZWISCHENABLAGE NICHT VERFÜGBAR";
  }
}

function updateScanAvailability() {
  for (const button of document.querySelectorAll("[data-scan-device]")) {
    const device = devices.find((item) => item.path === button.dataset.scanDevice);
    button.disabled = Boolean(deviceDiscoveryError) || !device?.scan_supported || ["scanning", "saving", "timeout"].includes(deviceStates.get(device.path)) || !activeCaseNumber || !activeOperator;
  }
}

function updateDecisionAvailability() {
  const reasonRequired = currentDecision === "not_selected";
  const hasReason = $("decisionReason").value.length > 0;
  const hasEvidence = $("decisionEvidence").value.trim().length > 0;
  const hasSpecialist = $("decisionSpecialist").value.trim().length > 0;
  const qualityConfirmationRequired = !currentIsPhone && reasonRequired && currentQuality !== "complete";
  $("saveDecision").disabled = (qualityConfirmationRequired && (!$("qualityAcknowledged").checked || !$("decisionNote").value.trim())) || !currentMediaId || !currentDecision || (reasonRequired && !hasReason) || (currentDecision === "secure" && !hasEvidence) || (currentDecision === "specialist_consulted" && !hasSpecialist) || !activeOperator;
}

function renderCaseHistory(cases) {
  knownCases = cases || [];
  const selected = $("caseNumber").value.trim().toUpperCase();
  const signature = JSON.stringify({ selected, activeCaseNumber, cases: knownCases.map((item) => [item.case_number, item.media_count, item.open_count]) });
  if (signature === caseHistorySignature) return;
  caseHistorySignature = signature;
  $("caseListCount").textContent = `${knownCases.length} ${knownCases.length === 1 ? "FALLAKTE" : "FALLAKTEN"}`;
  $("caseList").innerHTML = knownCases.map((item) => {
    const isActive = item.case_number === activeCaseNumber;
    return `<div class="case-list-item${isActive ? " active" : item.case_number === selected ? " selected" : ""}">
      <div class="case-list-copy">
        <strong>${escapeHtml(item.case_number)}</strong><span>${Number(item.media_count)} MEDIEN</span><span class="open-count">${Number(item.open_count)} OFFEN</span>
      </div>
      <button type="button" class="case-list-open" data-case-number="${escapeHtml(item.case_number)}">ÖFFNEN</button>
      <button type="button" class="case-list-delete" data-delete-case="${escapeHtml(item.case_number)}"${isActive ? " disabled title=\"Aktiven Fall zuerst beenden\"" : ""}>LÖSCHEN</button>
    </div>`;
  }).join("") || "<p>NOCH KEINE FÄLLE VORHANDEN</p>";
}

async function syncCaseSessionFromServer(session) {
  if (caseSessionTransition) return;
  const serverCaseNumber = String(session?.case_number || "");
  const serverOperator = String(session?.operator || "");
  serverActiveCase = session || null;
  if (!serverCaseNumber) {
    if (!activeCaseNumber) { updateStartOverlay(); return; }
    invalidateMediaView();
    activeCaseNumber = null;
    activeOperator = "";
    activeCasePeriod = null;
    periodFieldsCase = null;
    currentCaseMedia = [];
    currentCaseAttempts = [];
    currentMediaId = null;
    currentDecision = null;
    inventoryTreeMediaId = null;
    $("caseNumber").value = "";
    $("operator").value = "";
    $("dateFrom").value = "";
    $("dateTo").value = "";
    $("casePanel").hidden = true;
    $("results").hidden = true;
    $("dashboardView").hidden = false;
    setCaseDownloads();
    caseHistorySignature = "";
    resetDeviceStatesForCase();
    updateCaseSessionUi("FALL AUF DEM GERÄT BEENDET · SCANS GESPERRT");
    setSystemState("GESPERRT", "locked");
    updateStartOverlay();
    return;
  }
  if (activeCaseNumber === serverCaseNumber && activeOperator === serverOperator) { updateStartOverlay(); return; }
  invalidateMediaView();
  activeCaseNumber = serverCaseNumber;
  activeOperator = serverOperator;
  activeCasePeriod = null;
  $("caseNumber").value = activeCaseNumber;
  $("operator").value = activeOperator;
  currentMediaId = null;
  currentDecision = null;
  inventoryTreeMediaId = null;
  caseHistorySignature = "";
  await loadCase(activeCaseNumber);
  resetDeviceStatesForCase();
  updateCaseSessionUi(`FALL ${activeCaseNumber} AKTIV · GERÄTESTATUS ÜBERNOMMEN`);
  setSystemState("BEREIT", "ready");
  updateStartOverlay();
}

async function refresh(loadLatest = false) {
  try {
    const response = await fetch("/api/status");
    if (!response.ok) throw new Error("offline");
    const data = await response.json();
    const previousDeviceError = deviceDiscoveryError;
    deviceDiscoveryError = data.device_error || "";
    await syncCaseSessionFromServer(data.active_case || null);
    const wasSaving = savingPaths.size > 0;
    renderDevices(data.devices || [], data.active_devices || [], data.quarantined_devices || [], data.saving_devices || []);
    // Also visible when the medium of that sighting has been removed.
    if (savingPaths.size) setSystemState("ERFASSUNG BEENDET · TEILERGEBNIS WIRD GESPEICHERT", "busy");
    else if (wasSaving) setSystemState(activeCaseNumber ? "BEREIT" : "GESPERRT");
    renderCaseHistory(data.cases || []);
    if (data.device_error) setSystemState("DATENTRÄGERERKENNUNG PRÜFEN", "error");
    else if (previousDeviceError) setSystemState(activeCaseNumber ? "BEREIT" : "GESPERRT");
    if (!updateActionInProgress) renderUpdateState(data.update || {});
    renderPowerState(data.power || {});
    if (loadLatest && data.latest) renderRecord(data.latest);
    startOverlayReady = true;
    updateStartOverlay();
  } catch (_) {
    deviceDiscoveryError = "Verbindung zur Geräteerkennung unterbrochen";
    renderDevices(devices);
    setSystemState("VERBINDUNG PRÜFEN", "error");
  }
}

async function refreshMediaDevices() {
  $("deviceRefresh").disabled = true;
  setSystemState("DATENTRÄGER WERDEN NEU EINGELESEN", "busy");
  try {
    const response = await fetch("/api/devices/refresh", { method: "POST" });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Datenträger konnten nicht aktualisiert werden");
    deviceDiscoveryError = data.device_error || "";
    renderDevices(data.devices || [], data.active_devices || [], data.quarantined_devices || [], data.saving_devices || []);
    const restored = Number(data.reactivated?.length || 0);
    if (data.device_error) {
      setSystemState("DATENTRÄGERERKENNUNG PRÜFEN", "error");
    } else {
      setSystemState(restored ? `${restored} DATENTRÄGER REAKTIVIERT` : (activeCaseNumber ? "DATENTRÄGER AKTUELL" : "GESPERRT"));
    }
  } catch (error) {
    setSystemState(`FEHLER: ${error.message}`, "error");
  } finally {
    $("deviceRefresh").disabled = false;
  }
}

function updateProgress() {
  $("progressPanel").hidden = true;
  const percent = batchTotal ? Math.round((batchDone / batchTotal) * 100) : 0;
  $("progressValue").textContent = `${percent}%`;
  $("progressBar").style.width = `${Math.max(runningPaths.size ? 8 : 0, percent)}%`;
  if (runningPaths.size) $("progressLabel").textContent = `${runningPaths.size} Grobsichtung${runningPaths.size === 1 ? "" : "en"} parallel …`;
  else if (batchDone === batchTotal) $("progressLabel").textContent = "Sichtungslauf abgeschlossen";
  $("progressLog").textContent = runningPaths.size ? `$ Geschützte Metadaten-Inventarisierung: ${[...runningPaths].join(" · ")}` : "$ Protokolle und Prüfsummen aktualisiert";
}

async function runScan(devicePath, standalone = true) {
  if (deviceDiscoveryError) return;
  if (!activeCaseNumber || !activeOperator) {
    setSystemState("GESPERRT", "locked");
    openAuftrag();
    return;
  }
  if (standalone) { batchTotal = 1; batchDone = 0; }
  const scanDeviceKey = presenceKey(devices.find(device => device.path === devicePath));
  const sameScanDevice = () => presenceKey(devices.find(device => device.path === devicePath)) === scanDeviceKey;
  deviceErrors.delete(devicePath);
  runningPaths.add(devicePath);
  deviceStates.set(devicePath, "scanning");
  renderDevices(devices);
  updateProgress();
  try {
    const response = await fetch("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        case_number: activeCaseNumber,
        operator: activeOperator,
        device_path: devicePath,
        expected_media_identity: devices.find(device => device.path === devicePath)?.media_identity,
        profiles: [...activeProfileIds],
        keywords: [...selectedKeywords],
      }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Scan fehlgeschlagen");
    if (sameScanDevice()) {
      // A deliberately cancelled sighting does not quarantine the medium.
      const quarantined = data.interrupted
        ? data.interrupted === "timeout"
        : data.summary?.scan_cleanup_failed || data.summary?.scan_interrupted;
      deviceStates.set(devicePath, quarantined ? "timeout" : data.interrupted ? "error" : "complete");
      if (quarantined) quarantinedPaths.add(devicePath);
      deviceErrors.delete(devicePath);
      if (data.interrupted) deviceErrors.set(devicePath, "SICHTUNG UNVOLLSTÄNDIG · TEILINVENTAR GESPEICHERT");
    }
    await loadCase(data.media.case_number);
    $("results").hidden = true;
  } catch (error) {
    $("progressLabel").textContent = `FEHLER: ${error.message}`;
    if (sameScanDevice()) {
      deviceErrors.set(devicePath, error.message);
      deviceStates.set(devicePath, error.message.includes("Zeitlimit") ? "timeout" : "error");
    }
    setSystemState("SCAN FEHLGESCHLAGEN", "error");
    await loadCase(activeCaseNumber);
  } finally {
    runningPaths.delete(devicePath);
    savingPaths.delete(devicePath);  // the answer is in; the next status confirms it
    batchDone += 1;
    renderDevices(devices);
    updateProgress();
    updateScanAvailability();
  }
}

function cancelLabel(state) {
  return state === "requested" ? "WIRD ABGEBROCHEN …" : state === "armed" ? "ABBRUCH BESTÄTIGEN" : "SICHTUNG ABBRECHEN";
}

// Only the button changes here; the device list is redrawn by the status updates.
function paintCancelButton(devicePath) {
  for (const button of document.querySelectorAll("button[data-cancel-device]")) {
    if (button.dataset.cancelDevice !== devicePath) continue;
    button.textContent = cancelLabel(cancelStates.get(devicePath));
    button.disabled = cancelStates.get(devicePath) === "requested";
  }
}

// Two deliberate clicks: the first arms the button, the second stops the sighting.
async function cancelScan(devicePath) {
  if (cancelStates.get(devicePath) !== "armed") {
    cancelStates.set(devicePath, "armed");
    paintCancelButton(devicePath);
    return;
  }
  cancelStates.set(devicePath, "requested");
  paintCancelButton(devicePath);
  try {
    const response = await fetch("/api/scans/cancel", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_path: devicePath }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Abbruch nicht möglich");
    setSystemState("SICHTUNG WIRD ABGEBROCHEN · BEREITS ERFASSTE DATEN WERDEN GESPEICHERT");
  } catch (error) {
    cancelStates.delete(devicePath);
    setSystemState(`FEHLER: ${error.message}`, "error");
    paintCancelButton(devicePath);
  }
}

async function runReadyScans() {
  if (deviceDiscoveryError) return;
  const paths = devices
    .filter((device) => device.scan_supported && deviceStates.get(device.path) === "ready")
    .map((device) => device.path);
  if (!paths.length) return;
  batchTotal = paths.length;
  batchDone = 0;
  await Promise.allSettled(paths.map((path) => runScan(path, false)));
  await refresh(false);
}

function maybeAutoScan() {
  if (deviceDiscoveryError) return;
  if (!$("autoScanToggle").checked) return;
  if (!activeCaseNumber || !activeOperator) return;
  const ready = devices.some((device) => device.scan_supported && deviceStates.get(device.path) === "ready");
  if (ready) runReadyScans();
}

function scheduleAutoScan(delay = 700) {
  clearTimeout(autoStartTimer);
  autoStartTimer = setTimeout(maybeAutoScan, delay);
}

async function saveDecision() {
  if (!currentMediaId || !currentDecision) return;
  const mediaId = currentMediaId;
  const revision = mediaViewRevision;
  $("saveDecision").disabled = true;
  $("decisionMessage").textContent = "Wird protokolliert …";
  try {
    const response = await fetch(`/api/media/${mediaId}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        decision: currentDecision,
        quality_acknowledged: !currentIsPhone && currentDecision === "not_selected" && currentQuality !== "complete" && $("qualityAcknowledged").checked,
        quality_status: currentQuality,
        evidence_number: currentDecision === "secure" ? $("decisionEvidence").value.trim().toUpperCase().replace(/[^A-Z0-9._-]/g, "-").slice(0, 80) : null,
        reason_code: currentDecision === "secure" ? null : ($("decisionReason").value || null),
        reason_note: currentDecision === "secure" ? "" : $("decisionNote").value,
        specialist_name: currentDecision === "specialist_consulted" ? $("decisionSpecialist").value.trim() : null,
        operator: activeOperator,
      }),
    });
    const data = await response.json();
    if (revision !== mediaViewRevision || mediaId !== currentMediaId) return;
    if (!response.ok) throw new Error(data.error || "Entscheidung konnte nicht gespeichert werden");
    if (data.media) currentCaseMedia = currentCaseMedia.map((medium) => Number(medium.id) === Number(data.media.id) ? data.media : medium);
    const continueQueue = returnToDecisionQueue;
    renderRecord(data);
    $("decisionMessage").textContent = "ENTSCHEIDUNG MIT ZEITSTEMPEL PROTOKOLLIERT";
    if (continueQueue) {
      returnToDecisionQueue = false;
      decisionQueueDeferred = false;
      showDashboard();
      if (pendingOfflineMedia().length) openDecisionQueue();
      else setSystemState("ALLE ENTSCHEIDUNGEN DOKUMENTIERT", "ready");
    }
  } catch (error) {
    if (revision !== mediaViewRevision || mediaId !== currentMediaId) return;
    $("decisionMessage").textContent = `FEHLER: ${error.message}`;
  } finally {
    updateDecisionAvailability();
  }
}

function archiveStatusMark(file) {
  if (file.source === "container_index") return "";
  if (file.archive_encryption === "encrypted") return '<span class="archive-mark encrypted">VERSCHLÜSSELT</span>';
  if (file.archive_encryption === "unknown") return '<span class="archive-mark unknown" title="Verschlüsselungsstatus nicht geklärt; nicht gleichbedeutend mit unverschlüsselt">UNGEPRÜFT</span>';
  return "";
}

function treeEntriesHtml(entries, containerPath = "") {
  return entries.map((entry) => {
    if (entry.kind === "directory") {
      const sizeLabel = entry.size_known === false ? "GRÖSSE NICHT INDEXIERT" : formatBytes(entry.size);
      return `<details class="tree-folder" data-loaded="false">
        <summary ${containerPath ? `data-container-path="${escapeHtml(containerPath)}" data-container-prefix="${escapeHtml(entry.path)}"` : `data-tree-prefix="${escapeHtml(entry.path)}"`}><span class="tree-arrow">▶</span><b>${escapeHtml(entry.name)}</b><small>${Number(entry.file_count).toLocaleString("de-AT")} DATEIEN · ${sizeLabel}</small></summary>
        <div class="tree-children"><p class="tree-loading">ORDNER ÖFFNEN …</p></div>
      </details>`;
    }
    if (entry.kind === "container") {
      const format = String(entry.container_format || "CONTAINER").toUpperCase();
      const stateLabels = {
        invalid_or_unsupported: "NICHT LESBAR",
        encrypted_headers: "NAMEN NICHT SICHTBAR",
        incomplete: "UNVOLLSTÄNDIG",
        tool_unavailable: "WERKZEUG FEHLT",
        access_denied: "ZUGRIFF VERWEIGERT",
        parser_failed: "PARSER FEHLGESCHLAGEN",
        parser_unavailable: "PARSER NICHT VERFÜGBAR",
        parser_resource_limit: "PARSERLIMIT",
      };
      const state = stateLabels[entry.container_status]
        || (entry.truncated ? `${Number(entry.entry_count).toLocaleString("de-AT")} EINTRÄGE · LIMIT`
          : `${Number(entry.entry_count).toLocaleString("de-AT")} EINTRÄGE`);
      const marker = archiveStatusMark(entry);
      const encryptionState = !marker && entry.encrypted ? " · VERSCHLÜSSELT" : "";
      return `<details class="tree-folder tree-container" data-loaded="false" data-archive-state="${escapeHtml(entry.archive_encryption || "")}">
        <summary data-container-path="${escapeHtml(entry.container_id || entry.path)}" data-container-prefix=""><span class="tree-arrow">▶</span><b>${escapeHtml(entry.name)}</b><small>${marker}${escapeHtml(state + encryptionState)}</small></summary>
        <div class="tree-children"><p class="tree-loading">${escapeHtml(format)}-VERZEICHNIS ÖFFNEN …</p></div>
      </details>`;
    }
    return `<div class="tree-file"><span>·</span><b>${escapeHtml(entry.name)}</b><small>${archiveStatusMark(entry)}${escapeHtml(entry.category)} · ${entry.size_known === false ? "GRÖSSE NICHT INDEXIERT" : formatBytes(entry.size)}</small></div>`;
  }).join("") || '<p class="tree-loading">ORDNER IST LEER</p>';
}

function inventoryRowsHtml(files) {
  return files.map((file) => {
    const path = escapeHtml(file.path);
    const identity = analysisData && file.original_file ? `<small class="inventory-entry-note">${file.partition_slot ? 'PARTITION '+escapeHtml(file.partition_slot) : 'PARTITION NICHT DOKUMENTIERT'}</small>` : '';
    const terms = analysisData && file.keyword_terms?.length ? `<small class="inventory-entry-note">STICHWÖRTER: ${file.keyword_terms.map(escapeHtml).join(' · ')}</small>` : '';
    const pathCell = file.container_id
      ? `<button class="inventory-container-toggle" type="button" data-container-path="${escapeHtml(file.container_id)}" aria-expanded="false"><span>▶</span><b>${path}</b></button>`
      : path;
    const inside = file.source === "container_index";
    const location = inside ? `IM ${String(file.container_format || "ARCHIV").toUpperCase()}` : "AUF DEM MEDIUM";
    const nested = inside && ["Archive", "Datenträger-/Backup-Images"].includes(file.category);
    const note = nested ? '<small class="inventory-entry-note">VERSCHACHTELT · NICHT WEITER GEÖFFNET</small>' : "";
    const matchNote = file.match_source && (!inside || !file.match_source.endsWith("-INHALT") || file.match_source.includes(" · "))
      ? `<small class="inventory-entry-note">${escapeHtml(file.match_source)}</small>` : "";
    const marker = archiveStatusMark(file);
    const statusNote = marker ? `<small class="inventory-archive-state">${marker}</small>` : "";
    const row = `<tr${inside ? ' class="inventory-inner-file"' : ""}><td title="${path}">${pathCell}${identity}${terms}${statusNote}${note}${fileTimeDetails(file)}</td><td><span class="inventory-location">${escapeHtml(location)}</span>${matchNote}</td><td>${escapeHtml(file.category)}</td><td>${escapeHtml(file.extension || "—")}</td><td>${file.size_known === false ? "—" : formatBytes(file.size)}</td></tr>`;
    if (!file.container_id) return row;
    return `${row}<tr class="inventory-container-detail" hidden><td colspan="5"><div class="tree-children"><p class="tree-loading">ARCHIVVERZEICHNIS ÖFFNEN …</p></div></td></tr>`;
  }).join("") || '<tr class="inventory-empty"><td colspan="5">KEINE PASSENDEN DATEIEN GEFUNDEN</td></tr>';
}

function clearInventoryView() {
  resetAdvancedFilters();
  inventoryViewRevision += 1;
  inventoryTreeMediaId = null;
  inventoryListState = null;
  clearInventoryFilterState();
  $("inventoryTree").innerHTML = "";
  $("inventoryTree").hidden = false;
  $("inventoryFiles").innerHTML = "";
  $("inventorySearchResults").hidden = true;
  $("inventoryFilterBar").hidden = true;
  $("inventoryReset").hidden = true;
  $("inventoryMore").hidden = true;
  $("inventorySearch").value = "";
  $("inventorySort").value = "path";
  $("inventoryCount").textContent = "—";
}

function invalidateMediaView() {
  resetAnalysisView();
  mediaViewRevision += 1;
  caseLoadRevision += 1;
  currentMediaId = null;
  currentDecision = null;
  clearInventoryView();
  updateDecisionAvailability();
}

function beginInventoryRequest(target) {
  // Bind responses to the view incarnation, not just an ID: A → B → A must
  // also reject the first A's response. Per-target tokens keep sibling folders independent.
  const request = { mediaId: currentMediaId, mediaRevision: mediaViewRevision, inventoryRevision: inventoryViewRevision, analysisRevision, evaluationId: selectedEvaluation };
  inventoryRequests.set(target, request);
  return request;
}

function inventoryRequestIsCurrent(target, request) {
  return target.isConnected && request.analysisRevision === analysisRevision && request.evaluationId === selectedEvaluation && inventoryRequests.get(target) === request
    && currentMediaId === request.mediaId && mediaViewRevision === request.mediaRevision
    && inventoryViewRevision === request.inventoryRevision;
}

async function loadInventoryTree(prefix = "", target = $("inventoryTree"), offset = 0) {
  if (!currentMediaId) return;
  const request = beginInventoryRequest(target);
  const moreButton = target.querySelector(":scope > .tree-more");
  if (offset === 0) target.innerHTML = '<p class="tree-loading">VERZEICHNIS WIRD GELADEN …</p>';
  else if (moreButton) moreButton.disabled = true;
  target.querySelector(":scope > .tree-page-error")?.remove();
  try {
    const response = await fetch(`/api/media/${request.mediaId}/tree?prefix=${encodeURIComponent(prefix)}&limit=300&offset=${offset}`);
    const data = await response.json();
    if (!inventoryRequestIsCurrent(target, request)) return;
    if (!response.ok) throw new Error(data.error || "Verzeichnis nicht verfügbar");
    const entries = treeEntriesHtml(data.entries || []);
    if (offset === 0) target.innerHTML = entries;
    else { moreButton?.remove(); target.insertAdjacentHTML("beforeend", entries); }
    if (data.has_more) target.insertAdjacentHTML("beforeend", `<button class="tree-more" type="button" data-tree-prefix="${escapeHtml(prefix)}" data-tree-offset="${Number(data.next_offset)}">WEITERE EINTRÄGE LADEN</button>`);
    const folderOwner = target.closest(".tree-folder");
    if (folderOwner) folderOwner.dataset.loaded = "true";
    if (target === $("inventoryTree")) {
      inventoryTreeMediaId = request.mediaId;
      $("inventoryCount").textContent = `${data.total} EINTRÄGE AUF DIESER EBENE`;
    }
    if (prefix === "" && offset === 0 && data.entries?.length === 1 && data.entries[0].kind === "directory") {
      const folder = target.querySelector(":scope > .tree-folder");
      if (folder) {
        folder.open = true;
        await loadInventoryTree(data.entries[0].path, folder.querySelector(".tree-children"));
      }
    }
  } catch (error) {
    if (!inventoryRequestIsCurrent(target, request)) return;
    const message = `<p class="tree-loading error tree-page-error">FEHLER: ${escapeHtml(error.message)}</p>`;
    if (offset === 0) target.innerHTML = message;
    else { target.insertAdjacentHTML("beforeend", message); if (moreButton) moreButton.disabled = false; }
  }
}

async function loadContainerTree(containerPath, prefix = "", target, offset = 0) {
  if (!currentMediaId || !target) return;
  const request = beginInventoryRequest(target);
  const moreButton = target.querySelector(":scope > .tree-more");
  if (offset === 0) target.innerHTML = '<p class="tree-loading">CONTAINER-VERZEICHNIS WIRD GELADEN …</p>';
  else if (moreButton) moreButton.disabled = true;
  target.querySelector(":scope > .tree-page-error")?.remove();
  try {
    const parameters = new URLSearchParams({ path: containerPath, prefix, limit: "300", offset: String(offset) });
    const response = await fetch(`/api/media/${request.mediaId}/container?${parameters}`);
    const data = await response.json();
    if (!inventoryRequestIsCurrent(target, request)) return;
    if (!response.ok) throw new Error(data.error || "Container-Verzeichnis nicht verfügbar");
    let entries = treeEntriesHtml(data.entries || [], containerPath);
    if (!(data.entries || []).length) {
      const emptyLabels = {
        invalid_or_unsupported: "VERZEICHNIS NICHT LESBAR ODER NICHT UNTERSTÜTZT",
        encrypted_headers: "DATEINAMEN VERSCHLÜSSELT · KEIN PASSWORTVERSUCH",
        incomplete: "ARCHIV UNVOLLSTÄNDIG ODER TEILVOLUME FEHLT",
        tool_unavailable: "7ZIP-WERKZEUG NICHT INSTALLIERT",
        limit_reached: "ZEIT- ODER MENGENLIMIT ERREICHT",
        access_denied: "DATEIZUGRIFF AUS SICHERHEITSGRÜNDEN VERWEIGERT",
        parser_failed: "ISOLIERTER PARSER FEHLGESCHLAGEN",
        parser_unavailable: "ISOLIERTER PARSER NICHT VERFÜGBAR",
        parser_resource_limit: "RESSOURCENLIMIT DES PARSERS ERREICHT",
      };
      entries = emptyLabels[data.container_status]
        ? `<p class="tree-loading error">${emptyLabels[data.container_status]}</p>`
        : '<p class="tree-loading">CONTAINER IST LEER</p>';
    }
    if (offset === 0) target.innerHTML = entries;
    else { moreButton?.remove(); target.insertAdjacentHTML("beforeend", entries); }
    if (data.has_more) target.insertAdjacentHTML("beforeend", `<button class="tree-more" type="button" data-container-path="${escapeHtml(containerPath)}" data-container-prefix="${escapeHtml(prefix)}" data-container-offset="${Number(data.next_offset)}">WEITERE EINTRÄGE LADEN</button>`);
    if (data.truncated && offset === 0) target.insertAdjacentHTML("beforeend", '<p class="tree-loading warning">SCHNELLINDEX-LIMIT ERREICHT · VERZEICHNIS IST UNVOLLSTÄNDIG</p>');
    const owner = target.closest(".tree-folder, .inventory-container-detail");
    if (owner) owner.dataset.loaded = "true";
  } catch (error) {
    if (!inventoryRequestIsCurrent(target, request)) return;
    const message = `<p class="tree-loading error tree-page-error">FEHLER: ${escapeHtml(error.message)}</p>`;
    if (offset === 0) target.innerHTML = message;
    else { target.insertAdjacentHTML("beforeend", message); if (moreButton) moreButton.disabled = false; }
  }
}

function clearInventoryFilterState() {
  for (const button of document.querySelectorAll(".result-filter")) {
    button.classList.remove("active");
    button.setAttribute("aria-pressed", "false");
  }
}

async function resetInventoryView() {
  clearInventoryView();
  await loadInventoryTree();
}

async function loadInventory(options = {}) {
  const values = {...(analysisData ? advancedFilters() : {}), ...options};
  const {category = "", keyword = "", search = null, exactPath = null, archiveStatus = "", sortBy = $("inventorySort").value, offset = 0,
    periodFilter = "", sourceFilter = "", timestampFilter = "", hitsOnly = false, originalsOnly = false} = values;
  if (analysisData) {
    if (options.category !== undefined) $('inventoryCategory').value = category;
    if (options.keyword !== undefined) $('inventoryKeyword').value = keyword;
  }
  if (!currentMediaId) return;
  const searchText = search === null ? $("inventorySearch").value.trim() : search;
  if (!analysisData && !searchText && !category && !keyword && exactPath === null && !archiveStatus && sortBy === "path") {
    $("inventorySearch").focus();
    return;
  }
  if (exactPath !== null || (searchText && !category && !keyword && !archiveStatus)) clearInventoryFilterState();
  if (offset === 0) {
    inventoryViewRevision += 1;
    inventoryListState = { category, keyword, search: searchText, exactPath, archiveStatus, sortBy, periodFilter, sourceFilter, timestampFilter, hitsOnly, originalsOnly, nextOffset: 0 };
    $("inventoryFiles").innerHTML = '<tr><td colspan="5">FUNDSTELLEN WERDEN GELADEN …</td></tr>';
  }
  const target = $("inventoryFiles");
  const request = beginInventoryRequest(target);
  $("inventoryTree").hidden = true;
  $("inventorySearchResults").hidden = false;
  const filterLabel = archiveStatus ? `ARCHIVE: ${archiveStatus === "encrypted" ? "VERSCHLÜSSELT" : "UNGEPRÜFT"}` : exactPath !== null ? `DATEI: ${exactPath}` : category ? `DATEITYP: ${category}` : keyword ? `STICHWORT: ${keyword}` : `SUCHE: ${searchText}`;
  $("inventoryFilterLabel").textContent = filterLabel.toUpperCase();
  $("inventoryFilterLabel").title = filterLabel;
  $("inventoryFilterDescription").textContent = archiveStatus
    ? "Nur Archivdateien auf dem Medium. Ungeprüft = Verschlüsselungsstatus nicht geklärt."
    : "Auf dem Medium und in lesbaren Archivverzeichnissen. Inhalte werden nicht zusätzlich zur Dateizahl gezählt.";
  $("inventoryFilterBar").hidden = false;
  $("inventoryReset").hidden = false;
  $("inventoryMore").hidden = true;
  $("inventoryCount").textContent = "LÄDT …";
  try {
    const parameters = new URLSearchParams({ limit: "250", offset: String(offset) });
    if (searchText) parameters.set("q", searchText);
    if (category) parameters.set("category", category);
    if (keyword) parameters.set("keyword", keyword);
    if (exactPath !== null) parameters.set("exact_path", exactPath);
    if (archiveStatus) parameters.set("archive_status", archiveStatus);
    if (sortBy !== "path") parameters.set("sort_by", sortBy);
    if (analysisData) {
      parameters.set('analysis_view','1'); parameters.set('evaluation_id',selectedEvaluation);
      parameters.set('sort_by',sortBy);
      if (periodFilter) parameters.set('period_filter',periodFilter);
      if (sourceFilter) parameters.set('source_filter',sourceFilter);
      if (timestampFilter) parameters.set('timestamp_filter',timestampFilter);
      if (hitsOnly) parameters.set('hits_only','1');
      if (originalsOnly) parameters.set('originals_only','1');
      $('inventoryFilterLabel').textContent = [selectedEvaluation ? 'NACHTRÄGLICHE AUSWERTUNG' : 'ORIGINALSCAN', category, keyword || (hitsOnly ? 'ALLE TREFFER' : ''), ({'in':'im Zeitraum','out':'außerhalb','unknown':'nicht bestimmbar'})[periodFilter], ({filename:'Dateiname',folder:'Ordnerpfad',both:'Dateiname und Ordnerpfad',virtual:'Archivpfad',ambiguous:'mehrdeutiger Pfad',path:'pfadübergreifend'})[sourceFilter], timestampGroupLabel(timestampFilter)].filter(Boolean).join(' · ');
    }
    const response = await fetch(`/api/media/${request.mediaId}/files?${parameters}`);
    const data = await response.json();
    if (!inventoryRequestIsCurrent(target, request)) return;
    if (!response.ok) throw new Error(data.error || "Verzeichnis nicht verfügbar");
    const visible = Number(data.offset || 0) + Number(data.shown || 0);
    $("inventoryCount").textContent = `${visible} / ${data.total} FUNDSTELLEN`;
    const rows = inventoryRowsHtml(data.files);
    if (offset === 0) $("inventoryFiles").innerHTML = rows;
    else $("inventoryFiles").insertAdjacentHTML("beforeend", rows);
    inventoryListState = { category, keyword, search: searchText, exactPath, archiveStatus, sortBy, periodFilter, sourceFilter, timestampFilter, hitsOnly, originalsOnly, nextOffset: Number(data.next_offset || visible) };
    $("inventoryMore").hidden = !data.has_more;
  } catch (error) {
    if (!inventoryRequestIsCurrent(target, request)) return;
    $("inventoryCount").textContent = `FEHLER: ${error.message}`;
    if (offset === 0) target.innerHTML = `<tr><td colspan="5">FEHLER: ${escapeHtml(error.message)}</td></tr>`;
    else $("inventoryMore").hidden = false;
  }
}

async function startCaseSession() {
  const caseNumber = $("caseNumber").value.trim().toUpperCase().replace(/[^A-Z0-9._-]/g, "-").slice(0, 80);
  if (caseNumber && periodFieldsCase !== caseNumber) await loadCasePeriodForDraft(caseNumber);
  if (periodLoadError) return;
  const operator = $("operator").value.trim().toUpperCase();
  const dateFrom = $("dateFrom").value || null;
  const dateTo = $("dateTo").value || null;
  if ((dateFrom && !dateTo) || (!dateFrom && dateTo) || (dateFrom && dateTo && dateFrom > dateTo)) {
    $("caseStartMessage").textContent = "UNGÜLTIGER FALLZEITRAUM";
    return;
  }
  const dateValidation = validateDateRange(dateFrom, dateTo);
  if (dateFieldError('dateFrom','dateTo') || dateValidation.error) { $('caseStartMessage').textContent=dateFieldError('dateFrom','dateTo') || dateValidation.error; return; }
  if (dateValidation.warnings.length && !window.confirm(dateValidation.warnings.join('\n'))) return;
  if (!caseNumber) { $("caseNumber").focus(); return; }
  if (!operator) { $("operator").focus(); return; }
  if (runningPaths.size) {
    updateCaseSessionUi("FALLWECHSEL WÄHREND EINES SCANS GESPERRT");
    return;
  }
  $("caseStart").disabled = true;
  $("caseStartMessage").textContent = "FALL WIRD GESTARTET …";
  caseSessionTransition = true;
  try {
    const response = await fetch("/api/cases/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ case_number: caseNumber, operator, date_from: dateFrom, date_to: dateTo, date_warning_acknowledged: dateValidation.warnings.length > 0 }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Fall konnte nicht gestartet werden");
    activeCaseNumber = data.case.case_number;
    invalidateMediaView();
    activeOperator = operator;
    serverActiveCase = { case_number: activeCaseNumber, operator: activeOperator };
    $("caseNumber").value = activeCaseNumber;
    currentMediaId = null;
    currentCaseMedia = [];
    currentCaseAttempts = [];
    caseHistorySignature = "";
    await loadCase(activeCaseNumber);
    resetDeviceStatesForCase();
    renderDevices(devices);
    updateCaseSessionUi(`FALL ${activeCaseNumber} AKTIV · SCANS FREIGEGEBEN`);
    setSystemState("BEREIT", "ready");
    $("auftragModal").close();
    updateStartOverlay();
    await refresh(false);
    scheduleAutoScan(150);
  } catch (error) {
    $("caseStartMessage").textContent = `FEHLER: ${error.message}`;
    $("caseStartMessage").className = "case-start-message warning";
    updateCaseSessionUi($("caseStartMessage").textContent);
  } finally {
    caseSessionTransition = false;
  }
}

async function stopCaseSession({ keepUpdateOpen = false } = {}) {
  if (runningPaths.size || caseSessionTransition) return false;
  invalidateMediaView();
  caseSessionTransition = true;
  clearTimeout(autoStartTimer);
  if (activeCaseNumber && !serverActiveCase) serverActiveCase = { case_number: activeCaseNumber, operator: activeOperator };
  activeCaseNumber = null;
  activeOperator = "";
  activeCasePeriod = null;
  periodFieldsCase = null;
  currentCaseMedia = [];
  currentCaseAttempts = [];
  currentMediaId = null;
  currentDecision = null;
  inventoryTreeMediaId = null;
  $("caseNumber").value = "";
  $("operator").value = "";
  $("dateFrom").value = "";
  $("dateTo").value = "";
  $("casePanel").hidden = true;
  $("results").hidden = true;
  $("dashboardView").hidden = false;
  setCaseDownloads();
  caseHistorySignature = "";
  resetDeviceStatesForCase();
  renderDevices(devices);
  renderCaseHistory(knownCases);
  updateCaseSessionUi("FALL BEENDET · SCANS GESPERRT");
  setSystemState("GESPERRT", "locked");
  updateStartOverlay();
  if (!keepUpdateOpen) openAuftrag();
  try {
    const response = await fetch("/api/cases/stop", { method: "POST" });
    if (!response.ok) throw new Error("Fall konnte am Gerät nicht beendet werden");
    serverActiveCase = null;
    updateStartOverlay();
    renderUpdateState(updateState);
  } catch (error) {
    $("caseStartMessage").textContent = `FEHLER: ${error.message}`;
    caseSessionTransition = false;
    await refresh(false);
    return false;
  } finally {
    caseSessionTransition = false;
    renderUpdateState(updateState);
  }
  return true;
}

async function deleteCurrentCase() {
  const caseNumber = deleteTargetCaseNumber;
  if (!caseNumber || caseNumber === activeCaseNumber) return;
  if (!$("deleteConfirmed").checked) {
    $("deleteMessage").textContent = "BITTE DAS ENTFERNEN DIESES FALLS AUSDRÜCKLICH BESTÄTIGEN.";
    return;
  }
  $("deleteMessage").textContent = "FALL WIRD ENTFERNT …";
  try {
    const response = await fetch(`/api/cases/${encodeURIComponent(caseNumber)}`, {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ confirmation: caseNumber }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Fall konnte nicht gelöscht werden");
    $("deleteModal").close();
    $("deleteConfirmed").checked = false;
    $("confirmDelete").disabled = true;
    if ($("caseNumber").value.trim().toUpperCase() === caseNumber) $("caseNumber").value = "";
    deleteTargetCaseNumber = null;
    caseHistorySignature = "";
    await refresh(false);
    updateCaseSessionUi(`FALL ${caseNumber} AUS DEM ARCHIV ENTFERNT`);
  } catch (error) {
    $("deleteMessage").textContent = `FEHLER: ${error.message}`;
  }
}

async function ejectDevice(devicePath) {
  if (deviceDiscoveryError) return;
  setSystemState("DATENTRÄGER WIRD AUSGEWORFEN …", "busy");
  try {
    const response = await fetch("/api/devices/eject", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_path: devicePath }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Auswerfen fehlgeschlagen");
    setSystemState(
      data.media_type === "optical" ? "CD/DVD-LAUFWERK GEÖFFNET" : "DATENTRÄGER KANN ABGEZOGEN WERDEN",
      "ready",
    );
    await refresh(false);
  } catch (error) {
    setSystemState(`FEHLER: ${error.message}`, "error");
  }
}

async function openMedia(mediaId) {
  invalidateMediaView();
  const revision = mediaViewRevision;
  $("results").hidden = true;
  $("dashboardView").hidden = false;
  setSystemState("SICHTUNG LÄDT …", "busy");
  try {
    const response = await fetch(`/api/media/${mediaId}`);
    const data = await response.json();
    if (revision !== mediaViewRevision) return;
    if (!response.ok) throw new Error(data.error || "Medienakte nicht verfügbar");
    renderRecord(data);
    renderMediaCards(currentCaseMedia);
    $("dashboardView").hidden = true;
    $("results").hidden = false;
    $("results").scrollIntoView({ behavior: "smooth", block: "start" });
    setSystemState(activeCaseNumber ? "BEREIT" : "GESPERRT");
  } catch (error) {
    if (revision !== mediaViewRevision) return;
    setSystemState(`FEHLER: ${error.message}`, "error");
  }
}

function showDashboard() {
  const reopenDecisionQueue = returnToDecisionQueue;
  returnToDecisionQueue = false;
  invalidateMediaView();
  if ($("evidenceModal").open) $("evidenceModal").close();
  if ($("deleteModal").open) $("deleteModal").close();
  if ($("caseArchiveModal").open) $("caseArchiveModal").close();
  if ($("auftragModal").open) $("auftragModal").close();
  $("results").hidden = true;
  $("dashboardView").hidden = false;
  currentMediaId = null;
  renderMediaCards(currentCaseMedia);
  window.scrollTo({ top: 0, behavior: "smooth" });
  if (reopenDecisionQueue) {
    decisionQueueDeferred = false;
    openDecisionQueue();
  }
}

function openProfileEditor(profileId = null, duplicate = false) {
  const createNew = profileId === null || duplicate;
  const detail = profileDetails.get(profileId);
  profileEditorId = createNew ? null : profileId;
  profileDetailId = profileEditorId;
  keywordDraft = [...(detail?.keywords || [])];
  draftSelectedKeywords = new Set(duplicate ? keywordDraft : selectedByProfile.get(profileId) || keywordDraft);
  $("profileDetailName").value = duplicate ? `${(detail?.name || "Profil").slice(0, 34)} Kopie` : detail?.name || "";
  $("profileDetailNewInput").value = "";
  $("profileDetailSearch").value = "";
  $("profileDetailMessage").textContent = "";
  $("profileDetailApply").hidden = createNew;
  profileDetailDirty = false;
  $("profileDetailEmpty").hidden = true;
  $("profileDetailForm").hidden = false;
  renderProfileDetailHead();
  renderKeywordOptions();
  updateProfileDetailCount();
  renderProfileList();
  if (!$("settingsModal").open) $("settingsModal").showModal();
  selectSettingsPane("profiles");
  // Neue und duplizierte Profile starten direkt im Namens-Editiermodus.
  setProfileNameEditing(createNew);
}

function addKeywordFromInput() {
  const input = $("profileDetailNewInput");
  const keyword = input.value.trim();
  if (!keyword) return;
  if (keywordDraft.some((item) => item.toLocaleLowerCase("de") === keyword.toLocaleLowerCase("de"))) {
    $("profileDetailMessage").textContent = "DIESES STICHWORT IST BEREITS VORHANDEN";
    return;
  }
  keywordDraft.push(keyword);
  draftSelectedKeywords.add(keyword);
  input.value = "";
  $("profileDetailMessage").textContent = "";
  profileDetailDirty = true;
  renderKeywordOptions();
  updateProfileDetailCount();
  input.focus();
}

function selectedDraftFromControls() {
  return new Set(keywordDraft.filter((keyword) => draftSelectedKeywords.has(keyword)));
}

function renderProfileDetailHead() {
  const name = $("profileDetailName").value.trim();
  $("profileDetailTitleName").textContent = name || "NEUES PROFIL";
}

let profileNameBeforeEdit = "";
function setProfileNameEditing(editing) {
  $("profileNameEdit").hidden = !editing;
  $("profileDetailTitleName").hidden = editing;
  $("profileDetailEdit").hidden = editing;
  if (editing) {
    profileNameBeforeEdit = $("profileDetailName").value;
    $("profileDetailName").focus();
  }
}

function markProfileDetailDirty() {
  profileDetailDirty = true;
  $("profileDetailMessage").textContent = "UNGESPEICHERTE ÄNDERUNGEN";
}

async function saveProfileEditor() {
  const name = $("profileDetailName").value.trim();
  if (!name) { $("profileDetailName").focus(); $("profileDetailMessage").textContent = "PROFILNAME ERFORDERLICH"; return; }
  draftSelectedKeywords = selectedDraftFromControls();
  $("profileDetailSave").disabled = true;
  $("profileDetailMessage").textContent = "PROFIL WIRD GESPEICHERT …";
  try {
    const response = await fetch("/api/profiles", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: profileEditorId, name, keywords: keywordDraft }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Profil konnte nicht gespeichert werden");
    const savedSelection = new Set([...draftSelectedKeywords].filter((word) => data.profile.keywords.includes(word)));
    selectedByProfile.set(data.profile.id, savedSelection);
    profileEditorId = data.profile.id;
    profileDetailId = data.profile.id;
    await loadProfiles(activeProfileIds);
    updateKeywordSummary();
    profileDetailDirty = false;
    $("profileDetailMessage").textContent = "GESPEICHERT";
    renderProfileDetailHead();
    renderProfileList();
    setSystemState(`PROFIL ${data.profile.name.toUpperCase()} GESPEICHERT`, "ready");
  } catch (error) {
    $("profileDetailMessage").textContent = `FEHLER: ${error.message}`;
  } finally {
    $("profileDetailSave").disabled = false;
  }
}

function applyProfileSelection() {
  if (profileEditorId) {
    const selected = selectedDraftFromControls();
    selectedByProfile.set(profileEditorId, selected);
    updateKeywordSummary();
    updateCaseSessionUi();
    $("profileDetailMessage").textContent = "AUSWAHL FÜR NÄCHSTE SCANS ÜBERNOMMEN";
  }
}

function canSwitchProfileDetail() {
  if (!profileDetailDirty) return true;
  return window.confirm("Ungespeicherte Änderungen am Profil verwerfen?");
}

function resetProfileDetail() {
  $("profileDetailEmpty").hidden = false;
  $("profileDetailForm").hidden = true;
  profileDetailId = null;
  profileEditorId = null;
  profileDetailDirty = false;
  keywordDraft = [];
  draftSelectedKeywords = new Set();
  $("profileDetailSearch").value = "";
  $("profileDetailName").value = "";
  $("profileDetailTitleName").textContent = "—";
  setProfileNameEditing(false);
  updateProfileDetailCount();
  renderProfileList();
}

const clockFormatter = new Intl.DateTimeFormat("de-AT", {
  hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
});
function updateClock() { $("clock").textContent = `LOKAL ${clockFormatter.format(new Date())}`; }
updateClock();
setInterval(updateClock, 1000);
$("autoScanToggle").addEventListener("change", () => {
  updateOrderSummary();
  if (!activeCaseNumber) setSystemState("GESPERRT", "locked");
  scheduleAutoScan(100);
});
$("deviceRefresh").addEventListener("click", refreshMediaDevices);
$("deviceList").addEventListener("click", (event) => {
  const guidance = event.target.closest("button[data-open-android-guidance]");
  if (guidance) { openAndroidGuidance(guidance.dataset.openAndroidGuidance); return; }
  const eject = event.target.closest("button[data-eject-device]");
  if (eject) { ejectDevice(eject.dataset.ejectDevice); return; }
  const cancel = event.target.closest("button[data-cancel-device]");
  if (cancel) { cancelScan(cancel.dataset.cancelDevice); return; }
  const button = event.target.closest("button[data-scan-device]");
  if (button) runScan(button.dataset.scanDevice);
});
$("closeAndroidGuidance").addEventListener("click", () => $("androidGuidanceModal").close());
$("closeAndroidGuidanceBottom").addEventListener("click", () => $("androidGuidanceModal").close());
$("copyAndroidGuidance").addEventListener("click", copyAndroidGuidance);
$("androidGuidanceModal").addEventListener("cancel", event => { event.preventDefault(); $("androidGuidanceModal").close(); });
$("androidGuidanceModal").addEventListener("click", event => {
  if (event.target === $("androidGuidanceModal")) $("androidGuidanceModal").close();
});
$("mediaCards").addEventListener("click", (event) => {
  const eject = event.target.closest("button[data-eject-device]");
  if (eject) { ejectDevice(eject.dataset.ejectDevice); return; }
  const card = event.target.closest("button[data-media-id]");
  if (card) openMedia(Number(card.dataset.mediaId));
});
$("offlineMediaCards").addEventListener("click", (event) => {
  const card = event.target.closest("button[data-media-id]");
  if (card) openMedia(Number(card.dataset.mediaId));
});
$("pendingDecisionBanner").addEventListener("click", () => {
  decisionQueueDeferred = false;
  openDecisionQueue();
});
$("decisionQueueList").addEventListener("click", (event) => {
  const item = event.target.closest("button[data-queue-media-id]");
  if (!item) return;
  returnToDecisionQueue = true;
  $("decisionQueueModal").close();
  openMedia(Number(item.dataset.queueMediaId));
});
$("closeDecisionQueue").addEventListener("click", () => {
  decisionQueueDeferred = true;
  returnToDecisionQueue = false;
  $("decisionQueueModal").close();
});
$("decisionQueueModal").addEventListener("cancel", (event) => {
  event.preventDefault();
  decisionQueueDeferred = true;
  returnToDecisionQueue = false;
  $("decisionQueueModal").close();
});
$("decisionQueueModal").addEventListener("click", (event) => {
  if (event.target !== $("decisionQueueModal")) return;
  decisionQueueDeferred = true;
  returnToDecisionQueue = false;
  $("decisionQueueModal").close();
});
$("homeLogo").addEventListener("click", showDashboard);
$("openPowerModal").addEventListener("click", openPowerDialog);
$("closePowerModal").addEventListener("click", () => $("powerModal").close());
$("powerModal").addEventListener("cancel", (event) => {
  if (powerActionInProgress) event.preventDefault();
});
$("powerModal").addEventListener("close", () => {
  if (powerActionInProgress) return;
  pendingPowerAction = null;
  $("powerConfirmation").hidden = true;
  $("powerActions").hidden = false;
});
$("powerActions").addEventListener("click", (event) => {
  const button = event.target.closest("button[data-power-action]");
  if (button) choosePowerAction(button.dataset.powerAction);
});
$("cancelPowerAction").addEventListener("click", () => {
  pendingPowerAction = null;
  $("powerConfirmation").hidden = true;
  $("powerActions").hidden = false;
  renderPowerState(powerState);
});
$("confirmPowerAction").addEventListener("click", confirmPowerAction);
$("openAuftragModal").addEventListener("click", openAuftrag);
$("startOpenCase").addEventListener("click", openAuftrag);
$("startOverlaySettings").addEventListener("click", () => openSettings());
$("startOverlayPower").addEventListener("click", () => openPowerDialog());
$("openSettings").addEventListener("click", () => openSettings());
$("closeSettings").addEventListener("click", closeSettings);
$("settingsModal").addEventListener("cancel", (event) => { event.preventDefault(); closeSettings(); });
$("settingsModal").addEventListener("click", (event) => { if (event.target === $("settingsModal")) closeSettings(); });
$("settingsProfilesTab").addEventListener("click", () => selectSettingsPane("profiles"));
$("settingsFiletypesTab").addEventListener("click", () => selectSettingsPane("filetypes"));
$("settingsCryptoTab").addEventListener("click", () => selectSettingsPane("crypto"));
$("settingsUpdatesTab").addEventListener("click", () => selectSettingsPane("updates"));
$("settingsDiagnoseTab").addEventListener("click", () => selectSettingsPane("diagnose"));
for (const [key] of Object.entries(detectionSectionLabels)) {
  const tab = $(`detection${key[0].toUpperCase()}${key.slice(1)}Tab`);
  if (tab) tab.addEventListener("click", () => selectDetectionSection(key));
}
$("detectionSearch").addEventListener("input", () => { filterDetectionRules(); sortDetectionRules(); });
$("detectionFilter").addEventListener("change", () => { filterDetectionRules(); sortDetectionRules(); });
$("detectionSort").addEventListener("change", sortDetectionRules);
$("detectionRows").addEventListener("click", event => {
  const row = event.target.closest("tr[data-id]");
  if (!row || !detectionState) return;
  const id = row.dataset.id;
  const found = getRuleById(id);
  if (!found) return;
  detectionSelectedRuleId = id;
  detectionEditedRule = cloneRule(found.rule);
  $("detectionRows").querySelectorAll("tr").forEach(r => r.classList.toggle("active", r.dataset.id === id));
  renderDetectionEditor();
});
$("detectionAdd").addEventListener("click", () => {
  if (!detectionState || detectionBusy) return;
  const kind = detectionKindForSection[detectionSection];
  const baseId = `neu-${detectionSection}-${Date.now().toString(36)}`;
  let newRule;
  if (kind === "app_rules") {
    const category = detectionSection === "banking" ? "banking" : "wallet";
    const relevance = detectionSection === "banking" ? "neutral" : "high";
    newRule = { id: baseId, name: "Neue Regel", category, relevance, enabled: true, ios_bundle_ids: [], android_package_ids: [], ios_id_status: "unverified", android_id_status: "unverified", ios_id_note: "", android_id_note: "", aliases: [], former_names: [], terms: [], comment: "", status: "active", verified: false, source: "", last_verified: "", regions: [] };
  } else if (kind === "file_rules") {
    newRule = { id: baseId, name: "Neue Dateiregel", category: "portfolio", relevance: "medium", enabled: true, filename_equals: [], terms: [], context_terms: [], extensions: [], comment: "", status: "active", verified: false, source: "", last_verified: "", regions: [] };
  } else {
    newRule = { id: baseId, name: "Neue Backup-Regel", platform: "", status: "active", confidence: "medium", enabled: true, required_paths: [], required_files: [], required_extensions: [], typical_paths: [], source: "", last_verified: "", comment: "" };
  }
  // If a previously deleted default rule is re-added under the same id, clear tombstone.
  detectionDeletedRuleIds.delete(newRule.id);
  const kindKey = kind;
  detectionState[kindKey] = [...detectionState[kindKey], newRule];
  detectionSelectedRuleId = newRule.id;
  detectionEditedRule = cloneRule(newRule);
  markDetectionDirty();
  renderDetectionRules();
  renderDetectionEditor();
});
$("detectionDuplicate").addEventListener("click", () => {
  if (!detectionEditedRule || detectionBusy) return;
  const kind = detectionKindForSection[detectionSection];
  const copy = cloneRule(detectionEditedRule);
  copy.id = `${copy.id}-kopie-${Date.now().toString(36)}`;
  copy.name = `${copy.name} (Kopie)`;
  detectionState[kind] = [...detectionState[kind], copy];
  detectionSelectedRuleId = copy.id;
  detectionEditedRule = cloneRule(copy);
  markDetectionDirty();
  renderDetectionRules();
  renderDetectionEditor();
});
$("detectionDelete").addEventListener("click", () => {
  if (!detectionEditedRule || detectionBusy) return;
  if (!window.confirm(`Regel „${detectionEditedRule.name || detectionEditedRule.id}" wirklich löschen?`)) return;
  const kind = detectionKindForSection[detectionSection];
  const deletedId = detectionEditedRule.id;
  const defaults = bundledCryptoRules;
  const defaultIds = defaults ? new Set([...defaults.app_rules.map(r => r.id), ...defaults.file_rules.map(r => r.id), ...defaults.backup_rules.map(r => r.id)]) : new Set();
  if (defaultIds.has(deletedId)) {
    detectionDeletedRuleIds.add(deletedId);
  }
  detectionState[kind] = detectionState[kind].filter(rule => rule.id !== deletedId);
  detectionSelectedRuleId = null;
  detectionEditedRule = null;
  markDetectionDirty();
  renderDetectionRules();
});
$("detectionCancel").addEventListener("click", cancelDetectionEditor);
$("detectionApply").addEventListener("click", applyDetectionEditor);
$("detectionSaveAll").addEventListener("click", saveDetectionRules);
$("detectionEditorFields").addEventListener("input", () => {
  const updated = readDetectionEditor();
  if (updated) {
    detectionEditedRule = updated;
    markDetectionDirty();
  }
});
$("detectionEditorFields").addEventListener("scroll", hideTooltip);
$("detectionTableWrap")?.addEventListener("scroll", hideTooltip);
$("detectionGlossaryButton")?.addEventListener("click", openDetectionGlossary);
$("detectionGlossaryClose")?.addEventListener("click", closeDetectionGlossary);
$("detectionGlossaryDialog")?.addEventListener("cancel", closeDetectionGlossary);
$("detectionGlossaryDialog")?.addEventListener("click", event => {
  if (event.target === $("detectionGlossaryDialog")) closeDetectionGlossary();
});
$("detectionExport").addEventListener("click", () => {
  if (!detectionState) return;
  const blob = new Blob([JSON.stringify({ version: detectionState.version, ...detectionDraft() }, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a"); link.href = url; link.download = "triagebox-erkennungsregeln.json"; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
$("detectionImport").addEventListener("change", async event => {
  const file = event.target.files?.[0];
  if (!file || !detectionState) return;
  try {
    if (file.size > 786432) throw new Error("Datei zu groß (maximal 768 KB).");
    const imported = JSON.parse(await file.text());
    if (!Array.isArray(imported.app_rules) || !Array.isArray(imported.file_rules)) throw new Error("Keine gültige Regelsammlung.");
    detectionState = {
      ...detectionState,
      app_rules: imported.app_rules,
      file_rules: imported.file_rules,
      backup_rules: imported.backup_rules || detectionState.backup_rules || [],
    };
    if (Array.isArray(imported.deleted_default_rule_ids)) {
      detectionDeletedRuleIds = new Set(imported.deleted_default_rule_ids);
    }
    markDetectionDirty();
    selectDetectionSection(detectionSection);
    $("detectionMessage").textContent = "IMPORTIERT · BITTE PRÜFEN UND SPEICHERN";
  } catch (error) {
    $("detectionMessage").textContent = `IMPORT FEHLGESCHLAGEN: ${error.message}`;
  } finally { event.target.value = ""; }
});
document.addEventListener("click", event => {
  if (!event.target.closest(".info-tooltip") && !event.target.closest(".global-tooltip")) hideTooltip();
});
document.addEventListener("scroll", () => hideTooltip(), true);
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && activeTooltipTrigger) hideTooltip();
});
initTooltips(document);
$("catalogSearch").addEventListener("input", filterCatalog);
$("catalogRows").addEventListener("click", (event) => {
  const row = event.target.closest(".catalog-row");
  if (!row || catalogBusy) return;
  selectFiletypeCategory(row.dataset.category);
});
$("catalogAddCategory").addEventListener("click", addFiletypeCategory);
$("filetypesDetailName").addEventListener("input", () => { markCatalogDetailDirty(); renderFiletypeDetailHead(); });
$("filetypesDetailExtensions").addEventListener("input", markCatalogDetailDirty);
$("filetypesDetailEdit").addEventListener("click", () => setFiletypeNameEditing(true));
$("filetypeNameOk").addEventListener("click", () => setFiletypeNameEditing(false));
$("filetypeNameCancel").addEventListener("click", () => {
  $("filetypesDetailName").value = filetypeNameBeforeEdit;
  renderFiletypeDetailHead();
  setFiletypeNameEditing(false);
});
$("filetypesDetailName").addEventListener("keydown", (event) => {
  if (event.key === "Escape") { event.preventDefault(); $("filetypeNameCancel").click(); }
  if (event.key === "Enter") { event.preventDefault(); $("filetypeNameOk").click(); }
});
$("filetypesDetailApply").addEventListener("click", applyFiletypeDetail);
$("filetypesDetailReset").addEventListener("click", resetFiletypeDetail);
$("filetypesDetailDelete").addEventListener("click", deleteFiletypeCategory);
$("catalogReset").addEventListener("click", () => {
  if (!catalogDefaults || catalogBusy) return;
  if (catalogDetailDirty && !window.confirm("Ungespeicherte Kategorieänderungen verwerfen?")) return;
  $("catalogSearch").value = "";
  catalogState = { ...catalogState, categories: catalogDefaults.categories };
  catalogSelectedCategory = null;
  catalogDetailDirty = false;
  renderCatalog(catalogState.categories);
  renderFiletypeDetail();
  markCatalogDirty();
  $("catalogMessage").textContent = "STANDARD GELADEN · ZUM ÜBERNEHMEN SPEICHERN";
});
$("catalogSave").addEventListener("click", saveCatalog);
$("closeAuftragModal").addEventListener("click", () => $("auftragModal").close());
$("auftragModal").addEventListener("click", (event) => { if (event.target === $("auftragModal")) $("auftragModal").close(); });
$("openCaseArchive").addEventListener("click", () => openNestedAuftragDialog("caseArchiveModal"));
$("closeCaseArchive").addEventListener("click", () => $("caseArchiveModal").close());
$("caseArchiveModal").addEventListener("click", (event) => { if (event.target === $("caseArchiveModal")) $("caseArchiveModal").close(); });
$("openEvidenceModal").addEventListener("click", () => $("evidenceModal").showModal());
$("closeEvidenceModal").addEventListener("click", () => $("evidenceModal").close());
$("evidenceModal").addEventListener("click", (event) => {
  if (event.target === $("evidenceModal")) $("evidenceModal").close();
});
$("createProfile").addEventListener("click", () => { if (!canSwitchProfileDetail()) return; openProfileEditor(null); });
$("settingsProfilesList").addEventListener("click", (event) => {
  const row = event.target.closest("[data-select-profile]");
  if (!row) return;
  if (!canSwitchProfileDetail()) return;
  openProfileEditor(row.dataset.selectProfile);
});
$("profileDetailDuplicate").addEventListener("click", () => {
  if (!profileDetailId) return;
  if (!canSwitchProfileDetail()) return;
  openProfileEditor(profileDetailId, true);
});
$("profileDetailSelectAll").addEventListener("click", () => {
  for (const keyword of keywordDraft) draftSelectedKeywords.add(keyword);
  profileDetailDirty = true;
  renderKeywordOptions();
  updateProfileDetailCount();
});
$("profileDetailClearAll").addEventListener("click", () => {
  draftSelectedKeywords = new Set();
  profileDetailDirty = true;
  renderKeywordOptions();
  updateProfileDetailCount();
});
$("profileDetailSearch").addEventListener("input", renderKeywordOptions);
$("profileDetailOptions").addEventListener("change", (event) => {
  const checkbox = event.target.closest('input[type="checkbox"]');
  if (!checkbox) return;
  if (checkbox.checked) draftSelectedKeywords.add(checkbox.value);
  else draftSelectedKeywords.delete(checkbox.value);
  markProfileDetailDirty();
  updateProfileDetailCount();
});
$("profileDetailApply").addEventListener("click", applyProfileSelection);
$("profileDetailAddKeyword").addEventListener("click", addKeywordFromInput);
$("profileDetailNewInput").addEventListener("keydown", (event) => { if (event.key === "Enter") { event.preventDefault(); addKeywordFromInput(); } });
$("profileDetailOptions").addEventListener("click", (event) => {
  const remove = event.target.closest("button[data-remove-keyword]");
  if (!remove) return;
  event.preventDefault();
  event.stopPropagation();
  const keyword = remove.dataset.removeKeyword;
  draftSelectedKeywords = selectedDraftFromControls();
  draftSelectedKeywords.delete(keyword);
  keywordDraft = keywordDraft.filter((item) => item !== keyword);
  profileDetailDirty = true;
  renderKeywordOptions();
  updateProfileDetailCount();
});
$("profileDetailName").addEventListener("input", () => { markProfileDetailDirty(); renderProfileDetailHead(); });
$("profileDetailEdit").addEventListener("click", () => setProfileNameEditing(true));
$("profileNameOk").addEventListener("click", () => setProfileNameEditing(false));
$("profileNameCancel").addEventListener("click", () => {
  $("profileDetailName").value = profileNameBeforeEdit;
  renderProfileDetailHead();
  setProfileNameEditing(false);
});
$("profileDetailName").addEventListener("keydown", (event) => {
  if (event.key === "Escape") { event.preventDefault(); $("profileNameCancel").click(); }
  if (event.key === "Enter") { event.preventDefault(); $("profileNameOk").click(); }
});
$("profileDetailSave").addEventListener("click", saveProfileEditor);
$("profileList").addEventListener("change", (event) => {
  const checkbox = event.target.closest('input[type="checkbox"]');
  if (!checkbox) return;
  if (checkbox.checked) activeProfileIds.add(checkbox.value);
  else activeProfileIds.delete(checkbox.value);
  if (!activeProfileIds.size) {
    checkbox.checked = true;
    activeProfileIds.add(checkbox.value);
    setSystemState("MINDESTENS EIN SUCHPROFIL ERFORDERLICH", "busy");
  }
  profileReady = activeProfileIds.size > 0;
  renderProfileList();
  updateKeywordSummary();
  updateCaseSessionUi();
});
$("profileList").addEventListener("click", (event) => {
  const edit = event.target.closest("button[data-edit-profile]");
  if (!edit) return;
  event.preventDefault();
  event.stopPropagation();
  openProfileEditor(edit.dataset.editProfile);
});
$("caseList").addEventListener("click", async (event) => {
  const remove = event.target.closest("button[data-delete-case]");
  if (remove) {
    const caseNumber = remove.dataset.deleteCase;
    if (!caseNumber || caseNumber === activeCaseNumber) return;
    deleteTargetCaseNumber = caseNumber;
    $("deleteCaseNumber").textContent = caseNumber;
    $("deleteConfirmCaseNumber").textContent = caseNumber;
    $("deleteConfirmed").checked = false;
    $("confirmDelete").disabled = true;
    $("deleteMessage").textContent = "";
    openNestedAuftragDialog("deleteModal");
    $("deleteConfirmed").focus();
    return;
  }
  const item = event.target.closest("button[data-case-number]");
  if (!item) return;
  const selectedCase = item.dataset.caseNumber;
  $("caseNumber").value = selectedCase;
  $("dateFrom").value = "";
  $("dateTo").value = "";
  periodFieldsCase = null;
  await loadCasePeriodForDraft(selectedCase);
  caseHistorySignature = "";
  renderCaseHistory(knownCases);
  updateCaseSessionUi();
  $("caseArchiveModal").close();
});
$("caseStart").addEventListener("click", startCaseSession);
$("caseStop").addEventListener("click", stopCaseSession);
$("updateStopCase").addEventListener("click", async () => {
  if ($("updateStopCase").disabled) return;
  const stopped = await stopCaseSession({ keepUpdateOpen: true });
  $("updateActionMessage").textContent = stopped
    ? "FALL BEENDET · UPDATE KANN JETZT SEPARAT INSTALLIERT WERDEN"
    : "FALL KONNTE NICHT BEENDET WERDEN · BITTE STATUS PRÜFEN";
});
$("cancelDelete").addEventListener("click", () => $("deleteModal").close());
$("deleteConfirmed").addEventListener("change", () => {
  $("confirmDelete").disabled = !$("deleteConfirmed").checked;
  if ($("deleteConfirmed").checked) $("deleteMessage").textContent = "";
});
for (const id of nestedAuftragDialogs) $(id).addEventListener("close", syncAuftragBackdrop);
$("auftragModal").addEventListener("close", () => {
  $("auftragModal").classList.remove("nested-open");
  $("caseArchiveModal").classList.remove("nested-open");
});
$("deleteForm").addEventListener("submit", (event) => { event.preventDefault(); deleteCurrentCase(); });
$("refreshButton").addEventListener("click", () => refresh(false));
$("saveDecision").addEventListener("click", saveDecision);
$("inventoryLoad").addEventListener("click", () => loadInventory());
$("inventoryReset").addEventListener("click", resetInventoryView);
$("inventoryMore").addEventListener("click", () => {
  if (inventoryListState) loadInventory({ ...inventoryListState, offset: inventoryListState.nextOffset });
});
$("inventorySearch").addEventListener("keydown", (event) => { if (event.key === "Enter") loadInventory(); });
$("inventorySort").addEventListener("change", (event) => loadInventory({ sortBy: event.target.value }));
function openInventoryExactPath(exactPath) {
  if (!exactPath || !currentMediaId) return;
  $("inventoryPanel").open = true;
  $("inventorySearch").value = exactPath;
  loadInventory({ exactPath, search: "" });
  $("inventoryPanel").scrollIntoView({ behavior: "smooth", block: "start" });
}
$("latestPeriodFiles").addEventListener("click", (event) => {
  const button = event.target.closest("button[data-inventory-file]");
  if (button) openInventoryExactPath(button.dataset.inventoryFile);
});
$("latestPeriodPreview").addEventListener("click", (event) => {
  const button = event.target.closest("button[data-inventory-file]");
  if (button) openInventoryExactPath(button.dataset.inventoryFile);
});
$("openTimestampModal").addEventListener("click", () => {
  if ($("cryptoModal").open) $("cryptoModal").close();
  if (!$("timestampModal").open) $("timestampModal").showModal();
});
$("closeTimestampModal").addEventListener("click", () => $("timestampModal").close());
$("timestampModal").addEventListener("click", (event) => {
  if (event.target === $("timestampModal")) $("timestampModal").close();
});
$("cryptoDetails").addEventListener("click", () => {
  if ($("timestampModal").open) $("timestampModal").close();
  if (!$("cryptoModal").open) $("cryptoModal").showModal();
});
$("closeCryptoModal").addEventListener("click", () => $("cryptoModal").close());
$("cryptoModal").addEventListener("click", (event) => {
  if (event.target === $("cryptoModal")) $("cryptoModal").close();
});
$("cryptoHintList").addEventListener("click", (event) => {
  const button = event.target.closest("button[data-inventory-file]");
  if (button) openInventoryExactPath(button.dataset.inventoryFile);
});
$("inventoryFiles").addEventListener("click", (event) => {
  const button = event.target.closest("button.inventory-container-toggle");
  if (!button) return;
  const detail = button.closest("tr")?.nextElementSibling;
  if (!detail?.classList.contains("inventory-container-detail")) return;
  const opening = detail.hidden;
  detail.hidden = !opening;
  button.setAttribute("aria-expanded", String(opening));
  if (opening && detail.dataset.loaded !== "true") {
    loadContainerTree(button.dataset.containerPath, "", detail.querySelector(".tree-children"));
  }
});
$("categories").addEventListener("click", (event) => {
  const button = event.target.closest("button[data-inventory-category]");
  if (!button) return;
  if (button.classList.contains("active")) {
    resetInventoryView();
    return;
  }
  clearInventoryFilterState();
  button.classList.add("active");
  button.setAttribute("aria-pressed", "true");
  $("inventorySearch").value = "";
  $("inventoryPanel").open = true;
  loadInventory({ category: button.dataset.inventoryCategory });
  $("inventoryPanel").scrollIntoView({ behavior: "smooth", block: "start" });
});
$("archiveStatus").addEventListener("click", (event) => {
  const button = event.target.closest("button[data-inventory-archive-status]");
  if (!button || button.disabled) return;
  if (button.classList.contains("active")) {
    resetInventoryView();
    return;
  }
  clearInventoryFilterState();
  button.classList.add("active");
  button.setAttribute("aria-pressed", "true");
  $("inventorySearch").value = "";
  $("inventoryPanel").open = true;
  loadInventory({ archiveStatus: button.dataset.inventoryArchiveStatus });
  $("inventoryPanel").scrollIntoView({ behavior: "smooth", block: "start" });
});
$("keywords").addEventListener("click", (event) => {
  const button = event.target.closest("button[data-inventory-keyword]");
  if (!button) return;
  if (button.classList.contains("active")) {
    resetInventoryView();
    return;
  }
  clearInventoryFilterState();
  button.classList.add("active");
  button.setAttribute("aria-pressed", "true");
  $("inventorySearch").value = "";
  $("inventoryPanel").open = true;
  loadInventory({ keyword: button.dataset.inventoryKeyword });
  $("inventoryPanel").scrollIntoView({ behavior: "smooth", block: "start" });
});
$("inventoryPanel").addEventListener("toggle", () => {
  if ($("inventoryPanel").open && currentMediaId && !inventoryListState && inventoryTreeMediaId !== currentMediaId) loadInventoryTree();
});
function handleInventoryTreeClick(event) {
  const more = event.target.closest("button.tree-more");
  if (more) {
    if (more.dataset.containerPath) {
      loadContainerTree(more.dataset.containerPath, more.dataset.containerPrefix, more.parentElement, Number(more.dataset.containerOffset));
    } else {
      loadInventoryTree(more.dataset.treePrefix, more.parentElement, Number(more.dataset.treeOffset));
    }
    return;
  }
  const containerSummary = event.target.closest("summary[data-container-path]");
  if (containerSummary) {
    const container = containerSummary.parentElement;
    if (!container.open && container.dataset.loaded !== "true") {
      loadContainerTree(containerSummary.dataset.containerPath, containerSummary.dataset.containerPrefix, container.querySelector(".tree-children"));
    }
    return;
  }
  const summary = event.target.closest("summary[data-tree-prefix]");
  if (!summary) return;
  const folder = summary.parentElement;
  if (!folder.open && folder.dataset.loaded !== "true") {
    loadInventoryTree(summary.dataset.treePrefix, folder.querySelector(".tree-children"));
  }
}
$("inventoryTree").addEventListener("click", handleInventoryTreeClick);
$("inventoryFiles").addEventListener("click", handleInventoryTreeClick);
$("caseMedia").addEventListener("click", (event) => {
  const row = event.target.closest("tr[data-media-id]");
  if (row) openMedia(Number(row.dataset.mediaId));
});
$("decisionReason").addEventListener("change", updateDecisionAvailability);
$("qualityAcknowledged").addEventListener("change", updateDecisionAvailability);
$("decisionNote").addEventListener("input", updateDecisionAvailability);
$("updateCheck").addEventListener("click", () => requestUpdate("check"));
$("updateInstall").addEventListener("click", () => requestUpdate("install"));
$("offlineUpdateFile").addEventListener("change", () => {
  $("offlineUpdateMessage").textContent = $("offlineUpdateFile").files[0]
    ? `${$("offlineUpdateFile").files[0].name.toUpperCase()} · ${formatBytes($("offlineUpdateFile").files[0].size)}`
    : "";
  renderUpdateState(updateState);
});
$("offlineUpdateInstall").addEventListener("click", installOfflineUpdate);
$("decisionEvidence").addEventListener("input", updateDecisionAvailability);
$("decisionSpecialist").addEventListener("input", updateDecisionAvailability);
for (const button of document.querySelectorAll("[data-decision]")) {
  button.addEventListener("click", () => {
    currentDecision = button.dataset.decision;
    $("qualityAcknowledged").checked = false;
    if (currentDecision !== "secure") $("decisionEvidence").value = "";
    if (currentDecision !== "specialist_consulted") $("decisionSpecialist").value = "";
    updateDecisionFields();
    for (const peer of document.querySelectorAll("[data-decision]")) peer.classList.toggle("active", peer === button);
    $("decisionState").textContent = decisionLabels[currentDecision];
    updateDecisionAvailability();
  });
}
for (const input of [$("caseNumber"), $("operator"), $("dateFrom"), $("dateTo")]) {
  input.addEventListener("input", () => {
    if (input === $("caseNumber")) {
      const typedCase = input.value.trim().toUpperCase();
      if (typedCase !== periodFieldsCase) {
        $("dateFrom").value = "";
        $("dateTo").value = "";
        periodFieldsCase = null;
        periodLoadError = false;
      }
      caseHistorySignature = "";
      renderCaseHistory(knownCases);
    }
    updateCaseSessionUi();
  });
}
updateCaseSessionUi();
loadProfiles();
const restoreUpdateView = sessionStorage.getItem(UPDATE_DIALOG_RESTORE_KEY) === "1";
if (restoreUpdateView) openSettings("updates");
refresh().finally(() => { if (restoreUpdateView) forgetUpdateDialog(); });
setInterval(() => refresh(false), 2500);
setInterval(diagTick, 1000);

// ── DIAGNOSE-Konsole (Alpha 70): RAM-only Ringbuffer, reines Polling ──
const DIAG_MAX_ROWS = 500;
let diagEntries = [];
let diagCursor = 0;
let diagLatestSeq = 0;
let diagPaused = false;
let diagDisplayMode = "normal";
let diagServerMode = "normal";
let diagAutoScroll = true;
let diagPollRevision = 0;
let diagStatusHold = 0;

function diagConsoleVisible() {
  return document.visibilityState !== "hidden"
    && $("settingsModal").open
    && !$("settingsDiagnosePane").hidden;
}

function diagTick() {
  if (!diagConsoleVisible() || diagPaused) return;
  diagPoll();
}

function diagOnActivate() {
  if (diagConsoleVisible()) diagPoll();
}

function diagBaseMessage(entry) {
  let text = String(entry.message || "");
  const details = entry.details || {};
  for (const [key, value] of Object.entries(details)) {
    text += ` ${key}=${value}`;
  }
  return text;
}

function diagClock(entry) {
  const moment = new Date(entry.timestamp);
  if (Number.isNaN(moment.getTime())) return "";
  const pad = (value, size = 2) => String(value).padStart(size, "0");
  return `${pad(moment.getHours())}:${pad(moment.getMinutes())}:${pad(moment.getSeconds())}.${pad(moment.getMilliseconds(), 3)}`;
}

function diagFilter(entries) {
  return entries.filter((entry) => (
    (diagDisplayMode === "debug" || entry.level !== "DEBUG")
    && ($("diagCategoryFilter").value === "ALL" || entry.category === $("diagCategoryFilter").value)
  ));
}

function diagVisibleEntries() {
  return diagFilter(diagEntries);
}

function diagRow(entry) {
  const row = document.createElement("div");
  row.className = `diag-row lvl-${entry.level.toLowerCase()} cat-${entry.category.toLowerCase()}`;
  const time = document.createElement("time");
  time.textContent = diagClock(entry);
  const level = document.createElement("span");
  level.className = "diag-level";
  level.textContent = entry.level;
  const category = document.createElement("span");
  category.className = "diag-category";
  category.textContent = entry.category;
  const message = document.createElement("span");
  message.className = "diag-message";
  message.textContent = diagBaseMessage(entry);
  row.append(time, level, category, message);
  return row;
}

function diagRenderAll() {
  const container = $("diagRows");
  const entries = diagVisibleEntries();
  container.replaceChildren(...entries.slice(-DIAG_MAX_ROWS).map(diagRow));
  diagSyncEmpty();
  if (diagAutoScroll) { $("diagConsole").scrollTop = $("diagConsole").scrollHeight; diagFollow(); }
}

function diagFollow() {
  const console = $("diagConsole");
  const atBottom = console.scrollHeight - console.scrollTop - console.clientHeight < 8;
  diagAutoScroll = atBottom;
  $("diagScrollEnd").hidden = atBottom;
}

function diagSyncEmpty() {
  $("diagEmpty").hidden = $("diagRows").children.length > 0;
  if (diagStatusHold <= Date.now()) {
    $("diagStatus").textContent = diagPaused
      ? "ANGEHALTEN"
      : `${diagVisibleEntries().length} EINTRÄGE (${diagServerMode === "debug" ? "DEBUG" : "NORMAL"})`;
  }
}

function diagAppend(entries) {
  const container = $("diagRows");
  const visible = diagFilter(entries);
  const following = diagAutoScroll;
  const fragment = document.createDocumentFragment();
  for (const entry of visible) fragment.append(diagRow(entry));
  container.append(fragment);
  let overflow = container.children.length - DIAG_MAX_ROWS;
  while (overflow-- > 0) container.firstChild.remove();
  diagEntries.push(...entries);
  if (diagEntries.length > DIAG_MAX_ROWS) diagEntries = diagEntries.slice(-DIAG_MAX_ROWS);
  diagSyncEmpty();
  if (following && diagAutoScroll) $("diagConsole").scrollTop = $("diagConsole").scrollHeight;
}

async function diagPoll() {
  const revision = ++diagPollRevision;
  try {
    const stale = diagCursor && diagLatestSeq && diagLatestSeq - diagCursor >= DIAG_MAX_ROWS;
    const url = stale || diagCursor < 1
      ? "/api/logs/recent?limit=200"
      : `/api/logs/recent?since=${diagCursor}&limit=200`;
    const response = await fetch(url);
    if (!response.ok) throw new Error("Diagnose-Protokoll nicht verfügbar");
    const data = await response.json();
    if (revision !== diagPollRevision || !diagConsoleVisible() || diagPaused) return;
    if (data.mode === "debug" || data.mode === "normal") {
      const modeChanged = diagDisplayMode !== data.mode;
      diagServerMode = data.mode;
      diagDisplayMode = data.mode;
      applyDiagModeButtons();
      if (modeChanged) diagRenderAll();
    }
    const entries = Array.isArray(data.entries) ? data.entries : [];
    const newest = Number(entries.at(-1)?.seq) || diagCursor;
    if (newest > diagCursor) diagCursor = newest;
    diagLatestSeq = Number(data.latest) || Math.max(diagLatestSeq, newest);
    if (entries.length) diagAppend(entries);
    diagSyncEmpty();
  } catch (_) {
    if (revision === diagPollRevision && diagStatusHold <= Date.now()) {
      $("diagStatus").textContent = "DIAGNOSEQUELLE NICHT ERREICHBAR";
    }
  }
}

async function diagSetMode(mode) {
  if (mode === diagServerMode && mode === diagDisplayMode) return;
  try {
    const response = await fetch("/api/logs/mode", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode }),
    });
    if (!response.ok) throw new Error((await response.json()).error || "Modus nicht übernommen");
    const data = await response.json();
    diagServerMode = data.mode === "debug" ? "debug" : "normal";
    diagDisplayMode = diagServerMode;
    applyDiagModeButtons();
    if (mode === "debug") { /* server records DEBUG from now on */ }
    diagRenderAll();
    diagStatusFlash(mode === "debug" ? "DEBUG-MODUS AKTIV" : "NORMAL-MODUS AKTIV");
    diagPoll();
  } catch (error) {
    diagStatusFlash(`FEHLER: ${error.message}`);
  }
}

function applyDiagModeButtons() {
  $("diagModeNormal").setAttribute("aria-pressed", String(diagDisplayMode === "normal"));
  $("diagModeDebug").setAttribute("aria-pressed", String(diagDisplayMode === "debug"));
}

function diagStatusFlash(text) {
  $("diagStatus").textContent = text;
  diagStatusHold = Date.now() + 4000;
  setTimeout(() => { if (diagStatusHold <= Date.now()) diagSyncEmpty(); }, 4100);
}

function diagClearView() {
  diagEntries = [];
  $("diagRows").replaceChildren();
  if (diagLatestSeq) diagCursor = Math.max(diagCursor, diagLatestSeq);
  diagSyncEmpty();
  diagStatusFlash("ANZEIGE GELEERT · QUELLE LÄUFT WEITER");
}

function diagCopyLines() {
  return diagVisibleEntries().slice(-DIAG_MAX_ROWS).map((entry) => {
    const moment = new Date(entry.timestamp);
    const pad = (value, size = 2) => String(value).padStart(size, "0");
    const stamp = Number.isNaN(moment.getTime()) ? "" : (
      `${moment.getFullYear()}-${pad(moment.getMonth() + 1)}-${pad(moment.getDate())} `
      + `${pad(moment.getHours())}:${pad(moment.getMinutes())}:${pad(moment.getSeconds())}.${pad(moment.getMilliseconds(), 3)}`
    );
    return `${stamp} ${entry.level} ${entry.category} ${diagBaseMessage(entry)}`;
  });
}

async function diagCopy() {
  const lines = diagCopyLines();
  if (!lines.length) { diagStatusFlash("KEINE ZEILEN ZUM KOPIEREN"); return; }
  try {
    await navigator.clipboard.writeText(lines.join("\n") + "\n");
    diagStatusFlash(`KOPIIERT · ${lines.length} ZEILEN`);
  } catch (_) {
    diagStatusFlash("ZWISCHENABLAGE NICHT VERFÜGBAR");
  }
  diagHoldClear();
}

function diagHoldClear() {
  setTimeout(() => { if (diagStatusHold <= Date.now()) diagSyncEmpty(); }, 4100);
}

$("diagModeNormal").addEventListener("click", () => diagSetMode("normal"));
$("diagModeDebug").addEventListener("click", () => diagSetMode("debug"));
$("diagCategoryFilter").addEventListener("change", () => { diagRenderAll(); });
$("diagPause").addEventListener("click", () => {
  diagPaused = !diagPaused;
  $("diagPause").textContent = diagPaused ? "FORTSETZEN" : "PAUSE";
  if (!diagPaused) diagPoll();
  diagStatusHold = 0;
  diagSyncEmpty();
});
$("diagClear").addEventListener("click", diagClearView);
$("diagCopy").addEventListener("click", diagCopy);
$("diagScrollEnd").addEventListener("click", () => {
  diagAutoScroll = true;
  $("diagScrollEnd").hidden = true;
  $("diagConsole").scrollTop = $("diagConsole").scrollHeight;
});
$("diagConsole").addEventListener("scroll", () => {
  const console = $("diagConsole");
  const atBottom = console.scrollHeight - console.scrollTop - console.clientHeight < 8;
  if (atBottom) diagAutoScroll = true;
  else if (diagAutoScroll) diagAutoScroll = false;
  $("diagScrollEnd").hidden = atBottom;
});

// Phase 2: derived metadata views; original records and quality remain untouched.

async function loadEvaluationContext() {
  try {
    const response = await fetch('/api/evaluation-context');
    if (!response.ok) return null;
    evaluationContext = await response.json();
    $('evaluationTimezones').innerHTML = (evaluationContext.timezones || []).map(zone => `<option value="${escapeHtml(zone)}"></option>`).join('');
    return evaluationContext;
  } catch (_) { return null; }
}
function dateFieldError(fromId, toId) {
  return [$(fromId), $(toId)].some(field => field.validity.badInput || field.validity.rangeOverflow || field.validity.rangeUnderflow)
    ? 'Datumsfeld vollständig mit gültigem vierstelligem Jahr ausfüllen.' : '';
}
function validateDateRange(start, end, required = false) {
  if (!start && !end && !required) return { error: '', warnings: [] };
  if (!start || !end) return { error: 'Beginn und Ende des Zeitraums sind erforderlich.', warnings: [] };
  const valid = value => {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
    const [y,m,d] = value.split('-').map(Number);
    if (y < 1 || m < 1 || m > 12 || d < 1) return false;
    const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
    return d <= [31,leap?29:28,31,30,31,30,31,31,30,31,30,31][m-1];
  };
  if (!valid(start) || !valid(end)) return { error: 'Ungültiges Datum. Vierstelliges Jahr und gültigen Kalendertag eingeben.', warnings: [] };
  if (start > end) return { error: 'Beginn darf nicht nach Ende liegen.', warnings: [] };
  const years = [Number(start.slice(0,4)), Number(end.slice(0,4))];
  const policy = evaluationContext?.date_policy || { early_year: 1900, future_year: new Date().getFullYear() + 1 };
  const warnings = [];
  if (years.some(y => y < policy.early_year)) warnings.push('Ungewöhnlich frühes Jahr (vor 1900). Eingabe bewusst bestätigen.');
  if (years.some(y => y > policy.future_year)) warnings.push('Ungewöhnlich weit in der Zukunft liegendes Jahr. Eingabe bewusst bestätigen.');
  return { error: '', warnings };
}
function resetAdvancedFilters() {
  for (const id of ['inventoryPeriod','inventoryCategory','inventoryKeyword','inventorySource','inventoryScope']) $(id).value = '';
  $('inventoryTimestampFilter').dataset.value = '';
  $('inventoryTimestampFilter').textContent = '';
  $('inventoryTimestampFilter').hidden = true;
}
function resetAnalysisView() {
  analysisRevision += 1;
  analysisData = null; analysisRecord = null; selectedEvaluation = '';
  $('evaluationPanel').hidden = true;
  $('advancedInventoryFilters').hidden = true;
  $('keywordStatistics').hidden = true;
  if ($('periodEvaluationModal').open) $('periodEvaluationModal').close();
  resetAdvancedFilters();
}
function beginAnalysisRecord(record) {
  resetAnalysisView();
  if (currentIsPhone || !record.media) return;
  analysisRecord = record;
  loadAnalysis('');
}
async function loadAnalysis(evaluationId = '') {
  if (!currentMediaId || !analysisRecord || currentIsPhone) return;
  const revision = ++analysisRevision, medium = currentMediaId, mediaRevision = mediaViewRevision;
  const wasAnalysis = Boolean(analysisData);
  selectedEvaluation = evaluationId;
  analysisData = null;
  $('analysisCounts').hidden = true;
  $('analysisTimestampRows').closest('details').hidden = true;
  $('analysisQuality').textContent = '';
  $('analysisContext').textContent = 'AUSWERTUNG WIRD GELADEN …';
  $('keywordStatistics').hidden = true;
  $('advancedInventoryFilters').hidden = true;
  if (wasAnalysis) {
    $('categories').innerHTML = ''; $('keywords').innerHTML = '';
    $('timestampSummary').hidden = true;
    if ($('timestampModal').open) $('timestampModal').close();
  }
  clearInventoryView();
  $('analysisMessage').textContent = 'GESPEICHERTE METADATEN WERDEN AUSGEWERTET …';
  try {
    const response = await fetch(`/api/media/${medium}/analysis?evaluation_id=${encodeURIComponent(evaluationId)}`);
    const data = await response.json();
    if (revision !== analysisRevision || medium !== currentMediaId || mediaRevision !== mediaViewRevision) return;
    if (!response.ok) {
      // Older fixtures/services have no analysis API; never misrepresent them as empty.
      $('evaluationPanel').hidden = response.status === 404;
      $('advancedInventoryFilters').hidden = true;
      if (response.status !== 404) $('analysisMessage').textContent = data.error || 'Metadatenauswertung nicht verfügbar.';
      if ($('inventoryPanel').open) loadInventoryTree();
      return;
    }
    analysisData = data;
    renderAnalysis();
    if ($('inventoryPanel').open) loadInventoryTree();
  } catch (error) {
    if (revision === analysisRevision && medium === currentMediaId) $('analysisMessage').textContent = `FEHLER: ${error.message}`;
  }
}
function renderAnalysis() {
  const data = analysisData;
  if (!data || !analysisRecord) return;
  const stats = data.statistics, period = data.period;
  $('evaluationPanel').hidden = false;
  $('analysisCounts').hidden = false;
  $('analysisTimestampRows').closest('details').hidden = false;
  $('advancedInventoryFilters').hidden = false;
  $('inventorySort').querySelector('[value="path"]').textContent = 'DATEINAME / PFAD';
  const original = data.original_period;
  const label = p => p?.date_from ? `${p.date_from} – ${p.date_to} · ${p.timezone || 'Zeitzone nicht dokumentiert'}` : 'kein Zeitraum gespeichert';
  $('analysisSelection').innerHTML = '<option value="">Originalscan</option>' + (data.evaluations || []).map(e => `<option value="${escapeHtml(e.evaluation_id)}">Nachträglich: ${escapeHtml(label(e.period))} · ${escapeHtml(e.created_at)}</option>`).join('');
  $('analysisSelection').value = selectedEvaluation;
  $('analysisContext').textContent = `ORIGINALSCAN: ${label(original)} · AKTIV: ${selectedEvaluation ? 'NACHTRÄGLICHE AUSWERTUNG' : 'GESPEICHERTE ORIGINALZUORDNUNG'} · ${label(period)}${data.original_period_file_count != null ? ` · ORIGINALER ZEITRAUMZÄHLER: ${data.original_period_file_count}` : ''}${data.created_at ? ` · erstellt ${data.created_at} · ${data.operator}` : ''}`;
  $('analysisQuality').textContent = `${stats.files_total.toLocaleString('de-AT')} Originaldateien ausgewertet. ${qualityLabel(stats.source_scan_status)}. ${stats.scope_notice}${stats.timezone_uncertain ? ' Historische Zeitzone nicht sicher reproduzierbar; gespeicherte Zuordnung wird nicht stillschweigend neu berechnet.' : ''}`;
  $('analysisQuality').classList.toggle('warning', stats.source_scan_status !== 'complete' || stats.timezone_uncertain);
  const counts = [
    ['', 'Erfasste Originaldateien', stats.files_total], ['in','Im Zeitraum',stats.in_period],
    ['out','Außerhalb',stats.out_of_period], ['unknown','Nicht bestimmbar',stats.undetermined],
  ];
  $('analysisCounts').innerHTML = counts.map(([filter,name,count]) => `<button type="button" data-period-group="${filter}"><span>${name}</span><b>${Number(count).toLocaleString('de-AT')}</b></button>`).join('');
  const columns = [['matched','matched'],['exclusive','exclusive'],['missing','missing'],['invalid','invalid'],['zero_epoch','zero'],['after_scan','future']];
  $('analysisTimestampRows').innerHTML = Object.entries(stats.by_type).map(([type,values]) => `<tr><th>${type}</th>${columns.map(([key,filter]) => `<td><button type="button" data-timestamp-group="${filter}:${type}" aria-label="${escapeHtml(type+' '+({matched:'passend',exclusive:'ausschließlich',missing:'fehlend',invalid:'ungültig',zero_epoch:'Null-Epoche',after_scan:'nach Scan'})[key])}">${Number(values[key]).toLocaleString('de-AT')}</button></td>`).join('')}</tr>`).join('');
  $('analysisTimestampGroups').innerHTML = `<button type="button" data-timestamp-group="multiple">${stats.multiple_matches} MEHRERE PASSENDE TYPEN</button><button type="button" data-timestamp-group="no_timestamps">${stats.without_timestamps} OHNE AUSWERTBARE ZEITSTEMPEL</button>`;
  $('analysisMessage').textContent = `${data.assignment_origin || `Auswertungsversion ${data.analysis_version} · ${stats.duration_seconds} s`} · ${stats.malformed_records} unvollständige Datensätze${stats.scan_time_available ? '' : ' · Scanzeitpunkt nicht dokumentiert; Nach-Scan-Prüfung nicht möglich.'}`;
  const displaySummary = {...analysisRecord.summary, categories_by_count: stats.categories,
    case_period: period, categories_in_period: stats.categories_in_period, period_file_count: stats.in_period,
    period_evaluation: period ? 'configured' : 'not_configured', latest_period_files: stats.latest_period_files || []};
  renderResults(displaySummary, analysisRecord.hits);
  renderKeywordStatistics(data.keyword_statistics);
  $('inventoryCategory').innerHTML = '<option value="">Alle Kategorien</option>' + (data.filetype_categories || []).map(name => `<option value="${escapeHtml(name)}">${escapeHtml(name)}</option>`).join('');
  $('inventoryKeyword').innerHTML = '<option value="">Alle Dateien</option><option value="__all_hits__">Alle Treffer</option>' + (data.keyword_statistics.terms || []).map(({term}) => `<option value="${escapeHtml(term)}">${escapeHtml(term)}</option>`).join('');
}
function renderKeywordStatistics(stats) {
  const panel = $('keywordStatistics'); panel.hidden = false;
  const lower = stats.unique_counts_are_lower_bounds ? 'mindestens ' : '';
  panel.innerHTML = `<p><b>${stats.stored_total_matches ?? 'unbekannt'}</b> GESPEICHERTE ZUORDNUNGEN · ${stats.path_assignments} dokumentierte Trefferpfade</p>
    <p><b>${lower}${stats.unique_original_files}</b> EINDEUTIGE ORIGINALDATEIEN · <b>${lower}${stats.unique_virtual_entries}</b> VIRTUELLE EINTRÄGE · <b>${stats.terms_with_hits}</b> BEGRIFFE MIT TREFFERN</p>
    <details><summary>TREFFERQUELLEN & HISTORISCHE PROFILE</summary><p>${Object.entries(stats.sources).map(([source,count]) => `${escapeHtml(({filename:'nur Dateiname',folder:'nur Ordnerpfad',both:'Dateiname + Ordnerpfad',virtual:'virtueller Archivpfad',ambiguous:'historisch mehrdeutig',unresolved:'nicht zugeordnet',path:'pfadübergreifend'})[source] || source)}: ${count}`).join(' · ')}</p>
    <p>${(stats.historical_profile?.sources || []).map(p => `${escapeHtml(p.name || p.id)} · V${escapeHtml(p.version)} · SHA-256 ${escapeHtml(p.sha256)}`).join('<br>') || `Historische Profilversion: ${escapeHtml(stats.historical_profile?.version || 'nicht dokumentiert')} · SHA-256 ${escapeHtml(stats.historical_profile?.sha256 || 'nicht dokumentiert')}`}</p>
    <p>${stats.unique_counts_are_lower_bounds ? 'Mehrdeutige historische Pfade sind keiner Partition oder Originaldatei künstlich eindeutig zugeordnet. Filter zeigen mögliche Zuordnungen mit Hinweis.' : 'Originaldateien und virtuelle Archivnamen werden getrennt gezählt.'}</p></details>`;
  $('keywords').innerHTML = stats.terms.map(({term,stored_count,recorded_paths}) => `<button type="button" class="keyword-row result-filter" data-inventory-keyword="${escapeHtml(term)}" aria-pressed="false"><span>${escapeHtml(term.toUpperCase())}</span><b>${stored_count ?? recorded_paths}</b></button>`).join('') || '<p>Aktive historische Begriffe nicht dokumentiert.</p>';
}
function fileTimeDetails(file) {
  if (!analysisData) return '';
  if (file.source === 'container_index') return '<small class="inventory-entry-note">Zeitraum nicht eigenständig bestimmbar · virtueller Archivpfad</small>';
  const labels = {crtime:'B',mtime:'M',ctime:'C',atime:'A'};
  const zone = analysisData.period?.timezone;
  const usableZone = zone && zone !== 'local' && !analysisData.statistics.timezone_uncertain ? zone : 'UTC';
  const time = (value, raw, type) => {
    if (file.timestamp_flags?.invalid?.includes(type)) return `UNGÜLTIG: ${String(raw ?? '').slice(0,120)}`;
    if (value === null || value === undefined || value === '') return 'nicht vorhanden';
    try { return new Intl.DateTimeFormat('de-AT',{timeZone:usableZone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'}).format(new Date(Number(value)*1000)) + ` · ${usableZone}`; }
    catch (_) { return 'technisch nicht darstellbar'; }
  };
  const flags = Object.entries(file.timestamp_flags || {}).filter(([,types]) => types.length).map(([kind,types]) => `${({missing:'fehlt',invalid:'ungültig',zero_epoch:'Null-Epoche',after_scan:'nach Scan'})[kind]}: ${types.join('/')}`).join(' · ');
  return `<details class="file-time-details"><summary>B/M/C/A · ${escapeHtml(file.period_matches || ({in:'im Zeitraum',out:'außerhalb',unknown:'nicht bestimmbar'})[file.period_state] || 'nicht bestimmt')}</summary><dl>${Object.entries(labels).map(([key,type]) => `<dt>${type}</dt><dd>${escapeHtml(time(file[key],file.timestamp_raw?.[key],type))}</dd>`).join('')}</dl><p>${escapeHtml(flags)}${usableZone === 'UTC' && zone !== 'UTC' ? ' · UTC-Anzeige, Originalzeitzone ungeklärt.' : ''}</p></details>`;
}
async function openEvaluationDialog() {
  if (!analysisData) return;
  await evaluationContextPromise;
  if (!evaluationContext) { $('analysisMessage').textContent = 'Sichere Auswertungssitzung nicht verfügbar. Ansicht erneut laden.'; return; }
  const p = analysisData.period;
  $('evaluationFrom').value = p?.date_from || '';
  $('evaluationTo').value = p?.date_to || '';
  $('evaluationTimezone').value = p?.timezone_reproducible === true && p.timezone !== 'local' ? p.timezone : '';
  $('evaluationOperator').value = activeOperator || '';
  $('evaluationValidation').textContent = 'Neue Version aus gespeicherten Metadaten. Vorherige Auswertungen bleiben erhalten.';
  $('createPeriodEvaluation').disabled = false;
  $('periodEvaluationModal').showModal();
}
async function createPeriodEvaluation() {
  if (!analysisData || !evaluationContext || !analysisRecord) return;
  const from=$('evaluationFrom').value, to=$('evaluationTo').value, zone=$('evaluationTimezone').value.trim(), operator=$('evaluationOperator').value.trim();
  const validation=validateDateRange(from,to,true);
  const fieldError = dateFieldError('evaluationFrom','evaluationTo');
  if (fieldError || validation.error || !operator || !evaluationContext.timezones.includes(zone)) {
    $('evaluationValidation').textContent=fieldError || validation.error || (!operator ? 'Bearbeiter erforderlich.' : 'Gültige IANA-Zeitzone ausdrücklich auswählen.'); return;
  }
  if (validation.warnings.length && !window.confirm(validation.warnings.join('\n'))) return;
  const medium=currentMediaId, revision=analysisRevision, mediaRevision=mediaViewRevision;
  const caseNumber=analysisRecord.media.case_number;
  $('createPeriodEvaluation').disabled=true; $('evaluationValidation').textContent='AUSWERTUNG WIRD GESPEICHERT …';
  try {
    const response=await fetch(`/api/cases/${encodeURIComponent(caseNumber)}/media/${medium}/period-evaluations`,{
      method:'POST',headers:{'Content-Type':'application/json','X-Triage-CSRF':evaluationContext.csrf_token},
      body:JSON.stringify({operator,date_from:from,date_to:to,timezone:zone,date_warning_acknowledged:validation.warnings.length>0})});
    const data=await response.json();
    if (medium!==currentMediaId || revision!==analysisRevision || mediaRevision!==mediaViewRevision) return;
    if (!response.ok) throw new Error(data.error || 'Auswertung nicht gespeichert.');
    $('periodEvaluationModal').close();
    await loadAnalysis(data.evaluation_id);
    if (data.export_warning) $('analysisMessage').textContent=data.export_warning;
  } catch(error) { if (medium===currentMediaId && revision===analysisRevision) $('evaluationValidation').textContent=`FEHLER: ${error.message}`; }
  finally { if (medium===currentMediaId && revision===analysisRevision) $('createPeriodEvaluation').disabled=false; }
}
function timestampGroupLabel(value) {
  if (!value) return '';
  if (value === 'multiple') return 'Mehrere passende Typen';
  if (value === 'no_timestamps') return 'Ohne auswertbare Zeitstempel';
  const [kind,type] = value.split(':');
  return `${type}: ${{matched:'passend',exclusive:'ausschließlich',missing:'fehlend',invalid:'ungültig',zero:'Null-Epoche',future:'nach Scan'}[kind] || kind}`;
}
function advancedFilters() {
  const selected=$('inventoryKeyword').value;
  return {periodFilter:$('inventoryPeriod').value,category:$('inventoryCategory').value,
    keyword:selected==='__all_hits__'?'':selected,hitsOnly:selected==='__all_hits__',sourceFilter:$('inventorySource').value,
    originalsOnly:$('inventoryScope').value==='original',timestampFilter:$('inventoryTimestampFilter').dataset.value || ''};
}
$('analysisSelection').addEventListener('change',()=>loadAnalysis($('analysisSelection').value));
$('openPeriodEvaluation').addEventListener('click',openEvaluationDialog);
$('closePeriodEvaluation').addEventListener('click',()=>$('periodEvaluationModal').close());
$('createPeriodEvaluation').addEventListener('click',createPeriodEvaluation);
$('evaluationPanel').addEventListener('click',event=>{
  const period=event.target.closest('[data-period-group]'), stamp=event.target.closest('[data-timestamp-group]');
  if (period) { $('inventoryPeriod').value=period.dataset.periodGroup; $('inventoryScope').value='original'; loadInventory(); }
  if (stamp) {
    $('inventoryTimestampFilter').dataset.value=stamp.dataset.timestampGroup;
    $('inventoryTimestampFilter').textContent=`ZEITSTEMPEL: ${timestampGroupLabel(stamp.dataset.timestampGroup)}`; $('inventoryTimestampFilter').hidden=false;
    $('inventoryScope').value='original'; loadInventory();
  }
});
$('inventoryApply').addEventListener('click',()=>loadInventory());
evaluationContextPromise=loadEvaluationContext();
