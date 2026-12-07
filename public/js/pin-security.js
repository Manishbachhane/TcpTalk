/**
 * Application-level 4-digit PIN security module.
 * - Admin (host) creates the shared 4-digit Access PIN for all users to join.
 * - Verifies against server (/api/pin/*) with scrypt, and caches PBKDF2-HMAC-SHA256
 *   locally for offline auto-lock re-unlocks (never stores plaintext PINs).
 * - Enforces brute-force lockout, background/idle auto-lock, and secure reset.
 */
(function (global) {
  "use strict";

  const STORAGE_KEY = "wifi_chat_pin_v1";
  const ITERATIONS = 100000;
  const FALLBACK_ITERATIONS = 5000;
  const AUTO_LOCK_OPTIONS = [
    { label: "Immediately on background", ms: 0 },
    { label: "After 30 seconds", ms: 30 * 1000 },
    { label: "After 1 minute", ms: 60 * 1000 },
    { label: "After 5 minutes", ms: 5 * 60 * 1000 },
    { label: "After 15 minutes", ms: 15 * 60 * 1000 },
    { label: "Never (manual lock only)", ms: -1 },
  ];

  // --- Pure-JS SHA-256 & PBKDF2-HMAC-SHA256 fallback (for non-HTTPS LAN origins) ---
  function utf8Bytes(str) {
    return new TextEncoder().encode(str);
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function sha256Fallback(data) {
    const K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    const H = [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    const bitLen = data.length * 8;
    const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
    const padded = new Uint8Array(paddedLen);
    padded.set(data);
    padded[data.length] = 0x80;
    const dv = new DataView(padded.buffer);
    dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(paddedLen - 4, bitLen >>> 0, false);

    const W = new Uint32Array(64);
    for (let off = 0; off < paddedLen; off += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = ((W[i - 15] >>> 7) | (W[i - 15] << 25)) ^ ((W[i - 15] >>> 18) | (W[i - 15] << 14)) ^ (W[i - 15] >>> 3);
        const s1 = ((W[i - 2] >>> 17) | (W[i - 2] << 15)) ^ ((W[i - 2] >>> 19) | (W[i - 2] << 13)) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) outView.setUint32(i * 4, H[i], false);
    return out;
  }

  function hmacSha256Fallback(keyBytes, msgBytes) {
    const block = 64;
    const k = keyBytes.length > block ? sha256Fallback(keyBytes) : keyBytes;
    const ipad = new Uint8Array(block);
    const opad = new Uint8Array(block);
    for (let i = 0; i < block; i++) {
      const kb = i < k.length ? k[i] : 0;
      ipad[i] = kb ^ 0x36;
      opad[i] = kb ^ 0x5c;
    }
    const innerInput = new Uint8Array(block + msgBytes.length);
    innerInput.set(ipad);
    innerInput.set(msgBytes, block);
    const innerHash = sha256Fallback(innerInput);
    const outerInput = new Uint8Array(block + 32);
    outerInput.set(opad);
    outerInput.set(innerHash, block);
    return sha256Fallback(outerInput);
  }

  function pbkdf2Fallback(secretBytes, saltBytes, iterations) {
    const blockInput = new Uint8Array(saltBytes.length + 4);
    blockInput.set(saltBytes);
    blockInput[saltBytes.length + 3] = 1;
    let u = hmacSha256Fallback(secretBytes, blockInput);
    const result = new Uint8Array(u);
    for (let i = 1; i < iterations; i++) {
      u = hmacSha256Fallback(secretBytes, u);
      for (let j = 0; j < 32; j++) result[j] ^= u[j];
    }
    return bytesToHex(result);
  }

  function randomSaltHex() {
    const arr = new Uint8Array(16);
    if (global.crypto && typeof global.crypto.getRandomValues === "function") {
      global.crypto.getRandomValues(arr);
    } else {
      for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 256);
    }
    return bytesToHex(arr);
  }

  async function deriveHash(secret, saltHex, algoHint) {
    const saltBytes = hexToBytes(saltHex);
    const secretBytes = utf8Bytes(secret);
    const useSubtle = Boolean(global.crypto && global.crypto.subtle) && algoHint !== "pbkdf2-js";
    if (useSubtle) {
      const key = await global.crypto.subtle.importKey("raw", secretBytes, "PBKDF2", false, ["deriveBits"]);
      const bits = await global.crypto.subtle.deriveBits(
        { name: "PBKDF2", salt: saltBytes, iterations: ITERATIONS, hash: "SHA-256" },
        key,
        256
      );
      return { hash: bytesToHex(new Uint8Array(bits)), algo: "pbkdf2-webcrypto" };
    }
    return { hash: pbkdf2Fallback(secretBytes, saltBytes, FALLBACK_ITERATIONS), algo: "pbkdf2-js" };
  }

  function constantTimeEqual(a, b) {
    if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
  }

  // --- Record persistence ---
  function loadRecord() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }

  function saveRecord(rec) {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(rec));
  }

  async function cacheLocalPinHash(pin, autoLockMs) {
    const existing = loadRecord() || {};
    const pinSalt = randomSaltHex();
    const derived = await deriveHash(pin, pinSalt);
    saveRecord({
      ...existing,
      pinHash: derived.hash,
      pinSalt,
      pinAlgo: derived.algo,
      autoLockMs: typeof autoLockMs === "number" ? autoLockMs : (typeof existing.autoLockMs === "number" ? existing.autoLockMs : 60000),
      failedAttempts: 0,
      lockoutUntil: 0,
      updatedAt: Date.now(),
    });
  }

  // --- State ---
  let locked = true;
  let pinToken = "";
  let serverStatus = { configured: false, isAdminHost: false, offline: false, rememberedName: "" };
  let unlockResolvers = [];
  let hiddenAt = null;
  let lastActivityAt = Date.now();
  let lockoutTimerId = null;
  let overlayEl = null;
  let settingsModalEl = null;

  function applyLockVisual(isLocked) {
    locked = isLocked;
    const app = document.querySelector(".app");
    if (app) {
      app.classList.toggle("app-locked", isLocked);
      app.setAttribute("aria-hidden", isLocked ? "true" : "false");
    }
  }

  function getAutoLockMs() {
    const rec = loadRecord();
    if (!rec || typeof rec.autoLockMs !== "number") return 60 * 1000;
    return rec.autoLockMs;
  }

  function getLockoutDelayMs(attempts) {
    if (attempts < 5) return 0;
    if (attempts < 7) return 30 * 1000;
    if (attempts < 9) return 120 * 1000;
    return 300 * 1000;
  }

  function notifyUnlocked() {
    applyLockVisual(false);
    if (overlayEl) overlayEl.classList.remove("open");
    lastActivityAt = Date.now();
    hiddenAt = null;
    const list = unlockResolvers.splice(0);
    for (const resolve of list) resolve(pinToken);
  }

  function lockNow(reason = "Locked") {
    const rec = loadRecord();
    if (!serverStatus.configured && (!rec || !rec.pinHash)) return;
    applyLockVisual(true);
    if (settingsModalEl) settingsModalEl.classList.remove("open");
    renderUnlockScreen(reason);
  }

  function getDeviceId() {
    let id = localStorage.getItem("wifi_chat_device_id");
    if (!id) {
      id = (global.crypto && global.crypto.randomUUID)
        ? global.crypto.randomUUID()
        : `dev-${Date.now()}-${Math.random().toString(36).slice(2)}`;
      localStorage.setItem("wifi_chat_device_id", id);
    }
    return id;
  }

  async function fetchServerStatus() {
    try {
      const res = await fetch(`/api/pin/status?deviceId=${encodeURIComponent(getDeviceId())}`, { cache: "no-store" });
      if (!res.ok) throw new Error("HTTP " + res.status);
      const data = await res.json();
      serverStatus = {
        configured: Boolean(data.configured),
        isAdminHost: Boolean(data.isAdminHost),
        rememberedName: typeof data.rememberedName === "string" ? data.rememberedName : "",
        offline: false,
      };
      if (serverStatus.rememberedName && !localStorage.getItem("wifi_chat_real_name")) {
        localStorage.setItem("wifi_chat_real_name", serverStatus.rememberedName);
      }
    } catch {
      const rec = loadRecord();
      serverStatus = {
        configured: Boolean(rec && rec.pinHash),
        isAdminHost: false,
        rememberedName: "",
        offline: true,
      };
    }
    return serverStatus;
  }

  // --- UI Creation ---
  function ensureOverlay() {
    if (overlayEl) return overlayEl;
    overlayEl = document.createElement("div");
    overlayEl.id = "pinOverlay";
    overlayEl.className = "pin-overlay";
    overlayEl.innerHTML = `<div class="pin-card" id="pinCard"></div>`;
    document.body.appendChild(overlayEl);
    return overlayEl;
  }

  function ensureSettingsModal() {
    if (settingsModalEl) return settingsModalEl;
    settingsModalEl = document.createElement("div");
    settingsModalEl.id = "pinSettingsModal";
    settingsModalEl.className = "pin-overlay";
    settingsModalEl.innerHTML = `<div class="pin-card" id="pinSettingsCard"></div>`;
    settingsModalEl.addEventListener("click", (e) => {
      if (e.target === settingsModalEl) settingsModalEl.classList.remove("open");
    });
    document.body.appendChild(settingsModalEl);
    return settingsModalEl;
  }

  function bindDigitOnly(input) {
    input.addEventListener("input", () => {
      input.value = input.value.replace(/\D/g, "").slice(0, 4);
    });
  }

  function renderWaitingForAdminScreen() {
    ensureOverlay();
    const card = overlayEl.querySelector("#pinCard");
    card.innerHTML = `
      <div class="pin-badge">⏳</div>
      <h2 class="pin-title">Waiting for Admin PIN</h2>
      <p class="pin-sub">Only the Admin host can create the 4-digit access PIN. Ask the Admin to set it up, then tap Retry.</p>
      <button type="button" id="retryPinStatusBtn" class="pin-btn primary">Check Again</button>
    `;
    overlayEl.classList.add("open");
    card.querySelector("#retryPinStatusBtn").addEventListener("click", async () => {
      const st = await fetchServerStatus();
      if (st.configured) renderUnlockScreen();
      else if (st.isAdminHost) renderAdminSetupScreen();
    });
  }

  function renderAdminSetupScreen() {
    ensureOverlay();
    const savedRealName = sessionStorage.getItem("wifi_chat_session_name") || localStorage.getItem("wifi_chat_real_name") || serverStatus.rememberedName || "";
    const card = overlayEl.querySelector("#pinCard");
    card.innerHTML = `
      <div class="pin-badge">👑</div>
      <h2 class="pin-title">Admin: Create Access PIN</h2>
      <p class="pin-sub">Enter your name and create the 4-digit PIN to share with others so they can join.</p>
      <form id="pinSetupForm" class="pin-form" autocomplete="off">
        <label class="pin-label"><span>Your Name <span style="color:#ef4444;">*</span></span>
          <input id="adminNameInput" class="pin-input" type="text" minlength="1" maxlength="30" placeholder="Enter your name (required)" value="${savedRealName.replace(/"/g, "&quot;")}" required />
        </label>
        <label class="pin-label">Enter 4-Digit PIN
          <input id="pinSetupInput" class="pin-input" type="password" inputmode="numeric" pattern="\\d{4}" maxlength="4" placeholder="••••" required />
        </label>
        <label class="pin-label">Confirm 4-Digit PIN
          <input id="pinConfirmInput" class="pin-input" type="password" inputmode="numeric" pattern="\\d{4}" maxlength="4" placeholder="••••" required />
        </label>
        <label class="pin-label">Auto-Lock When Inactive / Background
          <select id="pinAutoLockSelect" class="pin-select">
            ${AUTO_LOCK_OPTIONS.map((o) => `<option value="${o.ms}" ${o.ms === 60000 ? "selected" : ""}>${o.label}</option>`).join("")}
          </select>
        </label>
        <div id="pinSetupError" class="pin-error"></div>
        <button type="submit" class="pin-btn primary">Create Shared PIN</button>
      </form>
    `;
    overlayEl.classList.add("open");

    const nameInp = card.querySelector("#adminNameInput");
    const pinInp = card.querySelector("#pinSetupInput");
    const confInp = card.querySelector("#pinConfirmInput");
    const lockSel = card.querySelector("#pinAutoLockSelect");
    const errEl = card.querySelector("#pinSetupError");
    bindDigitOnly(pinInp);
    bindDigitOnly(confInp);
    setTimeout(() => (nameInp.value ? pinInp : nameInp).focus(), 30);

    card.querySelector("#pinSetupForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      errEl.textContent = "";
      const enteredName = nameInp.value.trim().slice(0, 30);
      if (!enteredName) {
        errEl.textContent = "Please enter your name.";
        nameInp.focus();
        return;
      }
      sessionStorage.setItem("wifi_chat_session_name", enteredName);
      localStorage.setItem("wifi_chat_real_name", enteredName);
      if (localStorage.getItem("wifi_chat_share_real") === null) {
        localStorage.setItem("wifi_chat_share_real", "1");
      }
      const p1 = pinInp.value;
      const p2 = confInp.value;
      pinInp.value = "";
      confInp.value = "";

      if (!/^\d{4}$/.test(p1)) {
        errEl.textContent = "PIN must be exactly 4 digits.";
        pinInp.focus();
        return;
      }
      if (p1 !== p2) {
        errEl.textContent = "PINs do not match. Please try again.";
        pinInp.focus();
        return;
      }

      try {
        const res = await fetch("/api/pin/setup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pin: p1, confirmPin: p2, name: enteredName, deviceId: getDeviceId() }),
        });
        const data = await res.json();
        if (!res.ok) {
          errEl.textContent = data.error || "Could not set PIN.";
          return;
        }
        pinToken = data.token || "";
        serverStatus.configured = true;
        await cacheLocalPinHash(p1, Number(lockSel.value));
        renderRecoveryCodeOnce(data.recoveryCode);
      } catch {
        errEl.textContent = "Could not reach server to save Admin PIN.";
      }
    });
  }

  function renderRecoveryCodeOnce(recoveryCode) {
    ensureOverlay();
    const card = overlayEl.querySelector("#pinCard");
    card.innerHTML = `
      <div class="pin-badge">🗝️</div>
      <h2 class="pin-title">Save Admin Recovery Code</h2>
      <p class="pin-sub">Only the Admin needs this code. It is shown once and lets you reset the shared PIN if forgotten.</p>
      <div class="pin-recovery-box">${recoveryCode}</div>
      <div class="pin-actions-row">
        <button type="button" id="copyRecoveryBtn" class="pin-btn secondary">📋 Copy Code</button>
        <button type="button" id="doneRecoveryBtn" class="pin-btn primary">I Saved It — Continue</button>
      </div>
    `;
    card.querySelector("#copyRecoveryBtn").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(recoveryCode);
        card.querySelector("#copyRecoveryBtn").textContent = "✅ Copied";
      } catch { }
    });
    card.querySelector("#doneRecoveryBtn").addEventListener("click", () => {
      notifyUnlocked();
    });
  }

  function renderUnlockScreen(reason = "") {
    ensureOverlay();
    const savedRealName = sessionStorage.getItem("wifi_chat_session_name") || localStorage.getItem("wifi_chat_real_name") || serverStatus.rememberedName || "";
    const card = overlayEl.querySelector("#pinCard");
    card.innerHTML = `
      <div class="pin-badge">🔒</div>
      <h2 class="pin-title">Enter Access PIN</h2>
      <p class="pin-sub">${reason || "Enter your name and the 4-digit PIN provided by the Admin to join."}</p>
      <form id="pinUnlockForm" class="pin-form" autocomplete="off">
        <label class="pin-label"><span>Your Name <span style="color:#ef4444;">*</span></span>
          <input id="pinUserNameInput" class="pin-input" type="text" minlength="1" maxlength="30" placeholder="Enter your name (required)" value="${savedRealName.replace(/"/g, "&quot;")}" required />
        </label>
        <label class="pin-label">4-Digit Access PIN
          <input id="pinUnlockInput" class="pin-input center" type="password" inputmode="numeric" pattern="\\d{4}" maxlength="4" placeholder="••••" required />
        </label>
        <div id="pinUnlockError" class="pin-error"></div>
        <button type="submit" id="pinUnlockBtn" class="pin-btn primary">Unlock &amp; Join</button>
      </form>
      <button type="button" id="forgotPinBtn" class="pin-link-btn">${serverStatus.isAdminHost ? "Admin: Forgot PIN? Reset" : "Can't unlock / Reset local cache"}</button>
    `;
    overlayEl.classList.add("open");

    const nameInp = card.querySelector("#pinUserNameInput");
    const inp = card.querySelector("#pinUnlockInput");
    const errEl = card.querySelector("#pinUnlockError");
    const submitBtn = card.querySelector("#pinUnlockBtn");
    bindDigitOnly(inp);

    function startLockoutCountdown(untilTs) {
      clearInterval(lockoutTimerId);
      const update = () => {
        const left = untilTs - Date.now();
        if (left <= 0) {
          clearInterval(lockoutTimerId);
          inp.disabled = false;
          submitBtn.disabled = false;
          errEl.textContent = "";
          inp.focus();
        } else {
          inp.disabled = true;
          submitBtn.disabled = true;
          errEl.textContent = `Too many wrong attempts. Try again in ${Math.ceil(left / 1000)}s.`;
        }
      };
      update();
      lockoutTimerId = setInterval(update, 500);
    }

    const existingRec = loadRecord();
    if (existingRec && (existingRec.lockoutUntil || 0) > Date.now()) {
      startLockoutCountdown(existingRec.lockoutUntil);
    } else {
      setTimeout(() => (nameInp.value ? inp : nameInp).focus(), 30);
    }

    function saveUnlockedUserName() {
      const enteredName = nameInp.value.trim().slice(0, 30);
      if (enteredName) {
        sessionStorage.setItem("wifi_chat_session_name", enteredName);
        localStorage.setItem("wifi_chat_real_name", enteredName);
        if (localStorage.getItem("wifi_chat_share_real") === null) {
          localStorage.setItem("wifi_chat_share_real", "1");
        }
      }
    }

    card.querySelector("#pinUnlockForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const latest = loadRecord() || {};
      if ((latest.lockoutUntil || 0) > Date.now()) {
        return startLockoutCountdown(latest.lockoutUntil);
      }

      if (!nameInp.value.trim()) {
        errEl.textContent = "Please enter your name.";
        nameInp.focus();
        return;
      }

      const candidate = inp.value;
      inp.value = "";
      if (!/^\d{4}$/.test(candidate)) {
        errEl.textContent = "Enter a 4-digit PIN.";
        return;
      }

      // 1. Try server verification first (authoritative Admin PIN)
      try {
        const res = await fetch("/api/pin/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pin: candidate, name: nameInp.value.trim().slice(0, 30), deviceId: getDeviceId() }),
        });
        const data = await res.json();
        if (res.ok && data.ok) {
          pinToken = data.token || "";
          saveUnlockedUserName();
          await cacheLocalPinHash(candidate);
          clearInterval(lockoutTimerId);
          notifyUnlocked();
          return;
        }
        if (res.status === 429 && data.retryAfterSec) {
          const until = Date.now() + data.retryAfterSec * 1000;
          saveRecord({ ...latest, lockoutUntil: until });
          startLockoutCountdown(until);
          return;
        }
        errEl.textContent = data.error || "Incorrect PIN.";
        inp.focus();
        return;
      } catch {
        // 2. Offline fallback against cached PBKDF2 hash
        if (!latest.pinHash || !latest.pinSalt) {
          errEl.textContent = "Offline and no cached PIN found. Reconnect to verify.";
          return;
        }
        const derived = await deriveHash(candidate, latest.pinSalt, latest.pinAlgo);
        if (constantTimeEqual(derived.hash, latest.pinHash)) {
          latest.failedAttempts = 0;
          latest.lockoutUntil = 0;
          saveRecord(latest);
          saveUnlockedUserName();
          clearInterval(lockoutTimerId);
          notifyUnlocked();
          return;
        }
        latest.failedAttempts = (latest.failedAttempts || 0) + 1;
        const delay = getLockoutDelayMs(latest.failedAttempts);
        if (delay > 0) latest.lockoutUntil = Date.now() + delay;
        saveRecord(latest);
        if (delay > 0) startLockoutCountdown(latest.lockoutUntil);
        else {
          errEl.textContent = `Incorrect PIN. ${5 - latest.failedAttempts} attempt(s) left before lockout.`;
          inp.focus();
        }
      }
    });

    card.querySelector("#forgotPinBtn").addEventListener("click", () => {
      clearInterval(lockoutTimerId);
      renderResetScreen();
    });
  }

  function renderResetScreen() {
    ensureOverlay();
    const card = overlayEl.querySelector("#pinCard");
    card.innerHTML = `
      <div class="pin-badge">🛡️</div>
      <h2 class="pin-title">${serverStatus.isAdminHost ? "Admin PIN Reset" : "Reset Local Cache"}</h2>
      <p class="pin-sub">${serverStatus.isAdminHost
        ? "Enter your Admin Recovery Code to set a new shared 4-digit PIN."
        : "Ask the Admin for the current 4-digit PIN, or wipe local cached data on this device."
      }</p>
      ${serverStatus.isAdminHost
        ? `<form id="recoveryResetForm" class="pin-form" autocomplete="off">
              <label class="pin-label">Admin Recovery Code
                <input id="recoveryCodeInput" class="pin-input" type="text" maxlength="12" placeholder="XXXX-XXXX" required />
              </label>
              <label class="pin-label">New 4-Digit PIN
                <input id="resetNewPin" class="pin-input" type="password" inputmode="numeric" maxlength="4" placeholder="••••" required />
              </label>
              <label class="pin-label">Confirm New PIN
                <input id="resetConfPin" class="pin-input" type="password" inputmode="numeric" maxlength="4" placeholder="••••" required />
              </label>
              <div id="recoveryError" class="pin-error"></div>
              <button type="submit" class="pin-btn primary">Reset Shared PIN</button>
            </form>
            <div class="pin-divider"><span>OR</span></div>`
        : `<div id="recoveryError" class="pin-error"></div>`
      }
      <form id="wipeResetForm" class="pin-form" autocomplete="off">
        <label class="pin-label">Type <strong>RESET</strong> to wipe local cached data on this device
          <input id="wipeConfirmInput" class="pin-input" type="text" placeholder="Type RESET" />
        </label>
        <button type="submit" class="pin-btn danger">Wipe Local Data</button>
      </form>
      <button type="button" id="backToUnlockBtn" class="pin-link-btn">← Back to Unlock</button>
    `;

    card.querySelector("#backToUnlockBtn").addEventListener("click", () => renderUnlockScreen());

    const recForm = card.querySelector("#recoveryResetForm");
    if (recForm) {
      const np = card.querySelector("#resetNewPin");
      const cp = card.querySelector("#resetConfPin");
      bindDigitOnly(np);
      bindDigitOnly(cp);
      recForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const errEl = card.querySelector("#recoveryError");
        errEl.textContent = "";
        try {
          const res = await fetch("/api/pin/reset", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              recoveryCode: card.querySelector("#recoveryCodeInput").value,
              newPin: np.value,
              confirmPin: cp.value,
            }),
          });
          const data = await res.json();
          if (!res.ok) {
            errEl.textContent = data.error || "Reset failed.";
            return;
          }
          pinToken = data.token || "";
          await cacheLocalPinHash(np.value);
          renderRecoveryCodeOnce(data.recoveryCode);
        } catch {
          errEl.textContent = "Server unreachable.";
        }
      });
    }

    card.querySelector("#wipeResetForm").addEventListener("submit", (e) => {
      e.preventDefault();
      const val = card.querySelector("#wipeConfirmInput").value.trim();
      if (val !== "RESET") {
        card.querySelector("#recoveryError").textContent = "Type RESET in uppercase to confirm wipe.";
        return;
      }
      localStorage.removeItem(STORAGE_KEY);
      localStorage.removeItem("wifi_chat_cleared");
      sessionStorage.clear();
      renderUnlockScreen("Local data wiped. Enter the Admin PIN to rejoin.");
    });
  }

  function openSettingsModal() {
    ensureSettingsModal();
    const rec = loadRecord() || { autoLockMs: 60000 };
    const card = settingsModalEl.querySelector("#pinSettingsCard");
    card.innerHTML = `
      <div class="pin-badge">🛡️</div>
      <h2 class="pin-title">PIN &amp; Auto-Lock Settings</h2>
      <form id="pinSettingsForm" class="pin-form" autocomplete="off">
        <label class="pin-label">Auto-Lock Duration
          <select id="settingsAutoLock" class="pin-select">
            ${AUTO_LOCK_OPTIONS.map((o) => `<option value="${o.ms}" ${o.ms === rec.autoLockMs ? "selected" : ""}>${o.label}</option>`).join("")}
          </select>
        </label>
        ${serverStatus.isAdminHost
        ? `<div class="pin-divider"><span>Admin: Change Shared PIN</span></div>
              <label class="pin-label">Current 4-Digit PIN
                <input id="curPinInp" class="pin-input" type="password" inputmode="numeric" maxlength="4" placeholder="••••" />
              </label>
              <label class="pin-label">New 4-Digit PIN
                <input id="newPinInp" class="pin-input" type="password" inputmode="numeric" maxlength="4" placeholder="••••" />
              </label>
              <label class="pin-label">Confirm New PIN
                <input id="confNewPinInp" class="pin-input" type="password" inputmode="numeric" maxlength="4" placeholder="••••" />
              </label>`
        : ""
      }
        <div id="pinSettingsMsg" class="pin-error"></div>
        <div class="pin-actions-row">
          <button type="button" id="closePinSettingsBtn" class="pin-btn secondary">Close</button>
          <button type="submit" class="pin-btn primary">Save Settings</button>
        </div>
      </form>
    `;
    settingsModalEl.classList.add("open");

    const curInp = card.querySelector("#curPinInp");
    const newInp = card.querySelector("#newPinInp");
    const confInp = card.querySelector("#confNewPinInp");
    const msgEl = card.querySelector("#pinSettingsMsg");
    [curInp, newInp, confInp].filter(Boolean).forEach(bindDigitOnly);

    card.querySelector("#closePinSettingsBtn").addEventListener("click", () => {
      settingsModalEl.classList.remove("open");
    });

    card.querySelector("#pinSettingsForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      msgEl.textContent = "";
      msgEl.style.color = "#ef4444";

      const latest = loadRecord() || {};
      latest.autoLockMs = Number(card.querySelector("#settingsAutoLock").value);
      saveRecord(latest);

      if (curInp && (curInp.value || newInp.value || confInp.value)) {
        const cur = curInp.value;
        const np = newInp.value;
        const cp = confInp.value;
        curInp.value = newInp.value = confInp.value = "";
        try {
          const res = await fetch("/api/pin/setup", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ currentPin: cur, pin: np, confirmPin: cp }),
          });
          const data = await res.json();
          if (!res.ok) {
            msgEl.textContent = data.error || "Could not update PIN.";
            return;
          }
          pinToken = data.token || "";
          await cacheLocalPinHash(np, latest.autoLockMs);
        } catch {
          msgEl.textContent = "Server unreachable.";
          return;
        }
      }

      msgEl.style.color = "#10b981";
      msgEl.textContent = "Settings saved.";
      setTimeout(() => settingsModalEl.classList.remove("open"), 700);
    });
  }

  // --- Background & Inactivity Auto-Lock ---
  function initAutoLockWatchers() {
    document.addEventListener("visibilitychange", () => {
      const ms = getAutoLockMs();
      if (ms < 0) return;
      if (document.visibilityState === "hidden") {
        hiddenAt = Date.now();
        if (ms === 0 && !locked) {
          lockNow("Locked automatically when moved to background.");
        }
      } else if (document.visibilityState === "visible") {
        if (!locked && hiddenAt !== null && Date.now() - hiddenAt >= ms) {
          lockNow("Locked after returning from background.");
        }
        hiddenAt = null;
      }
    });

    const bumpActivity = () => {
      if (!locked) lastActivityAt = Date.now();
    };
    ["pointerdown", "keydown", "touchstart", "mousemove"].forEach((ev) => {
      document.addEventListener(ev, bumpActivity, { passive: true });
    });

    setInterval(() => {
      if (locked) return;
      const ms = getAutoLockMs();
      if (ms > 0 && Date.now() - lastActivityAt >= ms) {
        lockNow("Locked due to inactivity.");
      }
    }, 5000);
  }

  // --- Public API ---
  async function ensureUnlocked() {
    applyLockVisual(true);
    const st = await fetchServerStatus();
    if (!st.configured) {
      if (st.isAdminHost) renderAdminSetupScreen();
      else renderWaitingForAdminScreen();
    } else {
      renderUnlockScreen();
    }
    return new Promise((resolve) => {
      if (!locked) return resolve(pinToken);
      unlockResolvers.push(resolve);
    });
  }

  initAutoLockWatchers();

  global.PinSecurity = {
    ensureUnlocked,
    lockNow,
    openSettingsModal,
    isLocked: () => locked,
    getPinToken: () => pinToken,
    _deriveHash: deriveHash,
    _constantTimeEqual: constantTimeEqual,
  };
})(window);
