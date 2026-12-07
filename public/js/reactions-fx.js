/**
 * Bottom-anchored centered raw GIF reaction stage & Web Audio SFX engine.
 * - No card background, no border, no tag, no progress bar — raw GIF only.
 * - Fixed at horizontal center, attached flush to bottom above the bar.
 * - Smooth opacity fade in/out in place (position never shifts).
 */
(function (global) {
  "use strict";

  const DEFAULT_DURATION_MS = 2800;
  const ENTER_MS = 220;
  const EXIT_MS = 320;

  // Calibrated from each GIF's actual frame count & delay timing
  const GIF_PRESETS = [
    { id: "attack", file: "attack.gif", emoji: "⚔️", label: "Attack", durationMs: 5800 },
    { id: "pfight", file: "pfight.gif", emoji: "🥊", label: "Fight", durationMs: 2800 },
    { id: "water", file: "water.gif", emoji: "💦", label: "Water", durationMs: 2800 },
    { id: "dance", file: "dance.gif", emoji: "💃", label: "Dance", durationMs: 2600 },
    { id: "stickman-dance", file: "stickman-dance.gif", emoji: "🕺", label: "Stick Dance", durationMs: 2800 },
    { id: "nunudance", file: "nunudance.gif", emoji: "🎉", label: "Nunu Dance", durationMs: 2600 },
    { id: "funny-stick-figure", file: "funny-stick-figure.gif", emoji: "🤪", label: "Funny", durationMs: 3200 },
    { id: "play", file: "play.gif", emoji: "🎮", label: "Play", durationMs: 4000 },
    { id: "stick-man-shaking", file: "stick-man-shaking.gif", emoji: "🫨", label: "Shaking", durationMs: 2600 },
    { id: "wagging-finger-finger-wagging", file: "wagging-finger-finger-wagging.gif", emoji: "☝️", label: "No No", durationMs: 2400 },
    { id: "sambhand", file: "sambhand.gif", emoji: "🤝", label: "Sambhand", durationMs: 2400 },
  ];

  const FX_CATALOG = GIF_PRESETS.map((item) => ({
    ...item,
    url: `/gifs/${encodeURIComponent(item.file)}`,
  }));

  let muted = localStorage.getItem("wifi_chat_sfx_muted") === "1";
  let audioCtx = null;
  let playTimer = null;
  let exitTimer = null;
  let playSeq = 0;
  const recentClicks = [];
  const catalogListeners = new Set();

  function formatLabel(name) {
    return String(name || "GIF")
      .replace(/[-_]+/g, " ")
      .replace(/\b\w/g, (c) => c.toUpperCase())
      .slice(0, 22);
  }

  function ensureStyles() {
    const existing = document.getElementById("reactionsFxStyles");
    if (existing) existing.remove();
    const style = document.createElement("style");
    style.id = "reactionsFxStyles";
    style.textContent = `
      .chat-stage-wrap {
        position: relative;
        flex: 1;
        min-height: 0;
        display: flex;
        flex-direction: column;
        overflow: hidden;
      }

      .gif-fx-stage {
        position: absolute;
        left: 50%;
        bottom: 0;
        transform: translateX(-50%);
        opacity: 0;
        visibility: hidden;
        pointer-events: none;
        z-index: 30;
        display: flex;
        align-items: flex-end;
        justify-content: center;
        background: transparent;
        border: 0;
        padding: 0;
        margin: 0;
        will-change: opacity;
      }

      .gif-fx-stage.is-visible {
        visibility: visible;
        animation: gifStageFadeIn ${ENTER_MS}ms ease-out forwards;
      }

      .gif-fx-stage.is-exiting {
        visibility: visible;
        animation: gifStageFadeOut ${EXIT_MS}ms ease-in forwards;
      }

      .gif-fx-media {
        display: block;
        max-width: min(300px, 84vw);
        max-height: min(220px, 38vh);
        width: auto;
        height: auto;
        object-fit: contain;
        object-position: bottom center;
        background: transparent;
        border: 0;
        margin: 0;
        padding: 0;
      }

      @keyframes gifStageFadeIn {
        from { opacity: 0; }
        to { opacity: 1; }
      }

      @keyframes gifStageFadeOut {
        from { opacity: 1; }
        to { opacity: 0; }
      }

      .rx-bar {
        display: flex;
        align-items: center;
        gap: 6px;
        padding: 7px 14px;
        background: var(--surface);
        border-top: 1px solid var(--border);
        overflow-x: auto;
        flex-shrink: 0;
      }

      .rx-btn {
        border: 1px solid var(--border);
        background: var(--surface-alt);
        color: var(--text);
        border-radius: 999px;
        padding: 5px 11px;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
        white-space: nowrap;
        display: inline-flex;
        align-items: center;
        gap: 5px;
        transition: transform 0.12s ease, background 0.15s ease, border-color 0.15s ease;
      }

      .rx-btn:active { transform: scale(0.93); }
      .rx-btn:hover { background: var(--hover-bg); }
      .rx-btn.active {
        border-color: var(--primary);
        background: var(--hover-bg);
      }
    `;
    document.head.appendChild(style);
  }

  function getStage() {
    ensureStyles();
    let stage = document.getElementById("gifFxStage");
    if (stage) return stage;

    const wrap = document.querySelector(".chat-stage-wrap") || document.querySelector(".main") || document.body;
    stage = document.createElement("div");
    stage.id = "gifFxStage";
    stage.className = "gif-fx-stage";
    stage.setAttribute("aria-live", "polite");
    stage.setAttribute("aria-hidden", "true");
    wrap.appendChild(stage);
    return stage;
  }

  function playSfx(fx) {
    if (muted) return;
    try {
      const Ctx = global.AudioContext || global.webkitAudioContext;
      if (!Ctx) return;
      if (!audioCtx) audioCtx = new Ctx();
      if (audioCtx.state === "suspended") {
        audioCtx.resume().catch(() => { });
      }
      const now = audioCtx.currentTime;
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.connect(gain);
      gain.connect(audioCtx.destination);

      if (fx === "attack" || fx === "pfight") {
        osc.type = "triangle";
        osc.frequency.setValueAtTime(fx === "attack" ? 420 : 220, now);
        osc.frequency.exponentialRampToValueAtTime(65, now + 0.16);
        gain.gain.setValueAtTime(0.14, now);
        gain.gain.exponentialRampToValueAtTime(0.001, now + 0.17);
        osc.start(now);
        osc.stop(now + 0.18);
      } else if (fx === "water") {
        osc.type = "sine";
        osc.frequency.setValueAtTime(420, now);
        osc.frequency.linearRampToValueAtTime(760, now + 0.14);
        gain.gain.setValueAtTime(0.1, now);
        gain.gain.exponentialRampToValueAtTime(0.001, now + 0.22);
        osc.start(now);
        osc.stop(now + 0.23);
      } else {
        osc.type = "sine";
        osc.frequency.setValueAtTime(520, now);
        osc.frequency.setValueAtTime(780, now + 0.08);
        gain.gain.setValueAtTime(0.08, now);
        gain.gain.exponentialRampToValueAtTime(0.001, now + 0.22);
        osc.start(now);
        osc.stop(now + 0.23);
      }
    } catch { }
  }

  function canSendReaction() {
    const now = Date.now();
    while (recentClicks.length && now - recentClicks[0] > 3000) {
      recentClicks.shift();
    }
    if (recentClicks.length >= 20) return false;
    recentClicks.push(now);
    return true;
  }

  function setActiveButton(fxId) {
    const buttons = document.querySelectorAll("#reactionFxBar .rx-btn[data-fx]");
    for (const btn of buttons) {
      btn.classList.toggle("active", Boolean(fxId) && btn.dataset.fx === fxId);
    }
  }

  function resolveMeta(data) {
    const id = typeof data.fx === "string" ? data.fx.trim().toLowerCase() : "";
    const found = FX_CATALOG.find((item) => item.id === id);
    if (found) return found;

    const gifUrl = typeof data.gifUrl === "string" && data.gifUrl.startsWith("/gifs/")
      ? data.gifUrl
      : FX_CATALOG[0].url;
    const durationMs = Number.isFinite(Number(data.durationMs))
      ? Math.min(10000, Math.max(800, Math.round(Number(data.durationMs))))
      : DEFAULT_DURATION_MS;
    return {
      id: id || "gif",
      emoji: "🎞️",
      label: (typeof data.label === "string" && data.label.trim()) || formatLabel(id),
      url: gifUrl,
      durationMs,
    };
  }

  function clearTimers() {
    if (playTimer) {
      clearTimeout(playTimer);
      playTimer = null;
    }
    if (exitTimer) {
      clearTimeout(exitTimer);
      exitTimer = null;
    }
  }

  function play(data = {}) {
    const stage = getStage();
    const meta = resolveMeta(data);
    const durationMs = Number.isFinite(Number(data.durationMs))
      ? Math.min(10000, Math.max(800, Math.round(Number(data.durationMs))))
      : meta.durationMs;

    clearTimers();
    const seq = ++playSeq;

    stage.classList.remove("is-visible", "is-exiting");
    stage.innerHTML = "";
    stage.setAttribute("aria-hidden", "false");

    const img = document.createElement("img");
    img.className = "gif-fx-media";
    img.alt = meta.label;
    img.src = `${meta.url}?t=${Date.now()}_${seq}`;
    stage.appendChild(img);

    void stage.offsetWidth;
    stage.classList.add("is-visible");
    setActiveButton(meta.id);
    playSfx(meta.id);

    playTimer = setTimeout(() => {
      if (seq !== playSeq) return;
      stage.classList.remove("is-visible");
      stage.classList.add("is-exiting");

      exitTimer = setTimeout(() => {
        if (seq !== playSeq) return;
        stage.classList.remove("is-exiting");
        stage.setAttribute("aria-hidden", "true");
        stage.innerHTML = "";
        setActiveButton("");
      }, EXIT_MS);
    }, durationMs);
  }

  function syncServerGifs() {
    if (typeof fetch !== "function") return;
    fetch("/api/gifs")
      .then((res) => (res.ok ? res.json() : []))
      .then((files) => {
        if (!Array.isArray(files)) return;
        let changed = false;
        for (const f of files) {
          if (!f || typeof f.url !== "string") continue;
          if (!/\.gif(\?|$)/i.test(f.url)) continue;
          const id = String(f.name || "").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
          if (!id) continue;
          if (!FX_CATALOG.some((item) => item.id === id)) {
            FX_CATALOG.push({
              id,
              file: `${f.name}.gif`,
              emoji: "🎞️",
              label: formatLabel(f.name),
              url: f.url,
              durationMs: DEFAULT_DURATION_MS,
            });
            changed = true;
          }
        }
        if (changed) {
          for (const cb of catalogListeners) {
            try { cb(FX_CATALOG); } catch { }
          }
        }
      })
      .catch(() => { });
  }

  function onCatalogReady(cb) {
    if (typeof cb === "function") catalogListeners.add(cb);
  }

  function isMuted() {
    return muted;
  }

  function toggleMute() {
    muted = !muted;
    localStorage.setItem("wifi_chat_sfx_muted", muted ? "1" : "0");
    return muted;
  }

  syncServerGifs();

  global.ReactionsFX = {
    FX_CATALOG,
    play,
    canSendReaction,
    isMuted,
    toggleMute,
    ensureStyles,
    onCatalogReady,
  };
})(window);
