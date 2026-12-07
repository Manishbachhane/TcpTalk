const net = require("node:net");
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const crypto = require("node:crypto");
const WebSocket = require("ws");
const { createWifiDiscovery, generateNodeId } = require("./lib/wifi-discovery");
const { createDeviceIdentity } = require("./lib/crypto-transport");
const { createBluetoothBridge } = require("./lib/bluetooth-transport");

const HOST_NODE_ID = generateNodeId();
const deviceIdentity = createDeviceIdentity();
const pairedDevices = new Map(); // nodeId -> { nodeId, name, fingerprint, pairedAt }

const TCP_PORT = Number(process.env.TCP_PORT) || 5000;
const HTTP_PORT = Number(process.env.HTTP_PORT) || 8080;
const DEFAULT_GROUP = "general";
const MAX_HISTORY = 100;
const HISTORY_FILE = process.env.HISTORY_FILE || path.join(__dirname, "chat-history.json");
const PIN_FILE = process.env.PIN_FILE || path.join(__dirname, "pin-config.json");
const IP_NAMES_FILE = process.env.IP_NAMES_FILE || path.join(__dirname, "ip-names.json");
const GIFS_DIR = path.join(__dirname, "public", "gifs");

if (!fs.existsSync(GIFS_DIR)) {
  fs.mkdirSync(GIFS_DIR, { recursive: true });
}

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
};

const tcpClients = new Set(); // { socket, room, name, isGateway }
const webClients = new Set(); // { ws, room, name, realName, shareRealName, avatar, transport, clientId }
const offlineUsersByRoom = new Map(); // room -> Map<clientId, { name, realName, avatar, transport, clientId, online: false, lastSeen }>

// In-memory group store: roomName -> { history: [], adminClientId: string|null, pinned: object|null }
const groups = new Map();
groups.set(DEFAULT_GROUP, { history: [], adminClientId: null, pinned: null, kind: "public", discoverable: true, allowedClientIds: [] });

function loadHistoryFromDisk() {
  try {
    if (!fs.existsSync(HISTORY_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(HISTORY_FILE, "utf8"));
    for (const [roomName, val] of Object.entries(raw)) {
      const clean = sanitizeGroup(roomName);
      if (Array.isArray(val)) {
        groups.set(clean, { history: val.slice(-MAX_HISTORY), adminClientId: null, pinned: null, kind: "public", discoverable: true, allowedClientIds: [] });
      } else if (val && typeof val === "object" && Array.isArray(val.history)) {
        groups.set(clean, {
          history: val.history.slice(-MAX_HISTORY),
          adminClientId: typeof val.adminClientId === "string" ? val.adminClientId : null,
          pinned: val.pinned || null,
          kind: ["public", "private", "dm"].includes(val.kind) ? val.kind : "public",
          discoverable: typeof val.discoverable === "boolean" ? val.discoverable : true,
          allowedClientIds: Array.isArray(val.allowedClientIds) ? val.allowedClientIds : [],
        });
      }
    }
    if (!groups.has(DEFAULT_GROUP)) {
      groups.set(DEFAULT_GROUP, { history: [], adminClientId: null, pinned: null, kind: "public", discoverable: true, allowedClientIds: [] });
    }
  } catch (err) {
    console.error("Could not load chat history:", err.message);
  }
}

let saveTimer = null;
function scheduleSaveHistory() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    const obj = {};
    for (const [roomName, group] of groups.entries()) {
      obj[roomName] = {
        history: group.history,
        adminClientId: group.adminClientId,
        pinned: group.pinned,
        kind: group.kind || "public",
        discoverable: group.discoverable !== false,
        allowedClientIds: group.allowedClientIds || [],
      };
    }
    fs.writeFile(HISTORY_FILE, JSON.stringify(obj, null, 2), (err) => {
      if (err) console.error("Could not save chat history:", err.message);
    });
  }, 200);
}

loadHistoryFromDisk();

function sanitizeGroup(raw) {
  if (typeof raw !== "string") return DEFAULT_GROUP;
  const trimmed = raw.trim().toLowerCase();
  if (trimmed.startsWith("dm:")) {
    return trimmed.replace(/[^a-z0-9_:-]/g, "-").slice(0, 90) || DEFAULT_GROUP;
  }
  const cleaned = trimmed.replace(/[^a-z0-9_-]/g, "-").slice(0, 30);
  return cleaned || DEFAULT_GROUP;
}

function getOrCreateGroup(room, opts = {}) {
  const name = sanitizeGroup(room);
  if (!groups.has(name)) {
    const kind = ["public", "private", "dm"].includes(opts.kind) ? opts.kind : (name.startsWith("dm:") ? "dm" : "public");
    groups.set(name, {
      history: [],
      adminClientId: opts.adminClientId || null,
      pinned: null,
      kind,
      discoverable: typeof opts.discoverable === "boolean" ? opts.discoverable : kind === "public",
      allowedClientIds: Array.isArray(opts.allowedClientIds) ? opts.allowedClientIds : [],
      mutedClientIds: [],
      bannedClientIds: [],
    });
  }
  return { name, group: groups.get(name) };
}

const reportedMessages = [];

function canAccessGroup(group, clientId) {
  if (!group) return false;
  if (clientId && Array.isArray(group.bannedClientIds) && group.bannedClientIds.includes(clientId)) return false;
  if (group.kind === "public") return true;
  if (!clientId) return false;
  if (group.adminClientId === clientId) return true;
  return Array.isArray(group.allowedClientIds) && group.allowedClientIds.includes(clientId);
}

function ensureRoomAdmin(room, candidateClientId = null) {
  const { group } = getOrCreateGroup(room);
  const onlineWeb = [];
  for (const client of webClients) {
    if (client.room === room && client.ws.readyState === WebSocket.OPEN) {
      onlineWeb.push(client);
    }
  }
  const adminOnline = onlineWeb.some((c) => c.clientId === group.adminClientId);
  if (!adminOnline) {
    if (candidateClientId && onlineWeb.some((c) => c.clientId === candidateClientId)) {
      group.adminClientId = candidateClientId;
    } else if (onlineWeb.length > 0) {
      group.adminClientId = onlineWeb[0].clientId;
    }
    scheduleSaveHistory();
  }
  return group.adminClientId;
}

function getGroupMembers(room) {
  const { group } = getOrCreateGroup(room);
  const members = [];
  const onlineIds = new Set();
  for (const client of webClients) {
    if (client.room === room && client.ws.readyState === WebSocket.OPEN) {
      onlineIds.add(client.clientId);
      members.push({
        name: client.name || "Guest",
        realName: client.shareRealName && client.realName ? client.realName : null,
        avatar: client.avatar || null,
        transport: client.transport || "wifi",
        online: true,
        clientId: client.clientId,
        isAdmin: client.clientId === group.adminClientId,
      });
    }
  }
  for (const client of tcpClients) {
    if (!client.isGateway && client.room === room && !client.socket.destroyed) {
      members.push({
        name: client.name || "TCP Client",
        realName: null,
        avatar: "💻",
        transport: "tcp",
        online: true,
        clientId: null,
        isAdmin: false,
      });
    }
  }
  const offMap = offlineUsersByRoom.get(room);
  if (offMap) {
    for (const [cid, info] of offMap.entries()) {
      if (!onlineIds.has(cid)) members.push(info);
    }
  }
  return members;
}

function countOtherWebClients(room, excludeClientId) {
  let count = 0;
  for (const client of webClients) {
    if (
      client.room === room &&
      client.clientId !== excludeClientId &&
      client.ws.readyState === WebSocket.OPEN
    ) {
      count++;
    }
  }
  return count;
}

function getGroupList() {
  return [
    {
      name: DEFAULT_GROUP,
      kind: "public",
      discoverable: true,
      count: getGroupMembers(DEFAULT_GROUP).length,
    },
  ];
}

function broadcastGroupState(room) {
  const { group } = getOrCreateGroup(room);

  const membersPayload = JSON.stringify({
    type: "members",
    room,
    adminClientId: group.adminClientId,
    members: getGroupMembers(room),
  });

  for (const client of webClients) {
    if (client.ws.readyState === WebSocket.OPEN) {
      client.ws.send(JSON.stringify({
        type: "groups",
        groups: getGroupList(client.clientId),
      }));
      if (client.room === room) {
        client.ws.send(membersPayload);
      }
    }
  }
}

function broadcastRoomEvent(room, payloadObj, excludeWs = null) {
  const payload = JSON.stringify(payloadObj);
  for (const client of webClients) {
    if (
      client.room === room &&
      client.ws !== excludeWs &&
      client.ws.readyState === WebSocket.OPEN
    ) {
      client.ws.send(payload);
    }
  }
}

const seenMessageIds = new Set();
const knownNamesByIp = new Map(); // normalizedIp -> { name, updatedAt }

function getClientIp(req) {
  const raw = req?.socket?.remoteAddress || "";
  return raw.startsWith("::ffff:") ? raw.slice(7) : raw;
}

function loadIpNames() {
  try {
    if (!fs.existsSync(IP_NAMES_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(IP_NAMES_FILE, "utf8"));
    for (const [ip, val] of Object.entries(raw || {})) {
      if (val && typeof val.name === "string" && val.name.trim()) {
        knownNamesByIp.set(ip, { name: val.name.trim().slice(0, 30), updatedAt: val.updatedAt || Date.now() });
      }
    }
  } catch {}
}

function getClientKey(req, deviceId) {
  const ip = getClientIp(req);
  const dev = typeof deviceId === "string" ? deviceId.trim().slice(0, 64) : "";
  return dev ? `${ip}::${dev}` : ip;
}

function rememberNameForIp(req, name, deviceId = "") {
  const clean = typeof name === "string" ? name.trim().slice(0, 30) : "";
  const key = getClientKey(req, deviceId);
  if (!key || !clean) return;
  knownNamesByIp.set(key, { name: clean, updatedAt: Date.now() });
  try {
    const obj = {};
    for (const [k, v] of knownNamesByIp.entries()) obj[k] = v;
    fs.writeFile(IP_NAMES_FILE, JSON.stringify(obj, null, 2), () => {});
  } catch {}
}

loadIpNames();
const MAX_SEEN_IDS = 3000;

function markMessageSeen(id) {
  if (typeof id !== "string" || !id) return true;
  if (seenMessageIds.has(id)) return false;
  seenMessageIds.add(id);
  if (seenMessageIds.size > MAX_SEEN_IDS) {
    const oldest = seenMessageIds.values().next().value;
    seenMessageIds.delete(oldest);
  }
  return true;
}

function addHistory(room, entry) {
  const { group } = getOrCreateGroup(room);
  if (entry && entry.id && group.history.some((m) => m.id === entry.id)) {
    return false;
  }
  group.history.push(entry);
  if (group.history.length > MAX_HISTORY) {
    group.history.shift();
  }
  scheduleSaveHistory();
  return true;
}

function getLocalIPs() {
  const ips = [];
  const ifaces = os.networkInterfaces();
  for (const entries of Object.values(ifaces)) {
    for (const info of entries || []) {
      if (info.family === "IPv4" && !info.internal) {
        ips.push(info.address);
      }
    }
  }
  return ips;
}

function serveStaticFile(res, filePath) {
  fs.readFile(filePath, (err, content) => {
    if (err) {
      res.writeHead(404);
      return res.end("Not found");
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, {
      "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
    });
    res.end(content);
  });
}

// 1. TCP server
const tcpServer = net.createServer((socket) => {
  const clientState = {
    socket,
    room: DEFAULT_GROUP,
    name: "TCP Client",
    isGateway: false,
  };
  tcpClients.add(clientState);

  console.log("TCP client connected:", socket.remoteAddress);

  let buffer = "";

  socket.on("data", (chunk) => {
    buffer += chunk.toString();

    let index;
    while ((index = buffer.indexOf("\n")) !== -1) {
      const line = buffer.slice(0, index);
      buffer = buffer.slice(index + 1);

      if (!line.trim()) continue;

      try {
        const message = JSON.parse(line);

        if (message.type === "gateway_hello") {
          clientState.isGateway = true;
          continue;
        }

        if (message.type === "join_tcp") {
          const prevRoom = clientState.room;
          const { name: room } = getOrCreateGroup(message.room);
          clientState.room = room;
          if (typeof message.name === "string" && message.name.trim()) {
            clientState.name = message.name.trim().slice(0, 30);
          }
          broadcastGroupState(prevRoom);
          broadcastGroupState(room);
          continue;
        }

        if (
          message.type !== "chat" ||
          typeof message.name !== "string" ||
          typeof message.text !== "string" ||
          message.text.length > 2000
        ) {
          continue;
        }

        const { name: room, group: targetGroup } = getOrCreateGroup(message.room || clientState.room);
      if (Array.isArray(targetGroup.mutedClientIds) && targetGroup.mutedClientIds.includes(clientState.clientId)) {
        ws.send(JSON.stringify({ type: "error", message: "You are muted in this channel." }));
        return;
      }
        const entry = {
          id: typeof message.id === "string" ? message.id : crypto.randomUUID(),
          clientId: typeof message.clientId === "string" ? message.clientId : null,
          type: "chat",
          kind: ["gif", "gif_url", "poll"].includes(message.kind) ? message.kind : "text",
          gifId: typeof message.gifId === "string" ? message.gifId : undefined,
          gifUrl: typeof message.gifUrl === "string" ? message.gifUrl : undefined,
          poll: message.poll || undefined,
          replyTo: message.replyTo || null,
          reactions: message.reactions || {},
          status: message.status || "delivered",
          room,
          name: message.name.slice(0, 30),
          text: message.text,
          time: message.time || new Date().toISOString(),
          edited: false,
        };

        if (!clientState.isGateway) {
          clientState.name = entry.name;
          addHistory(room, entry);
        }

        const outgoing = JSON.stringify(entry) + "\n";

        for (const client of tcpClients) {
          if (
            !client.socket.destroyed &&
            (client.isGateway || client.room === room)
          ) {
            client.socket.write(outgoing);
          }
        }
      } catch {
        console.log("Invalid TCP message");
      }
    }

    if (buffer.length > 10000) {
      socket.destroy();
    }
  });

  socket.on("close", () => {
    tcpClients.delete(clientState);
    if (!clientState.isGateway) {
      broadcastGroupState(clientState.room);
    }
    console.log("TCP client disconnected");
  });

  socket.on("error", (err) => {
    tcpClients.delete(clientState);
    if (!clientState.isGateway) {
      broadcastGroupState(clientState.room);
    }
    console.log("TCP error:", err.message);
  });
});

// --- Shared Admin 4-Digit PIN Security ---
let pinConfig = null; // { pinHash, pinSalt, recoveryHash, recoverySalt, tokenSecret, updatedAt }
const pinAttemptsByIp = new Map(); // ip -> { count, lockoutUntil }

function loadPinConfig() {
  try {
    if (!fs.existsSync(PIN_FILE)) return;
    const parsed = JSON.parse(fs.readFileSync(PIN_FILE, "utf8"));
    if (parsed && parsed.pinHash && parsed.pinSalt) {
      pinConfig = parsed;
    }
  } catch (err) {
    console.error("Could not load PIN config:", err.message);
  }
}

function savePinConfig(cfg) {
  pinConfig = cfg;
  fs.writeFileSync(PIN_FILE, JSON.stringify(cfg, null, 2));
}

function hashSecretScrypt(secret, saltHex) {
  return crypto.scryptSync(secret, saltHex, 32).toString("hex");
}

function verifySecretScrypt(secret, saltHex, expectedHex) {
  const actual = Buffer.from(hashSecretScrypt(secret, saltHex), "hex");
  const expected = Buffer.from(expectedHex, "hex");
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function generateRecoveryCode() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.randomBytes(8);
  let code = "";
  for (let i = 0; i < 8; i++) code += alphabet[bytes[i] % alphabet.length];
  return code.slice(0, 4) + "-" + code.slice(4);
}

function issuePinToken() {
  if (!pinConfig || !pinConfig.tokenSecret) return "";
  const issuedAt = Date.now().toString();
  const sig = crypto.createHmac("sha256", pinConfig.tokenSecret).update(issuedAt).digest("hex");
  return `${issuedAt}.${sig}`;
}

function verifyPinToken(token) {
  if (!pinConfig || !pinConfig.pinHash) return true;
  if (typeof token !== "string" || !token.includes(".")) return false;
  const [issuedAt, sig] = token.split(".");
  if (!issuedAt || !sig) return false;
  const expected = crypto.createHmac("sha256", pinConfig.tokenSecret).update(issuedAt).digest("hex");
  const a = Buffer.from(sig, "hex");
  const b = Buffer.from(expected, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function isLocalRequest(req) {
  const addr = req.socket?.remoteAddress || "";
  return addr === "127.0.0.1" || addr === "::1" || addr === "::ffff:127.0.0.1";
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
      if (body.length > 8192) reject(new Error("Body too large"));
    });
    req.on("end", () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch {
        reject(new Error("Invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(obj));
}

loadPinConfig();

// 2. HTTP server
const httpServer = http.createServer(async (req, res) => {
  const urlPath = (req.url || "/").split("?")[0];

  if (urlPath === "/") {
    return serveStaticFile(res, path.join(__dirname, "public", "index.html"));
  }

  if (urlPath === "/vendor/emoji-data/data.json") {
    return serveStaticFile(
      res,
      path.join(__dirname, "node_modules", "emoji-picker-element-data", "en", "emojibase", "data.json")
    );
  }

  if (urlPath.startsWith("/vendor/emoji-picker/")) {
    const rel = path.normalize(urlPath.replace("/vendor/emoji-picker/", "")).replace(/^(\.\.[/\\])+/, "");
    const target = path.join(__dirname, "node_modules", "emoji-picker-element", rel);
    return serveStaticFile(res, target);
  }

  if (urlPath.startsWith("/js/")) {
    const rel = path.normalize(urlPath.replace("/js/", "")).replace(/^(\.\.[/\\])+/, "");
    const target = path.join(__dirname, "public", "js", rel);
    return serveStaticFile(res, target);
  }

  if (urlPath === "/api/gifs") {
    fs.readdir(GIFS_DIR, (err, files) => {
      if (err) {
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end("[]");
      }
      const allowed = new Set([".gif", ".webp", ".png", ".jpg", ".jpeg"]);
      const list = files
        .filter((f) => allowed.has(path.extname(f).toLowerCase()))
        .map((f) => ({
          name: path.basename(f, path.extname(f)),
          url: `/gifs/${encodeURIComponent(f)}`,
        }));
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(list));
    });
    return;
  }

  if (urlPath.startsWith("/gifs/")) {
    const rel = decodeURIComponent(urlPath.replace("/gifs/", ""));
    const safeName = path.basename(rel);
    return serveStaticFile(res, path.join(GIFS_DIR, safeName));
  }

  if (urlPath === "/manifest.json") {
    return serveStaticFile(res, path.join(__dirname, "public", "manifest.json"));
  }

  if (urlPath === "/sw.js") {
    return serveStaticFile(res, path.join(__dirname, "public", "sw.js"));
  }

  if (urlPath === "/api/network" && req.method === "GET") {
    return sendJson(res, 200, {
      nodeId: HOST_NODE_ID,
      fingerprint: deviceIdentity.fingerprint,
      publicKeyHex: deviceIdentity.publicKeyHex,
      localIPs: getLocalIPs(),
      httpPort: HTTP_PORT,
      tcpPort: TCP_PORT,
      discoveredPeers: wifiDiscovery.getPeers(),
      pairedDevices: Array.from(pairedDevices.values()),
      transports: {
        websocket: true,
        tcp: true,
        wifiDiscovery: wifiDiscovery.isActive(),
        bluetooth: bluetoothBridge.isActive(),
        bluetoothInfo: bluetoothBridge.getStatus(),
      },
    });
  }

  if (urlPath === "/api/pair" && req.method === "POST") {
    try {
      const body = await readJsonBody(req);
      const peerId = typeof body.nodeId === "string" ? body.nodeId.trim().slice(0, 64) : "";
      const peerPub = typeof body.publicKeyHex === "string" ? body.publicKeyHex.trim() : "";
      const peerName = typeof body.name === "string" ? body.name.trim().slice(0, 40) : "LAN Device";
      if (!peerId || !peerPub) {
        return sendJson(res, 400, { error: "Missing nodeId or publicKeyHex." });
      }
      const pairingCode = deviceIdentity.getPairingCode(peerPub);
      pairedDevices.set(peerId, {
        nodeId: peerId,
        name: peerName,
        pairingCode,
        pairedAt: Date.now(),
      });
      return sendJson(res, 200, {
        ok: true,
        hostNodeId: HOST_NODE_ID,
        hostPublicKeyHex: deviceIdentity.publicKeyHex,
        pairingCode,
      });
    } catch {
      return sendJson(res, 400, { error: "Pairing failed." });
    }
  }

  if (urlPath === "/api/pin/status" && req.method === "GET") {
    const reqUrl = new URL(req.url || "/", "http://localhost");
    const deviceId = reqUrl.searchParams.get("deviceId") || "";
    const key = getClientKey(req, deviceId);
    const ipOnly = getClientIp(req);
    const remembered = deviceId
      ? (knownNamesByIp.get(key)?.name || "")
      : (knownNamesByIp.get(ipOnly)?.name || "");
    return sendJson(res, 200, {
      configured: Boolean(pinConfig && pinConfig.pinHash),
      isAdminHost: isLocalRequest(req),
      rememberedName: remembered,
    });
  }

  if (urlPath === "/api/pin/setup" && req.method === "POST") {
    try {
      const body = await readJsonBody(req);
      const pin = typeof body.pin === "string" ? body.pin.trim() : "";
      const confirmPin = typeof body.confirmPin === "string" ? body.confirmPin.trim() : "";
      const currentPin = typeof body.currentPin === "string" ? body.currentPin.trim() : "";
      if (!/^\d{4}$/.test(pin) || pin !== confirmPin) {
        return sendJson(res, 400, { error: "PINs must be 4 digits and match." });
      }
      if (pinConfig && pinConfig.pinHash) {
        if (!isLocalRequest(req)) {
          return sendJson(res, 403, { error: "Only the Admin host can change the shared PIN." });
        }
        if (!verifySecretScrypt(currentPin, pinConfig.pinSalt, pinConfig.pinHash)) {
          return sendJson(res, 401, { error: "Current PIN is incorrect." });
        }
      } else if (!isLocalRequest(req)) {
        return sendJson(res, 403, { error: "Only the Admin host can create the initial PIN." });
      }

      const pinSalt = crypto.randomBytes(16).toString("hex");
      const pinHash = hashSecretScrypt(pin, pinSalt);
      const recoveryCode = generateRecoveryCode();
      const recoverySalt = crypto.randomBytes(16).toString("hex");
      const recoveryHash = hashSecretScrypt(recoveryCode.replace(/-/g, ""), recoverySalt);
      const tokenSecret = crypto.randomBytes(32).toString("hex");

      savePinConfig({
        pinHash,
        pinSalt,
        recoveryHash,
        recoverySalt,
        tokenSecret,
        updatedAt: Date.now(),
      });
      if (typeof body.name === "string" && body.name.trim()) {
        rememberNameForIp(req, body.name, body.deviceId || "");
      }
      return sendJson(res, 200, {
        ok: true,
        token: issuePinToken(),
        recoveryCode,
      });
    } catch {
      return sendJson(res, 400, { error: "Invalid request." });
    }
  }

  if (urlPath === "/api/pin/verify" && req.method === "POST") {
    try {
      if (!pinConfig || !pinConfig.pinHash) {
        return sendJson(res, 200, { ok: true, token: "" });
      }
      const ip = req.socket?.remoteAddress || "unknown";
      const rec = pinAttemptsByIp.get(ip) || { count: 0, lockoutUntil: 0 };
      if (rec.lockoutUntil > Date.now()) {
        const retryAfterSec = Math.ceil((rec.lockoutUntil - Date.now()) / 1000);
        return sendJson(res, 429, { error: `Too many wrong attempts. Try again in ${retryAfterSec}s.`, retryAfterSec });
      }
      const body = await readJsonBody(req);
      const pin = typeof body.pin === "string" ? body.pin.trim() : "";
      if (!/^\d{4}$/.test(pin)) {
        return sendJson(res, 400, { error: "Enter a 4-digit PIN." });
      }
      if (verifySecretScrypt(pin, pinConfig.pinSalt, pinConfig.pinHash)) {
        pinAttemptsByIp.delete(ip);
        if (typeof body.name === "string" && body.name.trim()) {
          rememberNameForIp(req, body.name, body.deviceId || "");
        }
        return sendJson(res, 200, {
          ok: true,
          token: issuePinToken(),
          rememberedName: knownNamesByIp.get(getClientKey(req, body.deviceId || ""))?.name || "",
        });
      }
      rec.count += 1;
      let delayMs = 0;
      if (rec.count >= 9) delayMs = 300000;
      else if (rec.count >= 7) delayMs = 120000;
      else if (rec.count >= 5) delayMs = 30000;
      if (delayMs > 0) rec.lockoutUntil = Date.now() + delayMs;
      pinAttemptsByIp.set(ip, rec);
      if (delayMs > 0) {
        const retryAfterSec = Math.ceil(delayMs / 1000);
        return sendJson(res, 429, { error: `Too many wrong attempts. Try again in ${retryAfterSec}s.`, retryAfterSec });
      }
      return sendJson(res, 401, {
        error: `Incorrect PIN. ${5 - rec.count} attempt(s) remaining before lockout.`,
      });
    } catch {
      return sendJson(res, 400, { error: "Invalid request." });
    }
  }

  if (urlPath === "/api/pin/reset" && req.method === "POST") {
    try {
      if (!isLocalRequest(req)) {
        return sendJson(res, 403, { error: "Only the Admin host can reset the shared PIN." });
      }
      const body = await readJsonBody(req);
      const recoveryCode = typeof body.recoveryCode === "string" ? body.recoveryCode.trim().toUpperCase().replace(/[^A-Z0-9]/g, "") : "";
      const newPin = typeof body.newPin === "string" ? body.newPin.trim() : "";
      const confirmPin = typeof body.confirmPin === "string" ? body.confirmPin.trim() : "";
      if (!/^\d{4}$/.test(newPin) || newPin !== confirmPin) {
        return sendJson(res, 400, { error: "New PINs must be 4 digits and match." });
      }
      if (!pinConfig || !pinConfig.recoveryHash || !verifySecretScrypt(recoveryCode, pinConfig.recoverySalt, pinConfig.recoveryHash)) {
        return sendJson(res, 401, { error: "Invalid Admin recovery code." });
      }
      const pinSalt = crypto.randomBytes(16).toString("hex");
      const pinHash = hashSecretScrypt(newPin, pinSalt);
      const nextRecovery = generateRecoveryCode();
      const recoverySalt = crypto.randomBytes(16).toString("hex");
      const recoveryHash = hashSecretScrypt(nextRecovery.replace(/-/g, ""), recoverySalt);
      savePinConfig({
        pinHash,
        pinSalt,
        recoveryHash,
        recoverySalt,
        tokenSecret: crypto.randomBytes(32).toString("hex"),
        updatedAt: Date.now(),
      });
      pinAttemptsByIp.clear();
      return sendJson(res, 200, { ok: true, token: issuePinToken(), recoveryCode: nextRecovery });
    } catch {
      return sendJson(res, 400, { error: "Invalid request." });
    }
  }

  res.writeHead(404);
  res.end("Not found");
});

// 3. WebSocket server
const wss = new WebSocket.Server({ server: httpServer });

wss.on("connection", (ws, req) => {
  const reqUrl = new URL(req.url || "/", "http://localhost");
  const pinToken = reqUrl.searchParams.get("pinToken") || "";
  if (pinConfig && pinConfig.pinHash && !verifyPinToken(pinToken)) {
    ws.send(JSON.stringify({ type: "error", message: "PIN authentication required." }));
    ws.close(4001, "PIN authentication required");
    return;
  }
  const clientState = {
    ws,
    room: DEFAULT_GROUP,
    name: "Guest",
    realName: "",
    shareRealName: false,
    avatar: null,
    transport: "wifi",
    clientId: crypto.randomUUID(),
  };
  webClients.add(clientState);

  console.log("Browser connected");

  const { group } = getOrCreateGroup(DEFAULT_GROUP);
  ensureRoomAdmin(DEFAULT_GROUP, clientState.clientId);
  ws.send(JSON.stringify({ type: "groups", groups: getGroupList(clientState.clientId) }));
  ws.send(
    JSON.stringify({
      type: "history",
      room: DEFAULT_GROUP,
      messages: group.history,
      pinned: group.pinned,
      adminClientId: group.adminClientId,
    })
  );
  broadcastGroupState(DEFAULT_GROUP);

  ws.on("message", (data) => {
    try {
      const message = JSON.parse(data.toString());

      if (message.type === "join") {
        const prevRoom = clientState.room;
        const targetClientId = (typeof message.clientId === "string" && message.clientId.trim()) ? message.clientId.trim().slice(0, 64) : clientState.clientId;
        const { name: nextRoom, group: nextGroup } = getOrCreateGroup(DEFAULT_GROUP, {
          kind: "public",
          discoverable: true,
          adminClientId: targetClientId,
        });
        if (!canAccessGroup(nextGroup, targetClientId)) {
          ws.send(JSON.stringify({ type: "error", message: "Access denied: private group or DM." }));
          return;
        }
        if (typeof message.name === "string" && message.name.trim()) {
          clientState.name = message.name.trim().slice(0, 30);
        }
        if (typeof message.realName === "string") {
          clientState.realName = message.realName.trim().slice(0, 30);
          if (clientState.realName) rememberNameForIp(req, clientState.realName, message.deviceId || "");
        }
        if (typeof message.shareRealName === "boolean") {
          clientState.shareRealName = message.shareRealName;
        }
        if (typeof message.avatar === "string") {
          clientState.avatar = message.avatar.slice(0, 8);
        }
        if (["wifi", "bluetooth", "tcp"].includes(message.transport)) {
          clientState.transport = message.transport;
        }
        if (typeof message.clientId === "string" && message.clientId.trim()) {
          clientState.clientId = message.clientId.trim().slice(0, 64);
        }
        const offMap = offlineUsersByRoom.get(nextRoom);
        if (offMap) offMap.delete(clientState.clientId);
        clientState.room = nextRoom;

        ensureRoomAdmin(prevRoom);
        ensureRoomAdmin(nextRoom, clientState.clientId);

        ws.send(
          JSON.stringify({
            type: "history",
            room: nextRoom,
            messages: nextGroup.history,
            pinned: nextGroup.pinned,
            adminClientId: nextGroup.adminClientId,
          })
        );

        broadcastGroupState(prevRoom);
        broadcastGroupState(nextRoom);
        return;
      }

      if (message.type === "set_name" && typeof message.name === "string") {
        clientState.name = message.name.trim().slice(0, 30) || "Guest";
        broadcastGroupState(clientState.room);
        return;
      }

      if (message.type === "create_channel") {
        ws.send(JSON.stringify({ type: "error", message: "Only #general group is enabled." }));
        return;
      }

      if (message.type === "start_dm" && typeof message.targetClientId === "string") {
        const otherId = message.targetClientId.trim().slice(0, 64);
        if (!otherId || otherId === clientState.clientId) return;
        const pair = [clientState.clientId, otherId].sort();
        const dmRoom = sanitizeGroup(`dm:${pair[0]}:${pair[1]}`);
        const { name: nextRoom, group: dmGroup } = getOrCreateGroup(dmRoom, {
          kind: "dm",
          discoverable: false,
          adminClientId: clientState.clientId,
          allowedClientIds: pair,
        });
        scheduleSaveHistory();
        const prevRoom = clientState.room;
        clientState.room = nextRoom;
        ws.send(JSON.stringify({ type: "history", room: nextRoom, messages: dmGroup.history, pinned: dmGroup.pinned, adminClientId: dmGroup.adminClientId }));
        broadcastGroupState(prevRoom);
        broadcastGroupState(nextRoom);
        return;
      }

      if (message.type === "leave_channel") {
        const room = sanitizeGroup(message.room || clientState.room);
        if (room === DEFAULT_GROUP) return;
        clientState.room = DEFAULT_GROUP;
        const gen = getOrCreateGroup(DEFAULT_GROUP).group;
        ws.send(JSON.stringify({ type: "history", room: DEFAULT_GROUP, messages: gen.history, pinned: gen.pinned, adminClientId: gen.adminClientId }));
        broadcastGroupState(room);
        broadcastGroupState(DEFAULT_GROUP);
        return;
      }

      if (message.type === "set_identity") {
        if (typeof message.name === "string" && message.name.trim()) {
          clientState.name = message.name.trim().slice(0, 30);
        }
        if (typeof message.realName === "string") {
          clientState.realName = message.realName.trim().slice(0, 30);
          if (clientState.realName) rememberNameForIp(req, clientState.realName, message.deviceId || "");
        }
        if (typeof message.shareRealName === "boolean") {
          clientState.shareRealName = message.shareRealName;
        }
        if (typeof message.avatar === "string") {
          clientState.avatar = message.avatar.slice(0, 8) || null;
        }
        if (["wifi", "bluetooth", "tcp"].includes(message.transport)) {
          clientState.transport = message.transport;
        }
        broadcastGroupState(clientState.room);
        return;
      }

      if (message.type === "admin_action" && typeof message.targetClientId === "string") {
        const { name: room, group: targetGroup } = getOrCreateGroup(message.room || clientState.room);
        if (targetGroup.adminClientId !== clientState.clientId) {
          ws.send(JSON.stringify({ type: "error", message: "Only the group admin can manage participants." }));
          return;
        }
        const targetId = message.targetClientId.trim().slice(0, 64);
        if (!targetId || targetId === clientState.clientId) return;
        targetGroup.mutedClientIds = targetGroup.mutedClientIds || [];
        targetGroup.bannedClientIds = targetGroup.bannedClientIds || [];

        if (message.action === "mute") {
          if (!targetGroup.mutedClientIds.includes(targetId)) targetGroup.mutedClientIds.push(targetId);
        } else if (message.action === "unmute") {
          targetGroup.mutedClientIds = targetGroup.mutedClientIds.filter((id) => id !== targetId);
        } else if (message.action === "promote") {
          targetGroup.adminClientId = targetId;
        } else if (message.action === "kick") {
          if (room !== DEFAULT_GROUP && !targetGroup.bannedClientIds.includes(targetId)) {
            targetGroup.bannedClientIds.push(targetId);
          }
          if (Array.isArray(targetGroup.allowedClientIds)) {
            targetGroup.allowedClientIds = targetGroup.allowedClientIds.filter((id) => id !== targetId);
          }
          const gen = getOrCreateGroup(DEFAULT_GROUP).group;
          for (const client of webClients) {
            if (client.room === room && client.clientId === targetId && client.ws.readyState === WebSocket.OPEN) {
              client.room = DEFAULT_GROUP;
              client.ws.send(JSON.stringify({ type: "error", message: `You were removed from #${room} by the admin.` }));
              client.ws.send(JSON.stringify({ type: "history", room: DEFAULT_GROUP, messages: gen.history, pinned: gen.pinned, adminClientId: gen.adminClientId }));
            }
          }
          broadcastGroupState(DEFAULT_GROUP);
        }
        scheduleSaveHistory();
        broadcastGroupState(room);
        return;
      }

      if (message.type === "report_message" && typeof message.id === "string") {
        const { name: room, group: targetGroup } = getOrCreateGroup(message.room || clientState.room);
        const target = targetGroup.history.find((m) => m.id === message.id);
        if (!target) return;
        const report = {
          id: target.id,
          room,
          reporterClientId: clientState.clientId,
          reporterName: clientState.name,
          senderName: target.name,
          messageText: target.text.slice(0, 200),
          reason: (typeof message.reason === "string" ? message.reason.trim().slice(0, 120) : "") || "Inappropriate content",
          time: new Date().toISOString(),
        };
        reportedMessages.push(report);
        if (reportedMessages.length > 200) reportedMessages.shift();
        ws.send(JSON.stringify({ type: "info", message: "Message reported to group admin." }));
        for (const client of webClients) {
          if (client.room === room && client.clientId === targetGroup.adminClientId && client.ws.readyState === WebSocket.OPEN) {
            client.ws.send(JSON.stringify({ type: "report_alert", report }));
          }
        }
        return;
      }

      if (message.type === "reaction_fx" && typeof message.fx === "string") {
        const cleanFx = message.fx.trim().toLowerCase().replace(/[^a-z0-9_-]/g, "").slice(0, 64);
        const fx = cleanFx || "attack";
        const now = Date.now();
        clientState.fxTimestamps = (clientState.fxTimestamps || []).filter((t) => now - t < 3000);
        if (clientState.fxTimestamps.length >= 20) {
          ws.send(JSON.stringify({ type: "error", message: "Reaction cooldown: slow down!" }));
          return;
        }
        clientState.fxTimestamps.push(now);

        const fxId = (typeof message.id === "string" && message.id.trim()) ? message.id.trim().slice(0, 64) : crypto.randomUUID();
        if (!markMessageSeen(fxId)) return;
        const { name: room } = getOrCreateGroup(message.room || clientState.room);
        let gifUrl = "";
        if (typeof message.gifUrl === "string" && message.gifUrl.startsWith("/gifs/")) {
          const safeFile = path.basename(decodeURIComponent(message.gifUrl.slice("/gifs/".length)));
          if (safeFile && !safeFile.includes("..")) {
            gifUrl = `/gifs/${encodeURIComponent(safeFile)}`;
          }
        }
        const durationMs = Number.isFinite(Number(message.durationMs))
          ? Math.min(10000, Math.max(800, Math.round(Number(message.durationMs))))
          : undefined;
        const payload = {
          type: "reaction_fx",
          id: fxId,
          room,
          fx,
          gifUrl: gifUrl || undefined,
          label: typeof message.label === "string" ? message.label.trim().slice(0, 40) : undefined,
          durationMs,
          senderName: (typeof message.senderName === "string" ? message.senderName.trim().slice(0, 30) : "") || clientState.name,
          targetName: typeof message.targetName === "string" ? message.targetName.trim().slice(0, 30) : "",
          targetAvatar: typeof message.targetAvatar === "string" ? message.targetAvatar.slice(0, 8) : "🎯",
        };
        broadcastRoomEvent(room, payload);
        bluetoothBridge.broadcast(payload);
        return;
      }

      if (message.type === "clear") {
        const { name: room, group: targetGroup } = getOrCreateGroup(message.room || clientState.room);
        if (targetGroup.adminClientId && targetGroup.adminClientId !== clientState.clientId) {
          ws.send(JSON.stringify({ type: "error", message: "Only the group admin can clear chat." }));
          return;
        }
        targetGroup.history = [];
        targetGroup.pinned = null;
        scheduleSaveHistory();
        broadcastRoomEvent(room, { type: "clear", room });
        return;
      }

      if (message.type === "clear_all") {
        const { name: room, group: targetGroup } = getOrCreateGroup(message.room || clientState.room);
        const hasPin = Boolean(pinConfig && pinConfig.pinHash);
        const pinOk = hasPin ? verifyPinToken(message.pinToken) : true;
        const isAdmin = !targetGroup.adminClientId || targetGroup.adminClientId === clientState.clientId;
        if (!pinOk || (!hasPin && !isAdmin)) {
          ws.send(JSON.stringify({ type: "error", message: "Admin PIN verification required to delete all chat." }));
          return;
        }
        targetGroup.history = [];
        targetGroup.pinned = null;
        if (saveTimer) {
          clearTimeout(saveTimer);
          saveTimer = null;
        }
        try {
          const obj = {};
          for (const [roomName, grp] of groups.entries()) {
            obj[roomName] = {
              history: grp.history,
              adminClientId: grp.adminClientId,
              pinned: grp.pinned,
              kind: grp.kind || "public",
              discoverable: grp.discoverable !== false,
              allowedClientIds: grp.allowedClientIds || [],
            };
          }
          fs.writeFileSync(HISTORY_FILE, JSON.stringify(obj, null, 2));
        } catch (err) {
          console.error("Could not save cleared history:", err.message);
        }
        broadcastRoomEvent(room, { type: "clear_all", room });
        bluetoothBridge.broadcast({ type: "clear_all", room });
        return;
      }

      if (message.type === "delete_group") {
        const room = sanitizeGroup(message.room || clientState.room);
        if (room === DEFAULT_GROUP) {
          ws.send(JSON.stringify({ type: "error", message: "Cannot delete the #general group." }));
          return;
        }
        const targetGroup = groups.get(room);
        if (!targetGroup) return;
        if (targetGroup.adminClientId && targetGroup.adminClientId !== clientState.clientId) {
          ws.send(JSON.stringify({ type: "error", message: "Only the group admin can delete this group." }));
          return;
        }

        groups.delete(room);
        scheduleSaveHistory();

        const generalGroup = getOrCreateGroup(DEFAULT_GROUP).group;
        for (const client of webClients) {
          if (client.room === room && client.ws.readyState === WebSocket.OPEN) {
            client.room = DEFAULT_GROUP;
            client.ws.send(JSON.stringify({ type: "group_deleted", room }));
            client.ws.send(
              JSON.stringify({
                type: "history",
                room: DEFAULT_GROUP,
                messages: generalGroup.history,
                pinned: generalGroup.pinned,
                adminClientId: generalGroup.adminClientId,
              })
            );
          }
        }
        ensureRoomAdmin(DEFAULT_GROUP);
        broadcastGroupState(DEFAULT_GROUP);
        return;
      }

      if (message.type === "pin") {
        const { name: room, group: targetGroup } = getOrCreateGroup(message.room || clientState.room);
        if (targetGroup.adminClientId && targetGroup.adminClientId !== clientState.clientId) {
          ws.send(JSON.stringify({ type: "error", message: "Only the group admin can pin/unpin messages." }));
          return;
        }
        if (!message.id) {
          targetGroup.pinned = null;
        } else {
          const target = targetGroup.history.find((m) => m.id === message.id);
          if (!target) return;
          targetGroup.pinned = {
            id: target.id,
            name: target.name,
            text: target.text,
          };
        }
        scheduleSaveHistory();
        broadcastRoomEvent(room, { type: "pin", room, pinned: targetGroup.pinned });
        return;
      }

      if (message.type === "poll" && typeof message.question === "string" && Array.isArray(message.options)) {
        const question = message.question.trim().slice(0, 200);
        const opts = message.options
          .map((o) => (typeof o === "string" ? o.trim().slice(0, 80) : ""))
          .filter(Boolean)
          .slice(0, 4);
        if (!question || opts.length < 2) return;

        const { name: room, group: targetGroup } = getOrCreateGroup(message.room || clientState.room);
      if (Array.isArray(targetGroup.mutedClientIds) && targetGroup.mutedClientIds.includes(clientState.clientId)) {
        ws.send(JSON.stringify({ type: "error", message: "You are muted in this channel." }));
        return;
      }
        const senderName = (typeof message.name === "string" && message.name.trim().slice(0, 30)) || clientState.name;
        const hasOtherPeers = countOtherWebClients(room, clientState.clientId) > 0;
        const msgId = (typeof message.id === "string" && message.id.trim()) ? message.id.trim().slice(0, 64) : crypto.randomUUID();
        if (!markMessageSeen(msgId)) return;

        const entry = {
          id: msgId,
          clientId: clientState.clientId,
          type: "chat",
          kind: "poll",
          poll: {
            question,
            options: opts.map((text) => ({ text, votes: [] })),
          },
          replyTo: null,
          reactions: {},
          status: hasOtherPeers ? "delivered" : "sent",
          room,
          name: senderName,
          text: `📊 Poll: ${question}`,
          time: new Date().toISOString(),
          edited: false,
        };

        addHistory(room, entry);
        if (tcpGateway && !tcpGateway.destroyed) {
          tcpGateway.write(JSON.stringify(entry) + "\n");
        }
        return;
      }

      if (message.type === "vote" && typeof message.id === "string" && typeof message.optionIndex === "number") {
        const { name: room, group: targetGroup } = getOrCreateGroup(message.room || clientState.room);
        const target = targetGroup.history.find((m) => m.id === message.id && m.kind === "poll" && m.poll);
        if (!target) return;
        const idx = message.optionIndex;
        if (idx < 0 || idx >= target.poll.options.length) return;

        // Single-choice toggle: remove previous vote from all options, add to selected if not already voted
        const alreadyVotedThis = target.poll.options[idx].votes.includes(clientState.clientId);
        for (const opt of target.poll.options) {
          const pos = opt.votes.indexOf(clientState.clientId);
          if (pos !== -1) opt.votes.splice(pos, 1);
        }
        if (!alreadyVotedThis) {
          target.poll.options[idx].votes.push(clientState.clientId);
        }
        scheduleSaveHistory();
        broadcastRoomEvent(room, {
          type: "poll_update",
          id: target.id,
          room,
          poll: target.poll,
        });
        return;
      }

      if (message.type === "typing") {
        const { name: room, group: targetGroup } = getOrCreateGroup(message.room || clientState.room);
      if (Array.isArray(targetGroup.mutedClientIds) && targetGroup.mutedClientIds.includes(clientState.clientId)) {
        ws.send(JSON.stringify({ type: "error", message: "You are muted in this channel." }));
        return;
      }
        broadcastRoomEvent(
          room,
          {
            type: "typing",
            room,
            clientId: clientState.clientId,
            name: (typeof message.name === "string" && message.name.trim().slice(0, 30)) || clientState.name,
            isTyping: Boolean(message.isTyping),
          },
          ws
        );
        return;
      }

      if (message.type === "read") {
        const { name: room, group: targetGroup } = getOrCreateGroup(message.room || clientState.room);
        let updated = false;
        const updatedIds = [];
        for (const msg of targetGroup.history) {
          if (msg.clientId && msg.clientId !== clientState.clientId && msg.status !== "read") {
            msg.status = "read";
            updated = true;
            updatedIds.push(msg.id);
          }
        }
        if (updated) {
          scheduleSaveHistory();
          broadcastRoomEvent(room, {
            type: "read_receipt",
            room,
            ids: updatedIds,
          });
        }
        return;
      }

      if (message.type === "react" && typeof message.id === "string" && typeof message.emoji === "string") {
        const emoji = message.emoji.trim().slice(0, 12);
        if (!emoji) return;
        const { name: room, group: targetGroup } = getOrCreateGroup(message.room || clientState.room);
        const target = targetGroup.history.find((m) => m.id === message.id);
        if (!target) return;

        if (!target.reactions || typeof target.reactions !== "object") {
          target.reactions = {};
        }
        const list = Array.isArray(target.reactions[emoji]) ? target.reactions[emoji] : [];
        const idx = list.indexOf(clientState.clientId);
        if (idx === -1) {
          list.push(clientState.clientId);
        } else {
          list.splice(idx, 1);
        }
        if (list.length === 0) {
          delete target.reactions[emoji];
        } else {
          target.reactions[emoji] = list;
        }
        scheduleSaveHistory();
        broadcastRoomEvent(room, {
          type: "react",
          id: target.id,
          room,
          reactions: target.reactions,
        });
        return;
      }

      if (message.type === "edit" && typeof message.id === "string" && typeof message.text === "string") {
        const newText = message.text.trim();
        if (!newText || newText.length > 2000) return;

        const { name: room, group: targetGroup } = getOrCreateGroup(message.room || clientState.room);
        const target = targetGroup.history.find((m) => m.id === message.id);
        if (!target) return;
        const ownsByClient = target.clientId && target.clientId === clientState.clientId;
        const ownsByName = target.name === clientState.name;
        if (!ownsByClient && !ownsByName) return;
        if (target.kind !== "text") return;

        target.text = newText;
        target.edited = true;
        if (targetGroup.pinned && targetGroup.pinned.id === target.id) {
          targetGroup.pinned.text = newText;
          broadcastRoomEvent(room, { type: "pin", room, pinned: targetGroup.pinned });
        }
        scheduleSaveHistory();
        broadcastRoomEvent(room, {
          type: "edit",
          id: target.id,
          room,
          text: target.text,
          edited: true,
        });
        return;
      }

      if (message.type === "delete" && typeof message.id === "string") {
        const { name: room, group: targetGroup } = getOrCreateGroup(message.room || clientState.room);
        const idx = targetGroup.history.findIndex((m) => m.id === message.id);
        if (idx === -1) return;
        const target = targetGroup.history[idx];
        const isAdmin = targetGroup.adminClientId === clientState.clientId;
        const ownsByClient = target.clientId && target.clientId === clientState.clientId;
        const ownsByName = target.name === clientState.name;
        if (!isAdmin && !ownsByClient && !ownsByName) return;

        targetGroup.history.splice(idx, 1);
        if (targetGroup.pinned && targetGroup.pinned.id === message.id) {
          targetGroup.pinned = null;
          broadcastRoomEvent(room, { type: "pin", room, pinned: null });
        }
        scheduleSaveHistory();
        broadcastRoomEvent(room, {
          type: "delete",
          id: message.id,
          room,
        });
        return;
      }

      if (
        message.type !== "chat" ||
        typeof message.name !== "string" ||
        typeof message.text !== "string" ||
        message.text.trim().length === 0 ||
        message.text.length > 2000
      ) {
        return;
      }

      const { name: room, group: targetGroup } = getOrCreateGroup(message.room || clientState.room);
      if (Array.isArray(targetGroup.mutedClientIds) && targetGroup.mutedClientIds.includes(clientState.clientId)) {
        ws.send(JSON.stringify({ type: "error", message: "You are muted in this channel." }));
        return;
      }
      const senderName = message.name.trim().slice(0, 30);
      if (senderName !== clientState.name) {
        clientState.name = senderName;
        broadcastGroupState(room);
      }

      let replyTo = null;
      if (
        message.replyTo &&
        typeof message.replyTo === "object" &&
        typeof message.replyTo.id === "string" &&
        typeof message.replyTo.name === "string" &&
        typeof message.replyTo.text === "string"
      ) {
        replyTo = {
          id: message.replyTo.id.slice(0, 64),
          name: message.replyTo.name.slice(0, 30),
          text: message.replyTo.text.slice(0, 120),
        };
      }

      const msgId = (typeof message.id === "string" && message.id.trim()) ? message.id.trim().slice(0, 64) : crypto.randomUUID();
      if (!markMessageSeen(msgId)) return;

      const hasOtherPeers = countOtherWebClients(room, clientState.clientId) > 0;
      const entry = {
        id: msgId,
        clientId: clientState.clientId,
        type: "chat",
        kind: message.kind === "gif" || message.kind === "gif_url" ? message.kind : "text",
        gifId: typeof message.gifId === "string" ? message.gifId : undefined,
        gifUrl: typeof message.gifUrl === "string" ? message.gifUrl.slice(0, 300) : undefined,
        replyTo,
        reactions: {},
        status: hasOtherPeers ? "delivered" : "sent",
        room,
        name: senderName,
        avatar: typeof message.avatar === "string" ? message.avatar.slice(0, 8) : clientState.avatar,
        text: message.text.trim(),
        time: new Date().toISOString(),
        edited: false,
      };

      addHistory(room, entry);

      if (tcpGateway && !tcpGateway.destroyed) {
        tcpGateway.write(JSON.stringify(entry) + "\n");
      }
    } catch {
      console.log("Invalid browser message");
    }
  });

  ws.on("close", () => {
    webClients.delete(clientState);
    if (!offlineUsersByRoom.has(clientState.room)) {
      offlineUsersByRoom.set(clientState.room, new Map());
    }
    offlineUsersByRoom.get(clientState.room).set(clientState.clientId, {
      name: clientState.name || "Guest",
      realName: clientState.shareRealName && clientState.realName ? clientState.realName : null,
      avatar: clientState.avatar || null,
      transport: clientState.transport || "wifi",
      online: false,
      clientId: clientState.clientId,
      isAdmin: false,
      lastSeen: Date.now(),
    });
    ensureRoomAdmin(clientState.room);
    broadcastRoomEvent(clientState.room, {
      type: "typing",
      room: clientState.room,
      clientId: clientState.clientId,
      name: clientState.name,
      isTyping: false,
    });
    broadcastGroupState(clientState.room);
    console.log("Browser disconnected");
  });
});

// 4. TCP gateway
let tcpGateway;

function connectGateway() {
  tcpGateway = net.createConnection({
    host: "127.0.0.1",
    port: TCP_PORT,
  });

  let gatewayBuffer = "";

  tcpGateway.on("connect", () => {
    console.log("WebSocket gateway connected to TCP");
    tcpGateway.write(JSON.stringify({ type: "gateway_hello" }) + "\n");
  });

  tcpGateway.on("data", (chunk) => {
    gatewayBuffer += chunk.toString();

    let index;
    while ((index = gatewayBuffer.indexOf("\n")) !== -1) {
      const line = gatewayBuffer.slice(0, index);
      gatewayBuffer = gatewayBuffer.slice(index + 1);

      if (!line.trim()) continue;

      try {
        const parsed = JSON.parse(line);
        const targetRoom = parsed.room || DEFAULT_GROUP;

        for (const client of webClients) {
          if (
            client.room === targetRoom &&
            client.ws.readyState === WebSocket.OPEN
          ) {
            client.ws.send(line);
          }
        }
        bluetoothBridge.broadcast(parsed);
      } catch {
        // Ignore malformed gateway frame
      }
    }
  });

  tcpGateway.on("error", (err) => {
    console.error("Gateway error:", err.message);
  });

  tcpGateway.on("close", () => {
    setTimeout(connectGateway, 1000);
  });
}

tcpServer.listen(TCP_PORT, "0.0.0.0", () => {
  console.log(`TCP server listening on ${TCP_PORT}`);
  connectGateway();
});

const bluetoothBridge = createBluetoothBridge({
  onMessage: (message) => {
    if (!message) return;
    if (message.type === "reaction_fx" && typeof message.fx === "string") {
      const fxId = (typeof message.id === "string" && message.id.trim()) ? message.id.trim().slice(0, 64) : crypto.randomUUID();
      if (!markMessageSeen(fxId)) return;
      const { name: room } = getOrCreateGroup(message.room || DEFAULT_GROUP);
      broadcastRoomEvent(room, { ...message, id: fxId, room });
      return;
    }
    if (message.type !== "chat" || typeof message.text !== "string") return;
    const msgId = (typeof message.id === "string" && message.id.trim()) ? message.id.trim().slice(0, 64) : crypto.randomUUID();
    if (!markMessageSeen(msgId)) return;
    const { name: room } = getOrCreateGroup(message.room || DEFAULT_GROUP);
    const entry = {
      id: msgId,
      clientId: typeof message.clientId === "string" ? message.clientId.slice(0, 64) : null,
      type: "chat",
      kind: message.kind === "gif" || message.kind === "gif_url" ? message.kind : "text",
      gifId: typeof message.gifId === "string" ? message.gifId : undefined,
      gifUrl: typeof message.gifUrl === "string" ? message.gifUrl.slice(0, 300) : undefined,
      replyTo: message.replyTo || null,
      reactions: {},
      status: "delivered",
      room,
      name: (typeof message.name === "string" ? message.name.trim().slice(0, 30) : "") || "BT User",
      text: message.text.trim().slice(0, 2000),
      time: message.time || new Date().toISOString(),
      edited: false,
    };
    addHistory(room, entry);
    if (tcpGateway && !tcpGateway.destroyed) {
      tcpGateway.write(JSON.stringify(entry) + "\n");
    }
  },
});

const wifiDiscovery = createWifiDiscovery({
  nodeId: HOST_NODE_ID,
  name: os.hostname(),
  httpPort: HTTP_PORT,
  tcpPort: TCP_PORT,
  getIPs: getLocalIPs,
});

// 5. Start HTTP and WebSocket gateway
httpServer.listen(HTTP_PORT, "0.0.0.0", () => {
  wifiDiscovery.start();
  bluetoothBridge.start();
  console.log(`Chat UI (local): http://localhost:${HTTP_PORT}`);
  for (const ip of getLocalIPs()) {
    console.log(`Chat UI (Wi-Fi): http://${ip}:${HTTP_PORT}`);
  }
});
