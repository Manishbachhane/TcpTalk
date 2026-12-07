/**
 * IndexedDB offline cache & outbox queue for messages/polls/reactions.
 * Works offline without internet or active server connection.
 */
(function (global) {
  "use strict";

  const DB_NAME = "wifi_chat_offline_v1";
  const DB_VERSION = 1;
  let dbPromise = null;

  function openDb() {
    if (dbPromise) return dbPromise;
    if (!global.indexedDB) return Promise.resolve(null);
    dbPromise = new Promise((resolve) => {
      const req = global.indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = (e) => {
        const db = e.target.result;
        if (!db.objectStoreNames.contains("messages")) {
          const msgStore = db.createObjectStore("messages", { keyPath: "id" });
          msgStore.createIndex("room", "room", { unique: false });
        }
        if (!db.objectStoreNames.contains("outbox")) {
          db.createObjectStore("outbox", { keyPath: "id" });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    });
    return dbPromise;
  }

  async function saveMessage(msg) {
    if (!msg || !msg.id) return;
    const db = await openDb();
    if (!db) return;
    return new Promise((resolve) => {
      const tx = db.transaction("messages", "readwrite");
      tx.objectStore("messages").put({ ...msg, room: msg.room || "general" });
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    });
  }

  async function saveMessages(room, list) {
    if (!Array.isArray(list)) return;
    const db = await openDb();
    if (!db) return;
    return new Promise((resolve) => {
      const tx = db.transaction("messages", "readwrite");
      const store = tx.objectStore("messages");
      for (const msg of list) {
        if (msg && msg.id) store.put({ ...msg, room: msg.room || room });
      }
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    });
  }

  async function getRoomMessages(room) {
    const db = await openDb();
    if (!db) return [];
    return new Promise((resolve) => {
      const tx = db.transaction("messages", "readonly");
      const idx = tx.objectStore("messages").index("room");
      const req = idx.getAll(room);
      req.onsuccess = () => {
        const rows = (req.result || []).sort(
          (a, b) => new Date(a.time || 0).getTime() - new Date(b.time || 0).getTime()
        );
        resolve(rows);
      };
      req.onerror = () => resolve([]);
    });
  }

  async function enqueueOutbox(item) {
    if (!item || !item.id) return;
    const db = await openDb();
    if (!db) return;
    return new Promise((resolve) => {
      const tx = db.transaction("outbox", "readwrite");
      tx.objectStore("outbox").put({ ...item, createdAt: item.createdAt || Date.now() });
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    });
  }

  async function getOutbox() {
    const db = await openDb();
    if (!db) return [];
    return new Promise((resolve) => {
      const tx = db.transaction("outbox", "readonly");
      const req = tx.objectStore("outbox").getAll();
      req.onsuccess = () => {
        resolve((req.result || []).sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0)));
      };
      req.onerror = () => resolve([]);
    });
  }

  async function removeOutbox(id) {
    const db = await openDb();
    if (!db) return;
    return new Promise((resolve) => {
      const tx = db.transaction("outbox", "readwrite");
      tx.objectStore("outbox").delete(id);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    });
  }

  async function clearRoom(room) {
    const db = await openDb();
    if (!db) return;
    return new Promise((resolve) => {
      const tx = db.transaction(["messages", "outbox"], "readwrite");
      const msgStore = tx.objectStore("messages");
      const idx = msgStore.index("room");
      const req = idx.getAllKeys(room || "general");
      req.onsuccess = () => {
        for (const k of req.result || []) msgStore.delete(k);
      };
      tx.objectStore("outbox").clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    });
  }

  global.OfflineStore = {
    saveMessage,
    saveMessages,
    getRoomMessages,
    enqueueOutbox,
    getOutbox,
    removeOutbox,
    clearRoom,
  };
})(window);
