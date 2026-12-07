# TcpTalk — Tech Stack & Architecture

## 1. Tech Stack

| Layer | Technology / Details |
| :--- | :--- |
| **Frontend** | Vanilla HTML5, CSS3, ES6+ JavaScript (`public/index.html`) |
| **Frontend Modules** | `public/js/pin-security.js`, `public/js/offline-store.js`, `public/js/reactions-fx.js`, `public/js/bluetooth-client.js` |
| **UI Libraries** | `emoji-picker-element` (`^1.30.0`), `emoji-picker-element-data` (`^1.9.0`) |
| **Offline / PWA** | Service Worker (`public/sw.js`), Web App Manifest (`public/manifest.json`), IndexedDB (`wifi_chat_offline_v1`) |
| **Backend Runtime** | Node.js (`node:http`, `node:net`, `node:dgram`, `node:crypto`, `node:fs`, `node:os`, `node:path`) |
| **Real-Time Transport** | WebSocket (`ws` `^8.18.0` on port `8080`), Raw TCP (`0.0.0.0:5000`), UDP LAN Discovery (`0.0.0.0:41234`) |
| **CLI Client** | `client.js` (Raw TCP client with UDP host auto-discovery) |
| **Storage** | Local JSON files (`chat-history.json`, `pin-config.json`, `ip-names.json`) + Browser IndexedDB |

---

## 2. Project Structure

```text
TcpTalk/
├── server.js                  # HTTP/WS (:8080), Raw TCP (:5000), Gateway & REST APIs
├── client.js                  # CLI TCP chat client
├── package.json               # Dependencies (ws, emoji-picker-element, emoji-picker-element-data)
├── lib/
│   ├── wifi-discovery.js      # UDP broadcast LAN discovery (:41234)
│   ├── crypto-transport.js    # ECDH (prime256v1) + AES-256-GCM helpers
│   └── bluetooth-transport.js # Optional BLE GATT bridge (graceful fallback)
└── public/
    ├── index.html             # Single-room (#general) Chat UI, GIF picker, polls, modals
    ├── manifest.json          # PWA metadata
    ├── sw.js                  # Network-first / cache-first Service Worker
    ├── gifs/                  # Local reaction & chat GIF assets
    └── js/
        ├── pin-security.js    # Shared 4-digit Admin PIN (scrypt + PBKDF2 offline cache)
        ├── offline-store.js   # IndexedDB message cache & outbox queue
        ├── reactions-fx.js    # Bottom-anchored raw GIF reaction stage & Web Audio SFX
        └── bluetooth-client.js# Web Bluetooth GATT Central framing client
```

---

## 3. Core Architecture & Features

- **Single Group (`#general`):** All WebSocket and TCP clients connect to `#general` with live online/offline member presence, typing indicators, read receipts, polls, message replies/edits/deletes, and pinned messages.
- **GIF System & Admin Lock:**
  - Local GIFs in `public/gifs/` are served via `GET /api/gifs` and `/gifs/<file>`.
  - Bottom-anchored centered raw GIF stage plays fixed-duration animations with smooth fade-in/fade-out and broadcasts across all room users via `reaction_fx`.
  - Both the reaction bar and local GIF picker are hidden/locked by default and require the **Admin PIN** (`🔒 Unlock GIFs`) to reveal.
- **Security & Moderation:**
  - Shared 4-digit Admin PIN (`scrypt` on server, brute-force lockout, recovery code).
  - **🧹 Clear** clears chat locally on the user's screen; **💣 Delete All** verifies Admin PIN and permanently wipes `chat-history.json`, room history, pinned messages, and IndexedDB caches for all users.
