# reticulum-webclient

A browser-based Reticulum messaging client. Connects either directly to an [RNode](https://unsigned.io/rnode) LoRa modem over Web Bluetooth or Web Serial, or to any running Reticulum daemon (`rnsd`) over a WebSocket bridge, and exchanges encrypted LXMF messages — including file and image attachments — with Sideband, NomadNet, MeshChat, and other Reticulum nodes anywhere on the network. It also browses NomadNet pages.

**Live app:** <https://thatsfguy.github.io/reticulum-webclient/>

Nothing to install for the app itself — it's a static page. Your identity, contacts, and messages stay in your browser; only encrypted packets ever leave it.

**Compatible with current Reticulum:** RNS 1.6.2 / LXMF 1.3.2, including the proof-of-work **stamps** those versions introduced on announces, link requests, path requests, and messages. RNS 1.6.2 nodes drop anything unstamped, so the app stamps everything it sends; peers that require a stamp to message them get one automatically. Older nodes ignore the stamps, so it works through those too.

## Screenshots

| Messages | Nodes |
|---|---|
| ![Conversation view with delivery states, group chat, and reply threading](docs/screenshots/messages.png) | ![Discovered mesh nodes with telemetry beacons and the map view](docs/screenshots/nodes.png) |

| NomadNet browser | Settings |
|---|---|
| ![NomadNet page browsing with bookmarks and the node directory](docs/screenshots/browser.png) | ![Radio configuration and announce intervals](docs/screenshots/settings.png) |

The Go WebSocket bridge (`tools/ws_bridge.go`) bridging a browser to a public `rnsd` transport node:

![WS bridge terminal status screen with live client and traffic stats](docs/screenshots/ws-bridge.png)

## Features

- **End-to-end encrypted messaging** with Sideband, MeshChat, NomadNet, and any other LXMF client — text, file and image attachments (several per message), voice messages (Opus), emoji reactions, and reply threading. Per-message delivery states (sending → sent ✓ → delivered ✓✓), with automatic retries and a *failed* state.
- **Signature checks you can see** — a message whose signature doesn't match the sender's key is flagged *⚠ signature invalid*; one from a sender whose key hasn't been heard yet is tagged *unverified*.
- **Offline messages** — fetches mail that a propagation node held for you while you were away, on connect and every 15 minutes. By default it uses the nearest propagation node heard recently; you can pin a different one in Settings.
- **Location sharing** — send your current position once, after reviewing it (never background tracking).
- **Two ways onto the network:** an RNode LoRa modem over Bluetooth or USB (no internet, no server), or any `rnsd` daemon over a small WebSocket bridge (works in every browser, including iOS). Agnostic-LoRa-Net nodes are reached through the standard RNode connection.
- **NomadNet browser** — pages, links, forms, tables, and file downloads, with bookmarks and history.
- **Nodes view** — everything announcing on the mesh (repeaters, telemetry beacons, propagation nodes, discoverable interfaces, other clients), with a map for nodes that broadcast a position.
- **Contact sharing** — QR code, contact-card text, or a bare destination hash (the app fetches the peer's key from the network automatically).
- **Your identity is yours** — generated in the browser, stored locally, exportable/importable as a file (including your display name). No accounts, no server, no phone number.

## Getting started

### With an RNode (LoRa, no internet needed)

1. Open the [live app](https://thatsfguy.github.io/reticulum-webclient/) in Chrome, Edge, or Brave.
2. Click **Connect (BLE)** and pick your RNode — or plug it in over USB and use **Connect (Serial)** on desktop. The app detects the modem and starts the radio with the values in the Radio Configuration panel (set frequency/bandwidth/SF/CR to match your local network first).

### Without a radio (WebSocket, any browser)

Works everywhere — including Safari, Firefox, and iOS — by joining the network through a Reticulum daemon:

1. Download the small bridge program via the in-app **Connect via TCP → Download the bridge** button and run it. It listens on `ws://localhost:7878`.
2. Click **Connect (WebSocket)**. The daemon field comes prefilled with a public Reticulum hub, so you can just connect — or point it at your own `rnsd`.

Full walkthrough — running your own `rnsd`, TLS/`wss://`, the mixed-content caveat, and troubleshooting — in **[docs/TCP-BRIDGE.md](docs/TCP-BRIDGE.md)**.

**Hosting the app on a node with its own bridge?** One `<meta name="rlw-bridge">` tag in the page you serve makes the client connect to that bridge automatically, with a single Connect button and the radio options tucked behind *Advanced connections*. See [dedicated-bridge mode](docs/TCP-BRIDGE.md#hosting-the-app-with-its-own-bridge-dedicated-bridge-mode).

After you choose WebSocket Connect, the client remembers that intent: it reconnects after network loss, when returning to the foreground, and after refreshing the page. Choosing **Disconnect** disables this behavior, including across refreshes. It stays connected in a background tab or minimized window, so messages keep arriving; it only pauses when the browser actually suspends the page, or while the device is offline. On iOS it pauses whenever the page is hidden (iOS drops background connections anyway) and reconnects when you return. Retries back off while the server is unavailable. This does not keep iOS running while locked, and cannot make the browser retain HTTP Basic credentials; if you host the app and bridge behind a password, **[tools/web_sessions](tools/web_sessions/README.md)** is an optional nginx setup that keeps you signed in with a secure cookie.

### First steps once connected

1. **Set your display name** and click **Send Announce** — this tells the network how to reach you. Your address is under *Your Identity*. On first launch the app spends a few seconds (longer on a phone) computing a one-time announce stamp in the background. Announces wait until it's ready, because current Reticulum (RNS 1.6.2) drops unstamped announces.
2. **Wait for announces** — other nodes appear in the contact list and Nodes view as they announce.
3. **Open a conversation** — click a contact, type, hit Enter. Or add a contact directly from their QR code / contact card / destination hash via **+ Add / Share**.
4. **Back up your identity** — *Export Identity* saves your keys as a file. Treat it like a password; anyone with the file can impersonate you.

To browse NomadNet, open the **Browser** view and pick a node from the directory (or paste a node hash). A node the app hasn't heard yet is requested from the network automatically; if nothing answers, the page reports the node as unreachable.

Troubleshooting: *Settings → Diagnostics log* shows what the app is doing. On a busy hub, routine traffic from the whole network is hidden by default; tick **Show network traffic** to see every announce and path request too.

To share your current position, open a conversation and tap the **location pin** beside the attachment button. Allow browser location access, review the coordinates, reported accuracy and timestamp, optionally include a map link, then choose **Add to message** and **Send**. HTTPS is required. This requests one position only, never background tracking; no location is transmitted automatically. Opening the optional map link shares its coordinates with OpenStreetMap.

## Platform support

| Platform            | Web Bluetooth | Web Serial | WebSocket (TCP via bridge) | Works? |
|---------------------|---------------|------------|----------------------------|--------|
| Chrome Android      | Yes           | No         | Yes                        | Primary target |
| Chrome/Edge desktop | Yes           | Yes        | Yes                        | Dev and daily use |
| Brave desktop       | Yes           | Yes        | Yes                        | Works |
| Safari (iOS/macOS)  | No            | No         | Yes                        | WebSocket only |
| Firefox             | No            | No         | Yes                        | WebSocket only |

WebSocket works everywhere, which is the practical way to use the client from Safari, Firefox, or iOS. The LoRa-over-RNode paths need a browser with Web Bluetooth or Web Serial, and an HTTPS page (or `http://localhost`).

## What it does not do (yet)

- **No sending via propagation nodes**: offline messages are *retrieved* from a propagation node, but your own messages are only delivered directly, so the recipient must be reachable when you send (the app keeps retrying while it's open).
- **No inbound stamp requirement**: you can't require senders to stamp messages to you, and the app doesn't hand out tickets.
- **No multi-hop transport routing**: this is a leaf node, not a relay.
- Some NomadNet corners: partials (`p:` links and `{…}` includes) and RRC chat rooms aren't supported (the links say so instead of failing); no identify-on-connect for auth-gated pages.
- Codec2 voice messages can be downloaded but not played in the browser.
- **Stamped messages need LXMF 1.3 or newer**: message stamps use the LXMF 1.3.2 form, which LXMF 1.2 and older reject. This only affects peers on old software that also require a stamp.

## Privacy and security in brief

- Message content is end-to-end encrypted (Reticulum's standard ECDH + HKDF + AES-256-CBC + HMAC scheme, with forward-secrecy ratchets rotated at most every 30 minutes). Bridges, daemons, and relays only ever see encrypted packets.
- Your private keys live **unencrypted in the browser's IndexedDB**, and the exported identity file is unencrypted JSON — protect both like passwords.
- Reticulum metadata (destination hashes, your display name, announce timing) is visible to network observers by protocol design, even though content is not.
- Use `wss://` rather than `ws://` for any bridge connection beyond localhost.

Full trust model, protections, and limitations: **[docs/SECURITY.md](docs/SECURITY.md)**.

## For developers

- **[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)** — running from source (any static file server; no build step), architecture, module layout, diagnostic tools, implementation notes.
- **[docs/PROTOCOL_NOTES.md](docs/PROTOCOL_NOTES.md)** — the accumulated Reticulum / LXMF interop findings.
- **[CLAUDE.md](CLAUDE.md)** — scope rules and the implemented protocol surface.

## Related projects

- [reticulum-rnode](https://github.com/thatSFguy/reticulum-rnode) — the RNode firmware this client talks to.
- [reticulum-lora-repeater](https://github.com/thatSFguy/reticulum-lora-repeater) — a repeater node built on the same LoRa stack; also the firmware behind this repo's [flasher page](https://thatsfguy.github.io/reticulum-webclient/flasher.html).
- [markqvist/Reticulum](https://github.com/markqvist/Reticulum) — upstream Python Reticulum.
