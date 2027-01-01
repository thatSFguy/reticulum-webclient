// js/app.js — Main controller for the Reticulum web client.

'use strict';

import { encode as msgpackEncode, decode as msgpackDecodeFirst } from '@msgpack/msgpack';
import { RNode, hopsLabel, meshLinkState, meshLinkLabel, meshLinkDetail } from './rnode.js';
import { RnsdInterface } from './rnsd-interface.js';
import { toHex } from './kiss.js';
import { Identity, computeDestinationHash, computeNameHash, truncatedHash, sha256 } from './identity.js';
import { exportIdentityBackup, validateIdentityImport } from './identity-backup.js';
import { initLocationSharing } from './location-share.js';
import { ReconnectController } from './reconnect.js';
import { parsePacket, buildPacket, PACKET_ANNOUNCE, PACKET_DATA, PACKET_LINKREQ, PACKET_PROOF, DEST_SINGLE, DEST_LINK, DEST_PLAIN, HEADER_1, HEADER_2, TRANSPORT_BROADCAST, TRANSPORT_TRANSPORT, PACKET_TYPE_NAMES } from './reticulum.js';
import { parseAnnounce, validateAnnounce, buildAnnounce, extractDisplayName, parseLxmfAppData, parseDiscoveryAppData, concatBytes, arraysEqual } from './announce.js';
import { generateStamp, stampValid, destinationStampMaterial, pathRequestStampMaterial, buildPathRequestPayload, stampWorkblock, LXMF_STAMP_SIZE, DESTINATION_COST, DESTINATION_VALUE, LR_COST, PR_VALUE, PR_STAMP_TIMEOUT_MS, STAMPLENGTH } from './stamps.js';
import { encrypt, decrypt } from './crypto.js';
import { unpackMessage, unpackLinkMessage, verifyMessageSignature, packMessage, attachStamp, audioDescriptor } from './lxmf.js';
import { Link, LINK_ACTIVE, LINK_CLOSED, computePacketFullHash, keepaliveSeconds, STALE_FACTOR, BASE_MTU, resourceSdu } from './link.js';
import { lookupDestination } from './known-destinations.js';
import { ed25519 } from '@noble/curves/ed25519';
import { CTX_REQUEST, CTX_RESPONSE, NN_DEFAULT_PATH, buildRequest, parseResponse, responseToText, stripPageHeaders, parseLinkTarget } from './nomadnet.js';
import { PN_NAME, PN_GET_PATH, pnErrorName, pnResponseIsError, parsePnAppData, normalizeIdList, normalizeMessageBundle } from './propagation.js';
import { ResourceReceiver, ResourceSender, parseAdvertisement, CTX_RESOURCE, CTX_RESOURCE_ADV, CTX_RESOURCE_REQ, CTX_RESOURCE_HMU, CTX_RESOURCE_PRF, CTX_RESOURCE_ICL, CTX_RESOURCE_RCL } from './resource.js';
import { renderMicron } from './micron.js';
import { chooseImageTier, compressToTier, MAX_SINGLE_RESOURCE } from './image-quality.js';
import { qrcode } from '../lib/qrcode.js';

// The library's default stringToBytes truncates char codes to one byte;
// swap in real UTF-8 so non-ASCII display names survive the QR round-trip.
qrcode.stringToBytes = (s) => Array.from(new TextEncoder().encode(s));

// Reticulum packet context values relevant to link traffic
const CTX_NONE          = 0x00;
const CTX_PATH_RESPONSE = 0x0B;
const CTX_KEEPALIVE     = 0xFA;
const CTX_LINKIDENTIFY  = 0xFB;
const CTX_LINKCLOSE     = 0xFC;
const CTX_LRRTT         = 0xFE;
const CTX_LRPROOF       = 0xFF;

// Outbound message state machine. A row in IndexedDB with
// direction='outgoing' transitions through these states as the
// retry tick drives it forward.
const MSG_STATE_PENDING   = 'pending';    // queued, radio off or prior send failed
const MSG_STATE_SENDING   = 'sending';    // TX in flight right now
const MSG_STATE_SENT      = 'sent';       // TX completed, awaiting delivery receipt
const MSG_STATE_DELIVERED = 'delivered';  // inbound PROOF matched this packet hash
const MSG_STATE_FAILED    = 'failed';     // all retries exhausted

const MSG_MAX_ATTEMPTS = 5;        // upstream LXMRouter.MAX_DELIVERY_ATTEMPTS
// Wait-for-ack schedule, per transport class. Index is (attempts - 1): first
// entry is the wait after the 1st send, second after the 2nd retransmit, etc.
// The lora schedule must exceed the mesh's REAL proof round-trip (~3-8s over
// ALN with contention): the old flat 5s first-retry fired before the proof of
// a SUCCESSFUL delivery could return, so nearly every message was transmitted
// twice — doubling airtime on the slowest link in the system and queueing
// behind itself at the node. A retry below the real RTT isn't insurance, it's
// self-inflicted congestion (same lesson as the link-establishment patience).
const MSG_BACKOFF_BY_CLASS = {
  tcp:  [5000, 15000, 60000],
  lora: [12000, 30000, 90000],
};
function msgBackoffMs(index) {
  const sched = MSG_BACKOFF_BY_CLASS[announceClass(activeTransport)] || MSG_BACKOFF_BY_CLASS.tcp;
  return sched[Math.min(index, sched.length - 1)];
}
const MSG_RETRY_TICK_MS = 5000;

// ---- ALN/LoRa reliability knobs (2026-07-27 investigation §9) --------
// Ratchet rotation is TIME-gated, not per-announce. Rotating on every
// announce (with event bursts of 4 in 12s observed) churned past the
// ring faster than peers refresh their cached announce — their messages
// arrived encrypted to discarded keys: silent drop, no proof, sender
// retried forever. Upstream RNS rotates ~every 30 min; announces between
// rotations reuse the current ratchet (each announce is still unique via
// its random_hash, so transit dedupe does not eat them).
const RATCHET_ROTATE_MS = 30 * 60 * 1000;
// Minimum gaps between announce emissions: event bursts contend for the
// ALN node's single outbound SAR slot and starve real traffic.
const ANNOUNCE_MIN_GAP_MS = 60 * 1000;
const PATH_RESPONSE_MIN_GAP_MS = 5 * 1000;    // solicited — must fit inside the
                                              // requester's PATH_REQUEST_WAIT_MS
                                              // (5s) or their send stalls the
                                              // full window and goes out pathless
let lastAnnounceAt = 0;
let lastPathResponseAt = 0;
let lastRatchetRotateAt = (() => {
  try { return parseInt(localStorage.getItem('rlw.ratchetRotatedAt'), 10) || 0; }
  catch (_) { return 0; }
})();

// Tap-back reaction quick palette — same six emoji, in the same order, as
// reticulum-mobile-app's REACTION_PALETTE for cross-client consistency.
// This seeds the picker's top row until the user builds up their own
// recently-used set (which then takes precedence, most-recent first).
const REACTION_PALETTE = ['👍', '❤️', '😂', '😮', '😢', '🙏'];

// Extended reaction grid — the web stand-in for the mobile app's "＋"
// overflow into the full system emoji picker (no such thing in a browser).
// REACTION_CONTENT (SPEC §5.9.8) is arbitrary UTF-8, so nothing downstream
// cares which emoji is picked; this is purely a UI breadth choice.
const REACTION_PALETTE_FULL = [
  '👍', '👎', '❤️', '😂', '🤣', '😊', '😍', '😮',
  '😢', '😭', '😅', '😉', '🤔', '😡', '😴', '🤷',
  '🙏', '👏', '🤝', '💪', '🫡', '👀', '💯', '✅',
  '❌', '⭐', '🔥', '🎉', '🚀', '⚡', '🍻', '☠️',
];

// Recently used reactions, most-recent first (drives the picker's top
// row). Persisted in localStorage; a corrupt or missing value degrades to
// the default palette.
const RECENT_REACTIONS_KEY = 'rlw.recentReactions';
const RECENT_REACTIONS_MAX = 6;
function recentReactions() {
  try {
    const arr = JSON.parse(localStorage.getItem(RECENT_REACTIONS_KEY) || '[]');
    return Array.isArray(arr)
      ? arr.filter((e) => typeof e === 'string' && e.length).slice(0, RECENT_REACTIONS_MAX)
      : [];
  } catch (_) { return []; }
}
function recordRecentReaction(emoji) {
  try {
    const arr = [emoji, ...recentReactions().filter((e) => e !== emoji)]
      .slice(0, RECENT_REACTIONS_MAX);
    localStorage.setItem(RECENT_REACTIONS_KEY, JSON.stringify(arr));
  } catch (_) { /* private mode etc. — recents just don't persist */ }
}
import { openDatabase, saveIdentity, loadIdentity, saveContact, getContact, getAllContacts, deleteContact, deleteMessagesForContact, saveMessage, getMessages, getAllMessages, getMessageById, updateMessage, saveNode, getNode, getAllNodes, deleteNode, deleteNodes, deleteAllNodes, saveBookmark, getAllBookmarks, deleteBookmark, addHistory, deleteDatabase } from './store.js';

const $ = id => document.getElementById(id);

// Debounce: coalesce rapid calls into one, `wait` ms after the last.
// Used to keep per-keystroke search/filter handlers off the critical
// interaction→paint path — each keystroke just (re)arms the timer and
// returns immediately, so the browser paints without waiting for the
// (potentially heavy) list rebuild. Cuts keyboard INP on the search
// boxes. The heavy work runs once, in a later timer task.
function debounce(fn, wait) {
  let t = null;
  return function (...args) {
    if (t) clearTimeout(t);
    t = setTimeout(() => { t = null; fn.apply(this, args); }, wait);
  };
}

// Coalesced re-renders. Mesh announces arrive in bursts (a repeater
// dual-announces its lxmf + telemetry destinations back-to-back), and
// each one otherwise triggers a full list rebuild — renderNodesList
// also reads every node from IndexedDB. Left un-batched, that churns
// the main thread and blocks whatever interaction is in flight, which
// is what drives INP on unrelated targets (a nav tap or a click into
// the search box stalls behind an announce-driven render). Collapse a
// burst into a single render on the next animation frame. Names/refs
// are re-read from live state at render time, so nothing is lost.
let _activeView = null;        // set by switchView; gates background node renders
let _nodesDirty = false;       // announce arrived while Nodes view was hidden
let _nodesRenderQueued = false;
function scheduleRenderNodesList() {
  // The Nodes list (and its map) is only visible on the Nodes view.
  // While the user is elsewhere (composing a message, browsing NomadNet),
  // rebuilding it on every announce is pure background churn that steals
  // main-thread time from whatever they're doing. Defer it: mark dirty
  // and let switchView('nodes') refresh on entry.
  if (_activeView !== 'nodes') { _nodesDirty = true; return; }
  if (_nodesRenderQueued) return;
  _nodesRenderQueued = true;
  requestAnimationFrame(() => { _nodesRenderQueued = false; renderNodesList(); });
}
let _contactRenderQueued = false;
function scheduleRenderContactList() {
  if (_contactRenderQueued) return;
  _contactRenderQueued = true;
  requestAnimationFrame(() => { _contactRenderQueued = false; renderContactList(); });
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

// Sanity floor for "this is a real wall-clock timestamp": 2020-01-01
// UTC. Anything older almost certainly comes from a sender whose
// time.time() is seconds-since-boot because the device has no RTC.
const SANITY_TS_MIN_MS = Date.UTC(2020, 0, 1);

// Normalize an LXMF timestamp field to Unix ms. Upstream LXMF writes
// time.time() which is float seconds since epoch, but some encoders
// produce msgpack Timestamp extensions (which @msgpack/msgpack decodes
// to a JS Date) and some write integer milliseconds directly. Handle
// all three. Returns null if the value is absent or resolves to a
// pre-2020 wall-clock date, so callers can substitute receive time
// or hide the label.
function normalizeLxmfTimestamp(ts) {
  if (ts == null) return null;
  if (ts instanceof Date) {
    const ms = ts.getTime();
    return ms >= SANITY_TS_MIN_MS ? ms : null;
  }
  if (typeof ts === 'bigint') ts = Number(ts);
  if (typeof ts !== 'number' || !isFinite(ts)) return null;
  // Values above ~1e12 are already in milliseconds; below that they
  // are in seconds. The gap between plausible seconds (1.5e9–3e9)
  // and plausible ms (1.5e12–3e12) is wide enough to be unambiguous.
  const ms = ts > 1e12 ? ts : ts * 1000;
  return ms >= SANITY_TS_MIN_MS ? ms : null;
}

// Logging — declared early so error handlers can use it
function log(cls, msg) {
  const el = $('log');
  if (!el) { console.log(`[${cls}]`, msg); return; }
  // Follow new lines only while the view is already at (or near) the
  // bottom: if the user has scrolled up to read, leave them there.
  const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
  const div = document.createElement('div');
  if (cls) div.className = cls;
  const ts = new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
  div.textContent = `[${ts}] ${msg}`;
  el.appendChild(div);
  if (atBottom) el.scrollTop = el.scrollHeight;
  while (el.childNodes.length > 500) el.removeChild(el.firstChild);
}

// Routine background traffic — announces relayed from the whole network
// and path requests for other destinations. On a busy TCP hub that's
// dozens of lines a second, which buries everything else and pushes it out
// of the 500-line buffer. Logged only when "Show network traffic" is on.
const LOG_TRAFFIC_KEY = 'rlw.logTraffic';
let logTrafficOn = (() => { try { return localStorage.getItem(LOG_TRAFFIC_KEY) === '1'; } catch { return false; } })();
function logTraffic(cls, msg) {
  if (logTrafficOn) log(cls, msg);
}

// Global error handler — show errors in the visible log
window.addEventListener('error', (e) => {
  log('err', `JS error: ${e.message} (${e.filename}:${e.lineno})`);
});
window.addEventListener('unhandledrejection', (e) => {
  log('err', `Unhandled promise: ${e.reason?.message || e.reason}`);
});

let rnode = new RNode('ble');  // default; can be reassigned

// ---- State -----------------------------------------------------------

let myIdentity = null;     // Identity instance
let myDestHash = null;     // Our LXMF destination hash (16 bytes)
let contacts = new Map();  // hash_hex → { hash, publicKey, displayName, destHash, identity, favorite }
let activeContactHash = null;
// Unread baseline for the open thread, frozen at selectContact time: rows
// with a higher IDB id render with a "new" marker until the thread is next
// reopened. Infinity until a thread is opened (nothing marked). The
// persisted source of truth is contact.lastReadId — the highest message id
// the user has had on screen for that thread; the sidebar badge counts
// incoming rows above it.
let activeThreadBaselineId = Infinity;
// destHashHex of every contact we've exchanged a message with — drives the
// "Messages = favorites + conversations" filter (matches reticulum-mobile-app:
// the conversation list is message-history ∪ favorited messagable dests, not
// every announced identity).
const conversedHashes = new Set();
let nodeFilter = 'all';  // Nodes-view filter: all | messagable | contacts | nodes
let stagedAttachment = null;  // { fields, descriptor } pending until Send (allows a caption)
let replyingToMsg = null;  // stored message row the composer is replying to (SPEC §5.9.9)
let radioOn = false;
let links = new Map();     // hex link_id → Link instance (responder / incoming)
let initiatorLinks = new Map();  // hex link_id → { link, contact, resolve, reject, timer }
let lxmfNameHash = null;   // SHA256("lxmf.delivery")[:10], cached
let pathRequestDest = null;       // 16-byte dest hash of rnstransport.path.request (PLAIN dest)
const pathRequestDedup = new Set(); // "targetHex|tagHex" entries; bounded FIFO
const PATH_REQUEST_DEDUP_MAX = 256; // Cap on the dedup table; upstream caps at 32000 but a
                                    // leaf only sees requests for itself, so a small ring is fine
let announceTimer = null;  // setInterval handle for the periodic announce
let outboundRetryTimer = null;  // setInterval handle for the outbound retry tick
let activeTransport = null;  // 'ble' | 'serial' | 'ws' — set on connect; picks the announce cadence

// Periodic announce cadence, configurable per transport class in Settings.
// LoRa (BLE/Serial via RNode) is bandwidth-starved but must outpace transit-
// node path-table TTLs on a direct link, so it defaults faster. TCP (rnsd)
// rides the wider transport network, where the upstream manual's announce
// rate control commonly caps re-propagation at announce_rate_target = 3600
// (once/hour) — so announcing faster than hourly just gets dropped by relays.
// The manual: "it should generally not be necessary to announce any kind of
// destination more often than once every few hours... If you think you need to
// announce more often than once an hour, you're most likely doing something
// wrong." (reticulum.network/manual/interfaces.html#announce-rate-control)
// Stored in minutes under these keys.
const ANNOUNCE_INTERVAL_DEFAULTS = { lora: 5, tcp: 60 };  // minutes
const ANNOUNCE_INTERVAL_KEYS = { lora: 'rlw.announceMinsLora', tcp: 'rlw.announceMinsTcp' };
const ANNOUNCE_INTERVAL_MIN = 1;    // minutes — floor (keeps us above the 60s rate-limit cliff)
const ANNOUNCE_INTERVAL_MAX = 720;  // minutes — ceiling (12 h; covers the manual's ~6 h guidance)

// Which announce-interval class a transport id falls into.
// Link MTU we ask for / accept (SPEC §6.6): the Reticulum base MTU on every
// bearer. Never go below it. 228 was used on LoRa (v0.38.0 to v0.43.1) to keep
// parts inside one mesh frame, but peers do not expect it: the mobile app cuts
// Resources into fixed 464-byte parts, which we then rejected, so no image
// arrived; and RNS cannot even send a Resource advertisement over such a link.
// Mesh nodes split larger packets themselves.
const LINK_MTU = BASE_MTU;

function announceClass(transport) {
  return transport === 'ws' ? 'tcp' : 'lora';
}

// Configured announce interval (ms) for a class, falling back to the default
// when unset/invalid and clamped to [MIN, MAX].
function announceIntervalMs(cls) {
  let mins = ANNOUNCE_INTERVAL_DEFAULTS[cls];
  try {
    const raw = parseFloat(localStorage.getItem(ANNOUNCE_INTERVAL_KEYS[cls]));
    if (Number.isFinite(raw) && raw > 0) mins = raw;
  } catch (_) { /* private mode — use default */ }
  mins = Math.min(Math.max(mins, ANNOUNCE_INTERVAL_MIN), ANNOUNCE_INTERVAL_MAX);
  return mins * 60 * 1000;
}

// (Re)start the periodic announce timer for the active transport's class.
// Safe to call repeatedly — clears any existing timer first — so the Settings
// inputs can apply a new cadence live without a reconnect. Returns the chosen
// interval in ms.
function startAnnounceTimer() {
  if (announceTimer) clearInterval(announceTimer);
  const intervalMs = announceIntervalMs(announceClass(activeTransport));
  announceTimer = setInterval(() => {
    if (radioOn) {
      sendAnnounce().catch(e => log('info', `Periodic announce skipped: ${e.message}`));
    }
  }, intervalMs);
  return intervalMs;
}

// Contact-list filter state. Persists across reloads via localStorage so a
// user who pinned a few peers and toggled "Pinned only" doesn't have to
// redo it every session. The search term is per-session only — typing
// resets on reload, which matches the usual UX expectation for a search
// box.
let contactFilterPinnedOnly = (() => {
  try { return localStorage.getItem('rlw.filterPinned') === 'true'; }
  catch (_) { return false; }
})();
let contactSearchTerm = '';

// Per-interface routing state. Reset on disconnect — a different rnsd
// has a different identity hash and a different mesh topology. We do
// not persist these across sessions because the upstream identity is
// rediscovered passively from the next batch of announces, and stale
// path-table entries would only cause silent send failures.
//
// pathTable: destHashHex → { hops, lastSeen }. Built from received
// announces (lxmf and non-lxmf). Bounded FIFO.
//
// upstreamTransportId: the 16-byte identity hash of the rnsd we're
// directly connected to over the WS bridge. Required by SPEC §2.3:
// when we send to a destination > 1 hop away, the originator MUST
// emit HEADER_2 with the next-hop transport_id, otherwise the relay
// silently drops the packet. Learned from the transport_id field of
// inbound HEADER_2 packets (see trackPath). Note hop counts are NOT a
// reliable adjacency signal: SPEC §2.4 local_hops_delta lets an
// originator emit hops 2-7 instead of 0, so "hops==0 iff direct" only
// holds in one direction (a 0 still implies direct; direct doesn't
// imply 0).
//
// pendingPathRequests: destHashHex → resolver. The path-request
// preamble (SPEC §7.1, flows/send-opportunistic-lxmf.md step 4)
// blocks the send until either the path-response announce arrives
// or PATH_REQUEST_WAIT_MS elapses.
const pathTable = new Map();
const PATH_TABLE_MAX = 1000;
let upstreamTransportId = null;
const pendingPathRequests = new Map();
const PATH_REQUEST_WAIT_MS = 5000;

rnode._onLog = (msg) => log('info', msg);

// ---- Identity --------------------------------------------------------

async function initIdentity() {
  await openDatabase();

  const stored = await loadIdentity();
  myIdentity = new Identity();

  if (stored && stored.encPrivKey && stored.sigPrivKey) {
    await myIdentity.loadFromPrivateKeys(
      new Uint8Array(stored.encPrivKey),
      new Uint8Array(stored.sigPrivKey),
      stored.ratchetPrivKey ? new Uint8Array(stored.ratchetPrivKey) : null,
      stored.prevRatchets || []          // persisted retired-ratchet ring
    );
    log('ok', 'Identity loaded from storage');
    // One-time migration for identities saved before the ratchet
    // landed. Generating a ratchet is cheap and only touches the
    // identity row — it does NOT change encPrivKey, sigPrivKey,
    // publicKey, identity hash, or destination hash. The ratchet
    // is an additional keypair that coexists with the identity
    // X25519 key and is advertised in future announces.
    if (!myIdentity.ratchetPrivKey) {
      myIdentity.generateRatchet();
      await saveIdentity(myIdentity.exportPrivateKeys());
      log('info', 'Generated ratchet keypair for existing identity');
    }
  } else {
    await myIdentity.generate();
    await saveIdentity(myIdentity.exportPrivateKeys());
    log('ok', 'New identity generated and saved');
  }

  myDestHash = await computeDestinationHash('lxmf.delivery', myIdentity.hash);
  lxmfNameHash = await computeNameHash('lxmf.delivery');
  // PLAIN destination hash = SHA256(name_hash)[:16]. The well-known
  // value is 6b9f66014d9853faab220fba47d02761; peers send path? queries
  // here when they want to discover us. SPEC §7.2 requires every node
  // (incl. leaves) that owns the requested target to respond with a
  // path-response announce, otherwise peers can't message us once
  // their cached path expires.
  pathRequestDest = await truncatedHash(await computeNameHash('rnstransport.path.request'));
  // Start the one-time announce-stamp PoW now so it's usually ready
  // before the first announce goes out (SPEC §4.7).
  ensureDestStamp().catch(() => {});
  setMyAddress(toHex(myDestHash));
  log('info', `LXMF address: ${toHex(myDestHash)}`);

  // Load saved contacts. Drop every legacy record that does not have
  // a stored name_hash, because before the announce parser learned
  // to filter by name_hash we accepted announces from any destination
  // (telemetry beacons, heartbeats, auxiliary destinations on the
  // same identity as a real LXMF presence) and there is no reliable
  // way to tell which legacy rows were legitimate after the fact.
  // Anything genuine will get re-added on the next announce we hear
  // from its owner, this time with name_hash present and verified.
  // Records that DO carry a name_hash and don't match lxmf.delivery
  // are also dropped — same reason, just a different code path.
  const savedContacts = await getAllContacts();
  const expectedNameHashHex = toHex(lxmfNameHash);
  let purged = 0;
  for (const c of savedContacts) {
    const noNameHash = !c.nameHash;
    const wrongNameHash = c.nameHash && toHex(new Uint8Array(c.nameHash)) !== expectedNameHashHex;
    if (noNameHash || wrongNameHash) {
      await deleteMessagesForContact(c.hash);
      await deleteContact(c.hash);
      purged++;
      continue;
    }
    // Placeholder contacts (created from an inbound LXMF whose sender's
    // announce we'd never seen) carry an empty publicKey. They survive
    // reload because we know their LXMF dest hash, but they're not
    // replyable until handleAnnounce upgrades them with a real key.
    let identity = null;
    if (c.publicKey && c.publicKey.length > 0) {
      identity = new Identity();
      await identity.loadFromPublicKey(new Uint8Array(c.publicKey));
    }
    // destHash may be stored as array; fall back to decoding the hex hash field
    // for legacy records saved before destHash was persisted.
    const destHash = c.destHash ? new Uint8Array(c.destHash) : hexToBytes(c.hash);
    // Rehydrate ratchet pub if this contact was learned from a
    // ratchet-bearing announce. Missing on legacy rows; sendMessage
    // falls back to the identity X25519 key in that case.
    const ratchetPub = c.ratchetPub ? new Uint8Array(c.ratchetPub) : null;
    contacts.set(c.hash, { ...c, identity, destHash, ratchetPub });
  }
  if (purged > 0) {
    log('info', `Removed ${purged} legacy contact${purged === 1 ? '' : 's'} (no verifiable name_hash); valid LXMF peers will return on their next announce`);
  }
  // Seed the conversation set so the Messages filter knows which contacts
  // have history (one IDB read at startup; kept current on send/receive).
  // The same pass rebuilds the per-contact unread badge: incoming rows with
  // an id above the contact's persisted lastReadId are unread — so the
  // badge survives reloads instead of living only in memory.
  try {
    const perContactMaxId = new Map();
    for (const m of await getAllMessages()) {
      if (!m.contactHash) continue;
      conversedHashes.add(m.contactHash);
      perContactMaxId.set(m.contactHash,
        Math.max(perContactMaxId.get(m.contactHash) || 0, m.id || 0));
      const c = contacts.get(m.contactHash);
      if (c && c.lastReadId != null && m.direction === 'incoming' && (m.id || 0) > c.lastReadId) {
        c.unreadCount = (c.unreadCount || 0) + 1;
      }
    }
    // One-time migration: contacts saved before read-tracking existed have
    // no lastReadId. Treat their current history as read (a wall of stale
    // badges on upgrade would drown the signal) and persist the watermark.
    for (const [hash, c] of contacts) {
      if (c.lastReadId == null) {
        c.lastReadId = perContactMaxId.get(hash) || 0;
        await saveContact(serializeContact(c));
      }
    }
  } catch (_) { /* non-fatal */ }
  // Node-store retention pass — after conversedHashes is seeded (the
  // protection set derives from it) and before the first Nodes render.
  await pruneNodeStore();
  renderContactList();
  renderNodesList();
}

// ---- Packet handling -------------------------------------------------

async function onPacket(data, rssi, snr, meshHops = null) {
  const pkt = parsePacket(data);
  if (!pkt) {
    log('rx', `RX ${data.length}B RSSI=${rssi} SNR=${snr} (invalid header)`);
    return;
  }

  const hashHex = toHex(pkt.destHash).substring(0, 12);
  const hdrLabel = pkt.headerType === 0x01 ? ' H2' : '';
  // Announces and path requests are background traffic (see logTraffic),
  // except an announce answering one of our own pending path requests.
  // Every other packet is addressed to us or to one of our links.
  const isTraffic =
    (pkt.packetType === PACKET_ANNOUNCE && !pendingPathRequests.has(toHex(pkt.destHash))) ||
    (pathRequestDest && arraysEqual(pkt.destHash, pathRequestDest));
  (isTraffic ? logTraffic : log)('rx', `RX ${data.length}B RSSI=${rssi} SNR=${snr} hops=${pkt.hops}${meshHops ? ` mesh=${meshHops}` : ''}${hdrLabel} ${PACKET_TYPE_NAMES[pkt.packetType]} dest=${hashHex}...`);

  const rxInfo = { rssi, snr, hops: pkt.hops, meshHops, headerType: pkt.headerType };

  if (pkt.packetType === PACKET_ANNOUNCE) {
    await handleAnnounce(pkt, rssi);
  } else if (pkt.packetType === PACKET_DATA) {
    if (pkt.destType === DEST_LINK) {
      await handleLinkData(pkt, rxInfo);
    } else {
      await handleData(pkt, rxInfo);
    }
  } else if (pkt.packetType === PACKET_LINKREQ) {
    if (myDestHash && arraysEqual(pkt.destHash, myDestHash)) {
      await handleLinkRequest(pkt);
    } else {
      log('info', `  LINKREQUEST dest=${toHex(pkt.destHash).substring(0,16)}... (not for us)`);
    }
  } else if (pkt.packetType === PACKET_PROOF) {
    // PROOF types we care about, in order of specificity:
    //   1. LRPROOF (context=0xFF) addressed to one of our pending
    //      initiator links — route to that link's validateProof().
    //   2. PROOF with dest_type=LINK and context=CTX_NONE addressed
    //      to an active initiator link — this is a per-packet
    //      delivery receipt for a message we sent on that link.
    //      The packet hash sits in data[0:32], not the dest slot.
    //   3. Opportunistic delivery PROOF: dest_type=SINGLE (or PLAIN),
    //      dest_hash is the truncated packet hash of the sent packet.
    //      Matched by handleDeliveryProof against saved outgoing rows.
    if (pkt.context === CTX_LRPROOF) {
      await handleInitiatorLinkProof(pkt);
    } else if (pkt.context === CTX_RESOURCE_PRF) {
      // Proof that a Resource we SENT was received intact (§10.8).
      const prfLink = links.get(toHex(pkt.destHash));
      if (prfLink) prfLink.lastInbound = Date.now();
      prfLink?._resourceSender?.handleProof(pkt.payload);
    } else if (pkt.destType === DEST_LINK) {
      await handleLinkDeliveryProof(pkt);
    } else {
      await handleDeliveryProof(pkt);
    }
  }
}

rnode._onPacket = onPacket;
rnode._onMeshLink = onMeshLink;

// ---- Announce handling -----------------------------------------------

async function handleAnnounce(pkt, rssi) {
  // SPEC §4.5 ingress bounds (RNS >= 1.5.2 / 1.6): an announce frame over
  // the 500-byte MTU, or a HEADER_1 one without 16 bytes of headroom
  // (> 484), is a protocol violation; and the body must at least hold
  // public_key || name_hash || random_hash (84 bytes).
  if (pkt.raw.length > 500 || (pkt.headerType === HEADER_1 && pkt.raw.length > 484) || pkt.payload.length < 84) {
    log('info', `  (announce rejected: ${pkt.raw.length}-byte frame / ${pkt.payload.length}-byte body outside §4.5 bounds)`);
    return;
  }
  const announce = await parseAnnounce(pkt.payload, pkt.contextFlag, pkt.destHash);
  if (!announce) {
    log('info', '  (announce rejected: malformed or dest_hash mismatch)');
    return;
  }

  const idHash = toHex(announce.identityHash);

  // Filter by name_hash. The 10-byte name_hash field in the announce
  // identifies which application destination this announce belongs to;
  // we only want lxmf.delivery announces in our contact list. Repeater
  // telemetry beacons (rlr.telemetry), heartbeat destinations, and any
  // other non-LXMF destination produce signed-and-valid announces with
  // a different name_hash and previously polluted the contact list.
  // We still save them to the nodes store so the Nodes panel can show
  // what else is active on the mesh.
  if (!arraysEqual(announce.nameHash, lxmfNameHash)) {
    await handleNonLxmfAnnounce(announce, pkt, rssi);
    return;
  }

  // Display-name preservation. Minimal re-announces (no app_data, common
  // when relays trim or when bots auto-re-announce after handling a
  // message) carry no display name in the announce body, so the
  // extracted value is null. If we just fell straight through to the
  // idHash-prefix fallback we'd clobber a previously-saved real name
  // ("ratdeck1") with a hex prefix on every minimal re-announce, then
  // restore it on the next fat announce — visible UI churn.
  // Priority: extracted > existing > idHashPrefix.
  const lxmfData = parseLxmfAppData(announce.appData);
  const extracted = lxmfData.name;
  const destHashHexForExisting = toHex(announce.destHash || pkt.destHash);
  const existing = contacts.get(destHashHexForExisting)?.displayName;
  const displayName = extracted || existing || idHash.substring(0, 8);

  // Skip our own announce (rebroadcast by relay/repeater)
  if (myIdentity && idHash === toHex(myIdentity.hash)) {
    log('info', '  (own announce, ignoring)');
    return;
  }

  // Validate signature
  const valid = validateAnnounce(announce, pkt.destHash);
  (valid ? logTraffic : log)(valid ? 'ok' : 'err', `  Announce from "${displayName}" [${idHash.substring(0,12)}...] sig=${valid ? 'valid' : 'INVALID'}${describeAnnounceStamp(announce)}${lxmfData.stampCost ? ` msg-stamp-cost=${lxmfData.stampCost}` : ''}`);

  if (!valid) return;

  // Validated — track in the routing path table. SPEC §2.3 / §12.2:
  // sendMessage uses pathTable to choose HEADER_1 vs HEADER_2 framing;
  // upstreamTransportId is learned from the transport_id of inbound
  // HEADER_2 packets (see trackPath).
  trackPath(announce, pkt);

  // Store contact. Preserve user-controlled fields (pinned) from any
  // existing row — without this, every re-announce wipes the pin
  // because we'd construct a fresh contact object that doesn't carry
  // the field forward, then save it back to IDB. Don't preserve
  // `placeholder`: receiving a real announce IS the upgrade event,
  // so the row should drop the unannounced tag.
  const destHashBytes = announce.destHash || pkt.destHash;
  const destHashHex = toHex(destHashBytes);
  const existingContact = contacts.get(destHashHex);

  // Public-key-collision rejection (SPEC §4.5 step 4): first-announcer-wins.
  // Once a dest_hash is bound to a public key, refuse to replace that key
  // with a different one. The dest_hash check above already pins the key
  // cryptographically (dest_hash derives from identity_hash = SHA256(key)),
  // so a same-dest_hash/different-key announce implies a forgery attempt or
  // hash collision — drop it rather than overwrite the established identity.
  // A placeholder contact carrying no key yet is allowed to receive its first.
  if (existingContact?.publicKey?.length && !arraysEqual(announce.publicKey, existingContact.publicKey)) {
    log('err', `  Announce for ${destHashHex.substring(0,12)}... carries a different key — ignoring (first-announcer-wins)`);
    return;
  }

  const contact = {
    hash: destHashHex,
    identityHash: idHash,
    publicKey: Array.from(announce.publicKey),
    destHash: Array.from(destHashBytes),
    nameHash: Array.from(announce.nameHash),
    // If the announce carried a ratchet (context_flag=1), keep it
    // on the contact row so sendMessage can encrypt to it instead
    // of the long-term identity X25519 key. Falls back to the
    // identity key in sendMessage when this is null.
    // §7.3: an announce without a ratchet doesn't retire the one we know —
    // upstream keeps the last ratchet until it expires.
    ratchetPub: announce.ratchet ? Array.from(announce.ratchet) : (existingContact?.ratchetPub ? Array.from(existingContact.ratchetPub) : null),
    // SPEC §5.7.4: the PoW cost this peer requires on inbound LXMF
    // messages (null = none). §4.7/§6.1.1: the cost it wants on link
    // requests — only known when its announce stamp validated.
    stampCost: lxmfData.stampCost,
    lrCost: announce.stamp?.lrCost ?? null,
    displayName,
    userLabel: existingContact?.userLabel || null,
    pinned: !!existingContact?.pinned,
    favorite: !!existingContact?.favorite,
    lastReadId: existingContact?.lastReadId ?? 0,
    lastSeen: Date.now(),
    rssi,
  };

  const identity = new Identity();
  await identity.loadFromPublicKey(announce.publicKey);
  const ratchetPubBytes = announce.ratchet ? new Uint8Array(announce.ratchet)
    : (existingContact?.ratchetPub ? new Uint8Array(existingContact.ratchetPub) : null);
  contacts.set(destHashHex, {
    ...contact, identity, destHash: destHashBytes, ratchetPub: ratchetPubBytes,
    // In-memory only — an announce must not eat an unread badge.
    unreadCount: existingContact?.unreadCount || 0,
  });

  await saveContact(contact);
  scheduleRenderContactList();
  // Repeaters typically dual-announce an lxmf.delivery presence
  // AND a telemetry destination from the same identity. Re-render
  // the Nodes list so any matching telemetry beacon inherits this
  // contact's display name immediately.
  scheduleRenderNodesList();
}

// ---- Non-LXMF announce handling (Nodes panel) ------------------------

// Repeater telemetry beacons, heartbeats, auxiliary destinations, and
// anything else on the mesh that is NOT lxmf.delivery. We keep these
// out of the Messages contact list but track them in a separate store
// so the Nodes panel can show what else is active.
async function handleNonLxmfAnnounce(announce, pkt, rssi) {
  const idHash = toHex(announce.identityHash);

  // Skip our own echoed announces — noisy and never useful.
  if (myIdentity && idHash === toHex(myIdentity.hash)) return;

  // Validate the Ed25519 signature before trusting anything in this
  // announce (SPEC §4.5 step 2). Non-LXMF announces feed trackPath (and
  // thus upstream rnsd identity learning) and the Nodes panel; an
  // unverified announce lets an attacker forge a service/telemetry beacon
  // to poison the path table or inject bogus map nodes. parseAnnounce has
  // already confirmed the dest_hash derives from this key (§4.5 step 3).
  const valid = validateAnnounce(announce, pkt.destHash);
  if (!valid) {
    log('err', `  Non-LXMF announce from ${idHash.substring(0,12)}... sig=INVALID — ignoring`);
    return;
  }

  // Track in pathTable, which also feeds upstream-identity learning
  // from the HEADER_2 transport_id channel (see trackPath).
  trackPath(announce, pkt);

  const destHashBytes = announce.destHash || pkt.destHash;
  const destHashHex = toHex(destHashBytes);
  const nameHashHex = toHex(announce.nameHash);

  // Try to decode the app_data for display. For rlr.telemetry these
  // are semicolon-delimited key=value strings like
  //   bat=3952;up=30;hpf=90720;...;lat=43.16;lon=-85.65;msl=280
  // For heartbeats or other destinations we may just get a name.
  // extractDisplayName already returns a usable string for both.
  // Identify the service from the 10-byte name_hash so the UI can
  // show "rlr.telemetry" etc. instead of the raw hex.
  const known = lookupDestination(announce.nameHash);

  // Service-specific app_data that is NOT a display name: interface
  // discovery (§4.8, binary info map — would render as garbage) and the
  // blackhole publisher (§12.7, no app_data of its own).
  let displayName, lat = NaN, lon = NaN, telemetry = null;
  if (known?.name === 'rnstransport.discovery.interface') {
    const d = parseDiscoveryAppData(announce.appData);
    const where = d?.reachableOn ? ` @ ${d.reachableOn}${d.port ? ':' + d.port : ''}` : '';
    displayName = d?.encrypted ? 'Discoverable interface (private network)'
      : d ? `${d.name || 'Interface'}${d.type ? ` · ${d.type}` : ''}${where}` : 'Discoverable interface';
    if (d && d.lat != null && d.lon != null) { lat = d.lat; lon = d.lon; }
  } else if (known?.name === 'rnstransport.info.blackhole') {
    displayName = `Blackhole list · ${idHash.substring(0, 8)}`;
  } else {
    displayName = extractDisplayName(announce.appData) || `${nameHashHex.substring(0, 8)} / ${idHash.substring(0, 8)}`;
    // Parse telemetry out of displayName so nodes that carry lat/lon
    // in their key=value payload can be plotted on the map.
    telemetry = parseTelemetry(displayName);
    lat = telemetry ? parseFloat(telemetry.lat) : NaN;
    lon = telemetry ? parseFloat(telemetry.lon) : NaN;
  }

  const node = {
    hash: destHashHex,
    identityHash: idHash,
    nameHash: Array.from(announce.nameHash),
    appName: known ? known.name : null,
    appLabel: known ? known.label : null,
    displayName,
    // Persist the 64-byte public key so the NomadNet browser can open a
    // Link to nomadnetwork.node destinations (it needs the Ed25519 half to
    // verify the LRPROOF). The signature was already validated above.
    publicKey: Array.from(announce.publicKey),
    telemetry: telemetry || null,
    lat: Number.isFinite(lat) ? lat : null,
    lon: Number.isFinite(lon) ? lon : null,
    appDataHex: toHex(announce.appData),
    // §4.7/§6.1.1 link-request cost (NomadNet nodes, propagation nodes).
    lrCost: announce.stamp?.lrCost ?? null,
    // Hop count of the announce that produced this row — ranks propagation
    // nodes by distance (pnPickNode).
    hops: Number.isFinite(pkt.hops) ? pkt.hops : null,
    lastSeen: Date.now(),
    rssi,
  };
  // Preserve a user-assigned local nickname across re-announces (local-only).
  const existingNode = await getNode(destHashHex);
  node.userLabel = existingNode?.userLabel || null;
  await saveNode(node);

  // Retention trigger: startup pruning alone can't bound a long-running
  // session on a busy mesh, so re-check every 250 genuinely NEW rows
  // (upserts of known nodes don't count). Fire-and-forget — never block
  // the announce path on an IDB sweep.
  if (!existingNode && ++newNodesSincePrune >= 250) {
    newNodesSincePrune = 0;
    pruneNodeStore().catch(() => { /* logged inside */ });
  }

  const serviceLabel = known ? ` (${known.name})` : '';
  const coordsLabel = node.lat != null ? ` (lat=${node.lat.toFixed(4)}, lon=${node.lon.toFixed(4)})` : '';
  logTraffic('info', `  Non-LXMF announce from ${idHash.substring(0, 12)}...${serviceLabel} → Nodes panel${coordsLabel}`);
  scheduleRenderNodesList();

  // A propagation node announcing is the "mailbox reachable" signal —
  // refresh the sync UI and maybe kick an auto-sync (SPEC §5.8 flow step 1).
  if (known?.name === PN_NAME) pnOnAnnounce();
}

// ---- Node-store retention --------------------------------------------
// The nodes store is otherwise unbounded (one row per unique announced
// destination, upserted forever), and several code paths full-scan it, so
// on a busy mesh it becomes a slow-creep storage and performance cost.
// Policy: cap at NODE_STORE_CAP rows, pruning oldest lastSeen first.
// Never pruned: nodes tied to a conversation — rows whose destination or
// identity hash matches a contact we've exchanged messages with (either
// direction), so a peer's telemetry/nomadnet destinations survive as long
// as the conversation does. Pruned nodes reappear on their next announce.
const NODE_STORE_CAP = 5000;
let newNodesSincePrune = 0;

async function pruneNodeStore() {
  let all;
  try { all = await getAllNodes(); } catch (_) { return; }
  if (all.length <= NODE_STORE_CAP) return;

  // Protection set: dest hashes of conversed contacts plus their identity
  // hashes (a node row carries the same identityHash when it's another
  // destination announced by the same peer identity).
  const protectedHashes = new Set();
  for (const h of conversedHashes) {
    protectedHashes.add(h);
    const idHash = contacts.get(h)?.identityHash;
    if (idHash) protectedHashes.add(idHash);
  }
  // Bookmarked NomadNet nodes too (url = "<32-hex dest>:<path>"): on a busy
  // hub hundreds of rows churn out every few minutes, and losing a
  // bookmarked node's key means the browser has to fetch it again.
  try {
    for (const b of await getAllBookmarks()) {
      const h = String(b.url || '').slice(0, 32).toLowerCase();
      if (/^[0-9a-f]{32}$/.test(h)) protectedHashes.add(h);
    }
  } catch (_) { /* bookmarks unavailable — protect conversations only */ }

  const candidates = all
    .filter((n) => !protectedHashes.has(n.hash) && !protectedHashes.has(n.identityHash))
    .sort((a, b) => (a.lastSeen || 0) - (b.lastSeen || 0));
  const victims = candidates.slice(0, all.length - NODE_STORE_CAP);
  if (victims.length === 0) return;

  try {
    await deleteNodes(victims.map((n) => n.hash));
  } catch (e) {
    log('err', `Node retention prune failed: ${e.message}`);
    return;
  }
  log('info', `Node retention: pruned ${victims.length} oldest node${victims.length === 1 ? '' : 's'} (store held ${all.length}, cap ${NODE_STORE_CAP}, ${all.length - candidates.length} conversation/bookmark rows protected)`);
  scheduleRenderNodesList();
}

// Parse a `key=value;key=value;...` telemetry string into an object.
// Returns null for strings that are not key/value telemetry so callers
// can fall back to a raw-label path. Tolerant of whitespace, trailing
// semicolons, and values that contain additional `=` signs.
function parseTelemetry(s) {
  if (!s || typeof s !== 'string') return null;
  if (!s.includes('=') || !s.includes(';')) {
    // Single-pair strings like `key=value` with no semicolons still
    // count; reject anything without an `=` outright.
    if (!s.includes('=')) return null;
  }
  const out = {};
  let hits = 0;
  for (const pair of s.split(';')) {
    if (!pair.trim()) continue;
    const eq = pair.indexOf('=');
    if (eq <= 0) continue;
    const k = pair.substring(0, eq).trim();
    const v = pair.substring(eq + 1).trim();
    if (!k) continue;
    out[k] = v;
    hits++;
  }
  return hits > 0 ? out : null;
}

// Backfill telemetry/lat/lon and the service-name lookup on node rows
// that were saved before those features landed. Mutates and returns
// the row.
function enrichNode(n) {
  if (!n) return n;
  if (!n.appName && n.nameHash) {
    const known = lookupDestination(n.nameHash);
    if (known) {
      n.appName = known.name;
      n.appLabel = known.label;
    }
  }
  if (!n.telemetry && !(n.lat != null && n.lon != null)) {
    const tel = parseTelemetry(n.displayName);
    if (tel) {
      n.telemetry = tel;
      const lat = parseFloat(tel.lat);
      const lon = parseFloat(tel.lon);
      if (Number.isFinite(lat) && Number.isFinite(lon)) {
        n.lat = lat;
        n.lon = lon;
      }
    }
  }
  return n;
}

// Look up a human-readable node name for this identity by checking
// the contacts list. Repeater firmware (e.g. reticulum-lora-repeater)
// typically broadcasts both a telemetry destination AND an
// lxmf.delivery presence destination from the same identity. The
// lxmf.delivery one carries the configured display_name, which
// becomes a contact entry; we reuse that here so the matching
// telemetry beacon shows up as "Rptr-HFsolar5" instead of just a
// service label.
function nodeNameFromContacts(identityHashHex) {
  if (!identityHashHex) return null;
  for (const c of contacts.values()) {
    if (c.identityHash === identityHashHex) return c.displayName;
  }
  return null;
}

// Human-friendly one-liner for a node row. Preference order for the
// header prefix: contact-matched node name → matched service label
// → "Telemetry" placeholder. Telemetry beacons get a summarised
// "BAT / UP / coords" tail so the list stays readable.
function nodeDisplayLabel(n) {
  // A user-assigned local nickname wins over everything (local-only).
  if (n.userLabel) return n.userLabel;
  const nodeName = nodeNameFromContacts(n.identityHash);
  if (n.telemetry) {
    const bits = [];
    if (n.telemetry.bat) {
      const mv = parseInt(n.telemetry.bat, 10);
      if (Number.isFinite(mv)) bits.push(`${(mv / 1000).toFixed(2)} V`);
      else bits.push(`bat ${n.telemetry.bat}`);
    }
    if (n.telemetry.up) bits.push(`up ${n.telemetry.up}`);
    if (n.lat != null && n.lon != null) {
      bits.push(`${n.lat.toFixed(3)}, ${n.lon.toFixed(3)}`);
    }
    const prefix = nodeName || n.appLabel || 'Telemetry';
    return `${prefix} · ${bits.join(' · ') || 'no fields'}`;
  }
  if (nodeName) return nodeName;
  if (n.appLabel) return n.appLabel;
  return n.displayName || '(unknown)';
}

// Cap on rows painted into the Nodes list at once. A busy mesh
// accumulates hundreds of announcing destinations; building that many
// DOM rows (each with an Intl date format) on every announce/keystroke
// is what drove Nodes-view INP to ~2s. We render the most-recent CAP
// matches and note the remainder — the search box reaches the rest.
// 100 is well beyond what fits a sidebar viewport, and keeps the
// worst-case repaint (a keystroke that still matches everything) small
// enough to stay under the INP "good" threshold.
const NODE_RENDER_CAP = 100;

// Cached, enriched, pre-sorted entry list from the last data refresh.
// The search box re-paints from this without touching IndexedDB.
let _nodeEntries = null;              // null = load failed / not yet loaded
let _nodeEntriesError = '';
// hash → ref for the currently painted rows (click delegation lookup).
let _nodeRefByHash = new Map();
let _nodesListDelegated = false;

// Data refresh: read every node from IndexedDB, enrich, refresh the map,
// and rebuild the cached entry list. Expensive (IDB + Leaflet markers),
// so this runs only on real data changes (announces, add/remove/rename),
// never on a keystroke. Does NOT touch the list DOM — call paintNodesList
// for that.
async function refreshNodesData() {
  let nodes;
  try {
    nodes = await getAllNodes();
  } catch (e) {
    _nodeEntries = null;
    _nodeEntriesError = e.message;
    return;
  }
  nodes.forEach(enrichNode);
  // The map always reflects every located non-LXMF node, independent of the
  // list filter chosen below.
  updateMapMarkers(nodes);

  // Unified discovery list: LXMF peers (contacts) + non-LXMF nodes, narrowed
  // by the active filter (mirrors reticulum-mobile-app's single Nodes list).
  const entries = [];
  if (nodeFilter === 'messagable' || nodeFilter === 'contacts' || nodeFilter === 'all') {
    for (const [hash, c] of contacts) {
      if (nodeFilter === 'contacts' && !c.favorite) continue;
      entries.push({
        kind: 'contact', hash, name: c.userLabel || c.displayName || shortFingerprint(hash),
        service: 'lxmf.delivery', rssi: c.rssi, lastSeen: c.lastSeen,
        favorite: !!c.favorite, located: false, ref: { kind: 'contact', hash },
      });
    }
  }
  if (nodeFilter === 'nodes' || nodeFilter === 'all') {
    for (const n of nodes) {
      entries.push({
        kind: 'node', hash: n.hash, name: nodeDisplayLabel(n),
        service: n.appName || 'node', rssi: n.rssi, lastSeen: n.lastSeen,
        favorite: false, located: n.lat != null && n.lon != null, ref: { kind: 'node', node: n },
      });
    }
  }
  entries.sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0));
  // Precompute a lowercased search haystack once per entry so filtering
  // on each keystroke is a plain string scan (no textContent / toLowerCase).
  for (const e of entries) e.hay = `${e.name} ${e.hash} ${e.service}`.toLowerCase();
  _nodeEntries = entries;
  _nodeEntriesError = '';
}

function nodeRowHtml(e) {
  const ts = e.lastSeen ? new Date(e.lastSeen).toLocaleString() : '(unknown)';
  const rssi = (typeof e.rssi === 'number') ? `${e.rssi} dBm` : 'n/a';
  const geo = e.located ? ' <span class="node-geo-dot" title="Has coordinates">●</span>' : '';
  const fav = e.favorite ? ' <span class="contact-star" title="Contact">★</span>' : '';
  return `<div class="node-row" data-hash="${e.hash}">
       <div class="node-row-top">
         <div class="node-row-id">
           <span class="node-avatar" style="background:${avatarColor(e.hash)}">${escapeHtml(initialsFor(e.name))}</span>
           <span class="node-name">${escapeHtml(e.name)}${fav}${geo}</span>
         </div>
         <span class="node-chevron">›</span>
       </div>
       <div class="node-meta">
         <span>${escapeHtml(e.service)}</span>
         <span><code>${shortFingerprint(e.hash)}</code></span>
         <span>RSSI ${rssi}</span>
         <span>${ts}</span>
       </div>
     </div>`;
}

// Paint the cached entries into the DOM: filter by the search term, cap
// the row count, and write in a single innerHTML assignment. Cheap enough
// to run on every (debounced) keystroke — no IDB, no map, no per-row
// listeners (one delegated click handler on the container).
function paintNodesList() {
  const list = $('nodes-list');
  if (!list) return;

  if (_nodeEntries === null) {
    list.innerHTML = `<div class="err">Could not load nodes: ${escapeHtml(_nodeEntriesError)}</div>`;
    return;
  }

  if (!_nodesListDelegated) {
    list.addEventListener('click', (ev) => {
      const row = ev.target.closest('.node-row');
      if (!row) return;
      const ref = _nodeRefByHash.get(row.dataset.hash);
      if (ref) openDestDetail(ref);
    });
    _nodesListDelegated = true;
  }

  const term = ($('nodes-search')?.value || '').trim().toLowerCase();
  const matches = term ? _nodeEntries.filter((e) => e.hay.includes(term)) : _nodeEntries;

  if (matches.length === 0) {
    const labels = {
      messagable: 'No messagable peers seen yet.',
      contacts: 'No Contacts yet — tap a peer and choose Add Contact.',
      nodes: 'No non-LXMF nodes seen yet.',
      all: 'Nothing seen on the mesh yet. Announces will appear here.',
    };
    const msg = term ? `No nodes match "${escapeHtml(term)}"` : (labels[nodeFilter] || labels.all);
    list.innerHTML = `<div class="nodes-empty">${msg}</div>`;
    _nodeRefByHash = new Map();
    return;
  }

  const shown = matches.length > NODE_RENDER_CAP ? matches.slice(0, NODE_RENDER_CAP) : matches;
  const refs = new Map();
  let html = '';
  for (const e of shown) {
    refs.set(e.hash, e.ref);
    html += nodeRowHtml(e);
  }
  if (matches.length > shown.length) {
    html += `<div class="nodes-more">Showing ${shown.length} of ${matches.length} — search to narrow the list.</div>`;
  }
  list.innerHTML = html;
  _nodeRefByHash = refs;
}

// Full refresh + paint. Existing callers (announces, add/remove/rename,
// filter chips) keep calling this and get up-to-date data.
async function renderNodesList() {
  await refreshNodesData();
  paintNodesList();
}

// Client-side filter for a sidebar list: hide rows whose text / hash /
// url don't contain the search term. Re-applied after each re-render so
// the filter survives list refreshes.
function applyListFilter(containerId, rowSelector, inputId) {
  const term = ($(inputId)?.value || '').trim().toLowerCase();
  const container = $(containerId);
  if (!container) return;
  container.querySelectorAll(rowSelector).forEach((row) => {
    const hay = `${row.textContent} ${row.dataset.hash || ''} ${row.dataset.url || ''}`.toLowerCase();
    row.style.display = (!term || hay.includes(term)) ? '' : 'none';
  });
}

// ---- Nodes map (Leaflet, lazy-loaded) --------------------------------

let leafletLib = null;          // cached reference to the loaded L module
let nodesMap = null;             // L.Map instance, created on first view visit
let nodesTileLayer = null;       // active tile layer
let nodeMarkers = new Map();     // hash_hex → L.Marker

// Dynamically import Leaflet from the self-hosted bundle on first use.
// On a box where the file can't load this will reject; callers swallow
// that so the list still works and the map stays as the placeholder.
async function ensureLeaflet() {
  if (leafletLib) return leafletLib;
  // Leaflet's stylesheet is only needed once the map is actually shown.
  // Loading it here (instead of a render-blocking <link> in <head>) keeps
  // it off the initial critical path — it was delaying first paint / LCP
  // for a view most sessions never open. Inject once, before map layout.
  if (!document.getElementById('leaflet-css')) {
    await new Promise((resolve) => {
      const link = document.createElement('link');
      link.id = 'leaflet-css';
      link.rel = 'stylesheet';
      link.href = 'lib/leaflet.css';
      link.onload = link.onerror = resolve;   // proceed either way
      document.head.appendChild(link);
    });
  }
  const mod = await import('../lib/leaflet.js');
  leafletLib = mod.default || mod;
  return leafletLib;
}

// Create the map on the Nodes view's container the first time the
// user opens the tab. Leaflet needs a container with a non-zero size
// to lay out, which is why this runs after the view is activated.
async function initNodesMap() {
  if (nodesMap) return nodesMap;
  const container = $('nodes-map');
  if (!container) return null;
  let L;
  try {
    L = await ensureLeaflet();
  } catch (e) {
    log('info', `Map unavailable (Leaflet load failed): ${e.message}`);
    return null;
  }
  nodesMap = L.map(container, {
    worldCopyJump: true,
    zoomControl: true,
  }).setView([20, 0], 2);
  nodesTileLayer = L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
    attribution: '© OpenStreetMap contributors',
    maxZoom: 19,
  }).addTo(nodesMap);
  // Paint any existing nodes from storage into the fresh map.
  try {
    const rows = (await getAllNodes()).map(enrichNode);
    updateMapMarkers(rows);
  } catch (_) { /* empty store is fine */ }
  return nodesMap;
}

// Sync markers with the given enriched node list. Called from
// renderNodesList every time the list changes and from initNodesMap
// on first creation. Safe to call when Leaflet is not yet loaded —
// it no-ops until the map exists.
function updateMapMarkers(rows) {
  if (!nodesMap || !leafletLib) return;
  const L = leafletLib;
  const seen = new Set();
  const pts = [];
  for (const n of rows) {
    if (n.lat == null || n.lon == null) continue;
    seen.add(n.hash);
    pts.push([n.lat, n.lon]);
    let marker = nodeMarkers.get(n.hash);
    if (!marker) {
      marker = L.marker([n.lat, n.lon]).addTo(nodesMap);
      nodeMarkers.set(n.hash, marker);
    } else {
      marker.setLatLng([n.lat, n.lon]);
    }
    marker.bindPopup(nodePopupHtml(n), { closeButton: true });
  }
  // Drop stale markers for nodes that disappeared.
  for (const [hash, marker] of nodeMarkers) {
    if (!seen.has(hash)) {
      nodesMap.removeLayer(marker);
      nodeMarkers.delete(hash);
    }
  }
  // Auto-fit to visible markers exactly once — the first render that
  // has at least one marker. After that we leave the viewport alone
  // so incoming announces don't yank the user's view around every
  // few seconds.
  if (pts.length > 0 && !nodesMap._autoFitDone) {
    nodesMap.fitBounds(pts, { padding: [48, 48], maxZoom: 13 });
    nodesMap._autoFitDone = true;
  }
}

// Popup markup for a node — reuses the same fields as the list row
// with the full telemetry object dumped below for detail.
function nodePopupHtml(n) {
  const rows = [];
  rows.push(`<div class="popup-title">${escapeHtml(nodeDisplayLabel(n))}</div>`);
  rows.push(`<div class="popup-sub">${n.hash.substring(0, 24)}…</div>`);
  const nodeName = nodeNameFromContacts(n.identityHash);
  if (nodeName) {
    rows.push(`<div class="popup-kv"><span class="popup-kv-key">name</span><span>${escapeHtml(nodeName)}</span></div>`);
  }
  if (n.identityHash) {
    rows.push(`<div class="popup-kv"><span class="popup-kv-key">node</span><span>${n.identityHash.substring(0, 16)}…</span></div>`);
  }
  if (n.appName) {
    rows.push(`<div class="popup-kv"><span class="popup-kv-key">service</span><span>${escapeHtml(n.appName)}</span></div>`);
  }
  if (n.telemetry) {
    for (const [k, v] of Object.entries(n.telemetry)) {
      rows.push(`<div class="popup-kv"><span class="popup-kv-key">${escapeHtml(k)}</span><span>${escapeHtml(v)}</span></div>`);
    }
  }
  if (typeof n.rssi === 'number') {
    rows.push(`<div class="popup-kv"><span class="popup-kv-key">rssi</span><span>${n.rssi} dBm</span></div>`);
  }
  if (n.lastSeen) {
    const ts = new Date(n.lastSeen).toLocaleString();
    rows.push(`<div class="popup-kv"><span class="popup-kv-key">seen</span><span>${escapeHtml(ts)}</span></div>`);
  }
  return rows.join('');
}

// Pan and zoom to a node, open its popup, and highlight the matching
// list row briefly. Called when a list row is clicked.
function focusNodeOnMap(hash) {
  if (!nodesMap) return;
  const marker = nodeMarkers.get(hash);
  if (!marker) return;
  nodesMap.setView(marker.getLatLng(), Math.max(nodesMap.getZoom(), 12), { animate: true });
  marker.openPopup();
  document.querySelectorAll('.node-row.highlighted').forEach(el => el.classList.remove('highlighted'));
  const row = document.querySelector(`.node-row[data-hash="${hash}"]`);
  if (row) row.classList.add('highlighted');
}

// ---- Data packet handling (incoming messages) -------------------------

async function handleData(pkt, rxInfo) {
  // Path-request DATA addressed to the well-known rnstransport.path.request
  // PLAIN destination — handle before the addressed-to-us check, since the
  // dest hash is the path-request service, not our LXMF address.
  if (pathRequestDest && arraysEqual(pkt.destHash, pathRequestDest)) {
    await handlePathRequest(pkt);
    return;
  }

  const incomingHex = toHex(pkt.destHash);
  const ourHex = myDestHash ? toHex(myDestHash) : '(none)';
  const matches = myDestHash && arraysEqual(pkt.destHash, myDestHash);

  log(matches ? 'ok' : 'info',
    `  DATA dest=${incomingHex.substring(0,16)}...  (ours=${ourHex.substring(0,16)}...)  ${matches ? 'MATCH' : 'no match'}`
  );

  if (!matches) return;

  log('info', '  Packet addressed to us — attempting decrypt...');

  // Try the current ratchet, then the persisted retired-ratchet ring
  // (senders on a stale announce — the normal case on a slow mesh —
  // encrypt to a key we've already rotated past), then the long-term
  // identity X25519 key for senders with no ratchet cached at all.
  // Declared outside the try — the catch logs how many keys were tried.
  const candidatePrivs = [
    myIdentity.ratchetPrivKey,
    ...myIdentity.prevRatchets,
    myIdentity.encPrivKey,
  ].filter(Boolean);

  let plaintext;
  try {
    plaintext = await decrypt(pkt.payload, candidatePrivs, myIdentity.hash);
  } catch (e) {
    // NO proof on decrypt failure — upstream Transport.inbound only proves
    // when Destination.receive() returned true, and receive() returns false
    // when every key fails. Proving undecryptable bytes would mark the
    // message DELIVERED on the sender while the user never sees it: silent
    // loss. The sender retrying is the CORRECT outcome here — with the
    // ratchet ring + long-term fallback above, a failure means a genuinely
    // wrong key, and a retry after our next announce can succeed.
    // On HMAC failure, log enough context to diagnose a stale-cache
    // scenario: the sender's ephemeral pubkey (visible on the wire)
    // plus the first bytes of OUR current pubkeys so the user can
    // tell if Sideband encrypted to a ratchet we no longer have.
    const ephPubHex = pkt.payload.length >= 32 ? toHex(pkt.payload.subarray(0, 32)).substring(0, 16) : '(short)';
    const ratchetPubPrefix = myIdentity.ratchetPubKey ? toHex(myIdentity.ratchetPubKey).substring(0, 16) : '(none)';
    const encPubPrefix = myIdentity.encPubKey ? toHex(myIdentity.encPubKey).substring(0, 16) : '(none)';
    log('err', `  Decrypt failed: ${e.message}`);
    log('info', `    sender eph pub: ${ephPubHex}...`);
    log('info', `    our ratchet pub: ${ratchetPubPrefix}... enc pub: ${encPubPrefix}...`);
    log('info', `    tried ${candidatePrivs.length} key(s). If sender has a stale contact, send an announce and ask them to retry.`);
    return;
  }

  // Decrypt succeeded — send the opportunistic delivery PROOF now, BEFORE
  // parsing the LXMF body (upstream order: LXMRouter.delivery_packet proves
  // first, then parses async). A malformed body still proves, because
  // "delivered" means decrypted-and-authenticated, not parsed.
  try {
    const packetHash  = await computePacketFullHash(pkt);
    const signature   = ed25519.sign(packetHash, myIdentity.sigPrivKey);
    const proofPacket = buildPacket({
      headerType: HEADER_1,
      destType:   DEST_SINGLE,
      packetType: PACKET_PROOF,
      destHash:   packetHash.subarray(0, 16),
      context:    0x00,
      payload:    signature,
    });
    await rnode.sendPacket(proofPacket);
    log('info', `  Opportunistic PROOF sent, dest=${toHex(packetHash.subarray(0, 16))}`);
  } catch (e) {
    log('info', `  Proof send failed: ${e.message}`);
  }

  try {
    const msg = await unpackMessage(plaintext, myDestHash);
    await dispatchIncomingMessage(msg, rxInfo);
  } catch (e) {
    log('err', `  Parse failed after successful decrypt: ${e.message}`);
  }
}

// Update pathTable from a received announce, and learn upstream
// transport_id from inbound HEADER_2 packets.
//
// SPEC §2.3: when sending to a destination > 1 hop away, the
// originator MUST emit HEADER_2 with the next-hop transport_id.
// pathTable lets us know hops; upstreamTransportId lets us know
// which identity to insert.
//
// SPEC §2.4: hop counts are informational only. Transit relays
// increment hops, but the local_hops_delta privacy option (RNS >=
// 1.3.7) makes originators emit a random 2-7 instead of 0 and rewrite
// their announces to HEADER_2 — so receivers MUST NOT infer
// originator-adjacency or exact path length from the hops byte. Our
// routing rule only branches on hops >= 1, which stays correct under
// inflation (a delta-enabled direct peer routes via upstream, which
// still delivers).
function trackPath(announce, pkt) {
  const destHashHex = toHex(announce.destHash || pkt.destHash);
  pathTable.set(destHashHex, { hops: pkt.hops, lastSeen: Date.now() });
  if (pathTable.size > PATH_TABLE_MAX) {
    const oldest = pathTable.keys().next().value;
    pathTable.delete(oldest);
  }

  // Learn the upstream rnsd's identity from inbound HEADER_2 packets.
  // Empirically (v0.4.1 testing on rns.michmesh.net), michmesh forwards
  // announces to TCPServerInterface peers as HEADER_2 with its own
  // identity in the transport_id field — so any H2 packet's
  // pkt.transportId IS our upstream's identity, exactly the value we
  // need to insert when emitting HEADER_2 sends per SPEC §2.3.
  //
  // We don't try the hops=0 ANNOUNCE channel in practice: many
  // production rnsd deployments don't emit SINGLE self-announces with
  // hops=0, and even when they do they're easy to miss (rare cadence).
  // The H2 transport_id channel fires on every inbound packet.
  //
  // Only learn when there's no RNode in the loop — over BLE/serial,
  // any transport_id we'd see is from a different topology.
  if (pkt.headerType === HEADER_2
      && pkt.transportId && pkt.transportId.length === 16
      && rnode && rnode.capabilities && rnode.capabilities.rnodeControl === false) {
    if (upstreamTransportId === null) {
      upstreamTransportId = new Uint8Array(pkt.transportId);
      log('info', `Learned upstream rnsd identity ${toHex(upstreamTransportId)} from inbound HEADER_2 transport_id (will use as next-hop for HEADER_2 sends per SPEC §2.3)`);
    } else if (!arraysEqual(pkt.transportId, upstreamTransportId)) {
      // Different transport_id seen — could mean we're behind a
      // multi-rnsd path or our learning was wrong. Don't log on every
      // packet (would flood); rely on the user to notice send failures.
    }
  }

  // Resolve any path? request that was waiting for this destination.
  const pending = pendingPathRequests.get(destHashHex);
  if (pending) {
    clearTimeout(pending.timer);
    pendingPathRequests.delete(destHashHex);
    pending.resolve(true);
  }
}

// Issue a path? request to the well-known rnstransport.path.request
// dest and wait up to PATH_REQUEST_WAIT_MS for a path-response
// announce to populate pathTable. Returns true if a path arrived in
// time, false on timeout. SPEC §7.1, flows/send-opportunistic-lxmf.md
// step 4.
//
// Payload (leaf form): target_dest_hash(16) || random_tag(16) — 32 bytes.
async function requestPath(destHash) {
  if (!pathRequestDest) {
    log('err', '  Cannot send path? — pathRequestDest not initialised');
    return false;
  }
  const destHashHex = toHex(destHash);

  // Already known — nothing to do.
  if (pathTable.has(destHashHex)) return true;

  // Coalesce: if a request is already in flight for this dest, wait
  // on the same promise rather than spamming duplicate path? packets.
  const existing = pendingPathRequests.get(destHashHex);
  if (existing) {
    return new Promise((resolve) => {
      const orig = existing.resolve;
      existing.resolve = (ok) => { orig(ok); resolve(ok); };
    });
  }

  // Register the pending entry BEFORE the (async) stamp search so callers
  // arriving meanwhile coalesce onto this request instead of starting their own.
  const done = new Promise((resolve) => {
    pendingPathRequests.set(destHashHex, { resolve, timer: null });
  });

  // SPEC §7.1 (RNS >= 1.6): dest || transport_id || tag || 0xC1 0x00 || stamp(14).
  // Every node now carries a transport_id; a leaf uses an ephemeral one
  // (it only lets relays spot "the next hop is the requester", §7.2.3).
  // The stamp is PoW over dest || tag at PR_VALUE. RNS >= 1.6.2 drops
  // unstamped path requests (leaf and transport nodes alike), so the
  // unstamped 48-byte fallback below reaches only RNS <= 1.6.1 nodes.
  const tag = new Uint8Array(16);
  crypto.getRandomValues(tag);
  let stamp = null;
  try {
    const res = await generateStamp(pathRequestStampMaterial(destHash, tag), PR_VALUE,
      { size: STAMPLENGTH, timeoutMs: PR_STAMP_TIMEOUT_MS });
    stamp = res?.stamp || null;
  } catch (e) { log('err', `  path? stamp failed: ${e.message}`); }
  if (!stamp) log('err', '  path? stamp not found — sending unstamped; RNS >= 1.6.2 nodes will drop it');
  const payload = buildPathRequestPayload(destHash, ephemeralTransportId, tag, stamp);

  const packet = buildPacket({
    headerType: HEADER_1,
    destType: DEST_PLAIN,
    transportType: TRANSPORT_BROADCAST,
    packetType: PACKET_DATA,
    destHash: pathRequestDest,
    context: CTX_NONE,
    payload,
  });

  log('info', `  path? sent for ${destHashHex.substring(0,16)}... tag=${toHex(tag).substring(0,16)}${stamp ? ' (stamped)' : ' (unstamped)'}`);
  const entry = pendingPathRequests.get(destHashHex);
  try {
    if (!radioOn) throw new Error('radio off');
    await rnode.sendPacket(packet);
  } catch (e) {
    if (entry) { pendingPathRequests.delete(destHashHex); entry.resolve(false); }
    return done;
  }
  if (entry) {
    entry.timer = setTimeout(() => {
      if (pendingPathRequests.get(destHashHex) === entry) pendingPathRequests.delete(destHashHex);
      entry.resolve(false);
    }, PATH_REQUEST_WAIT_MS);
  }
  return done;
}

// Try to learn a key-less contact's public key on demand. A path? request
// makes transport nodes replay the peer's cached announce, and
// handleAnnounce upgrades the placeholder row with the key — the same
// trick Sideband uses for contacts added by bare hash. Returns the
// upgraded in-memory contact, or null if nothing on the network had the
// announce cached (then only the peer's own next announce can unlock it).
async function recoverContactKey(contact) {
  if (!radioOn) return null;
  log('info', `  Public key unknown for ${contact.hash.substring(0, 16)}... — requesting their cached announce (path?)`);
  const got = await requestPath(contact.destHash);
  // The path-request promise resolves in trackPath, a few awaits before
  // handleAnnounce finishes storing the upgraded contact — poll briefly
  // instead of racing it. On timeout, still check once for a late announce.
  const deadline = Date.now() + (got ? 2000 : 250);
  for (;;) {
    const c = contacts.get(contact.hash);
    if (c?.identity) return c;
    if (Date.now() >= deadline) return null;
    await new Promise((r) => setTimeout(r, 100));
  }
}

// Path-request handler. Implements the minimum-leaf responsibility
// from SPEC §7.2.6 (verified against RNS 1.2.0 by upstream
// tools/verify_path_request.py):
//
//   1. Parse target_dest_hash + tag from the payload.
//   2. Drop tagless requests (upstream RNS logs and discards).
//   3. Drop duplicates via a (target || tag) dedup table — without
//      this we'd re-respond on every retransmit and storm the mesh.
//   4. If the target matches one of our destinations, emit a
//      path-response announce on the receiving interface.
//   5. Otherwise drop — leaves don't relay path? requests for
//      destinations they don't OWN.
//
// Payload layout (§7.2.1):
//   data[0:16]   target_dest_hash (mandatory)
//   leaf form (len == 32):     data[16:32] = tag
//   transport form (len > 32): data[16:32] = transport_id, data[32:48] = tag
async function handlePathRequest(pkt) {
  // SPEC §7.2.1 (RNS >= 1.6 parse_path_request): exactly three shapes.
  //   32  dest || tag                                  (legacy leaf)
  //   48  dest || transport_id || tag                  (unstamped)
  //   64  dest || transport_id || tag || 0xC1 fl || stamp(14)
  // Anything else is a protocol violation. We don't enforce the stamp
  // (upstream doesn't by default either).
  const len = pkt.payload.length;
  if (len !== 32 && len !== 48 && len !== 64) {
    log('info', `  path? rx — invalid length ${len}, dropped per §7.2.1`);
    return;
  }
  const target = pkt.payload.subarray(0, 16);
  const tag = len === 32 ? pkt.payload.subarray(16, 32) : pkt.payload.subarray(32, 48);

  const targetHex = toHex(target);
  const tagHex = toHex(tag);
  const dedupKey = `${targetHex}|${tagHex}`;

  if (pathRequestDedup.has(dedupKey)) {
    log('info', `  path? rx for ${targetHex.substring(0,16)}... duplicate tag, ignored`);
    return;
  }
  pathRequestDedup.add(dedupKey);
  // FIFO eviction once over cap. Set iteration is insertion order.
  if (pathRequestDedup.size > PATH_REQUEST_DEDUP_MAX) {
    const oldest = pathRequestDedup.values().next().value;
    pathRequestDedup.delete(oldest);
  }

  if (!myDestHash || !arraysEqual(target, myDestHash)) {
    logTraffic('info', `  path? rx for ${targetHex.substring(0,16)}... (not us; not a transport node — dropped)`);
    return;
  }

  log('info', `  path? rx for us (tag=${tagHex.substring(0,16)}) — sending path-response announce`);
  await sendAnnounce({ pathResponse: true });
}

// Recent incoming LXMF dedupe set. A single logical message can
// arrive multiple times: relayed by repeaters, retransmitted by
// the sender's retry queue, or delivered via both opportunistic
// and link paths. All those variants carry the same
// (sourceHash, timestamp, content) tuple, so we hash that tuple
// into a dedupe key and drop subsequent hits within the same
// session. Persisted rows already contain only one copy because
// the dedupe ran before saving. The Map value tracks the saved
// message's IndexedDB id and a running count of duplicate
// arrivals so the UI can display "×3" next to the message.
const recentMessageMap = new Map();  // dedupeKey → { dbId, dupeCount }
const RECENT_MESSAGE_MAP_LIMIT = 500;

function messageDedupeKey(sourceHashHex, content, timestamp) {
  return `${sourceHashHex}|${timestamp ?? 'null'}|${content ?? ''}`;
}

// Play a short audible alert for new incoming messages. Uses Web
// Audio directly so no asset has to be bundled; a pair of short
// sine beeps at A5 is noticeable but not annoying. Web Audio is
// gated by the browser's autoplay policy, which is why we lazy-
// initialise the AudioContext on first use — by that time the
// user has already clicked Connect, which satisfies the user-
// gesture requirement. Also buzzes the phone briefly when the
// Vibration API is present (mobile browsers).
let _audioCtx = null;
function playMessageBeep() {
  try {
    if (!_audioCtx) {
      const Ctx = window.AudioContext || window.webkitAudioContext;
      if (!Ctx) return;
      _audioCtx = new Ctx();
    }
    if (_audioCtx.state === 'suspended') _audioCtx.resume().catch(() => {});
    const now = _audioCtx.currentTime;
    for (let i = 0; i < 2; i++) {
      const osc = _audioCtx.createOscillator();
      const gain = _audioCtx.createGain();
      osc.type = 'sine';
      osc.frequency.value = 880;
      const t0 = now + i * 0.14;
      gain.gain.setValueAtTime(0, t0);
      gain.gain.linearRampToValueAtTime(0.18, t0 + 0.01);
      gain.gain.linearRampToValueAtTime(0, t0 + 0.11);
      osc.connect(gain);
      gain.connect(_audioCtx.destination);
      osc.start(t0);
      osc.stop(t0 + 0.13);
    }
  } catch (_) { /* audio is cosmetic — never let it break message handling */ }
  try {
    if (navigator.vibrate) navigator.vibrate(120);
  } catch (_) { /* ditto */ }
}

// Common post-decrypt handling shared between opportunistic (handleData)
// and link-delivered (handleLinkData) inbound LXMF messages.
// rxInfo = { rssi, snr, hops, meshHops, headerType }
async function dispatchIncomingMessage(msg, rxInfo) {
  const sourceHashHex = toHex(msg.sourceHash);
  let senderName = sourceHashHex.substring(0, 8);
  let contactHash = null;

  log('info', `  LXMF payload: elements=${msg.payloadElementCount} raw_msgpack=${msg.msgpackData.length}B stripped=${msg.msgpackForHash.length}B destHashInBody=${toHex(msg.destHash).substring(0, 16)}...`);

  // §5.2: a link-delivered (or propagated) container names its destination
  // inside the ciphertext. Anything not addressed to our delivery
  // destination isn't ours to display.
  if (myDestHash && msg.destHash && !arraysEqual(msg.destHash, myDestHash)) {
    log('err', `  LXMF addressed to ${toHex(msg.destHash).substring(0, 16)}..., not us — dropped`);
    return;
  }

  // Resolve the sender and check the signature FIRST (SPEC §5.6, receive
  // flow step 10): everything below — reactions, tickets, the UI trust
  // marker — depends on it. sigStatus: 'valid' | 'invalid' | 'unverified'
  // (sender's key not known yet — upstream's SOURCE_UNKNOWN).
  let sigStatus = 'unverified';
  for (const [hash, c] of contacts) {
    if (c.identityHash === sourceHashHex || hash === sourceHashHex) {
      senderName = c.displayName;
      contactHash = hash;
      // Skip the signature check for placeholder rows — they carry
      // no public key yet, so verifyMessageSignature would throw.
      // The check fires once the peer's announce upgrades the row.
      if (c.identity) {
        const result = verifyMessageSignature(msg, c.identity);
        if (result.ok) {
          sigStatus = 'valid';
          log('ok', `  Signature: valid (${result.variant})`);
          const ticketEntry = getField(msg.fields, FIELD_TICKET);
          if (ticketEntry) rememberTicket(hash, ticketEntry);
        } else {
          sigStatus = 'invalid';
          log('err', `  Signature: INVALID (both stripped and original failed)`);
        }
      } else {
        log('info', `  Signature: skipped (placeholder contact, no public key yet)`);
      }
      break;
    }
  }

  // Tap-back reaction (FIELD_REACTION 0x40, SPEC §5.9.8). A reaction is a
  // standalone empty-body LXMF — it MUST be aggregated onto its target
  // message, not rendered as its own (empty) bubble. Its reactor IS the
  // carrying message's signer, so it is only applied with a valid
  // signature: otherwise anyone could add reactions as anyone.
  const reaction = parseReaction(msg.fields);
  if (reaction) {
    if (sigStatus !== 'valid') {
      log('info', `  Reaction ignored — signature ${sigStatus}`);
      return;
    }
    await handleIncomingReaction(reaction, sourceHashHex);
    return;
  }

  // Session-level dedupe on the LXMF message_id (upstream dedups on the
  // message hash). On a duplicate, increment the count on the
  // already-saved row and re-render so the user sees "×2", "×3", etc.
  // but no new bubble appears.
  const dedupeKey = msg.messageId
    ? `id:${toHex(msg.messageId)}`
    : messageDedupeKey(sourceHashHex, msg.content, msg.timestamp);
  const existing = recentMessageMap.get(dedupeKey);
  if (existing) {
    existing.dupeCount++;
    log('info', `  Duplicate #${existing.dupeCount} from ${sourceHashHex.substring(0, 12)}... (hops=${rxInfo.hops} RSSI=${rxInfo.rssi})`);
    await updateMessage(existing.dbId, { dupeCount: existing.dupeCount });
    if (activeContactHash) await renderMessages(activeContactHash);
    return;
  }

  // No matching contact — auto-create a placeholder so the sidebar
  // surfaces the conversation. Public mesh peers commonly reach us
  // before their announce does (we restarted, the announce got
  // dropped on the radio, or they're propagated through a node we
  // can't see directly). Without this row the message lands in
  // IndexedDB and the ding fires but nothing appears in the UI.
  // handleAnnounce will overwrite this entry with the real key
  // material once we eventually hear from them; until then, the
  // contact is read-only (sendMessage refuses to encrypt without a
  // public key).
  if (!contactHash) {
    const placeholderName = sourceHashHex.substring(0, 8);
    const placeholderRow = {
      hash: sourceHashHex,
      identityHash: null,
      publicKey: [],   // empty signals "placeholder" to the hydrate path
      destHash: Array.from(msg.sourceHash),
      // We know it's an LXMF peer because the decrypt + msgpack unpack
      // succeeded as LXMF — so the purge filter on next reload will
      // accept this row.
      nameHash: Array.from(lxmfNameHash),
      ratchetPub: null,
      displayName: placeholderName,
      placeholder: true,
      lastReadId: 0,
      lastSeen: Date.now(),
      rssi: rxInfo.rssi,
    };
    contacts.set(sourceHashHex, { ...placeholderRow, identity: null, destHash: msg.sourceHash });
    await saveContact(placeholderRow);
    contactHash = sourceHashHex;
    senderName = placeholderName;
    log('info', `  Created placeholder contact for unknown sender ${sourceHashHex.substring(0,16)}... (no announce seen yet — reply disabled until they announce)`);
  }

  const via = rxInfo.propagated ? 'propagation sync'
    : hopsLabel(rxInfo.hops, rxInfo.meshHops);
  log('ok', `  Message from "${senderName}" (${via}, RSSI=${rxInfo.rssi}, SNR=${rxInfo.snr}): ${msg.content}`);

  // Reply threading (FIELD_REPLY_TO 0x30 + optional quote 0x31, SPEC
  // §5.9.9). Unlike a reaction, a reply is a normal message — it renders
  // as its own bubble with a quote preview of its target on top.
  const reply = parseReplyTo(msg.fields);
  if (reply) {
    log('info', `  Reply to message ${reply.replyToHex.substring(0, 16)}...${reply.quote ? ' (with quote fallback)' : ''}`);
  }

  const senderTs = normalizeLxmfTimestamp(msg.timestamp);
  const savedMsg = {
    contactHash: contactHash || sourceHashHex,
    direction: 'incoming',
    content: msg.content,
    title: msg.title,
    messageId: msg.messageId ? toHex(msg.messageId) : undefined,  // for matching inbound reactions
    replyToMessageId: reply ? reply.replyToHex : undefined,
    replyQuote: reply && reply.quote ? reply.quote : undefined,
    // Which destination delivered this message — the group-chat routing
    // key (SPEC §5.9.8/§5.9.9 relay rule). Uniform rule from the mobile
    // app: the LINKIDENTIFY peer when one is known (we don't implement
    // §6.7.6 yet), else the LXMF source — which equals the conversation
    // peer for direct 1:1 chats AND for re-originating relays (fwdsvc
    // re-signs the fanout as itself), so today this is the source.
    arrivedViaDest: sourceHashHex,
    timestamp: senderTs != null ? senderTs : Date.now(),
    senderTimeMissing: senderTs == null,
    rssi: rxInfo.rssi,
    snr: rxInfo.snr,
    hops: rxInfo.hops,
    meshHops: rxInfo.meshHops || undefined,
    headerType: rxInfo.headerType,
    // Retrieved from a propagation node (not heard on air) — rendered
    // as "synced" in the bubble meta instead of a hops label.
    propagated: rxInfo.propagated || undefined,
    sigStatus,
    dupeCount: 1,
  };
  // Pull out image/file/audio attachments for rendering. `attachment` keeps
  // the first (older code paths read it); `attachments` holds all of them —
  // FIELD_FILE_ATTACHMENTS is a LIST (§5.9.7) and Sideband sends several.
  try {
    const atts = await attachmentsFromFields(msg.fields);
    if (atts.length) savedMsg.attachment = atts[0];
    if (atts.length > 1) savedMsg.attachments = atts;
  } catch (e) { log('info', `  (attachment parse failed: ${e.message})`); }
  const dbId = await saveMessage(savedMsg);
  conversedHashes.add(savedMsg.contactHash);  // surface this thread in Messages
  log('info', `  Saved under contactHash=${savedMsg.contactHash.substring(0, 16)}... activeContact=${activeContactHash ? activeContactHash.substring(0, 16) + '...' : '(none)'}`);

  // Track in the dedupe map so future duplicates increment the count.
  recentMessageMap.set(dedupeKey, { dbId, dupeCount: 1 });
  if (recentMessageMap.size > RECENT_MESSAGE_MAP_LIMIT) {
    const iter = recentMessageMap.keys();
    recentMessageMap.delete(iter.next().value);
  }

  playMessageBeep();

  if (activeContactHash === savedMsg.contactHash) {
    await renderMessages(activeContactHash);
  }
  // Flag the contact as having unread traffic so the sidebar shows
  // where the new messages are. Skip when the thread is on screen right
  // now — the renderMessages call above already marked it read.
  const c = contacts.get(savedMsg.contactHash);
  if (c) {
    const onScreen = activeContactHash === savedMsg.contactHash
      && (_activeView === null || _activeView === 'messages');
    if (!onScreen) c.unreadCount = (c.unreadCount || 0) + 1;
    renderContactList();
  }
}

// ---- Link handling ---------------------------------------------------

async function handleLinkRequest(pkt) {
  const sizeOk = pkt.payload.length === 64 || pkt.payload.length === 67;
  if (!sizeOk) {
    log('err', `  LINKREQUEST addressed to us but payload size ${pkt.payload.length} is not 64 or 67, dropping`);
    return;
  }

  try {
    // Trace the inbound request for byte-level debugging of the link_id
    // derivation. First line shows the full header state (type, flags,
    // hops, and the context byte). Second line shows the 64 or 67 bytes
    // of LINKREQUEST data.
    log('info', `  LR header type=${pkt.headerType === HEADER_1 ? 'H1' : 'H2'} flags=0x${pkt.flags.toString(16).padStart(2,'0')} hops=${pkt.hops} ctx=0x${pkt.context.toString(16).padStart(2,'0')}`);
    log('info', `  LR data(${pkt.payload.length})=${toHex(pkt.payload)}`);

    const { link, proofData } = await Link.validateRequest(pkt, myIdentity, LINK_MTU);
    const linkIdHex = toHex(link.linkId);

    // If we've already accepted this exact request, just resend the
    // cached LRPROOF. Regenerating the ephemeral key would orphan the
    // initiator's existing session state.
    const existing = links.get(linkIdHex);
    const linkToStore = existing || link;
    if (!existing) links.set(linkIdHex, link);

    const proofPacket = buildPacket({
      headerType: HEADER_1,
      destType:   DEST_LINK,
      packetType: PACKET_PROOF,
      destHash:   linkToStore.linkId,
      context:    CTX_LRPROOF,
      payload:    linkToStore.cachedProofData,
    });

    // Dump everything needed to independently recompute the signature
    // and confirm the math is self-consistent without having to repro
    // on a second device.
    log('info', `  LR sigpub=${toHex(linkToStore.ourSigPub)}`);
    log('info', `  LR signed(${linkToStore.signedData.length})=${toHex(linkToStore.signedData)}`);
    log('info', `  LRPROOF tx(${proofPacket.length})=${toHex(proofPacket)}`);

    await rnode.sendPacket(proofPacket);

    log('ok', `  LINKREQUEST accepted, LRPROOF sent (link ${linkIdHex.substring(0,12)}...)`);
  } catch (e) {
    log('err', `  LINKREQUEST validation failed: ${e.message}`);
  }
}

async function handleLinkData(pkt, rxInfo) {
  const linkIdHex = toHex(pkt.destHash);
  const link = links.get(linkIdHex);
  if (!link) {
    log('info', `  DATA for unknown link ${linkIdHex.substring(0,16)}..., ignoring`);
    return;
  }
  // SPEC §6.7.1: an initiator discards an inbound 0xFF KEEPALIVE before it
  // refreshes last_inbound — a ping sent TO an initiator neither keeps the
  // link alive nor gets a pong.
  if (link.isInitiator && pkt.context === CTX_KEEPALIVE && pkt.payload.length === 1 && pkt.payload[0] === 0xFF) return;
  link._rxInfo = rxInfo;  // remembered for an LXMF resource's onComplete dispatch
  link.lastInbound = Date.now();   // §6.7: other inbound traffic refreshes staleness

  try {
    switch (pkt.context) {
      case CTX_NONE: {
        // Full LXMF container encrypted with the link session key.
        const plaintext = await link.decrypt(pkt.payload);
        const msg = await unpackLinkMessage(plaintext);
        log('ok', `  Link ${linkIdHex.substring(0,12)}... delivered LXMF message`);
        await dispatchIncomingMessage(msg, rxInfo);
        // Send a link packet proof back so the sender's delivery
        // receipt timeout fires with success and it does not retry
        // the same message on a fresh link. Upstream's Link.receive
        // does this automatically via Packet.prove() whenever an
        // application-level data packet arrives on an established
        // link. The proof carries the full 32-byte SHA-256 of the
        // received packet's hashable_part plus an Ed25519 signature
        // over that hash. SPEC §6.5.1: the signing key is the LINK's
        // Ed25519 key (`Link.sig_prv`) — on the responder side that is
        // our long-term identity key, on the initiator side it is the
        // link's ephemeral key. `link.ourSigPriv` already holds the
        // right one for each role, so the peer verifies against the
        // matching pub (our announce key, or our LINKREQUEST ephemeral
        // key it cached).
        try {
          const packetHash = await computePacketFullHash(pkt);
          const signature  = ed25519.sign(packetHash, link.ourSigPriv);
          const proofData  = new Uint8Array(packetHash.length + signature.length);
          proofData.set(packetHash, 0);
          proofData.set(signature, packetHash.length);
          const proofPacket = buildPacket({
            headerType: HEADER_1,
            destType:   DEST_LINK,
            packetType: PACKET_PROOF,
            destHash:   link.linkId,
            context:    CTX_NONE,
            payload:    proofData,
          });
          await rnode.sendPacket(proofPacket);
        } catch (e) {
          log('info', `  Packet receipt send failed: ${e.message}`);
        }
        break;
      }
      case CTX_LRRTT: {
        // Decrypting it is how we confirm the initiator successfully
        // verified our LRPROOF; the RTT value itself is not useful here.
        // The LRRTT body is the initiator's measured RTT (msgpack float);
        // it sets our keepalive interval for this link (§6.7.1).
        const rttPlain = await link.decrypt(pkt.payload);
        try { const r = Number(msgpackDecodeFirst(rttPlain)); if (r > 0 && r < 3600) link.rtt = r; } catch (_) { /* keep default */ }
        link.status = LINK_ACTIVE;
        link.establishedAt = Date.now();
        log('ok', `  Link ${linkIdHex.substring(0,12)}... ACTIVE (RTT ack received)`);
        break;
      }
      case CTX_LINKCLOSE: {
        const plaintext = await link.decrypt(pkt.payload);
        if (plaintext.length === link.linkId.length &&
            arraysEqual(plaintext, link.linkId)) {
          onLinkClosed(link, 'link closed by peer');
          log('info', `  Link ${linkIdHex.substring(0,12)}... closed by peer`);
        } else {
          log('err', `  LINKCLOSE payload did not match link_id, ignoring`);
        }
        break;
      }
      case CTX_KEEPALIVE: {
        // KEEPALIVE is NOT Token-encrypted — the body is a single clear
        // sentinel byte: 0xFF = ping (initiator→responder), 0xFE = pong
        // (responder→initiator). SPEC §6.7.1: a responder MUST pong when it
        // has sent nothing for a keepalive interval (else the initiator's
        // link goes stale) and MAY skip it otherwise; we always pong, which
        // is allowed and avoids tracking last_outbound. Initiators never get
        // here with a ping (dropped at the top of handleLinkData). A pong
        // needs no reply.
        if (!link.isInitiator && pkt.payload.length >= 1 && pkt.payload[0] === 0xFF) {
          const pong = buildPacket({
            headerType: HEADER_1,
            destType:   DEST_LINK,
            packetType: PACKET_DATA,
            destHash:   link.linkId,
            context:    CTX_KEEPALIVE,
            payload:    new Uint8Array([0xFE]),
          });
          try {
            await rnode.sendPacket(pong);
            log('info', `  Link ${linkIdHex.substring(0,12)}... keepalive ping → pong`);
          } catch (e) {
            log('info', `  Keepalive pong send failed: ${e.message}`);
          }
        }
        break;
      }
      case CTX_RESPONSE: {
        // Inline RESPONSE (fits one packet) — msgpack [request_id, response].
        // A pending propagation-node /get on this link takes precedence;
        // otherwise it's a NomadNet page response.
        const plaintext = await link.decrypt(pkt.payload);
        const { requestId, response } = parseResponse(plaintext);
        if (link._pnPending) handlePnResponse(link, requestId, response);
        else await handleNomadNetResponse(link, requestId, response);
        break;
      }
      case CTX_RESOURCE_ADV: {
        // A large RESPONSE arriving as a Resource (§10).
        const plaintext = await link.decrypt(pkt.payload);
        const adv = parseAdvertisement(plaintext);
        startResourceReceive(link, adv);
        break;
      }
      case CTX_RESOURCE: {
        // A raw part slice — NOT individually decrypted (§10.6).
        if (link._resource) await link._resource.handlePart(pkt.payload);
        break;
      }
      case CTX_RESOURCE_HMU: {
        const plaintext = await link.decrypt(pkt.payload);
        if (link._resource) link._resource.handleHashmapUpdate(plaintext);
        break;
      }
      case CTX_RESOURCE_ICL: {
        // Body is the cancelled resource's hash (§10.9) — only cancel that one.
        const rh = await link.decrypt(pkt.payload);
        if (link._resource && arraysEqual(rh, link._resource.adv.hash)) link._resource.cancel('sender cancelled the resource');
        break;
      }
      case CTX_RESOURCE_REQ: {
        // Part request for a Resource we're SENDING (§10.5).
        const plaintext = await link.decrypt(pkt.payload);
        if (link._resourceSender) await link._resourceSender.handleRequest(plaintext);
        break;
      }
      case CTX_RESOURCE_RCL: {
        const rh = await link.decrypt(pkt.payload);
        if (link._resourceSender && link._resourceSender.hash && arraysEqual(rh, link._resourceSender.hash)) {
          link._resourceSender.cancel('peer rejected the resource');
        }
        break;
      }
      default: {
        log('info', `  Link packet context 0x${pkt.context.toString(16)} not handled`);
      }
    }
  } catch (e) {
    log('err', `  Link packet handling failed (ctx=0x${pkt.context.toString(16)}): ${e.message}`);
  }
}

// Cleanly tear down an active link by emitting a LINKCLOSE (SPEC §6.7.3):
// a DATA packet, context=LINKCLOSE, dest_hash=link_id, body = the 16-byte
// link_id Token-encrypted with the link session key. The peer decrypts and
// checks the plaintext equals link_id before closing, so the body is both
// encrypted and authenticated. Without this the peer holds the link open
// until its own watchdog declares it stale (2× keepalive later). Only
// meaningful for links that reached ACTIVE (have a derived session key);
// pending links are dropped silently. We do NOT echo a LINKCLOSE when the
// peer closes us (upstream doesn't), so this is for locally-initiated
// teardown only.
async function closeLink(link) {
  const linkIdHex = toHex(link.linkId);
  try {
    if (link.status === LINK_ACTIVE && link.derivedKey) {
      const encrypted = await link.encrypt(link.linkId);
      const closePacket = buildPacket({
        headerType: HEADER_1,
        destType:   DEST_LINK,
        packetType: PACKET_DATA,
        destHash:   link.linkId,
        context:    CTX_LINKCLOSE,
        payload:    encrypted,
      });
      await rnode.sendPacket(closePacket);
      log('info', `  Sent LINKCLOSE for link ${linkIdHex.substring(0,12)}...`);
    }
  } catch (e) {
    log('info', `  LINKCLOSE send failed for ${linkIdHex.substring(0,12)}...: ${e.message}`);
  } finally {
    onLinkClosed(link, 'link closed');
  }
}

// Every way a link ends (our LINKCLOSE, the peer's, the stale watchdog)
// goes through here so nothing keeps waiting on a dead link (§6.7.3 step
// 6): in-flight Resources in either direction are cancelled — which
// settles sendLxmfOverLink's promise — and the browser drops its link.
function onLinkClosed(link, reason) {
  const linkIdHex = toHex(link.linkId);
  link.status = LINK_CLOSED;
  links.delete(linkIdHex);
  if (link._resource) { link._resource.cancel(reason); link._resource = null; }
  if (link._resourceSender) { link._resourceSender.cancel(reason); link._resourceSender = null; }
  if (nnState.link === link) { nnState.link = null; nnState.destHashHex = null; }
}

// ---- Link watchdog (SPEC §6.7.1 / §6.7.2) -----------------------------
//
// Initiators ping (0xFF) once `keepalive` passes with no inbound traffic;
// any side tears a link down after STALE_FACTOR × keepalive of silence,
// sending LINKCLOSE so the peer doesn't wait out its own watchdog.
// Responder links that never received LRRTT are aged out, and the link
// table is bounded (§16.4).
const LINK_WATCHDOG_MS = 5000;
const LINK_PENDING_MAX_MS = 180000;   // ≥ the slowest LoRa establish patience
const LINKS_MAX = 64;
let linkWatchdogTimer = null;

function startLinkWatchdog() {
  if (linkWatchdogTimer) return;
  linkWatchdogTimer = setInterval(() => { linkWatchdogTick().catch(() => {}); }, LINK_WATCHDOG_MS);
}

async function linkWatchdogTick() {
  if (!radioOn) return;
  const now = Date.now();
  for (const link of Array.from(links.values())) {
    if (link.status !== LINK_ACTIVE) {
      if (now - (link.createdAt || now) > LINK_PENDING_MAX_MS) {
        onLinkClosed(link, 'link never activated');
      }
      continue;
    }
    const keepaliveMs = keepaliveSeconds(link.rtt) * 1000;
    const quietMs = now - (link.lastInbound || link.establishedAt || now);
    if (quietMs >= keepaliveMs * STALE_FACTOR) {
      log('info', `  Link ${toHex(link.linkId).substring(0,12)}... stale (${Math.round(quietMs / 1000)}s silent) — closing`);
      await closeLink(link);
      continue;
    }
    if (link.isInitiator && quietMs >= keepaliveMs && now - (link._lastPingAt || 0) >= keepaliveMs) {
      link._lastPingAt = now;
      try {
        await rnode.sendPacket(buildPacket({
          headerType: HEADER_1, destType: DEST_LINK, packetType: PACKET_DATA,
          destHash: link.linkId, context: CTX_KEEPALIVE, payload: new Uint8Array([0xFF]),
        }));
      } catch (_) { /* transport hiccup — the stale check still applies */ }
    }
  }
  if (links.size > LINKS_MAX) {
    const byAge = Array.from(links.values()).sort((a, b) => (a.lastInbound || a.createdAt || 0) - (b.lastInbound || b.createdAt || 0));
    for (const l of byAge.slice(0, links.size - LINKS_MAX)) await closeLink(l);
  }
}

// Cleanly close every active link — used on disconnect so peers tear down
// immediately instead of waiting out their watchdog.
async function closeAllLinks() {
  for (const link of Array.from(links.values())) {
    await closeLink(link);
  }
}

// ---- Initiator-side link establishment ------------------------------

// Link-establishment patience, per transport class. The old flat 15s was
// BELOW a healthy ALN handshake (the mobile app measured a 24.6s establish
// RTT at 1 hop on SF11 and stretches its patience ×4 on the mesh) — so every
// link timed out, and the re-establish retries congested the channel until
// nothing got through. A timeout shorter than the real RTT doesn't fail
// fast, it fails FOREVER. LoRa-class transports get hop-scaled patience.
// ws/rnsd follows upstream: first-hop timeout + ESTABLISHMENT_TIMEOUT_PER_HOP
// (6 s) per hop, ~6 + 6×hops s on TCP (RNS Link.__init__). The old flat
// 15 s gave up on anything past ~2 hops long before upstream would — e.g.
// a 7-hop NomadNet node, which upstream waits ~48 s for. Floor of 15 s (the
// old value, so near links don't get less), cap of 120 s for the UI.
const LINK_TIMEOUT_PER_HOP_MS = 6000;   // RNS Link.ESTABLISHMENT_TIMEOUT_PER_HOP
function defaultLinkTimeoutMs(destHashHex) {
  const info = pathTable.get(destHashHex);
  const hops = info && Number.isFinite(info.hops) ? Math.max(1, info.hops) : 1;
  if (announceClass(activeTransport) !== 'lora') {
    return Math.min(120000, Math.max(15000, LINK_TIMEOUT_PER_HOP_MS * (hops + 1)));
  }
  return Math.min(180000, 60000 + (hops - 1) * 30000);
}

// Open an outbound Link to the given contact. Returns a Promise that
// resolves to the active Link once the LRPROOF has verified and the
// LRRTT has been emitted, or rejects with an Error on timeout or
// signature failure. The caller then uses link.encrypt to wrap
// payloads and routes them through sendViaLink. timeoutMs null =
// transport-appropriate default (defaultLinkTimeoutMs).
// SPEC §7.1: a leaf's path requests carry an ephemeral transport_id, like
// upstream's per-start ephemeral transport identity. Fresh per page load.
const ephemeralTransportId = crypto.getRandomValues(new Uint8Array(16));

// destHex -> lr_cost whose link-request stamp search timed out this session.
const lrStampGaveUp = new Map();

async function openLinkToContact(contact, timeoutMs = null) {
  if (!radioOn) throw new Error('Radio not on');
  if (!contact || !contact.identity || !contact.identity.sigPubKey) {
    throw new Error('Contact has no known sig pub; need an announce first');
  }

  // Path preamble — mirror sendMessage: if the destination isn't in our
  // pathTable, issue a path? request so (a) the relay has a route and
  // (b) we learn the hop count for the HEADER_2 decision below. Without
  // this, a LINKREQUEST to a multi-hop NomadNet node is dropped at the
  // relay and the link silently times out (the cause of "link timeout" on
  // every page).
  if (!pathTable.has(toHex(contact.destHash))) {
    log('info', `  No path known to ${toHex(contact.destHash).substring(0,16)}... — issuing path? preamble`);
    await requestPath(contact.destHash);
  }

  // Resolve patience AFTER the preamble — a path response updates hops.
  if (timeoutMs == null) timeoutMs = defaultLinkTimeoutMs(toHex(contact.destHash));

  // SPEC §6.1.1: always stamp the LINKREQUEST key — at the cost the
  // destination announced (§4.7), or LR_COST (12.5) when it announced none.
  // RNS >= 1.6.2 responders enforce that even for destinations with no
  // announced cost and silently ignore a key that misses it, which we'd
  // only see as a link timeout. If a search at this cost already timed out
  // this session we skip it (another 15 s would be wasted) and send
  // unstamped — which only RNS <= 1.6.1 responders still accept.
  const destHex = toHex(contact.destHash);
  const lrCost = contact.lrCost ?? contacts.get(destHex)?.lrCost ?? LR_COST;
  let link, requestData;
  if (lrStampGaveUp.get(destHex) !== lrCost) {
    log('info', `  Stamping link request (cost ${lrCost})…`);
    const r = await Link.createInitiatorStamped(contact.identity.sigPubKey, contact.destHash, lrCost, { mtu: LINK_MTU });
    ({ link, requestData } = r);
    if (r.stamped) {
      log('info', `  Link request stamped: value ${r.value} in ${(r.ms / 1000).toFixed(1)}s`);
    } else {
      lrStampGaveUp.set(destHex, lrCost);
      log('err', `  Link-request stamp (cost ${lrCost}) not found in ${(r.ms / 1000).toFixed(1)}s — sending unstamped; RNS >= 1.6.2 nodes will ignore it`);
    }
    if (!radioOn) throw new Error('Radio not on');
  } else {
    ({ link, requestData } = Link.createInitiator(contact.identity.sigPubKey, contact.destHash, null, LINK_MTU));
  }

  // SPEC §2.3 originator HEADER_1 → HEADER_2 conversion, identical to the
  // messaging path: a LINKREQUEST to a destination >= 1 hop away must carry
  // the upstream rnsd's transport_id or the relay drops it. link_id is
  // invariant under H1/H2 (computeLinkId masks the header bits and skips the
  // transport_id slot, SPEC §6.3), so the responder derives the same id.
  const pathInfo = pathTable.get(toHex(contact.destHash));
  let lrPacket;
  if (pathInfo && pathInfo.hops >= 1 && upstreamTransportId) {
    lrPacket = buildPacket({
      headerType:    HEADER_2,
      transportType: TRANSPORT_TRANSPORT,
      destType:      DEST_SINGLE,
      packetType:    PACKET_LINKREQ,
      destHash:      contact.destHash,
      transportId:   upstreamTransportId,
      context:       CTX_NONE,
      payload:       requestData,
    });
    log('info', `  LINKREQUEST HEADER_2: dest ${pathInfo.hops} hops away, transport_id=${toHex(upstreamTransportId).substring(0,16)}...`);
  } else {
    lrPacket = buildPacket({
      headerType: HEADER_1,
      destType:   DEST_SINGLE,
      packetType: PACKET_LINKREQ,
      destHash:   contact.destHash,
      context:    CTX_NONE,
      payload:    requestData,
    });
    if (pathInfo && pathInfo.hops >= 1) {
      log('info', `  LINKREQUEST HEADER_1 to ${pathInfo.hops}-hop dest (upstream identity not yet learned — may be dropped at the relay)`);
    }
  }

  // link_id is derived from the packed LINKREQUEST packet, so it
  // must be computed AFTER buildPacket. Feed the parsed version back
  // through computeLinkId so the bytes match exactly what the
  // responder will compute on its end.
  const parsedLR = parsePacket(lrPacket);
  await link.setLinkIdFromPacket(parsedLR);
  const linkIdHex = toHex(link.linkId);

  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });

  const entry = {
    link,
    contact,
    resolve,
    reject,
    timer: setTimeout(() => {
      if (initiatorLinks.has(linkIdHex)) {
        initiatorLinks.delete(linkIdHex);
        log('err', `Link to "${contact.displayName}" timed out after ${timeoutMs}ms`);
        reject(new Error('Link establishment timeout'));
      }
    }, timeoutMs),
  };
  initiatorLinks.set(linkIdHex, entry);

  log('info', `Opening link to "${contact.displayName}" (link_id=${linkIdHex.substring(0,12)}...)`);
  try {
    await rnode.sendPacket(lrPacket);
  } catch (e) {
    clearTimeout(entry.timer);
    initiatorLinks.delete(linkIdHex);
    reject(e);
  }

  return promise;
}

// Handle an inbound LRPROOF that might belong to one of our pending
// initiator links. If the dest_hash matches an entry in our map,
// verify the proof and on success emit the LRRTT packet to transition
// the responder to ACTIVE on its side, then resolve the caller's
// promise with the active link.
async function handleInitiatorLinkProof(pkt) {
  const linkIdHex = toHex(pkt.destHash);
  const entry = initiatorLinks.get(linkIdHex);
  if (!entry) {
    // Not one of ours (responder-side LRPROOF addressed to someone
    // else's link, or an LRPROOF for a link we already torn down).
    return;
  }

  const result = await entry.link.validateProof(pkt);
  if (!result.ok) {
    log('err', `  LRPROOF rejected on link ${linkIdHex.substring(0,12)}...: ${result.reason}`);
    clearTimeout(entry.timer);
    initiatorLinks.delete(linkIdHex);
    entry.reject(new Error(result.reason));
    return;
  }

  log('ok', `  Link ${linkIdHex.substring(0,12)}... ACTIVE (rtt=${result.rtt.toFixed(3)}s)`);

  // Send the LRRTT packet back so the responder transitions its side
  // to ACTIVE. This is a DATA packet with context=LRRTT addressed to
  // the link_id, carrying the Token-encrypted msgpack of the rtt.
  const rttPacket = buildPacket({
    headerType: HEADER_1,
    destType:   DEST_LINK,
    packetType: PACKET_DATA,
    destHash:   entry.link.linkId,
    context:    CTX_LRRTT,
    payload:    result.rttData,
  });
  try {
    await rnode.sendPacket(rttPacket);
  } catch (e) {
    log('err', `  LRRTT send failed: ${e.message}`);
  }

  clearTimeout(entry.timer);
  initiatorLinks.delete(linkIdHex);
  // Keep the link itself reachable so sendViaLink can find it by id.
  entry.link.lastInbound = Date.now();
  links.set(linkIdHex, entry.link);

  entry.resolve(entry.link);
}

// Send a pre-packed LXMF container over an already-ACTIVE link.
// Returns the truncated packet hash suitable for matching a later
// delivery PROOF so the caller can update the outgoing message row.
// beforeSend(packetHash) runs before the packet goes out, so a fast PROOF
// can't arrive before its hash is on record.
async function sendViaLink(link, packedLxmf, beforeSend = null) {
  const encrypted = await link.encrypt(packedLxmf);
  const dataPacket = buildPacket({
    headerType: HEADER_1,
    destType:   DEST_LINK,
    packetType: PACKET_DATA,
    destHash:   link.linkId,
    context:    CTX_NONE,
    payload:    encrypted,
  });
  // The full 32-byte packet hash, so the link-delivery PROOF (which
  // carries it in its data, not in its dest slot) can be matched back to
  // this send. Rows store the 16-byte prefix.
  const parsed = parsePacket(dataPacket);
  const fullHash = await computePacketFullHash(parsed);
  if (beforeSend) await beforeSend(fullHash);
  await rnode.sendPacket(dataPacket);
  return { packet: dataPacket, packetHash: fullHash };
}

// Record the outcome of sendLxmfOverLink on its row. A single link packet
// comes back as false (sent); its PROOF can arrive before we get here on a
// fast link, so never turn a delivered row back into sent.
async function markLinkSendDone(id, delivered) {
  if (!delivered && (await getMessageById(id))?.state === MSG_STATE_DELIVERED) return;
  await updateMessage(id, { state: delivered ? MSG_STATE_DELIVERED : MSG_STATE_SENT });
}

// Match a link-delivered delivery PROOF back to an outbound row. The
// proof's dest_hash is the link_id, and data[0:32] is the original
// packet's full 32-byte hash. We store only the first 16 bytes on
// the row, so match on the prefix.
async function handleLinkDeliveryProof(pkt) {
  // §6.5: a link packet proof is packet_hash(32) || Ed25519 sig(64) over
  // that hash, by the PEER's link signing key — its long-term key when it
  // is the responder, its ephemeral link key when it initiated. Link
  // PROOFs travel unencrypted, so without this check anyone could forge a
  // delivery receipt.
  const link = links.get(toHex(pkt.destHash));
  if (!link || pkt.payload.length < 96) return;
  link.lastInbound = Date.now();
  const ph = pkt.payload.subarray(0, 32);
  const sig = pkt.payload.subarray(32, 96);
  const key = link.isInitiator ? link.peerLongTermSigPub : link.peerEd25519Pub;
  let ok = false;
  try { ok = !!key && ed25519.verify(sig, ph, key); } catch { ok = false; }
  if (!ok) { log('err', `  Link delivery proof failed signature check — ignored`); return; }
  const packetHashPrefixHex = toHex(pkt.payload.subarray(0, 16));
  const rows = await getAllMessages();
  for (const row of rows) {
    if (row.direction !== 'outgoing') continue;
    if (row.packetHash !== packetHashPrefixHex) continue;
    if (row.state === MSG_STATE_DELIVERED) return;
    await updateMessage(row.id, { state: MSG_STATE_DELIVERED });
    const preview = (row.content || '').substring(0, 24);
    log('ok', `  Link delivery proof matched outbound "${preview}"`);
    if (activeContactHash === row.contactHash) {
      await renderMessages(activeContactHash);
    }
    return;
  }
  log('info', `  Link delivery proof ${packetHashPrefixHex.substring(0, 12)}... matches no outbound message`);
}

// ---- Propagation-node sync (SPEC §5.8.3) -----------------------------
//
// Retrieves messages a propagation node held for us while we were offline.
// Rides the same initiator-link + REQUEST/RESPONSE machinery as the
// NomadNet browser: open a Link to the node's lxmf.propagation destination,
// LINKIDENTIFY (§6.7.6) so the node knows whose mailbox to open, then /get
// rounds — a listing first, then small fetch batches (each request must fit
// one link packet; we don't send Resource-sized requests). Fetched blobs
// are dest_hash(16) || ciphertext: decrypted and ingested through the
// exact same path as an opportunistic packet.

const PN_SEEN_KEY  = 'rlw.pnSeenIds';   // transient ids already ingested (hex[])
const PN_NODE_KEY  = 'rlw.pnNode';      // preferred node dest hash, '' = auto
const PN_AUTO_KEY  = 'rlw.pnAutoSync';  // '0' disables auto-sync
const PN_SYNC_INTERVAL_MS  = 15 * 60 * 1000;
const PN_WANTED_PER_ROUND  = 5;         // 5×32B ids × 2 slots keeps the request in one packet
const PN_MAX_ROUNDS        = 10;        // per sync; leftovers picked up next sync
const PN_TRANSFER_LIMIT_KB = 1000;      // stay inside a single-segment Resource (1 MiB)
const PN_SEEN_CAP          = 500;

let pnSyncTimer = null;      // periodic re-sync while connected
let pnKickTimer = null;      // one-shot delayed sync (startup / PN announce)
const pnState = { syncing: false, lastAttemptAt: 0, lastOkAt: 0 };

function pnAutoSyncEnabled() {
  try { return localStorage.getItem(PN_AUTO_KEY) !== '0'; } catch { return true; }
}

function pnLoadSeenIds() {
  try { return new Set(JSON.parse(localStorage.getItem(PN_SEEN_KEY) || '[]')); }
  catch { return new Set(); }
}

function pnSaveSeenIds(set) {
  try { localStorage.setItem(PN_SEEN_KEY, JSON.stringify(Array.from(set).slice(-PN_SEEN_CAP))); }
  catch (_) { /* private mode — sync still works, just refetches next time */ }
}

function pnSetStatus(msg, kind = 'info') {
  const el = $('pn-status');
  if (el) { el.textContent = msg; el.classList.toggle('err', kind === 'err'); }
  if (msg) log(kind === 'err' ? 'err' : 'info', `  PN sync: ${msg}`);
}

// Discovered propagation nodes, most recently heard first. They arrive via
// handleNonLxmfAnnounce, which stores them in the nodes store with
// appName='lxmf.propagation' and the 64-byte public key we need for a Link.
async function pnCandidateNodes() {
  const nodes = (await getAllNodes()).filter(
    n => n.appName === PN_NAME && n.publicKey && n.publicKey.length === 64
  );
  nodes.sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0));
  return nodes;
}

// Parsed §5.8.5 announce app_data for a stored node, or null when the
// announce didn't carry the 7-element shape.
function pnNodeState(node) {
  return parsePnAppData(node.appDataHex ? hexToBytes(node.appDataHex) : new Uint8Array(0));
}

// Hop distance to a stored node: the smaller of the stored announce's hop
// count and this session's path table (an announce can arrive over a longer
// route than the best one we know). null when neither is known.
function nodeHops(node) {
  const cands = [node.hops, pathTable.get(node.hash)?.hops].filter(Number.isFinite);
  return cands.length ? Math.min(...cands) : null;
}

// Auto-pick limits. Paths past PN_MAX_HOPS are almost always routing loops
// on public hubs (announces arrive at 80–120 "hops"), and a link that far
// never comes up. Nodes not heard for PN_FRESH_MS may be gone.
const PN_MAX_HOPS = 32;
const PN_FRESH_MS = 24 * 60 * 60 * 1000;

// The node to sync with: the user's Settings pick if it's still known,
// otherwise the NEAREST active one heard recently (fewest hops, then most
// recently heard). A paused node (announce element [2] false) holds the
// Link open but never answers /get, so it's skipped. Falls back to the
// freshest active node, then to anything, when nothing passes the filters.
async function pnPickNode() {
  const nodes = await pnCandidateNodes();
  if (!nodes.length) return null;
  let preferred = '';
  try { preferred = localStorage.getItem(PN_NODE_KEY) || ''; } catch (_) {}
  const pinned = nodes.find(n => n.hash === preferred);
  return pinned || pnPickAuto(nodes);
}

// Auto mode's choice among `nodes` (pnCandidateNodes order: most recent first).
function pnPickAuto(nodes) {
  if (!nodes.length) return null;
  const active = nodes.filter(n => pnNodeState(n)?.active !== false);
  const now = Date.now();
  const near = active
    .filter(n => {
      const h = nodeHops(n);
      return h != null && h <= PN_MAX_HOPS && now - (n.lastSeen || 0) <= PN_FRESH_MS;
    })
    .sort((a, b) => (nodeHops(a) - nodeHops(b)) || ((b.lastSeen || 0) - (a.lastSeen || 0)));
  return near[0] || active[0] || nodes[0];
}

function pnNodeLabel(node) {
  const state = pnNodeState(node);
  const paused = state && !state.active ? ' (paused)' : '';
  const h = nodeHops(node);
  const hops = h != null ? ` · ${h} hop${h === 1 ? '' : 's'}` : '';
  return `${(node.userLabel || state?.name || node.hash.slice(0, 12) + '…')}${hops}${paused}`;
}

// LINKIDENTIFY (§6.7.6): prove our long-term identity on the link so the
// node's /get handler knows whose mailbox to serve. Body is
// public_key(64) || Ed25519(link_id || public_key), link-encrypted.
async function sendLinkIdentify(link) {
  const signed = concatBytes([link.linkId, myIdentity.publicKey]);
  const signature = ed25519.sign(signed, myIdentity.sigPrivKey);
  const payload = concatBytes([myIdentity.publicKey, signature]);
  const enc = await link.encrypt(payload);
  const packet = buildPacket({
    headerType: HEADER_1, destType: DEST_LINK, packetType: PACKET_DATA,
    destHash: link.linkId, context: CTX_LINKIDENTIFY, payload: enc,
  });
  await rnode.sendPacket(packet);
}

// One /get REQUEST on the sync link; resolves with the decoded RESPONSE
// value. Correlation is by request_id — the truncated hash of the request
// packet's wire bytes (§11.1) — checked in handlePnResponse. `label` names
// the round in the timeout error so failures are diagnosable.
async function pnRequest(link, data, timeoutMs = 30000, label = 'request') {
  const body = await buildRequest(PN_GET_PATH, data);
  const req = await prepareLinkRequest(link, body);
  return new Promise((resolve, reject) => {
    link._pnPending = {
      expectedId: req.expectedId,
      resolve, reject,
      timer: setTimeout(() => {
        if (link._pnPending) { link._pnPending = null; reject(new Error(`${label} timed out`)); }
      }, timeoutMs),
    };
    req.send().catch((e) => {
      if (link._pnPending) { clearTimeout(link._pnPending.timer); link._pnPending = null; }
      reject(e);
    });
  });
}

function handlePnResponse(link, requestId, response) {
  const pending = link._pnPending;
  if (!pending) { log('info', '  PN response with no pending request — dropped'); return; }
  if (!arraysEqual(requestId, pending.expectedId)) {
    // SPEC §11.2: drop responses whose request_id doesn't match.
    log('err', '  PN response request_id mismatch — dropped');
    return;
  }
  clearTimeout(pending.timer);
  link._pnPending = null;
  pending.resolve(response);
}

function pnRejectPending(link, reason) {
  const pending = link._pnPending;
  if (!pending) return;
  clearTimeout(pending.timer);
  link._pnPending = null;
  pending.reject(new Error(reason));
}

// Decrypt and ingest one retrieved blob. Returns { id, ok } where id is
// the transient id to mark seen/ack (matched against `wantedIds` by hash
// prefix so 16- vs 32-byte server ids both work), or null id when the blob
// is malformed beyond identification. An undecryptable blob (encrypted to
// a ratchet we've rotated past) is marked seen anyway — keys never come
// back, so retrying every sync forever would just poison the loop.
async function pnIngestBlob(blob, wantedIds) {
  let id = null;
  try {
    if (!(blob instanceof Uint8Array)) blob = new Uint8Array(blob);
    if (blob.length < 17) throw new Error('blob too short');
    const fullHash = await sha256(blob);
    id = wantedIds.find(w => arraysEqual(w, fullHash.subarray(0, w.length)))
      || fullHash.subarray(0, 16);
    if (!arraysEqual(blob.subarray(0, 16), myDestHash)) {
      throw new Error('not addressed to us');
    }
    const candidatePrivs = [
      myIdentity.ratchetPrivKey,
      ...myIdentity.prevRatchets,
      myIdentity.encPrivKey,
    ].filter(Boolean);
    const plaintext = await decrypt(blob.subarray(16), candidatePrivs, myIdentity.hash);
    const msg = await unpackMessage(plaintext, myDestHash);
    await dispatchIncomingMessage(msg, { rssi: null, snr: null, hops: null, headerType: null, propagated: true });
    return { id, ok: true };
  } catch (e) {
    log('err', `  PN message ingest failed (skipped permanently): ${e.message}`);
    return { id, ok: false };
  }
}

// Full sync session: link → identify → listing → fetch/ack rounds → close.
async function pnSyncNow(trigger = 'manual') {
  const manual = trigger === 'manual';
  if (!manual && !pnAutoSyncEnabled()) return;
  if (pnState.syncing) { if (manual) pnSetStatus('sync already running'); return; }
  if (!radioOn || !myIdentity) { if (manual) pnSetStatus('not connected', 'err'); return; }

  const node = await pnPickNode();
  if (!node) { pnSetStatus(manual ? 'no propagation node heard yet — wait for an announce' : ''); return; }

  // A paused node won't answer /get — don't burn auto-syncs on it. A
  // manual sync still tries (the announce may be stale), with a warning.
  const state = pnNodeState(node);
  if (state && !state.active) {
    if (!manual) {
      log('info', `  PN sync: skipped — only paused node ${node.hash.slice(0, 12)}… known`);
      return;
    }
    pnSetStatus('note: node announced itself paused — it may not answer');
  }
  // §5.8.5: the announced stamp_cost gates message *submission* to the
  // node (propagation stamps), not /get retrieval — nothing to do here.

  pnState.syncing = true;
  pnState.lastAttemptAt = Date.now();
  const label = pnNodeLabel(node);
  pnSetStatus(`syncing with ${label}…`);
  let link = null;
  try {
    const identity = new Identity();
    await identity.loadFromPublicKey(new Uint8Array(node.publicKey));
    link = await openLinkToContact({
      identity, destHash: hexToBytes(node.hash), displayName: label, hash: node.hash,
      lrCost: node.lrCost ?? null,
    });
    await sendLinkIdentify(link);

    const listing = await pnRequest(link, [null, null], 30000, 'mailbox listing');
    if (pnResponseIsError(listing)) throw new Error(pnErrorName(Number(listing)));
    const ids = normalizeIdList(listing);

    const seen = pnLoadSeenIds();
    const fresh = ids.filter(id => !seen.has(toHex(id)));
    // Ids we already ingested but the node still holds: ack them so it
    // purges (§5.8.3 "ack and purge" — a courtesy that bounds its store).
    const ackQueue = ids.filter(id => seen.has(toHex(id)));

    log('info', `  PN sync: ${ids.length} stored, ${fresh.length} new (node ${node.hash.slice(0, 12)}…)`);

    let ingested = 0, failed = 0, rounds = 0;
    while ((fresh.length || ackQueue.length) && rounds < PN_MAX_ROUNDS) {
      rounds++;
      const wanted = fresh.splice(0, PN_WANTED_PER_ROUND);
      const acks = ackQueue.splice(0, PN_WANTED_PER_ROUND);
      if (wanted.length) pnSetStatus(`fetching ${wanted.length} message${wanted.length > 1 ? 's' : ''}…`);
      const resp = await pnRequest(link, [wanted, acks, PN_TRANSFER_LIMIT_KB], 120000, 'message fetch');
      if (pnResponseIsError(resp)) throw new Error(pnErrorName(Number(resp)));
      if (!wanted.length) continue;  // pure ack round
      const bundle = normalizeMessageBundle(resp);
      for (const blob of bundle.messages) {
        const { id, ok } = await pnIngestBlob(blob, wanted);
        if (id) { seen.add(toHex(id)); ackQueue.push(id); }
        if (ok) ingested++; else failed++;
      }
    }
    pnSaveSeenIds(seen);

    pnState.lastOkAt = Date.now();
    const leftovers = fresh.length ? ` (${fresh.length} left for next sync)` : '';
    const failNote = failed ? `, ${failed} undecryptable` : '';
    pnSetStatus(ingested
      ? `synced — ${ingested} new message${ingested > 1 ? 's' : ''}${failNote}${leftovers}`
      : `synced — no new messages${failNote}`);
  } catch (e) {
    // A timeout after a successful link handshake means the node is
    // reachable but not serving — paused, stamp-gated, or misbehaving.
    const hint = /timed out/.test(e.message) && link
      ? (state && !state.active
        ? ' (node is paused — pick another in Settings)'
        : ' (node reachable but not answering — it may be paused or require stamps; try another node)')
      : '';
    pnSetStatus(`sync failed: ${e.message}${hint}`, 'err');
  } finally {
    if (link) { pnRejectPending(link, 'sync ended'); closeLink(link).catch(() => {}); }
    pnState.syncing = false;
    pnRefreshUi().catch(() => {});
  }
}

// Called from handleNonLxmfAnnounce when an lxmf.propagation announce
// lands: refresh the pickers, and if auto-sync is on and we haven't
// synced recently, kick one — this is the "mailbox open again" signal.
function pnOnAnnounce() {
  pnRefreshUi().catch(() => {});
  if (radioOn && pnAutoSyncEnabled() && !pnState.syncing &&
      Date.now() - pnState.lastAttemptAt > 5 * 60 * 1000) {
    clearTimeout(pnKickTimer);
    pnKickTimer = setTimeout(() => pnSyncNow('announce'), 3000);
  }
}

function pnStartTimers() {
  if (pnSyncTimer) clearInterval(pnSyncTimer);
  pnSyncTimer = setInterval(() => pnSyncNow('interval'), PN_SYNC_INTERVAL_MS);
  // Give the connect a moment to settle (announces, path table) first.
  clearTimeout(pnKickTimer);
  pnKickTimer = setTimeout(() => pnSyncNow('startup'), 20000);
}

function pnStopTimers() {
  if (pnSyncTimer) { clearInterval(pnSyncTimer); pnSyncTimer = null; }
  clearTimeout(pnKickTimer);
  pnKickTimer = null;
}

// Refresh the right-panel Mailbox rows and the Settings node picker.
async function pnRefreshUi() {
  const nodes = await pnCandidateNodes();
  const chosen = await pnPickNode();

  const labelEl = $('pn-node-label');
  if (labelEl) labelEl.textContent = chosen ? pnNodeLabel(chosen) : 'none heard yet';
  const lastEl = $('pn-last-sync');
  if (lastEl) lastEl.textContent = pnState.lastOkAt ? new Date(pnState.lastOkAt).toLocaleTimeString() : 'never';

  const select = $('pn-node-select');
  if (select) {
    let preferred = '';
    try { preferred = localStorage.getItem(PN_NODE_KEY) || ''; } catch (_) {}
    select.innerHTML = '';
    const auto = document.createElement('option');
    auto.value = '';
    // What auto mode would pick, ignoring the user's pin.
    const autoPick = pnPickAuto(nodes);
    auto.textContent = autoPick
      ? `Automatic — nearest (${pnNodeLabel(autoPick)})`
      : 'Automatic — none heard yet';
    select.appendChild(auto);
    // Nearest first; nodes with no known hop count last.
    const byHops = [...nodes].sort((a, b) => (nodeHops(a) ?? Infinity) - (nodeHops(b) ?? Infinity));
    for (const n of byHops) {
      const opt = document.createElement('option');
      opt.value = n.hash;
      opt.textContent = pnNodeLabel(n);
      select.appendChild(opt);
    }
    select.value = nodes.some(n => n.hash === preferred) ? preferred : '';
  }
}

document.querySelectorAll('.js-pn-sync-btn').forEach(b => {
  b.addEventListener('click', () => pnSyncNow('manual'));
});
$('pn-node-select')?.addEventListener('change', (e) => {
  try { localStorage.setItem(PN_NODE_KEY, e.target.value); } catch (_) {}
  pnRefreshUi().catch(() => {});
});
$('pn-auto-sync')?.addEventListener('change', (e) => {
  try { localStorage.setItem(PN_AUTO_KEY, e.target.checked ? '1' : '0'); } catch (_) {}
});
try { const cb = $('pn-auto-sync'); if (cb) cb.checked = pnAutoSyncEnabled(); } catch (_) {}
pnRefreshUi().catch(() => {});

// ---- NomadNet browser ------------------------------------------------
//
// Drives the existing initiator-link path (openLinkToContact → sendViaLink
// → handleLinkData) to fetch NomadNet pages over the REQUEST/RESPONSE
// protocol (§11), reassembling large pages via the Resource receiver (§10)
// and rendering micron markup.

const nnState = {
  destHashHex: null,   // node we're currently linked to
  link: null,          // active browse link
  path: null,          // current path
};
let nnHistory = [];
let nnHistoryIdx = -1;

function nnSetStatus(msg, kind = 'info') {
  const el = $('nn-status');
  if (el) { el.textContent = msg; el.className = `nn-status nn-status-${kind}`; }
  if (msg) log(kind === 'err' ? 'err' : 'info', `  NomadNet: ${msg}`);
}

function nnSetAddress(destHashHex, path) {
  const el = $('nn-address');
  if (el) el.value = `${destHashHex}:${path}`;
}

// Build a contact-shaped object for a nomadnetwork.node from its stored
// announce so openLinkToContact can establish a Link. If we've never heard
// the node (a link from another page, a typed address) or its row was
// pruned, ask the network for it: a path? request makes transport nodes
// replay the node's cached announce (SPEC §7.1), which handleAnnounce
// stores — the same recovery contacts added by bare hash use.
async function nnNodeContact(destHashHex) {
  const hasKey = (n) => n && n.publicKey && n.publicKey.length === 64;
  let node = await getNode(destHashHex);
  if (!hasKey(node) && radioOn) {
    log('info', `  NomadNet: ${node ? 'stored announce has no key' : 'node not in local store'} — requesting its announce (path?)`);
    const got = await requestPath(hexToBytes(destHashHex));
    // The path-request promise resolves before handleAnnounce has finished
    // storing the row — poll briefly instead of racing it.
    const deadline = Date.now() + (got ? 3000 : 250);
    for (;;) {
      node = await getNode(destHashHex);
      if (hasKey(node) || Date.now() >= deadline) break;
      await new Promise((r) => setTimeout(r, 150));
    }
  }
  if (!node) {
    throw new Error(radioOn
      ? 'node unreachable — no announce for it on the network (offline, or not reachable from this hub)'
      : 'node not seen yet — connect to request its announce');
  }
  if (!hasKey(node)) {
    throw new Error('node announce predates browser support — wait for a fresh announce');
  }
  const identity = new Identity();
  await identity.loadFromPublicKey(new Uint8Array(node.publicKey));
  const destHash = hexToBytes(destHashHex);
  return { identity, destHash, displayName: node.displayName || destHashHex.slice(0, 8), hash: destHashHex, lrCost: node.lrCost ?? null };
}

// Get an active link to destHashHex, reusing the current browse link when
// it targets the same node, otherwise opening a fresh one (closing the old).
async function nnEnsureLink(destHashHex) {
  if (nnState.link && nnState.link.status === LINK_ACTIVE && nnState.destHashHex === destHashHex) {
    return nnState.link;
  }
  if (nnState.link && nnState.link.status === LINK_ACTIVE) {
    closeLink(nnState.link).catch(() => {});
  }
  nnSetStatus(`opening link to ${destHashHex.slice(0, 12)}…`);
  const contact = await nnNodeContact(destHashHex);
  const link = await openLinkToContact(contact);
  nnState.link = link;
  nnState.destHashHex = destHashHex;
  return link;
}

// Unified send callback for Resource traffic on a link (used by both the
// receiver — REQ/PRF/RCL — and the sender — ADV/RESOURCE/HMU). Encryption
// rules (§10.3/§10.6): RESOURCE part slices (0x01) are raw (already part of
// the encrypted whole); PROOF packets are unencrypted; everything else is a
// DATA packet link-encrypted with the session key.
function makeResourceSend(link) {
  return async (context, payload, isProof) => {
    let packet;
    if (isProof) {
      packet = buildPacket({
        headerType: HEADER_1, destType: DEST_LINK, packetType: PACKET_PROOF,
        destHash: link.linkId, context, payload,
      });
    } else if (context === CTX_RESOURCE) {
      packet = buildPacket({
        headerType: HEADER_1, destType: DEST_LINK, packetType: PACKET_DATA,
        destHash: link.linkId, context, payload,   // raw slice — not re-encrypted
      });
    } else {
      const enc = await link.encrypt(payload);
      packet = buildPacket({
        headerType: HEADER_1, destType: DEST_LINK, packetType: PACKET_DATA,
        destHash: link.linkId, context, payload: enc,
      });
    }
    await rnode.sendPacket(packet);
  };
}

// Cap for NomadNet page/file Resource transfers. Pages are tiny; the
// headroom is for /file/ (and executable-page) downloads, which the 4 MB
// LXMF default would refuse. Bounded so a hostile node can't force an
// unbounded browser allocation.
const NN_MAX_RESOURCE = 64 * 1024 * 1024;

// Create and start a Resource receiver for an inbound advertisement.
function startResourceReceive(link, adv) {
  // §10.4: an upstream sender re-sends the advertisement (up to 4×) when
  // our REQ was lost. Same resource hash → keep the transfer and re-request;
  // only a DIFFERENT resource supersedes the running one.
  if (link._resource && !link._resource.done && arraysEqual(link._resource.adv.hash, adv.hash)) {
    link._resource.handleReadvertisement();
    return;
  }
  if (link._resource) { link._resource.abort('superseded'); }

  // Three kinds of inbound Resource: a propagation-node /get RESPONSE, a
  // NomadNet page RESPONSE (we have a pending request on this link), or a
  // large LXMF message delivered to us.
  const isPn = !!link._pnPending;
  const isPage = !isPn && !!link._nnRequest;
  if (isPn) log('info', `  Receiving propagation bundle (${adv.parts} parts) on link ${toHex(link.linkId).substring(0,12)}...`);
  else if (isPage) nnSetStatus(`receiving page (${adv.parts} parts)…`);
  else log('info', `  Receiving LXMF resource (${adv.parts} parts, ${fmtBytesShort(adv.transferSize || 0)}) on link ${toHex(link.linkId).substring(0,12)}...`);

  const rxStartedAt = Date.now();
  let rxLastDecile = -1;

  link._resource = new ResourceReceiver(link, adv, {
    maxSize: isPage ? NN_MAX_RESOURCE : undefined,
    // Slow-mesh shaping: cap the §10.10 window (the ALN node queues ~4
    // frames — a bigger burst guarantees a dropped part) and arm the stall
    // watchdog so a lost part re-requests instead of hanging forever.
    maxWindow: announceClass(activeTransport) === 'lora' ? 4 : 16,
    stallMs:   announceClass(activeTransport) === 'lora' ? 25000 : 12000,
    send: makeResourceSend(link),
    onProgress: (frac) => {
      if (isPage) { nnSetStatus(`receiving page… ${Math.round(frac * 100)}%`); return; }
      if (isPn) { pnSetStatus(`downloading messages… ${Math.round(frac * 100)}%`); return; }
      // Inbound large LXMF (image/file): decile-throttled progress with rate,
      // so a minutes-long LoRa transfer visibly moves in the log.
      const decile = Math.floor(frac * 10);
      if (decile > rxLastDecile) {
        rxLastDecile = decile;
        const bytes = frac * (adv.transferSize || 0);
        const elapsed = (Date.now() - rxStartedAt) / 1000;
        const rate = elapsed > 0 ? bytes / elapsed : 0;
        const eta = rate > 0 ? ((adv.transferSize || 0) - bytes) / rate : NaN;
        log('info', `  Receiving resource… ${Math.round(frac * 100)}% (${fmtBytesShort(rate)}/s, ~${fmtDurationShort(eta)} left)`);
      }
    },
    onError: (reason) => {
      link._resource = null;
      if (isPn) pnRejectPending(link, reason);
      else if (isPage) nnSetStatus(reason, 'err');
      else log('err', `  LXMF resource failed: ${reason}`);
    },
    onComplete: async ({ data }) => {
      link._resource = null;
      try {
        if (isPn) {
          // Propagation /get RESPONSE: packed [request_id, response] (§11.2).
          const { requestId, response } = parseResponse(data);
          handlePnResponse(link, requestId, response);
        } else if (isPage) {
          // Page RESPONSE: the packed [request_id, response] envelope (§11.2).
          const { requestId, response } = parseResponse(data);
          await handleNomadNetResponse(link, requestId, response);
        } else {
          // Large LXMF message: the link-form container (dest+source+sig+payload).
          const msg = await unpackLinkMessage(data);
          log('ok', `  Link ${toHex(link.linkId).substring(0,12)}... delivered LXMF resource`);
          await dispatchIncomingMessage(msg, link._rxInfo || { rssi: null, snr: null, hops: 0, headerType: 0 });
        }
      } catch (e) {
        if (isPn) pnRejectPending(link, e.message);
        log('err', `  Resource assembly handling failed: ${e.message}`);
      }
    },
  });
  link._resource.start();
}

// Validate a response against the pending request and render it.
async function handleNomadNetResponse(link, requestId, response) {
  const pending = link._nnRequest;
  if (!pending) { nnSetStatus('unexpected response (no pending request)', 'err'); return; }
  if (!arraysEqual(requestId, pending.expectedId)) {
    // SPEC §11.2: drop responses whose request_id doesn't match.
    nnSetStatus('response request_id mismatch — dropped', 'err');
    return;
  }
  link._nnRequest = null;
  // A file download is identified by the RESPONSE SHAPE — a
  // [filename_bytes, file_bytes] pair (§11.6.5) — not just the path:
  // executable pages (e.g. /page/download.mu) return files from a /page/
  // path too. A micron page response is always a string or bytes, never a
  // 2-element array, so this never false-positives. Save instead of
  // rendering, and don't record it in page history.
  if (pending.path.startsWith('/file/') || nnResponseIsFile(response)) {
    nnSaveFileResponse(pending.path, response);
    return;
  }
  const text = responseToText(response);
  nnRenderPage(text, nnState.destHashHex, pending.path);
  nnSetStatus(`loaded ${pending.path}`, 'ok');
  await addHistory({ url: `${nnState.destHashHex}:${pending.path}`, title: pending.path, visited: Date.now() }).catch(() => {});
}

// A request response is a file download when it is a [filename, bytes]
// pair. Page responses are a string or a single Uint8Array, never a
// 2-element array, so this distinguishes the two unambiguously.
function nnResponseIsFile(response) {
  return Array.isArray(response) && response.length >= 2;
}

// Turn a /file/ response into a browser download. The response is
// [filename_bytes, file_bytes] after Resource assembly (§11.6.5); fall
// back to the path basename if the server didn't include a name, and to
// raw bytes if some server sends them without the filename wrapper.
function nnSaveFileResponse(path, response) {
  try {
    let filename = path.split('/').pop() || 'download';
    let bytes = null;
    if (Array.isArray(response) && response.length >= 2) {
      const fn = response[0];
      if (fn instanceof Uint8Array) filename = new TextDecoder('utf-8', { fatal: false }).decode(fn) || filename;
      else if (typeof fn === 'string' && fn) filename = fn;
      bytes = response[1] instanceof Uint8Array ? response[1] : new Uint8Array(response[1] || []);
    } else if (response instanceof Uint8Array) {
      bytes = response;
    }
    if (!bytes) { nnSetStatus('file response was empty or malformed', 'err'); return; }
    filename = sanitizeFilename(filename);
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    nnSetStatus(`downloaded ${filename} (${bytes.length} bytes)`, 'ok');
    log('ok', `  NomadNet file downloaded: ${filename} (${bytes.length} B)`);
  } catch (e) {
    nnSetStatus(`file download failed: ${e.message}`, 'err');
  }
}

// Send a NomadNet page request over an active link. `data` is null for a
// plain GET or a {field_/var_ → value} dict for a form submit (§11.6.2).
// Build a §11.1 REQUEST for `link`. It rides one link packet when it fits
// the negotiated link MTU — request_id = truncated hash of that packet —
// and otherwise a Resource flagged as a request (u), with request_id =
// SHA-256(packed_request)[:16] carried in the advertisement's q field.
// Returns { expectedId, viaResource, send() }.
async function prepareLinkRequest(link, body) {
  const enc = await link.encrypt(body);
  if (19 + enc.length <= (link.mtu || BASE_MTU)) {
    const packet = buildPacket({
      headerType: HEADER_1, destType: DEST_LINK, packetType: PACKET_DATA,
      destHash: link.linkId, context: CTX_REQUEST, payload: enc,
    });
    const fullHash = await computePacketFullHash(parsePacket(packet));
    return { expectedId: fullHash.subarray(0, 16), viaResource: false, send: () => rnode.sendPacket(packet) };
  }
  const expectedId = (await sha256(body)).subarray(0, 16);
  const lora = announceClass(activeTransport) === 'lora';
  return {
    expectedId, viaResource: true,
    send: () => new Promise((resolve, reject) => {
      const sender = new ResourceSender(link, body, {
        send: makeResourceSend(link), requestId: expectedId, isRequest: true,
        pacingMs: lora ? 1200 : 0, advTimeoutMs: lora ? 45000 : 15000, timeoutMs: lora ? 240000 : 60000,
        onComplete: resolve, onError: (r) => reject(new Error(r)),
      });
      link._resourceSender = sender;
      sender.start().catch(reject);
    }),
  };
}

async function nnSendRequest(link, path, data = null) {
  const body = await buildRequest(path, data);
  const req = await prepareLinkRequest(link, body);
  link._nnRequest = { expectedId: req.expectedId, path };
  nnSetStatus(req.viaResource ? `sending request for ${path}…` : `requesting ${path}…`);
  await req.send();
  if (req.viaResource) nnSetStatus(`requesting ${path}…`);
}

// Navigate to a node/path: ensure link, send request. `push` records
// history; `data` carries form fields for a submit (not replayed by
// back/forward, which re-GET).
async function nnNavigate(destHashHex, path, { push = true, data = null } = {}) {
  if (!radioOn) { nnSetStatus('radio is off', 'err'); return; }
  path = path || NN_DEFAULT_PATH;
  try {
    nnSetAddress(destHashHex, path);
    const link = await nnEnsureLink(destHashHex);
    nnState.path = path;
    if (push) {
      nnHistory = nnHistory.slice(0, nnHistoryIdx + 1);
      nnHistory.push({ destHashHex, path });
      nnHistoryIdx = nnHistory.length - 1;
    }
    await nnSendRequest(link, path, data);
  } catch (e) {
    nnSetStatus(e.message, 'err');
  }
  nnUpdateNavButtons();
}

// Render a fetched page: strip headers, render micron, wire links.
function nnRenderPage(rawText, destHashHex, path) {
  const { headers, body } = stripPageHeaders(rawText);
  const pageEl = $('nn-page');
  if (!pageEl) return;
  pageEl.innerHTML = renderMicron(body);
  if (headers.bg) pageEl.style.background = headers.bg.startsWith('#') ? headers.bg : `#${headers.bg}`;
  else pageEl.style.background = '';
  // Wire micron links. A link with a fields component submits the named
  // page widgets (and any inline var params) as the request data dict.
  pageEl.querySelectorAll('a.mu-link').forEach((a) => {
    a.addEventListener('click', (ev) => {
      ev.preventDefault();
      const tgt = parseLinkTarget(a.dataset.target);
      const data = a.dataset.fields != null ? nnCollectFields(pageEl, a.dataset.fields) : null;
      if (tgt.kind === 'anchor') nnJumpToAnchor(pageEl, tgt.name);
      else if (tgt.kind === 'page') nnNavigate(destHashHex, tgt.path, { data });
      else if (tgt.kind === 'node') nnNavigate(tgt.hash, tgt.path, { data });
      else if (tgt.kind === 'lxmf') nnSetStatus(`link opens an LXMF conversation with ${tgt.hash.slice(0,12)}… (open it from Messages)`, 'info');
      else if (tgt.kind === 'partial') nnSetStatus('this link refreshes part of the page (partials) — not supported in the web client yet', 'info');
      else if (tgt.kind === 'rrc') nnSetStatus('this link opens an RRC chat room — not supported in the web client yet', 'info');
      else nnSetStatus('unsupported link target', 'err');
    });
  });
}

// §11.6.3 in-document anchor: no request is sent. Bare '#' goes to the top.
// Anchor ids are namespaced by micron.js (mu-anchor-*) and looked up only
// inside the page element.
function nnJumpToAnchor(pageEl, name) {
  if (!name) { pageEl.scrollTop = 0; pageEl.scrollIntoView?.({ block: 'start' }); return; }
  const el = Array.from(pageEl.querySelectorAll('.mu-anchor')).find((a) => a.id === `mu-anchor-${name}`);
  if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
  else nnSetStatus(`anchor #${name} not found on this page`, 'info');
}

// Build the request data dict for a form-submitting link. `fieldsSpec` is
// the link's third backtick component (§11.6.2/§11.6.3): pipe-separated
// entries where `key=value` becomes var_key, a bare name selects a widget
// to collect as field_name, and `*` collects every widget. Unchecked
// checkboxes are omitted; multiple checked boxes sharing a name are
// comma-joined. Mirrors nomadnet Browser.py field collection.
function nnCollectFields(pageEl, fieldsSpec) {
  const data = {};
  const entries = (fieldsSpec || '').split('|').filter(s => s.length);
  const allFields = entries.includes('*');
  const wanted = new Set();
  for (const e of entries) {
    if (e === '*') continue;
    const eq = e.indexOf('=');
    if (eq >= 0) data['var_' + e.slice(0, eq)] = e.slice(eq + 1);
    else wanted.add(e);
  }
  pageEl.querySelectorAll('.mu-field-input').forEach((el) => {
    const name = el.dataset.fieldName;
    if (!name || (!allFields && !wanted.has(name))) return;
    const key = 'field_' + name;
    if (el.type === 'checkbox' || el.type === 'radio') {
      if (!el.checked) return;                       // omit unchecked entirely
      const v = el.dataset.fieldValue || '';
      data[key] = data[key] ? `${data[key]},${v}` : v;
    } else {
      data[key] = el.value;
    }
  });
  return data;
}

function nnUpdateNavButtons() {
  const back = $('nn-back'), fwd = $('nn-forward');
  if (back) back.disabled = nnHistoryIdx <= 0;
  if (fwd) fwd.disabled = nnHistoryIdx >= nnHistory.length - 1;
}

function nnGoBack() {
  if (nnHistoryIdx <= 0) return;
  nnHistoryIdx--;
  const { destHashHex, path } = nnHistory[nnHistoryIdx];
  nnNavigate(destHashHex, path, { push: false });
}

function nnGoForward() {
  if (nnHistoryIdx >= nnHistory.length - 1) return;
  nnHistoryIdx++;
  const { destHashHex, path } = nnHistory[nnHistoryIdx];
  nnNavigate(destHashHex, path, { push: false });
}

// Parse whatever is in the address bar and navigate.
function nnGoToAddress() {
  const raw = ($('nn-address')?.value || '').trim();
  if (!raw) return;
  const tgt = parseLinkTarget(raw);
  if (tgt.kind === 'node') nnNavigate(tgt.hash, tgt.path);
  else if (tgt.kind === 'page' && nnState.destHashHex) nnNavigate(nnState.destHashHex, tgt.path);
  else nnSetStatus('enter a node hash (32 hex), optionally with :/page/x.mu', 'err');
}

// Render the browser sidebar: discovered nomadnetwork.node nodes + bookmarks.
async function renderNomadNetSidebar() {
  const listEl = $('nn-nodes');
  if (!listEl) return;
  const nodes = (await getAllNodes()).filter(n => n.appName === 'nomadnetwork.node' && n.publicKey);
  const bookmarks = await getAllBookmarks();

  let html = '<div class="nn-side-title">Bookmarks</div>';
  if (bookmarks.length === 0) html += '<div class="nn-side-empty">none</div>';
  for (const b of bookmarks) {
    // The stored title is just the raw "hash:path" url, so derive a
    // friendly label from the known-nodes list instead: node display
    // name as the primary line, the page path (when not the default
    // index) as the dim secondary. Falls back to the short hash when
    // the node hasn't been seen / announced.
    const [bmHash, bmPath] = b.url.split(/:(.+)/);
    const node = nodes.find(n => n.hash === bmHash);
    const name = node?.displayName || (bmHash ? bmHash.slice(0, 8) : b.url);
    const sub = bmPath && bmPath !== NN_DEFAULT_PATH ? bmPath : (bmHash ? bmHash.slice(0, 8) : '');
    html += `<div class="nn-side-row" data-url="${b.url}"><span class="nn-side-name">${escapeHtml(name)}</span><span class="nn-side-hash">${escapeHtml(sub)}</span><button class="nn-side-del" data-del-bm="${b.url}">✕</button></div>`;
  }
  html += '<div class="nn-side-title">Nodes</div>';
  if (nodes.length === 0) html += '<div class="nn-side-empty">no NomadNet nodes seen yet</div>';
  for (const n of nodes) {
    html += `<div class="nn-side-row" data-hash="${n.hash}"><span class="nn-side-name">${escapeHtml(n.displayName || n.hash.slice(0,8))}</span><span class="nn-side-hash">${n.hash.slice(0,8)}</span></div>`;
  }
  listEl.innerHTML = html;

  listEl.querySelectorAll('.nn-side-row[data-hash]').forEach(el => {
    el.addEventListener('click', () => nnNavigate(el.dataset.hash, NN_DEFAULT_PATH));
  });
  listEl.querySelectorAll('.nn-side-row[data-url]').forEach(el => {
    el.addEventListener('click', (ev) => {
      if (ev.target.dataset.delBm) return;
      const [hash, path] = el.dataset.url.split(/:(.+)/);
      nnNavigate(hash, path);
    });
  });
  listEl.querySelectorAll('[data-del-bm]').forEach(btn => {
    btn.addEventListener('click', async (ev) => {
      ev.stopPropagation();
      await deleteBookmark(btn.dataset.delBm);
      renderNomadNetSidebar();
    });
  });
  applyListFilter('nn-nodes', '.nn-side-row', 'nn-search');
}

async function nnBookmarkCurrent() {
  if (!nnState.destHashHex || !nnState.path) { nnSetStatus('nothing to bookmark', 'err'); return; }
  const url = `${nnState.destHashHex}:${nnState.path}`;
  await saveBookmark({ url, title: url, added: Date.now() });
  nnSetStatus('bookmarked', 'ok');
  renderNomadNetSidebar();
}

// ---- Send message ----------------------------------------------------

async function sendMessage() {
  if (!activeContactHash) return;

  const content = $('msg-content').value.trim();
  const contact = contacts.get(activeContactHash);
  if (!contact) { log('err', 'Contact not found'); return; }

  // Reply state (SPEC §5.9.9) — captured up front so clearing the banner
  // can't race the async send. Only honored for this conversation (it is
  // cleared on contact switch; this is belt and braces). The wire form is
  // fields[0x30] = raw 32-byte target message_id; the optional 0x31 quote
  // is deliberately omitted (LoRa airtime — §5.9.9 SHOULD-omit; receivers
  // resolve the quote locally by hash), matching the mobile app.
  const replyTarget = (replyingToMsg && replyingToMsg.contactHash === activeContactHash
    && replyingToMsg.messageId) ? replyingToMsg : null;
  // Group-chat relay rule (§5.9.9): a reply to a relayed message egresses
  // via the relay's destination so it fans out to the whole group.
  let sendContact = replyTarget ? effectiveRecipientFor(replyTarget, contact) : contact;

  // Attachment (with optional caption) — delivered over a Link as a Resource.
  if (stagedAttachment) {
    const warn = (m) => { try { alert(m); } catch (_) { /* no-op */ } log('err', m); };
    if (!radioOn) { warn('Connect to a transport first to send attachments.'); return; }
    if (!sendContact.identity) {
      const recovered = await recoverContactKey(sendContact);
      if (!recovered) { warn('Recipient public key unknown and no cached announce on the network — wait for their announce, or import their contact card.'); return; }
      sendContact = recovered;
    }
    const { fields, descriptor } = stagedAttachment;
    if (replyTarget) fields.set(0x30, hexToBytes(replyTarget.messageId));  // FIELD_REPLY_TO
    const row = {
      contactHash: activeContactHash, direction: 'outgoing',
      content, title: '', timestamp: Date.now(),
      replyToMessageId: replyTarget ? replyTarget.messageId : undefined,
      state: MSG_STATE_SENDING, attachment: descriptor, attempts: 0, nextRetryAt: 0,
    };
    const id = await saveMessage(row);
    conversedHashes.add(activeContactHash);
    clearStagedAttachment();
    clearReplyState();
    $('msg-content').value = '';
    await renderMessages(activeContactHash);
    log('info', `Sending ${descriptor.kind} "${descriptor.name}"${content ? ' + caption' : ''} to "${sendContact.displayName}"…`);
    try {
      const delivered = await sendLxmfOverLink(sendContact, content, '', fields, id);
      await markLinkSendDone(id, delivered);
    } catch (e) {
      await updateMessage(id, { state: MSG_STATE_FAILED, lastError: e.message });
      log('err', `Attachment send failed: ${e.message}`);
    }
    if (activeContactHash === row.contactHash) await renderMessages(activeContactHash);
    return;
  }

  // Plain text (opportunistic single packet).
  if (!content) return;
  if (!sendContact.identity) {
    // Manually-added contact (bare hash, no key yet): try to learn the key
    // on demand instead of refusing outright.
    const recovered = await recoverContactKey(sendContact);
    if (!recovered) {
      log('err', radioOn
        ? 'Cannot send yet — public key unknown and no cached announce on the network. Wait for the peer to announce, or import their contact card.'
        : 'Cannot send yet — public key unknown. Connect to a transport to request their cached announce, or import their contact card.');
      return;
    }
    sendContact = recovered;
  }

  // Optimistic UI: persist + paint the outgoing bubble and clear the input
  // BEFORE the path-request wait and the crypto (sign + ECDH + AES). That
  // work is ~hundreds of ms and used to block the Send/Enter interaction
  // until the bubble appeared; painting first makes it feel instant. The
  // row is filled in with its packet/hash/id below and only then
  // transmitted — the retry tick and proof matcher both no-op until
  // rawPacket lands (doOutboundSend returns early without it).
  const row = {
    contactHash: activeContactHash,
    direction: 'outgoing',
    content,
    title: '',
    timestamp: Date.now(),
    replyToMessageId: replyTarget ? replyTarget.messageId : undefined,
    state: radioOn ? MSG_STATE_SENDING : MSG_STATE_PENDING,
    attempts: 0,
    nextRetryAt: 0,
  };
  const id = await saveMessage(row);
  conversedHashes.add(activeContactHash);   // keep this thread in Messages
  clearReplyState();
  $('msg-content').value = '';
  await renderMessages(activeContactHash);

  try {
    // Path-request preamble (SPEC §7.1, flows/send-opportunistic-lxmf.md
    // step 4). Upstream LXMF issues a path? request before sending if the
    // local Transport.path_table has no entry. We mirror that for
    // destinations missing from our pathTable: without it, michmesh has
    // no cached path so our DATA gets dropped — and we can't tell from
    // the WS path whether a peer is reachable until we try.
    if (radioOn && !pathTable.has(toHex(sendContact.destHash))) {
      log('info', `  No path known to ${toHex(sendContact.destHash).substring(0,16)}... — issuing path? preamble`);
      const got = await requestPath(sendContact.destHash);
      if (got) {
        log('ok', `  Path response received in ${PATH_REQUEST_WAIT_MS}ms window`);
      } else {
        log('info', `  path? timed out after ${PATH_REQUEST_WAIT_MS}ms — sending anyway, may fail silently if rnsd has no route`);
      }
    }

    // Reply threading on the wire: fields[0x30] = raw 32-byte target
    // message_id (SPEC §5.9.9). A Map so lxmf.js encodes the int key.
    const outFields = replyTarget
      ? new Map([[0x30, hexToBytes(replyTarget.messageId)]])
      : new Map();

    // Pack LXMF message. LXMF's source_hash field is the sender's
    // LXMF delivery *destination* hash, not the identity hash —
    // receivers key their contact table on destination hashes.
    const { payload: unstampedPayload, messageId: outMessageId } = await packMessage(
      myIdentity, sendContact.destHash, myDestHash,
      '', content, outFields
    );
    const lxmfPayload = await stampOutbound(sendContact, unstampedPayload, outMessageId);

    // Encrypt for recipient. Prefer their current ratchet pubkey
    // (learned from a ratchet-bearing announce) so the recipient's
    // forward-secrecy story benefits from our side too. Fall back
    // to the identity X25519 key if no ratchet is known.
    const recipientPub = sendContact.ratchetPub || sendContact.identity.encPubKey;
    const encrypted = await encrypt(lxmfPayload, recipientPub, sendContact.identity.hash);

    // SPEC §2.3 originator HEADER_1 → HEADER_2 conversion. The spec
    // says an originator MAY stay HEADER_1 only when the destination
    // is 0 hops away AND it's a local client of the receiving rnsd
    // (the for_local_client auto-fill branch). For a webapp connected
    // via WS bridge, "local client of michmesh" means another TCP
    // peer of michmesh's rnsd — basically nobody we'd actually message.
    // Any peer reachable via michmesh's broader mesh is at hops >= 1
    // and is NOT a local client, so HEADER_1 to that peer is silently
    // dropped at michmesh.
    //
    // Threshold is hops >= 1 (not > 1 like upstream Python does):
    // upstream's > 1 only works because share_instance handles the == 1
    // case. We're not on share_instance, so we have to convert at the
    // == 1 boundary too.
    //
    // Fires only when:
    //   - we have a pathTable entry with hops >= 1, AND
    //   - we know our upstream's identity hash (learned from inbound
    //     HEADER_2 transport_ids in trackPath).
    // For BLE/serial via RNode, upstreamTransportId stays null, so we
    // fall through to HEADER_1 — correct for a 1-hop LoRa mesh where
    // we ARE the originator on a single-hop link.
    const pathInfo = pathTable.get(toHex(sendContact.destHash));
    let packet;
    if (pathInfo && pathInfo.hops >= 1 && upstreamTransportId) {
      packet = buildPacket({
        headerType: HEADER_2,
        transportType: TRANSPORT_TRANSPORT,
        destType: DEST_SINGLE,
        packetType: PACKET_DATA,
        destHash: sendContact.destHash,
        transportId: upstreamTransportId,
        context: 0x00,
        payload: encrypted,
      });
      log('info', `  HEADER_2 send: dest ${pathInfo.hops} hops away, transport_id=${toHex(upstreamTransportId).substring(0,16)}...`);
    } else {
      packet = buildPacket({
        headerType: HEADER_1,
        destType: DEST_SINGLE,
        packetType: PACKET_DATA,
        destHash: sendContact.destHash,
        context: 0x00,
        payload: encrypted,
      });
      if (pathInfo && pathInfo.hops >= 1) {
        log('info', `  HEADER_1 send to ${pathInfo.hops}-hop dest (upstream identity not yet learned — packet will likely fail at the relay until we observe a HEADER_2 inbound packet to learn it)`);
      }
    }

    // Too big for a single opportunistic packet — deliver it over a Link
    // instead of rejecting it: sendLxmfOverLink sends a single link packet
    // if it fits post-handshake, else a Resource, exactly like attachments.
    // The row carries no rawPacket, so the opportunistic retry tick skips
    // it (link/Resource has its own proof path). Requires an active link.
    if (packet.length > 500) {
      if (!radioOn) {
        await updateMessage(id, { state: MSG_STATE_FAILED, lastError: `Too large for one packet (${packet.length}B) and the radio is off` });
        if (activeContactHash === row.contactHash) await renderMessages(activeContactHash);
        log('err', `Message too large for one packet (${packet.length}B) and the radio is off — connect first, or shorten it.`);
        return;
      }
      log('info', `Message too large for one packet (${packet.length}B) — sending over a Link…`);
      try {
        const delivered = await sendLxmfOverLink(sendContact, content, '', outFields, id);
        await markLinkSendDone(id, delivered);
      } catch (e) {
        await updateMessage(id, { state: MSG_STATE_FAILED, lastError: e.message });
        log('err', `Link send failed: ${e.message}`);
      }
      if (activeContactHash === row.contactHash) await renderMessages(activeContactHash);
      return;
    }

    // Compute the truncated (16 B) packet hash so we can match any
    // delivery PROOF that comes back later. The dest_hash slot of a
    // non-link PROOF packet carries this truncated hash, so this is
    // the key we look up on.
    const packetHashHex = toHex(await computeOutboundPacketHashTruncated(packet));

    // Fill the already-painted optimistic row with its packet so it's
    // durable (survives a reload mid-transmission) and the retry tick /
    // proof matcher can act on it, then transmit. State stays SENDING /
    // PENDING as set at optimistic-save time, so no re-render is needed.
    await updateMessage(id, {
      packetHash: packetHashHex,
      rawPacket: Array.from(packet),
      lxmfPlain: Array.from(lxmfPayload),   // re-encrypted on each retry
      messageId: toHex(outMessageId),  // canonical id, for matching inbound reactions
    });

    if (radioOn) {
      await doOutboundSend(id);
    } else {
      log('info', `Queued message to "${sendContact.displayName}" (radio off)`);
    }
  } catch (e) {
    // Crypto/build/path failed after the bubble was painted — mark the
    // row failed so it doesn't sit forever as "sending".
    await updateMessage(id, { state: MSG_STATE_FAILED, lastError: e.message });
    if (activeContactHash === row.contactHash) await renderMessages(activeContactHash);
    log('err', `Send failed: ${e.message}`);
  }
}

// ---- Attachments (files / images) over a Link --------------------------
//
// Attachments never fit one packet, so they go over a Link as a Resource
// (SPEC §5.9 / §10): pack the LXMF with the attachment field, link-encrypt
// the full container, and send it as a single link packet if it fits or as
// a Resource otherwise.

// Read either a Map- or object-shaped msgpack field map.
function getField(fields, key) {
  if (!fields) return undefined;
  return fields instanceof Map ? fields.get(key) : (fields[key] ?? fields[String(key)]);
}

// Parse a FIELD_REACTION (0x40) tap-back, SPEC §5.9.8. The field value is
// an int-keyed dict {0x00: <raw 32-byte target message_id>, 0x01: <UTF-8
// emoji>}. The reaction carries NO reactor identity on the wire —
// attribution is the carrying LXMF's own source (resolved at the call
// site). Tolerates bytes/str carriers and Map/object inner maps. Returns
// {reactionToHex, emoji} or null if this isn't a (well-formed) reaction.
function parseReaction(fields) {
  const reactionMap = getField(fields, 0x40);
  if (reactionMap == null || typeof reactionMap !== 'object') return null;
  const reactionToHex = fieldHashHex(getField(reactionMap, 0x00));  // REACTION_TO
  const emoji         = fieldText(getField(reactionMap, 0x01));     // REACTION_CONTENT
  if (!reactionToHex || !emoji) return null;
  return { reactionToHex, emoji };
}

// Parse FIELD_REPLY_TO (0x30) + optional FIELD_REPLY_QUOTE (0x31), SPEC
// §5.9.9. Unlike a reaction, a reply is a NORMAL message (its content is
// the reply text) that additionally references its target by canonical
// message_id. Returns {replyToHex, quote} or null when not a reply.
function parseReplyTo(fields) {
  const replyToHex = fieldHashHex(getField(fields, 0x30));
  if (!replyToHex) return null;
  return { replyToHex, quote: fieldText(getField(fields, 0x31)) };
}

// A raw 32-byte message_id as hex; also tolerate an already-hex string in
// case an encoder shipped it hex-encoded (SPEC §5.9.8/§5.9.9 bytes/str
// tolerance).
function fieldHashHex(v) {
  if (v instanceof Uint8Array) return v.length ? toHex(v) : null;
  if (typeof v === 'string' && v.length) return v.toLowerCase();
  return null;
}

// Field content as a string — msgpack may surface it as str or bin.
function fieldText(v) {
  if (typeof v === 'string') return v || null;
  if (v instanceof Uint8Array) {
    try { return new TextDecoder().decode(v) || null; } catch (_) { return null; }
  }
  return null;
}

// Group-chat relay routing (SPEC §5.9.8/§5.9.9): a reaction or reply whose
// target message arrived via a relay MUST egress to the relay's destination
// — so it fans out to the whole group — not direct to the original sender.
// Inbound rows are tagged `arrivedViaDest` at receive time; when it names a
// different, known-and-keyed destination, route there instead. For direct
// 1:1 chats and re-originating relays (fwdsvc) arrivedViaDest equals the
// conversation peer, making this a no-op; it goes live for passthrough
// relays. Mirrors the mobile app's uniform routing rule (v1.1.39).
function effectiveRecipientFor(targetMsg, contact) {
  const relayHex = targetMsg?.arrivedViaDest;
  if (!relayHex || relayHex === toHex(contact.destHash)) return contact;
  const relay = contacts.get(relayHex);
  if (relay && relay.identity) {
    log('info', `  Target arrived via relay ${relayHex.substring(0, 16)}... — routing through the relay (original peer ${toHex(contact.destHash).substring(0, 16)}...)`);
    return relay;
  }
  log('info', `  Target tagged arrivedViaDest=${relayHex.substring(0, 16)}... but that destination is unknown or keyless — falling back to direct send`);
  return contact;
}

// Send a tap-back reaction (SPEC §5.9.8) to the conversation peer and apply
// it locally so the user's own reaction appears immediately. `targetMsg` is
// the stored message row being reacted to; it must carry a canonical
// `messageId` (the raw 32-byte LXMF message_id, stored hex). Mirrors
// reticulum-mobile-app's sendReaction: a standalone empty-body LXMF whose
// fields[0x40] = {0x00: <raw 32B target id>, 0x01: <UTF-8 emoji>}. No
// reactor identity is on the wire — attribution is our own source identity.
async function sendReaction(targetMsg, emoji) {
  if (!targetMsg || !targetMsg.messageId) {
    log('err', 'Cannot react — message has no id (it predates reaction support).');
    return;
  }
  let contact = contacts.get(targetMsg.contactHash);
  if (!contact) { log('err', 'Reaction: conversation not found'); return; }
  // Group-chat relay rule (§5.9.8): egress via the delivering relay when
  // the target arrived through one, so the reaction reaches the group.
  contact = effectiveRecipientFor(targetMsg, contact);
  if (!contact.identity) {
    log('err', 'Cannot react yet — peer has not announced; their public key is unknown.');
    return;
  }
  const targetIdBytes = hexToBytes(targetMsg.messageId);
  if (targetIdBytes.length !== 32) { log('err', 'Reaction: target id malformed'); return; }

  // Apply locally first (idempotent), attributed to our own delivery hash —
  // the user's own reaction should appear instantly regardless of delivery.
  const myHex = toHex(myDestHash);
  const reactions = targetMsg.reactions || {};
  const senders = reactions[emoji] || [];
  if (!senders.includes(myHex)) {
    reactions[emoji] = [...senders, myHex];
    await updateMessage(targetMsg.id, { reactions });
    if (activeContactHash === targetMsg.contactHash) await renderMessages(activeContactHash);
  }

  // fields[0x40] = {0x00: target_id (raw 32B), 0x01: emoji (UTF-8)}. Maps
  // (not objects) so lxmf.js hand-encodes the int keys (§5.9.8).
  const fields = new Map([
    [0x40, new Map([
      [0x00, targetIdBytes],
      [0x01, new TextEncoder().encode(emoji)],
    ])],
  ]);

  try {
    // Path-request preamble like sendMessage, so the reaction reaches a
    // bridged/multi-hop peer instead of being dropped at the relay.
    if (radioOn && !pathTable.has(toHex(contact.destHash))) {
      await requestPath(contact.destHash);
    }
    const { payload: unstamped, messageId: reactionId } = await packMessage(myIdentity, contact.destHash, myDestHash, '', '', fields);
    const payload = await stampOutbound(contact, unstamped, reactionId);
    const recipientPub = contact.ratchetPub || contact.identity.encPubKey;
    const encrypted = await encrypt(payload, recipientPub, contact.identity.hash);

    // Same HEADER_1/HEADER_2 framing decision as sendMessage.
    const pathInfo = pathTable.get(toHex(contact.destHash));
    let packet;
    if (pathInfo && pathInfo.hops >= 1 && upstreamTransportId) {
      packet = buildPacket({
        headerType: HEADER_2, transportType: TRANSPORT_TRANSPORT,
        destType: DEST_SINGLE, packetType: PACKET_DATA,
        destHash: contact.destHash, transportId: upstreamTransportId,
        context: 0x00, payload: encrypted,
      });
    } else {
      packet = buildPacket({
        headerType: HEADER_1, destType: DEST_SINGLE, packetType: PACKET_DATA,
        destHash: contact.destHash, context: 0x00, payload: encrypted,
      });
    }

    // Reactions are tiny and should always fit one packet; on the rare
    // chance they don't, fall back to a Link (no durable retry row).
    if (packet.length > 500) {
      if (radioOn) await sendLxmfOverLink(contact, '', '', fields);
      else log('err', 'Reaction too large and radio is off.');
      return;
    }

    // Durable shadow row so the retry tick + delivery-proof machinery
    // apply exactly as for a text message. Flagged `isReaction` so
    // renderMessages never draws it as its own (empty) bubble.
    const packetHashHex = toHex(await computeOutboundPacketHashTruncated(packet));
    const row = {
      contactHash: targetMsg.contactHash, direction: 'outgoing',
      content: '', title: '', timestamp: Date.now(),
      state: radioOn ? MSG_STATE_SENDING : MSG_STATE_PENDING,
      packetHash: packetHashHex, rawPacket: Array.from(packet), lxmfPlain: Array.from(payload),
      isReaction: true, attempts: 0, nextRetryAt: 0,
    };
    const id = await saveMessage(row);
    log('info', `Reacting "${emoji}" to message #${targetMsg.id}`);
    if (radioOn) await doOutboundSend(id);
    else log('info', '  Reaction queued (radio off)');
  } catch (e) {
    log('err', `Reaction send failed: ${e.message}`);
  }
}

// Aggregate an inbound reaction onto its target message, dedup by
// (reactor, emoji), and re-render. SPEC §5.9.8: receivers MUST aggregate
// and MUST NOT render the reaction-carrying LXMF as a separate bubble.
// reactorHex is the carrying LXMF's source (its lxmf.delivery dest hash).
async function handleIncomingReaction(reaction, reactorHex) {
  const all = await getAllMessages();
  const target = all.find(m => m.messageId === reaction.reactionToHex);
  if (!target) {
    log('info', `  Reaction "${reaction.emoji}" from ${reactorHex.substring(0, 12)}... targets unknown message ${reaction.reactionToHex.substring(0, 16)}... — ignored`);
    return;
  }
  const reactions = target.reactions || {};
  const senders = reactions[reaction.emoji] || [];
  if (senders.includes(reactorHex)) {
    log('info', `  Duplicate reaction "${reaction.emoji}" from ${reactorHex.substring(0, 12)}... — ignored`);
    return;
  }
  reactions[reaction.emoji] = [...senders, reactorHex];
  await updateMessage(target.id, { reactions });
  log('ok', `  Reaction "${reaction.emoji}" from ${reactorHex.substring(0, 12)}... on message #${target.id}`);
  if (activeContactHash === target.contactHash) await renderMessages(activeContactHash);
}

function blobToDataUrl(blob) {
  return new Promise((resolve, reject) => {
    const fr = new FileReader();
    fr.onload = () => resolve(fr.result);
    fr.onerror = () => reject(fr.error);
    fr.readAsDataURL(blob);
  });
}

// Sanitize an untrusted attachment filename (SPEC §5.9.7): strip path
// separators, ".." and control chars before display/download.
function sanitizeFilename(name) {
  return (String(name || '').replace(/[\\/]/g, '_').replace(/\.\./g, '_').replace(/[\x00-\x1f]/g, '').trim().slice(0, 120)) || 'file';
}

// Re-encode a decoded image as JPEG for the chosen size tier (image-quality.js).
// Drawing onto a canvas keeps no EXIF (no GPS tag leaks), and
// createImageBitmap has already applied the EXIF orientation. Returns
// { bytes, ext, dataUrl }, or null if even the smallest rung is too big.
async function encodeImageForTier(bmp, tier) {
  const canvas = document.createElement('canvas');
  const encode = (w, h, quality) => {
    canvas.width = w; canvas.height = h;
    canvas.getContext('2d').drawImage(bmp, 0, 0, w, h);
    return new Promise((r) => canvas.toBlob(r, 'image/jpeg', quality / 100));
  };
  const result = await compressToTier(bmp.width, bmp.height, tier, encode);
  if (!result) return null;
  log('info', `  Image ${bmp.width}×${bmp.height} → ${result.width}×${result.height} q${result.quality}, ${(result.blob.size / 1024).toFixed(1)} KB (${tier.label})`);
  const bytes = new Uint8Array(await result.blob.arrayBuffer());
  return { bytes, ext: 'jpg', dataUrl: await blobToDataUrl(result.blob) };
}

// ---- LXMF stamps & tickets (SPEC §5.7) --------------------------------

const FIELD_TICKET = 0x0C;
const TICKETS_KEY = 'rlw.lxmfTickets';     // { destHex: { expires, ticket: hex } }
const LXMF_STAMP_TIMEOUT_MS = 60000;

function loadTickets() {
  try { return JSON.parse(localStorage.getItem(TICKETS_KEY) || '{}') || {}; }
  catch (_) { return {}; }
}

// §5.7.3: a peer hands us a ticket in fields[0x0C] = [expires, ticket(16)]
// so we can skip proof-of-work when messaging it. Upstream only remembers
// it when the carrying message's signature validated — callers must too.
function rememberTicket(sourceHex, entry) {
  if (!Array.isArray(entry) || entry.length < 2) return;
  const expires = Number(entry[0]);
  const ticket = entry[1];
  if (!(ticket instanceof Uint8Array) || ticket.length !== 16) return;
  if (!(expires * 1000 > Date.now())) return;
  const all = loadTickets();
  for (const [k, v] of Object.entries(all)) if (!(v.expires * 1000 > Date.now())) delete all[k];
  all[sourceHex] = { expires, ticket: toHex(ticket) };
  try { localStorage.setItem(TICKETS_KEY, JSON.stringify(all)); } catch (_) {}
  log('info', `  Ticket received from ${sourceHex.substring(0, 12)}… (valid until ${new Date(expires * 1000).toLocaleString()})`);
}

function outboundTicket(destHex) {
  const t = loadTickets()[destHex];
  return t && t.expires * 1000 > Date.now() ? hexToBytes(t.ticket) : null;
}

// Stamp an outbound LXMF payload if the recipient requires one (§5.7.4):
// a 16-byte ticket stamp when we hold a valid ticket, else proof-of-work
// at the cost from the peer's announce, over the NON-expanded workblock
// (the bare message_id) as LXMF 1.3.2 generates it (§5.7.2) — accepted by
// LXMF >= 1.3, not by LXMF <= 1.2. Returns the (possibly 5-element)
// payload. The stamp is computed once, before encryption, so retries
// reuse it. If PoW can't finish we send unstamped — accepted by every
// peer that doesn't enforce stamps.
async function stampOutbound(contact, payload, messageId) {
  const destHex = toHex(contact.destHash);
  const ticket = outboundTicket(destHex);
  if (ticket) {
    const stamp = (await sha256(concatBytes([ticket, messageId]))).subarray(0, 16);
    log('info', '  LXMF stamp: using ticket');
    return attachStamp(payload, stamp);
  }
  const cost = contact.stampCost ?? contacts.get(destHex)?.stampCost ?? null;
  if (!cost) return payload;
  const t0 = Date.now();
  log('info', `  LXMF stamp: generating (cost ${cost})…`);
  try {
    const res = await generateStamp(stampWorkblock(messageId), cost, { size: LXMF_STAMP_SIZE, timeoutMs: LXMF_STAMP_TIMEOUT_MS });
    if (res) {
      log('info', `  LXMF stamp: value ${res.value} after ${res.rounds.toLocaleString()} rounds in ${((Date.now() - t0) / 1000).toFixed(1)}s`);
      return attachStamp(payload, res.stamp);
    }
    log('err', `  LXMF stamp (cost ${cost}) not found in ${LXMF_STAMP_TIMEOUT_MS / 1000}s — sending unstamped; a peer that enforces stamps will drop it`);
  } catch (e) {
    log('err', `  LXMF stamp failed: ${e.message} — sending unstamped`);
  }
  return payload;
}

// Send a packed LXMF (with optional attachment fields) to a contact over a
// Link. Returns true if confirmed delivered (Resource proof), false if sent
// as a single packet (delivery proof, if any, arrives async). Throws on error.
async function sendLxmfOverLink(contact, content, title, fields, rowId = null) {
  if (!radioOn) throw new Error('Radio is off');
  const link = await openLinkToContact(contact);
  const { payload: unstamped, messageId } = await packMessage(myIdentity, contact.destHash, myDestHash, title || '', content || '', fields || new Map());
  const packed = await stampOutbound(contact, unstamped, messageId);
  // Persist the canonical message_id so an inbound reaction/reply that
  // targets this message can be matched back to the row (§5.9.8/9).
  if (rowId != null) {
    try { await updateMessage(rowId, { messageId: toHex(messageId) }); }
    catch (_) { /* id is best-effort; never block the send on it */ }
  }
  const destBytes = contact.destHash instanceof Uint8Array ? contact.destHash : new Uint8Array(contact.destHash);
  const container = concatBytes([destBytes, packed]);  // link form keeps the dest hash
  // We send single-segment Resources only (§10.2 MAX_EFFICIENT_SIZE).
  if (container.length > MAX_SINGLE_RESOURCE) {
    throw new Error(`message is ${(container.length / (1024 * 1024)).toFixed(2)} MB; at most 1 MB can be sent`);
  }
  const encrypted = await link.encrypt(container);
  // One link packet if it fits the NEGOTIATED link MTU (HEADER_1 19 bytes +
  // token) — the same bound upstream's link MDU gives — else a Resource.
  if (19 + encrypted.length <= (link.mtu || BASE_MTU)) {
    // The peer proves this packet with a link PROOF carrying its hash
    // (§6.5); handleLinkDeliveryProof matches on the 16-byte prefix.
    await sendViaLink(link, container, rowId == null ? null
      : (packetHash) => updateMessage(rowId, { packetHash: toHex(packetHash.subarray(0, 16)) }));
    return false;
  }
  const startedAt = Date.now();
  let lastLoggedDecile = -1;
  try {
    await new Promise((resolve, reject) => {
      const sender = new ResourceSender(link, container, {
        send: makeResourceSend(link),
        // Slow-mesh shaping: pacing to ~channel rate (a 500-byte part takes
        // about 2.5 s on the mesh) stops a window burst from overrunning the
        // node's shallow tx queues (that burst was the image-send hang).
        // Timeouts scale with the bearer.
        pacingMs:     announceClass(activeTransport) === 'lora' ? 2500 : 0,
        advTimeoutMs: announceClass(activeTransport) === 'lora' ? 45000 : 15000,
        timeoutMs:    announceClass(activeTransport) === 'lora' ? 240000 : 60000,
        onProgress: (sent, total, bytes, totalBytes) => {
          const elapsed = (Date.now() - startedAt) / 1000;
          const rate = elapsed > 0 ? bytes / elapsed : 0;
          const eta = rate > 0 ? (totalBytes - bytes) / rate : NaN;
          const pct = Math.floor((sent / total) * 100);
          if (rowId != null) {
            activeSendProgress.set(rowId, {
              pct, rate,
              detail: `${fmtBytesShort(bytes)} of ${fmtBytesShort(totalBytes)} · part ${sent}/${total} · ~${fmtDurationShort(eta)} left`,
            });
            paintSendProgress(rowId);
          }
          const decile = Math.floor((sent / total) * 10);
          if (decile > lastLoggedDecile) {
            lastLoggedDecile = decile;
            log('info', `  Resource send ${pct}% — ${fmtBytesShort(bytes)}/${fmtBytesShort(totalBytes)} at ${fmtBytesShort(rate)}/s, ~${fmtDurationShort(eta)} left`);
          }
        },
        onComplete: resolve,
        onError: (r) => reject(new Error(r)),
      });
      link._resourceSender = sender;
      sender.start().catch(reject);
    });
  } finally {
    if (rowId != null) { activeSendProgress.delete(rowId); paintSendProgress(rowId); }
  }
  return true;
}

// Read a picked file into an LXMF field + a renderable descriptor (does not
// send). For an image the sender picks a size tier first (same tiers as the
// mobile app). An image the browser can't decode (e.g. iPhone HEIC) falls
// back to a generic file attachment. Returns null if the user cancelled.
async function prepareAttachment(file) {
  const fields = new Map();
  if (file.type.startsWith('image/')) {
    let bmp = null;
    try { bmp = await createImageBitmap(file); }
    catch (imgErr) { log('info', `  Image decode failed (${imgErr.message}); attaching as a raw file`); }
    if (bmp) {
      try {
        const tier = await chooseImageTier({ name: file.name });
        if (!tier) return null;
        const img = await encodeImageForTier(bmp, tier);
        if (!img) throw new Error(`image too large even at ${tier.label}`);
        fields.set(0x06, [img.ext, img.bytes]);           // FIELD_IMAGE = [ext, bytes]
        return { fields, descriptor: { kind: 'image', name: file.name, mime: 'image/jpeg', size: img.bytes.length, dataUrl: img.dataUrl } };
      } finally { bmp.close?.(); }
    }
  }
  if (file.size > MAX_SINGLE_RESOURCE - 16 * 1024) {
    throw new Error(`${(file.size / (1024 * 1024)).toFixed(1)} MB is too large; files up to about 1 MB can be sent`);
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const name = sanitizeFilename(file.name);
  fields.set(0x05, [[name, bytes]]);                     // FIELD_FILE_ATTACHMENTS = [[name, bytes]]
  return { fields, descriptor: { kind: 'file', name, mime: file.type || 'application/octet-stream', size: bytes.length, dataUrl: await blobToDataUrl(file) } };
}

// Stage a picked file in the composer so the user can add a caption before
// sending (sendMessage delivers caption + attachment together).
async function stageAttachment(file) {
  const fail = (msg) => { log('err', msg); try { alert(msg); } catch (_) { /* no-op */ } };
  if (!activeContactHash) { fail('Open a conversation first, then attach.'); return; }
  const chatHash = activeContactHash;
  const contact = contacts.get(activeContactHash);
  if (!contact || !contact.identity) {
    fail('Can’t attach: this contact’s public key isn’t known yet. Wait for their announce, or add them from a contact card.');
    return;
  }
  let prepared;
  try {
    prepared = await prepareAttachment(file);
  } catch (e) { fail(`Could not attach: ${e.message}`); return; }
  if (!prepared) return;                // size prompt cancelled
  // The conversation may have changed while the size prompt was open.
  if (activeContactHash !== chatHash) return;
  stagedAttachment = prepared;
  renderStagedAttachment();
  $('msg-content')?.focus();
}

function clearStagedAttachment() { stagedAttachment = null; renderStagedAttachment(); }

function renderStagedAttachment() {
  const el = $('staged-attachment');
  if (!el) return;
  if (!stagedAttachment) { el.classList.add('hidden'); el.innerHTML = ''; return; }
  const d = stagedAttachment.descriptor;
  const thumb = d.kind === 'image'
    ? `<img class="staged-thumb" src="${d.dataUrl}" alt="">`
    : '<span class="staged-icon">📎</span>';
  el.innerHTML = `${thumb}<span class="staged-name">${escapeHtml(d.name)}</span>` +
    `<span class="staged-size">${(d.size / 1024).toFixed(1)} KB</span>` +
    `<button id="staged-remove" class="staged-remove" title="Remove attachment">×</button>`;
  el.classList.remove('hidden');
  $('staged-remove')?.addEventListener('click', clearStagedAttachment);
}

// Extract renderable attachment descriptors from a decoded LXMF fields map:
// the image (§5.9.2), EVERY entry of FIELD_FILE_ATTACHMENTS (§5.9.7 — a
// list, not one file), and audio (§5.9.3).
async function attachmentsFromFields(fields) {
  const out = [];
  const toBytes = (v) => (v instanceof Uint8Array ? v : new Uint8Array(v || []));
  const img = getField(fields, 0x06);
  if (Array.isArray(img) && img.length >= 2) {
    const ext = typeof img[0] === 'string' ? img[0] : new TextDecoder().decode(img[0] || new Uint8Array());
    const bytes = toBytes(img[1]);
    const mime = ext === 'png' ? 'image/png' : ext === 'webp' ? 'image/webp' : 'image/jpeg';
    out.push({ kind: 'image', name: `image.${ext || 'jpg'}`, mime, size: bytes.length, dataUrl: await blobToDataUrl(new Blob([bytes], { type: mime })) });
  }
  const files = getField(fields, 0x05);
  if (Array.isArray(files)) {
    for (const entry of files.slice(0, 32)) {
      if (!Array.isArray(entry) || entry.length < 2) continue;
      const [rawName, rawBytes] = entry;
      const name = sanitizeFilename(typeof rawName === 'string' ? rawName : new TextDecoder().decode(rawName || new Uint8Array()));
      const bytes = toBytes(rawBytes);
      out.push({ kind: 'file', name, mime: 'application/octet-stream', size: bytes.length, dataUrl: await blobToDataUrl(new Blob([bytes])) });
    }
  }
  const audio = getField(fields, 0x07);
  if (Array.isArray(audio) && audio.length >= 2) {
    const a = audioDescriptor(Number(audio[0]), toBytes(audio[1]));
    out.push({ ...a, size: a.bytes.length, dataUrl: await blobToDataUrl(new Blob([a.bytes], { type: a.mime })), bytes: undefined });
  }
  return out;
}

async function attachmentFromFields(fields) {
  return (await attachmentsFromFields(fields))[0] || null;
}


// Compute the 16-byte truncated SHA-256 of the hashable part of a
// newly-built outbound packet. The dest_hash field of any inbound
// delivery PROOF for this packet will equal this value, so it is
// the key we store on the outgoing row and match on.
async function computeOutboundPacketHashTruncated(packet) {
  const flagsLow = packet[0] & 0x0F;
  // get_hashable_part (RNS/Packet.py): the high nibble of flags, the
  // hops byte, and — for HEADER_2 — the 16-byte transport_id are all
  // stripped before hashing, so the hash is stable across any
  // HEADER_1↔HEADER_2 conversion in transit (SPEC §6.5.1). HEADER_1
  // drops the first 2 bytes; HEADER_2 drops 18 (2 + transport_id).
  const headerType = (packet[0] >> 6) & 0x03;   // 0 = HEADER_1, 1 = HEADER_2
  const tail = packet.subarray(headerType === 1 ? 18 : 2);
  const hp = new Uint8Array(1 + tail.length);
  hp[0] = flagsLow;
  hp.set(tail, 1);
  const fullBuf = await crypto.subtle.digest('SHA-256', hp);
  return new Uint8Array(fullBuf).subarray(0, 16);
}

// Core outbound send/retry path. Reads the row from IndexedDB,
// transmits the stored rawPacket, and writes back the new state
// (sent + nextRetryAt on success, pending or failed on error).
// Invoked from sendMessage for a fresh row and from the retry tick
// for a row whose nextRetryAt has passed.
// Encrypt a packed LXMF payload for `contact` and frame it as one
// opportunistic DATA packet, with the same §2.3 HEADER_1/HEADER_2 choice
// sendMessage makes. Used for retries: upstream LXMF builds a NEW packet
// per attempt (LXMessage.__as_packet → fresh ephemeral key, new packet
// hash). Re-sending identical bytes is dropped by every relay that saw
// the first copy (Transport.packet_filter), so a lost proof could never
// be regenerated across an upstream transport node.
async function buildOpportunisticPacket(contact, lxmfPayload) {
  const recipientPub = contact.ratchetPub || contact.identity.encPubKey;
  const encrypted = await encrypt(lxmfPayload, recipientPub, contact.identity.hash);
  const pathInfo = pathTable.get(toHex(contact.destHash));
  if (pathInfo && pathInfo.hops >= 1 && upstreamTransportId) {
    return buildPacket({
      headerType: HEADER_2, transportType: TRANSPORT_TRANSPORT,
      destType: DEST_SINGLE, packetType: PACKET_DATA,
      destHash: contact.destHash, transportId: upstreamTransportId,
      context: 0x00, payload: encrypted,
    });
  }
  return buildPacket({
    headerType: HEADER_1, destType: DEST_SINGLE, packetType: PACKET_DATA,
    destHash: contact.destHash, context: 0x00, payload: encrypted,
  });
}

async function doOutboundSend(id) {
  const row = await getMessageById(id);
  if (!row) return;
  if (row.state === MSG_STATE_DELIVERED || row.state === MSG_STATE_FAILED) return;
  if (!row.rawPacket) return;   // legacy row without a packet — nothing to retransmit

  const contact = contacts.get(row.contactHash);
  const label = contact ? contact.displayName : row.contactHash.substring(0, 12);
  const attemptNumber = (row.attempts || 0) + 1;

  await updateMessage(id, { state: MSG_STATE_SENDING, attempts: attemptNumber });
  if (activeContactHash === row.contactHash) {
    await renderMessages(activeContactHash);
  }

  let packet = new Uint8Array(row.rawPacket);
  // Retries: fresh encryption → new packet hash (see buildOpportunisticPacket).
  // Earlier attempts' hashes are kept so a late proof for any of them still
  // matches. Rows from before this change (no lxmfPlain) resend as before.
  if (attemptNumber > 1 && row.lxmfPlain && contact?.identity) {
    try {
      const fresh = await buildOpportunisticPacket(contact, new Uint8Array(row.lxmfPlain));
      if (fresh.length <= 500) {
        packet = fresh;
        const prior = [row.packetHash, ...(row.packetHashes || [])].filter(Boolean).slice(0, MSG_MAX_ATTEMPTS);
        await updateMessage(id, {
          packetHash: toHex(await computeOutboundPacketHashTruncated(packet)),
          packetHashes: prior,
          rawPacket: Array.from(packet),
        });
      }
    } catch (e) {
      log('info', `  Re-encrypt for retry failed (${e.message}) — resending previous packet`);
    }
  }
  try {
    log('info', `Sending to "${label}"${attemptNumber > 1 ? ` (attempt ${attemptNumber})` : ''}...`);
    await rnode.sendPacket(packet);
    log('ok', `Sent ${packet.length}B to "${label}"`);

    // Transition to SENT and await a delivery PROOF. Upstream LXMF's
    // LXMRouter.delivery_packet calls packet.prove() unconditionally on
    // receipt (before it even parses the LXMF body), regardless of the
    // destination's proof_strategy — so a reachable peer (Sideband,
    // MeshChat, NomadNet) WILL return a PROOF, which handleDeliveryProof
    // matches on packetHash and upgrades to DELIVERED (the double check).
    // Retransmit on a slow channel until that proof lands or the attempt
    // budget is spent; the receiver dedups by message hash
    // (locally_delivered_transient_ids) so retransmits never surface as
    // duplicates. Once attempts are exhausted the row stays SENT — one
    // check meaning "transmitted, delivery unconfirmed" — rather than
    // FAILED, since on a bridged/multi-hop mesh the reverse-path proof
    // can be lost even when the message did arrive.
    // The PROOF can arrive on the inbound path *during* this send (it
    // matches this attempt's or any earlier attempt's packet hash), so
    // handleDeliveryProof may have already flipped the row to DELIVERED.
    // Re-read and don't downgrade it back to SENT.
    if ((await getMessageById(id))?.state === MSG_STATE_DELIVERED) return;
    const moreAttempts = attemptNumber < MSG_MAX_ATTEMPTS;
    await updateMessage(id, {
      state: MSG_STATE_SENT,
      nextRetryAt: moreAttempts ? Date.now() + msgBackoffMs(attemptNumber - 1) : 0,
      lastError: null,
    });
    if (!moreAttempts) {
      const preview = (row.content || '').substring(0, 24);
      log('info', `  No delivery proof after ${attemptNumber} attempt(s) — leaving "${preview}" at sent (delivery unconfirmed)`);
    }
  } catch (e) {
    log('err', `Send failed: ${e.message}`);
    // A proof for an earlier attempt may have landed
    // while this attempt was failing — don't bury DELIVERED under FAILED.
    if ((await getMessageById(id))?.state === MSG_STATE_DELIVERED) return;
    const isFinal = attemptNumber >= MSG_MAX_ATTEMPTS;
    await updateMessage(id, {
      state: isFinal ? MSG_STATE_FAILED : MSG_STATE_PENDING,
      nextRetryAt: isFinal ? 0 : Date.now() + msgBackoffMs(attemptNumber - 1),
      lastError: e.message,
    });
  }

  if (activeContactHash === row.contactHash) {
    await renderMessages(activeContactHash);
  }
}

// Walk every outgoing row and drive the state machine forward for
// anything that is overdue. Pending rows get a fresh send attempt
// now that the radio is up. Sent rows whose ack timeout has fired
// either retry or transition to failed. Terminal states are
// skipped. Runs on a setInterval that only lives while the radio
// is on.
async function outboundRetryTick() {
  if (!radioOn) return;
  const rows = await getAllMessages();
  const now = Date.now();

  for (const row of rows) {
    if (row.direction !== 'outgoing') continue;
    if (row.state === MSG_STATE_DELIVERED || row.state === MSG_STATE_FAILED) continue;

    if (row.state === MSG_STATE_PENDING && (row.attempts || 0) < MSG_MAX_ATTEMPTS) {
      await doOutboundSend(row.id);
      continue;
    }

    // SENT but no delivery PROOF yet: retransmit until the proof lands
    // (handleDeliveryProof flips the row to DELIVERED and the guard at
    // the top of this loop then skips it) or the attempt budget is
    // spent. Only opportunistic rows carry a rawPacket to resend;
    // link/Resource rows (no rawPacket, their own proof path) are left
    // untouched. Bounded by MSG_MAX_ATTEMPTS and deduped receiver-side,
    // so this can't spam the recipient the way the old unbounded retry
    // on missing proofs did.
    if (row.state === MSG_STATE_SENT && row.rawPacket
        && row.nextRetryAt && now >= row.nextRetryAt
        && (row.attempts || 0) < MSG_MAX_ATTEMPTS) {
      await doOutboundSend(row.id);
      continue;
    }
  }
}

// Match an inbound PROOF packet against outstanding outgoing rows.
// The packet's destination_hash is the 16-byte truncated hash of the
// original packet being acknowledged, so it lines up directly with
// the packetHash we stored on the row at send time. If a match is
// found, mark the row as delivered.
async function handleDeliveryProof(pkt) {
  const hashHex = toHex(pkt.destHash);
  log('info', `  Opportunistic PROOF arrived, dest=${hashHex}`);
  const rows = await getAllMessages();
  const outgoing = rows.filter(r => r.direction === 'outgoing' && r.packetHash);
  log('info', `  Checking ${outgoing.length} outbound row(s) with stored packetHash`);
  for (const row of outgoing) {
    if (row.packetHash !== hashHex && !(row.packetHashes || []).includes(hashHex)) continue;
    if (row.state === MSG_STATE_DELIVERED) return;
    await updateMessage(row.id, { state: MSG_STATE_DELIVERED });
    const preview = (row.content || '').substring(0, 24);
    log('ok', `  Delivery proof matched outbound "${preview}"`);
    if (activeContactHash === row.contactHash) {
      await renderMessages(activeContactHash);
    }
    return;
  }
  // No match — log the most recent outbound hashes so we can diff.
  const recent = outgoing.slice(-3).map(r => r.packetHash).join(', ');
  log('info', `  No outbound row matches. Recent packetHashes: ${recent || '(none)'}`);
}

// ---- Send announce ---------------------------------------------------

async function sendAnnounce({ pathResponse = false } = {}) {
  if (!radioOn || !myIdentity) { log('err', 'Radio not on or identity not ready'); return; }

  // Burst limiter — see ANNOUNCE_MIN_GAP_MS. Skipped announces are cheap:
  // the periodic timer fires again, and peers keep our previous announce.
  const now = Date.now();
  if (pathResponse) {
    if (now - lastPathResponseAt < PATH_RESPONSE_MIN_GAP_MS) {
      log('info', '  Path-response announce suppressed (rate limit)'); return;
    }
  } else if (now - lastAnnounceAt < ANNOUNCE_MIN_GAP_MS) {
    log('info', '  Announce suppressed (rate limit — last one <60s ago)'); return;
  }

  // SPEC §4.7: RNS 1.6 announces carry a destination stamp, and RNS >= 1.6.2
  // nodes drop (and never forward) unstamped ones. It's computed once per
  // identity (seconds of PoW) and persisted. Until it exists we hold the
  // announce, as upstream's enqueue_stamped_announce does: the generation
  // job announces as soon as the stamp is ready.
  const destStamp = await ensureDestStamp();
  if (!destStamp) {
    log('info', `  ${pathResponse ? 'Path-response announce' : 'Announce'} held until the announce stamp is ready`);
    return;
  }

  // Time-gated ratchet rotation (RATCHET_ROTATE_MS): the retired key goes
  // into the persisted ring so in-flight traffic stays decryptable.
  if (!pathResponse && now - lastRatchetRotateAt >= RATCHET_ROTATE_MS) {
    myIdentity.rotateRatchet();
    lastRatchetRotateAt = now;
    try { localStorage.setItem('rlw.ratchetRotatedAt', String(now)); } catch (_) { /* private mode */ }
    await saveIdentity(myIdentity.exportPrivateKeys());
    log('info', '  Ratchet rotated (30-min cadence)');
  }

  const displayName = $('my-name').value.trim() || 'WebClient';
  // LXMF 1.3 format (SPEC §4.3): [name(bin), ceil(cost)|nil, [SF_COMPRESSION], cost|nil].
  // We require no inbound stamp, so both cost slots are nil.
  const nameBytes = new TextEncoder().encode(displayName);
  const appData = new Uint8Array(msgpackEncode([nameBytes, null, [SF_COMPRESSION], null]));

  const { destHash, payload, hasRatchet } = await buildAnnounce(
    myIdentity, 'lxmf.delivery', appData, myIdentity.ratchetPubKey,
    destStamp, LR_COST
  );

  const packet = buildPacket({
    headerType: HEADER_1,
    // The context_flag bit of the header signals to receivers that
    // the payload contains a 32-byte ratchet pubkey between the
    // random hash and the signature. Must be 1 iff buildAnnounce
    // actually inserted a ratchet.
    contextFlag: hasRatchet ? 1 : 0,
    destType: DEST_SINGLE,
    packetType: PACKET_ANNOUNCE,
    destHash: destHash,
    // Path-response announces carry context = PATH_RESPONSE so that
    // listeners with receive_path_responses = False (the default per
    // SPEC §4.5 step 7) skip them at the application layer. The path
    // table side-effect still fires either way.
    context: pathResponse ? CTX_PATH_RESPONSE : CTX_NONE,
    payload: payload,
  });

  await rnode.sendPacket(packet);
  if (pathResponse) lastPathResponseAt = Date.now();
  else lastAnnounceAt = Date.now();
  const label = pathResponse ? 'Path-response announce' : 'Announce';
  log('ok', `${label} sent as "${displayName}" [${toHex(destHash).substring(0,12)}...]${hasRatchet ? ' (ratchet)' : ''} (stamped)`);
}

// ---- Destination stamp (SPEC §4.7) ------------------------------------

const SF_COMPRESSION = 0x00;            // LXMF supported-functionality flag
const DSTAMP_KEY_PREFIX = 'rlw.dstamp.';
let myDestStamp = null;                 // { destHex, stamp: Uint8Array(14) }
let destStampJob = null;                // in-flight generation promise

function describeAnnounceStamp(announce) {
  const st = announce.stamp;
  if (!st || !st.stamped) return '';
  if (!st.valid) return ` stamp=insufficient(${st.value})`;
  return ` stamp=${st.value} lr-cost=${st.lrCost}`;
}

// Returns our 14-byte destination stamp, or null while it's still being
// generated (kicks generation off on first call). The stamp binds
// dest_hash || public_key || name_hash, so it's keyed by dest hash and
// re-validated on load; a different identity simply misses the cache.
async function ensureDestStamp() {
  if (!myIdentity || !myDestHash || !lxmfNameHash) return null;
  const destHex = toHex(myDestHash);
  if (myDestStamp?.destHex === destHex) return myDestStamp.stamp;
  const material = destinationStampMaterial(myDestHash, myIdentity.publicKey, lxmfNameHash);
  try {
    const hex = localStorage.getItem(DSTAMP_KEY_PREFIX + destHex);
    if (hex) {
      const s = hexToBytes(hex);
      if (s.length === STAMPLENGTH && stampValid(s, DESTINATION_COST, material)) {
        myDestStamp = { destHex, stamp: s };
        return s;
      }
    }
  } catch (_) { /* storage unavailable — regenerate */ }
  if (!destStampJob) {
    const t0 = Date.now();
    log('info', `Generating announce stamp (cost ${DESTINATION_VALUE}, one-time)…`);
    destStampJob = generateStamp(material, DESTINATION_VALUE, { size: STAMPLENGTH })
      .then((res) => {
        destStampJob = null;
        if (!res) return;
        // Identity may have changed while we were working.
        if (!myDestHash || toHex(myDestHash) !== destHex) return;
        myDestStamp = { destHex, stamp: res.stamp };
        try { localStorage.setItem(DSTAMP_KEY_PREFIX + destHex, toHex(res.stamp)); } catch (_) {}
        log('ok', `Announce stamp ready: value ${res.value} after ${res.rounds.toLocaleString()} rounds in ${((Date.now() - t0) / 1000).toFixed(1)}s`);
        // Send the announce sendAnnounce() held back for the stamp (or, if
        // none was held, a fresh one now rather than at the next timer).
        if (radioOn) {
          const wait = Math.max(0, ANNOUNCE_MIN_GAP_MS - (Date.now() - lastAnnounceAt)) + 1000;
          setTimeout(() => { if (radioOn) sendAnnounce().catch(() => {}); }, wait);
        }
      })
      .catch((e) => { destStampJob = null; log('err', `Announce stamp generation failed: ${e.message}`); });
  }
  return null;
}

// ---- UI rendering ----------------------------------------------------

function renderContactList() {
  const list = $('contact-list');

  // Messages = conversations: favorited (Contact) or pinned identities, plus
  // anyone with message history. Announced-but-unmessaged peers live on the
  // Nodes tab, not here (mirrors reticulum-mobile-app).
  const term = contactSearchTerm.trim().toLowerCase();
  const rows = [];
  for (const [hash, c] of contacts) {
    if (!(c.favorite || c.pinned || conversedHashes.has(hash))) continue;
    if (contactFilterPinnedOnly && !c.pinned) continue;
    if (term) {
      const name = (c.displayName || '').toLowerCase();
      if (!name.includes(term) && !hash.toLowerCase().includes(term)) continue;
    }
    rows.push([hash, c]);
  }
  // Pinned rows float to the top; otherwise preserve insertion order.
  rows.sort((a, b) => (b[1].pinned ? 1 : 0) - (a[1].pinned ? 1 : 0));

  if (rows.length === 0) {
    const msg = contactFilterPinnedOnly
      ? 'No pinned conversations.'
      : term
        ? `No conversations match "${escapeHtml(contactSearchTerm)}"`
        : 'No conversations yet — open the Nodes tab, tap a node, and choose Message (or ★ to add a Contact).';
    list.innerHTML = `<li class="contact-empty">${msg}</li>`;
    return;
  }

  list.innerHTML = '';
  for (const [hash, c] of rows) {
    const li = document.createElement('li');
    li.className = hash === activeContactHash ? 'active' : '';

    const unread = c.unreadCount ? ` <span class="contact-unread">${c.unreadCount}</span>` : '';
    const initials = initialsFor(c.displayName || hash);
    const shortHash = `${hash.substring(0, 8)}…${hash.substring(hash.length - 4)}`;
    const placeholderTag = c.placeholder ? ' <span class="contact-tag">unannounced</span>' : '';
    const star = c.favorite ? ' <span class="contact-star" title="Contact">★</span>' : '';
    const info = document.createElement('div');
    info.className = 'contact-main';
    info.innerHTML = `
      <div class="contact-avatar" style="background:${avatarColor(hash)}">${escapeHtml(initials)}</div>
      <div style="flex:1; min-width:0">
        <div class="contact-name">${escapeHtml(c.userLabel || c.displayName || hash.substring(0, 8))}${star}${unread}${placeholderTag}</div>
        <div class="contact-hash">${shortHash}</div>
      </div>`;
    info.addEventListener('click', () => selectContact(hash));

    const pin = document.createElement('button');
    pin.className = c.pinned ? 'contact-pin-btn active' : 'contact-pin-btn';
    pin.title = c.pinned ? 'Unpin' : 'Pin to top';
    pin.textContent = '\u2605';   // black star \u2605
    pin.addEventListener('click', (e) => {
      e.stopPropagation();
      togglePin(hash);
    });

    const del = document.createElement('button');
    del.className = 'contact-delete';
    del.title = 'Delete contact';
    del.textContent = '\u00d7';
    del.addEventListener('click', (e) => {
      e.stopPropagation();
      removeContact(hash);
    });

    // Details button — opens the shared sheet with the full hash, facts, and
    // the Contact (favorite) toggle (mobile "lead with the human" pattern).
    const infoBtn = document.createElement('button');
    infoBtn.className = 'contact-info-btn';
    infoBtn.title = 'Details';
    infoBtn.textContent = 'ℹ';   // info
    infoBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      openDestDetail({ kind: 'contact', hash });
    });

    li.appendChild(info);
    li.appendChild(pin);
    li.appendChild(del);
    li.appendChild(infoBtn);
    list.appendChild(li);
  }
}

async function togglePin(hash) {
  const c = contacts.get(hash);
  if (!c) return;
  c.pinned = !c.pinned;
  // Persist to IDB, stripped of the in-memory-only fields (Identity
  // instance, raw byte arrays). The shared serializer also keeps fields a
  // hand-rolled copy here used to drop (userLabel, lastReadId).
  await saveContact(serializeContact(c));
  renderContactList();
}

// Serialize an in-memory contact to the plain IDB shape (Identity instances
// and typed arrays stripped). Shared by the favorite toggle and node-derived
// contact creation so every persisted contact has the same fields.
function serializeContact(c) {
  return {
    hash: c.hash,
    identityHash: c.identityHash,
    publicKey: c.publicKey instanceof Uint8Array ? Array.from(c.publicKey) : (c.publicKey || []),
    destHash: c.destHash instanceof Uint8Array ? Array.from(c.destHash) : c.destHash,
    nameHash: c.nameHash instanceof Uint8Array ? Array.from(c.nameHash) : c.nameHash,
    ratchetPub: c.ratchetPub instanceof Uint8Array ? Array.from(c.ratchetPub) : (c.ratchetPub || null),
    displayName: c.displayName,
    userLabel: c.userLabel || null,
    placeholder: !!c.placeholder,
    pinned: !!c.pinned,
    favorite: !!c.favorite,
    lastReadId: c.lastReadId || 0,
    lastSeen: c.lastSeen,
    rssi: c.rssi,
  };
}

// ---- Destination detail sheet ----------------------------------------
//
// The one place full technical detail lives (mirrors reticulum-mobile-app's
// DestinationDetailSheet): full hash + copy, identity hash, public-key
// known/not, last seen / RSSI, and the actions Message / Contact toggle /
// Pin / Delete. Opened from an info button on Messages and Nodes rows.

let destModalEntry = null;

function hideDestModal() { destModalEntry = null; $('dest-modal')?.classList.add('hidden'); }

// Derive (and persist, first time) the LXMF delivery contact for a node from
// its announced public key, so the user can message a node's operator or add
// them as a Contact. Returns the in-memory contact, or null if no key yet.
async function lxmfContactFromNode(node) {
  if (!node?.publicKey || node.publicKey.length !== 64) return null;
  const identity = new Identity();
  await identity.loadFromPublicKey(new Uint8Array(node.publicKey));
  const lxmfDest = await computeDestinationHash('lxmf.delivery', identity.hash);
  const destHex = toHex(lxmfDest);
  let c = contacts.get(destHex);
  if (!c) {
    c = {
      hash: destHex,
      identityHash: toHex(identity.hash),
      publicKey: Array.from(node.publicKey),
      destHash: lxmfDest,
      nameHash: Array.from(lxmfNameHash),
      ratchetPub: null,
      displayName: node.displayName || destHex.slice(0, 8),
      placeholder: false,
      pinned: false,
      favorite: false,
      lastSeen: node.lastSeen,
      rssi: node.rssi,
      identity,
    };
    contacts.set(destHex, c);
    await saveContact(serializeContact(c));
  }
  return c;
}

// Toggle the Contact (favorite) flag on a contact and persist + re-render.
async function toggleFavorite(hash) {
  const c = contacts.get(hash);
  if (!c) return;
  c.favorite = !c.favorite;
  await saveContact(serializeContact(c));
  scheduleRenderContactList();
  scheduleRenderNodesList();
}

// Open a conversation with a contact hash: switch to Messages and select it.
function messageContact(hash) {
  hideDestModal();
  switchView('messages');
  selectContact(hash);
}

// Open the detail sheet. `entry` = { kind:'contact', hash } or { kind:'node', node }.
async function openDestDetail(entry) {
  const card = $('dest-modal-card');
  const modal = $('dest-modal');
  if (!card || !modal) return;
  destModalEntry = entry;

  // Resolve a common view model from either a contact or a node.
  let name, fullHash, identityHash, keyKnown, lastSeen, rssi, source, messagableHash, isFavorite, isPinned, telemetry;
  if (entry.kind === 'contact') {
    const c = contacts.get(entry.hash);
    if (!c) { hideDestModal(); return; }
    name = c.userLabel || c.displayName || shortFingerprint(c.hash);
    fullHash = c.hash;
    identityHash = c.identityHash || null;
    keyKnown = !!(c.publicKey && c.publicKey.length);
    lastSeen = c.lastSeen; rssi = c.rssi; source = 'announce';
    // Key-less placeholders are messagable too: sendMessage recovers the
    // key on demand via recoverContactKey (path? → cached announce).
    messagableHash = c.hash;
    isFavorite = !!c.favorite; isPinned = !!c.pinned;
  } else {
    const n = entry.node;
    name = nodeDisplayLabel ? nodeDisplayLabel(n) : (n.displayName || n.hash.slice(0, 8));
    fullHash = n.hash;
    identityHash = n.identityHash || null;
    keyKnown = !!(n.publicKey && n.publicKey.length === 64);
    lastSeen = n.lastSeen; rssi = n.rssi; source = n.appName || 'announce';
    telemetry = n.telemetry || null;
    // A node is messagable if we can derive its operator's lxmf identity.
    const derived = keyKnown ? await computeDestinationHash('lxmf.delivery', (await (async () => { const id = new Identity(); await id.loadFromPublicKey(new Uint8Array(n.publicKey)); return id.hash; })())) : null;
    messagableHash = derived ? toHex(derived) : null;
    const dc = messagableHash ? contacts.get(messagableHash) : null;
    isFavorite = !!dc?.favorite; isPinned = !!dc?.pinned;
  }

  const fact = (label, val) => val == null || val === '' ? '' :
    `<div class="dest-fact"><span>${label}</span><span>${escapeHtml(String(val))}</span></div>`;
  const seenAgo = lastSeen ? new Date(lastSeen).toLocaleString() : null;
  const rssiTxt = (typeof rssi === 'number') ? `${rssi} dBm` : null;

  card.innerHTML = `
    <div class="dest-head">
      <div class="dest-avatar" style="background:${avatarColor(fullHash)}">${escapeHtml(initialsFor(name))}</div>
      <div class="dest-headtext"><div class="dest-name">${escapeHtml(name)}</div>
        <div class="dest-sub">${escapeHtml(source || '')}</div></div>
    </div>
    <div class="dest-actions">
      ${messagableHash ? '<button id="dest-message" class="btn-primary">Message</button>' : ''}
      <button id="dest-fav" class="btn-secondary">${isFavorite ? 'Remove Contact' : 'Add Contact'}</button>
      <button id="dest-rename" class="btn-secondary">Rename</button>
      <button id="dest-delete" class="btn-danger">Delete</button>
    </div>
    <div class="dest-hashrow">
      <div><div class="dest-fact-label">Destination hash</div><code id="dest-hash">${escapeHtml(fullHash)}</code></div>
      <button class="dest-copy" data-copy="${escapeHtml(fullHash)}" title="Copy">⧉</button>
    </div>
    ${identityHash ? `<div class="dest-hashrow"><div><div class="dest-fact-label">Identity hash</div><code>${escapeHtml(identityHash)}</code></div><button class="dest-copy" data-copy="${escapeHtml(identityHash)}" title="Copy">⧉</button></div>` : ''}
    <div class="dest-facts">
      ${fact('Public key', keyKnown ? 'known' : 'not yet known')}
      ${fact('Last seen', seenAgo)}
      ${fact('Signal', rssiTxt)}
      ${telemetry ? fact('Telemetry', Object.entries(telemetry).map(([k, v]) => `${k}=${v}`).join(' ')) : ''}
    </div>
    <div class="modal-actions"><span class="modal-hint">Address details — never sent on the wire beyond the hash.</span>
      <button id="dest-close" class="btn-secondary">Close</button></div>`;

  modal.classList.remove('hidden');

  card.querySelectorAll('.dest-copy').forEach((b) => b.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(b.dataset.copy); b.textContent = '✓'; setTimeout(() => { b.textContent = '⧉'; }, 1200); }
    catch { /* clipboard blocked */ }
  }));
  $('dest-close')?.addEventListener('click', hideDestModal);

  $('dest-message')?.addEventListener('click', async () => {
    let target = messagableHash;
    if (entry.kind === 'node') { const c = await lxmfContactFromNode(entry.node); target = c?.hash || target; }
    if (target) messageContact(target);
  });

  $('dest-fav')?.addEventListener('click', async () => {
    let target = entry.kind === 'contact' ? entry.hash : messagableHash;
    if (entry.kind === 'node') { const c = await lxmfContactFromNode(entry.node); target = c?.hash || target; }
    if (target) { await toggleFavorite(target); }
    hideDestModal();
  });

  $('dest-rename')?.addEventListener('click', async () => {
    const current = entry.kind === 'contact' ? (contacts.get(entry.hash)?.userLabel || '') : (entry.node.userLabel || '');
    const v = prompt('Local nickname (stored on this device only — never sent on the wire):', current);
    if (v === null) return;
    const label = v.trim() || null;
    if (entry.kind === 'contact') {
      const c = contacts.get(entry.hash);
      if (c) { c.userLabel = label; await saveContact(serializeContact(c)); }
    } else {
      entry.node.userLabel = label;
      await saveNode(entry.node);
    }
    scheduleRenderContactList();
    scheduleRenderNodesList();
    openDestDetail(entry);  // refresh the sheet with the new name
  });

  $('dest-delete')?.addEventListener('click', async () => {
    hideDestModal();
    if (entry.kind === 'contact') removeContact(entry.hash);
    else { await deleteNode(entry.node.hash); scheduleRenderNodesList(); }
  });
}

// ---- Contact cards / QR exchange / manual add ------------------------
//
// Byte-compatible with reticulum-mobile-app's IdentityCard: a JSON object
//   {"destHash":"<32hex>","publicKey":"<128hex>","ratchetPub":"<64hex?>","displayName":"…"}
// The scanner/importer also accepts a bare 32-hex hash (a key-less stub that
// becomes messagable once its announce arrives).

// Our own shareable card. Key order matches the mobile app exactly.
function myContactCardString() {
  if (!myIdentity || !myDestHash) return '';
  const card = { destHash: toHex(myDestHash), publicKey: toHex(myIdentity.publicKey) };
  if (myIdentity.ratchetPubKey) card.ratchetPub = toHex(myIdentity.ratchetPubKey);
  card.displayName = ($('my-name')?.value || '').trim() || 'Reticulum Web';
  return JSON.stringify(card);
}

// Import a full contact card (with public key → immediately messagable).
async function importContactCard(card) {
  const destHash = String(card.destHash || '').toLowerCase();
  const pubHex = String(card.publicKey || '').toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(destHash)) return { ok: false, msg: 'Card has no valid destHash' };
  if (!/^[0-9a-f]{128}$/.test(pubHex)) return { ok: false, msg: 'Card has no valid 64-byte publicKey' };

  const pubBytes = hexToBytes(pubHex);
  const identity = new Identity();
  await identity.loadFromPublicKey(pubBytes);
  // Binding check (mobile applyIdentityCard / SPEC §4.5): the destHash MUST
  // derive from this key for lxmf.delivery, or it's not a valid LXMF contact.
  const expected = toHex(await computeDestinationHash('lxmf.delivery', identity.hash));
  if (expected !== destHash) return { ok: false, msg: 'Card destHash does not match its public key' };

  const existing = contacts.get(destHash);
  if (existing?.publicKey?.length === 64) {
    const exBytes = existing.publicKey instanceof Uint8Array ? existing.publicKey : new Uint8Array(existing.publicKey);
    if (!arraysEqual(pubBytes, exBytes)) return { ok: false, msg: 'A different key is already known for this address — ignored' };
  }

  const ratchetHex = String(card.ratchetPub || '').toLowerCase();
  const ratchetPub = /^[0-9a-f]{64}$/.test(ratchetHex) ? hexToBytes(ratchetHex) : null;
  const mem = {
    hash: destHash, identityHash: toHex(identity.hash),
    publicKey: pubBytes, destHash: hexToBytes(destHash), nameHash: lxmfNameHash,
    ratchetPub, displayName: card.displayName || destHash.slice(0, 8),
    userLabel: existing?.userLabel || null,
    placeholder: false, pinned: !!existing?.pinned, favorite: true,
    lastReadId: existing?.lastReadId ?? 0,
    unreadCount: existing?.unreadCount || 0,
    lastSeen: Date.now(), rssi: null, identity,
  };
  contacts.set(destHash, mem);
  await saveContact(serializeContact(mem));
  scheduleRenderContactList();
  scheduleRenderNodesList();
  return { ok: true, msg: `Added contact "${mem.displayName}"` };
}

// Add a bare destination hash (key-less stub awaiting announce).
async function addManualHash(str) {
  const cleaned = String(str).toLowerCase().replace(/[\s:-]/g, '');
  if (!/^[0-9a-f]{32}$/.test(cleaned)) {
    return { ok: false, msg: 'Enter a 32-hex destination hash, or paste a full contact card' };
  }
  if (contacts.has(cleaned)) return { ok: true, msg: 'Already in your list' };
  const mem = {
    hash: cleaned, identityHash: null, publicKey: [], destHash: hexToBytes(cleaned),
    nameHash: lxmfNameHash, ratchetPub: null, displayName: cleaned.slice(0, 8),
    userLabel: null, placeholder: true, pinned: false, favorite: true,
    lastReadId: 0,
    lastSeen: Date.now(), rssi: null, identity: null,
  };
  contacts.set(cleaned, mem);
  await saveContact(serializeContact(mem));
  scheduleRenderContactList();
  scheduleRenderNodesList();
  // Proactively ask the network for this peer's cached announce (SPEC §7.1)
  // so the key arrives now rather than at the peer's next periodic announce.
  // The path-response announce flows through handleAnnounce, which upgrades
  // this placeholder with the key and unlocks messaging.
  if (radioOn) {
    requestPath(hexToBytes(cleaned))
      .then((got) => { if (got) log('ok', `  Path response for manually-added ${cleaned.substring(0, 16)}...`); })
      .catch(() => { /* best effort */ });
    return { ok: true, msg: 'Added — requesting their identity from the network…' };
  }
  return { ok: true, msg: 'Added — messaging unlocks when their announce arrives (connect to request it now)' };
}

// Route pasted/scanned text: JSON card vs bare hash.
async function importDestinationText(text) {
  const t = String(text || '').trim();
  if (!t) return { ok: false, msg: 'Nothing to add' };
  if (t.startsWith('{')) {
    let card;
    try { card = JSON.parse(t); } catch { return { ok: false, msg: 'Invalid contact-card JSON' }; }
    return importContactCard(card);
  }
  return addManualHash(t);
}

// ---- Add/share modal + QR scanning -----------------------------------

let qrStream = null;
let qrRaf = null;

function openAddModal() {
  const m = $('add-modal');
  if (!m) return;
  if ($('add-input')) $('add-input').value = '';
  setAddStatus('');
  if ($('my-card')) $('my-card').textContent = myContactCardString();
  renderMyCardQr();
  m.classList.remove('hidden');
}

// Render our contact card as a QR onto the share modal's canvas. Encodes
// the exact JSON string shown in #my-card (byte mode, UTF-8) — the same
// payload the mobile app puts in its QR, so either app's scanner imports
// it. ECC level L matches the mobile app: scans happen at close range
// from another screen, so capacity beats redundancy.
function renderMyCardQr() {
  const canvas = $('my-card-qr');
  if (!canvas) return;
  const text = myContactCardString();
  if (!text) { canvas.classList.add('hidden'); return; }
  try {
    const qr = qrcode(0, 'L');  // typeNumber 0 = auto-size to fit
    qr.addData(text);
    qr.make();
    const n = qr.getModuleCount();
    const scale = 4, quiet = 4;  // 4-module quiet zone per the QR spec
    const size = (n + quiet * 2) * scale;
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, size, size);
    ctx.fillStyle = '#000000';
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (qr.isDark(r, c)) ctx.fillRect((c + quiet) * scale, (r + quiet) * scale, scale, scale);
      }
    }
    canvas.classList.remove('hidden');
  } catch (e) {
    canvas.classList.add('hidden');
    log('err', `QR render failed: ${e.message}`);
  }
}

function hideAddModal() { stopQrScan(); $('add-modal')?.classList.add('hidden'); }

function setAddStatus(msg, ok) {
  const el = $('add-status');
  if (el) { el.textContent = msg || ''; el.className = 'modal-hint' + (msg ? (ok ? ' ok' : ' err') : ''); }
}

async function submitAddDest() {
  const r = await importDestinationText($('add-input')?.value || '');
  setAddStatus(r.msg, r.ok);
  if (r.ok) setTimeout(hideAddModal, 900);
}

function stopQrScan() {
  if (qrRaf) { cancelAnimationFrame(qrRaf); qrRaf = null; }
  if (qrStream) { qrStream.getTracks().forEach((t) => t.stop()); qrStream = null; }
  $('add-video')?.classList.add('hidden');
}

async function startQrScan() {
  const video = $('add-video');
  if (!('BarcodeDetector' in window)) {
    setAddStatus('QR scanning needs Chrome/Edge. Paste the card text instead.', false);
    return;
  }
  try {
    qrStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
    video.srcObject = qrStream;
    video.classList.remove('hidden');
    await video.play();
    const detector = new BarcodeDetector({ formats: ['qr_code'] });
    setAddStatus('Point the camera at a contact QR…', true);
    const tick = async () => {
      if (!qrStream) return;
      try {
        const codes = await detector.detect(video);
        if (codes.length) {
          const text = codes[0].rawValue;
          stopQrScan();
          if ($('add-input')) $('add-input').value = text;
          const r = await importDestinationText(text);
          setAddStatus(r.msg, r.ok);
          if (r.ok) setTimeout(hideAddModal, 900);
          return;
        }
      } catch { /* transient detect error — keep scanning */ }
      qrRaf = requestAnimationFrame(tick);
    };
    qrRaf = requestAnimationFrame(tick);
  } catch (e) {
    setAddStatus(`Camera unavailable: ${e.message}`, false);
  }
}

async function removeContact(hash) {
  const c = contacts.get(hash);
  const label = c ? `"${c.displayName}"` : hash.substring(0, 16);
  if (!confirm(`Delete ${label} and all messages with them?`)) return;

  contacts.delete(hash);
  await deleteMessagesForContact(hash);
  await deleteContact(hash);

  if (activeContactHash === hash) {
    activeContactHash = null;
    $('conv-title').textContent = 'Select a contact';
    $('compose-area').classList.add('hidden');
    $('message-list').innerHTML = '';
  }

  renderContactList();
  log('info', `Deleted contact ${label}`);
}

async function selectContact(hash) {
  locationSharing.cancel();
  activeContactHash = hash;
  clearStagedAttachment();  // don't carry a staged file into a different conversation
  clearReplyState();        // …nor a pending reply target (§5.9.9)
  const c = contacts.get(hash);
  // Freeze the unread baseline for this viewing session: rows above it keep
  // their "new" marker (and get scrolled to) until the thread is reopened.
  activeThreadBaselineId = c?.lastReadId ?? Infinity;
  if (c) c.unreadCount = 0;
  $('conv-title').textContent = c ? c.displayName : hash.substring(0, 16);
  $('compose-area').classList.remove('hidden');
  renderContactList();
  await renderMessages(hash, { scrollToNew: true });
}

async function renderMessages(contactHash, { scrollToNew = false } = {}) {
  const list = $('message-list');
  const msgs = await getMessages(contactHash);

  if (msgs.length === 0) {
    list.innerHTML = '<div class="message-empty">No messages yet</div>';
    return;
  }

  // Order chronologically by sender timestamp, with save order (the
  // IndexedDB auto-increment id) as the tiebreaker and the fallback.
  // Save order alone is wrong since propagation-node sync landed: a
  // sync ingests older messages AFTER newer direct ones, which used to
  // pin them to the bottom of the thread. Pure timestamp order is also
  // wrong: rows saved before the bogus-sender-clock fix hold
  // seconds-since-boot values from clockless LoRa senders (Jan 1970,
  // normalized to null here) and would all float to the top. So rows
  // without a sane timestamp inherit the previous row's effective time
  // in save order — they stay glued to their arrival neighbours.
  const bySaveOrder = msgs.slice().sort((a, b) => (a.id || 0) - (b.id || 0));
  let carryTs = 0;
  const keyed = bySaveOrder.map((m, seq) => {
    const ts = normalizeLxmfTimestamp(m.timestamp);
    if (ts != null) carryTs = ts;
    return { m, key: carryTs, seq };
  });
  keyed.sort((a, b) => a.key - b.key || a.seq - b.seq);
  const ordered = keyed.map(k => k.m);

  // Conversation-local lookup for reply-quote previews (SPEC §5.9.9) —
  // same scope as the mobile app's byMessageId map.
  const byMessageId = new Map();
  for (const m of ordered) if (m.messageId) byMessageId.set(m.messageId, m);

  list.innerHTML = '';
  for (const msg of ordered) {
    // Reaction shadow rows are delivery bookkeeping only (SPEC §5.9.8 —
    // the reaction-carrying LXMF is never its own bubble); skip them.
    if (msg.isReaction) continue;
    const div = document.createElement('div');
    // Unseen rows get a "new" marker. Per-row (not a single divider)
    // because propagation sync slots new-but-older rows into the middle
    // of the chronological thread, so the unseen set can be scattered.
    const isNew = msg.direction === 'incoming' && (msg.id || 0) > activeThreadBaselineId;
    div.className = `message ${msg.direction}${isNew ? ' msg-new' : ''}`;
    if (msg.id != null) div.dataset.rowId = msg.id;   // live transfer-progress hook
    const ts = normalizeLxmfTimestamp(msg.timestamp);
    const time = ts != null ? formatMessageTime(ts) : '(no time)';
    const stateIcon = renderOutgoingStateIcon(msg);
    const rxMeta = renderIncomingRxMeta(msg);
    const newPill = isNew ? ' <span class="msg-new-pill">new</span>' : '';
    const quote = renderReplyPreview(msg, byMessageId);
    const body = msg.content ? `<div class="message-text">${linkifyEscaped(msg.content)}</div>` : '';
    const reactions = renderReactions(msg.reactions);
    const atts = (msg.attachments && msg.attachments.length ? msg.attachments : [msg.attachment]).map(renderAttachment).join('');
    const trust = renderSignatureBadge(msg);
    if (msg.sigStatus === 'invalid') div.classList.add('msg-untrusted');
    div.innerHTML = `${quote}${atts}${body}${reactions}<div class="meta">${time}${stateIcon}${rxMeta}${trust}${newPill}</div>`;
    // Tap-back affordance — only on incoming messages that carry a
    // canonical id to target (mirrors the mobile app: no self-reactions,
    // and rows received before reaction support have no messageId).
    if (msg.direction === 'incoming' && msg.messageId) {
      const rb = document.createElement('button');
      rb.type = 'button';
      rb.className = 'react-btn';
      rb.title = 'React';
      rb.textContent = '☺';
      rb.addEventListener('click', (ev) => {
        ev.stopPropagation();
        openReactionPicker(rb, msg);
      });
      div.appendChild(rb);
    }
    // Reply affordance (SPEC §5.9.9) — any bubble with a canonical id can
    // be replied to, both directions, like the mobile app's swipe gesture
    // (rows saved before message_id support can't be targeted).
    if (msg.messageId) {
      const pb = document.createElement('button');
      pb.type = 'button';
      pb.className = 'reply-btn';
      pb.title = 'Reply';
      pb.textContent = '↩';
      pb.addEventListener('click', (ev) => {
        ev.stopPropagation();
        setReplyingTo(msg);
      });
      div.appendChild(pb);
    }
    list.appendChild(div);
  }
  // On thread open, land on the first unseen row (which propagation sync
  // may have slotted mid-thread) rather than the bottom.
  const firstNew = scrollToNew ? list.querySelector('.message.msg-new') : null;
  if (firstNew) {
    list.scrollTop = 0;
    const delta = firstNew.getBoundingClientRect().top - list.getBoundingClientRect().top;
    list.scrollTop = Math.max(0, delta - 60);
  } else {
    list.scrollTop = list.scrollHeight;
  }

  // Mark the thread read up to the newest row just painted — but only when
  // the Messages view is actually on screen (renders fired while the user
  // is on another view must not eat the unread state). _activeView is null
  // until the first explicit switch; Messages is the view visible at boot.
  if (_activeView === null || _activeView === 'messages') {
    const c = contacts.get(contactHash);
    const maxId = msgs.reduce((acc, m) => Math.max(acc, m.id || 0), 0);
    if (c && maxId > (c.lastReadId ?? -1)) {
      c.lastReadId = maxId;
      c.unreadCount = 0;
      saveContact(serializeContact(c)).catch(() => {});
      renderContactList();
    }
  }
}

// Reply-quote preview at the top of a reply bubble (SPEC §5.9.9). Resolve
// the target locally by message_id; fall back to the wire quote
// (FIELD_REPLY_QUOTE) when the target row isn't stored, then to a generic
// placeholder — the bubble must still read as a reply (mobile app pattern).
function renderReplyPreview(msg, byMessageId) {
  if (!msg.replyToMessageId) return '';
  const target = byMessageId.get(msg.replyToMessageId);
  let label = '';
  let text;
  if (target) {
    label = target.direction === 'outgoing'
      ? 'You'
      : (contacts.get(target.contactHash)?.displayName || target.contactHash.substring(0, 8));
    text = target.content
      || (target.attachment ? `📎 ${target.attachment.name || 'attachment'}` : '(empty message)');
  } else if (msg.replyQuote) {
    text = msg.replyQuote;
  } else {
    text = 'Replying to a message…';
  }
  if (text.length > 90) text = text.slice(0, 90) + '…';
  const head = label ? `<span class="reply-quote-name">${escapeHtml(label)}</span>` : '';
  return `<div class="reply-quote">${head}<span class="reply-quote-text">${escapeHtml(text)}</span></div>`;
}

// Enter "replying to" mode: remember the target and show the composer
// banner. The next Send packages FIELD_REPLY_TO (0x30) — see sendMessage.
function setReplyingTo(msg) {
  if (!msg.messageId) return;
  replyingToMsg = msg;
  const who = msg.direction === 'outgoing'
    ? 'You'
    : (contacts.get(msg.contactHash)?.displayName || msg.contactHash.substring(0, 8));
  let preview = msg.content || (msg.attachment ? `📎 ${msg.attachment.name || 'attachment'}` : '');
  if (preview.length > 80) preview = preview.slice(0, 80) + '…';
  const banner = $('reply-banner');
  banner.querySelector('.reply-banner-text').textContent = `Replying to ${who}: ${preview}`;
  banner.classList.remove('hidden');
  $('msg-content')?.focus();
}

function clearReplyState() {
  replyingToMsg = null;
  $('reply-banner')?.classList.add('hidden');
}

// Floating tap-back emoji picker. Anchored to the clicked react button and
// dismissed on outside click, Escape, or scroll. Single instance at a time.
let _reactionPickerCleanup = null;
function closeReactionPicker() {
  const el = document.getElementById('reaction-picker');
  if (el) el.remove();
  if (_reactionPickerCleanup) { _reactionPickerCleanup(); _reactionPickerCleanup = null; }
}
function openReactionPicker(anchorEl, targetMsg) {
  closeReactionPicker();
  const picker = document.createElement('div');
  picker.id = 'reaction-picker';
  picker.className = 'reaction-picker';

  const pick = (emoji) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'reaction-pick';
    b.textContent = emoji;
    b.addEventListener('click', async (ev) => {
      ev.stopPropagation();
      closeReactionPicker();
      recordRecentReaction(emoji);
      await sendReaction(targetMsg, emoji);
    });
    return b;
  };

  // Top row: recently used first, then the default palette to fill out
  // six slots (deduped) — a new user sees exactly the classic quick row.
  const quick = [...new Set([...recentReactions(), ...REACTION_PALETTE])].slice(0, 6);
  const quickRow = document.createElement('div');
  quickRow.className = 'reaction-quick-row';
  for (const emoji of quick) quickRow.appendChild(pick(emoji));
  picker.appendChild(quickRow);

  // Below: the extended grid, minus whatever the quick row already shows.
  const grid = document.createElement('div');
  grid.className = 'reaction-grid';
  for (const emoji of REACTION_PALETTE_FULL) {
    if (quick.includes(emoji)) continue;
    grid.appendChild(pick(emoji));
  }
  picker.appendChild(grid);
  document.body.appendChild(picker);

  // Position above the anchor (flip below if there's no room), clamped to
  // the viewport. position:fixed → viewport coords, no scroll math.
  const r = anchorEl.getBoundingClientRect();
  const pw = picker.offsetWidth, ph = picker.offsetHeight;
  let top = r.top - ph - 6;
  if (top < 6) top = r.bottom + 6;
  let left = r.left + r.width / 2 - pw / 2;
  left = Math.max(6, Math.min(left, window.innerWidth - pw - 6));
  picker.style.top = `${top}px`;
  picker.style.left = `${left}px`;

  const onOutside = (ev) => { if (!picker.contains(ev.target) && ev.target !== anchorEl) closeReactionPicker(); };
  const onKey = (ev) => { if (ev.key === 'Escape') closeReactionPicker(); };
  const onScroll = () => closeReactionPicker();
  setTimeout(() => {
    document.addEventListener('click', onOutside, true);
    document.addEventListener('keydown', onKey);
    const ml = $('message-list'); if (ml) ml.addEventListener('scroll', onScroll, { passive: true });
  }, 0);
  _reactionPickerCleanup = () => {
    document.removeEventListener('click', onOutside, true);
    document.removeEventListener('keydown', onKey);
    const ml = $('message-list'); if (ml) ml.removeEventListener('scroll', onScroll);
  };
}

// Signature trust marker for incoming bubbles (SPEC §5.6). Invalid = the
// signature didn't verify against the sender's announced key — possibly
// forged. Unverified = we don't have the sender's key yet.
function renderSignatureBadge(msg) {
  if (msg.direction !== 'incoming') return '';
  if (msg.sigStatus === 'invalid') return ' <span class="sig-badge sig-invalid" title="The signature did not verify against this sender’s key — the message may be forged">⚠ signature invalid</span>';
  if (msg.sigStatus === 'unverified') return ' <span class="sig-badge sig-unverified" title="Sender’s key not known yet (no announce heard), so the signature could not be checked">unverified</span>';
  return '';
}

// Render an attachment descriptor (image preview, file download, or audio
// player) as HTML inside a message bubble. dataUrl is a self-contained
// data: URI so nothing is fetched from the network.
function renderAttachment(att) {
  if (!att || !att.dataUrl) return '';
  const kb = att.size ? ` <span class="att-size">${(att.size / 1024).toFixed(1)} KB</span>` : '';
  if (att.kind === 'image') {
    return `<a href="${att.dataUrl}" target="_blank" rel="noopener" class="att-image-link"><img class="att-image" src="${att.dataUrl}" alt="${escapeHtml(att.name)}"></a>`;
  }
  if (att.kind === 'audio') {
    return `<audio class="att-audio" controls src="${att.dataUrl}"></audio>`;
  }
  const note = att.note ? ` title="${escapeHtml(att.note)}"` : '';
  return `<a class="att-file" href="${att.dataUrl}" download="${escapeHtml(att.name)}"${note}>📎 ${escapeHtml(att.name)}${kb}</a>`;
}

// Render aggregated tap-back reactions (SPEC §5.9.8) as small `👍 2` chips
// below the bubble. `reactions` is {emoji: [reactorHash, ...]}; an empty or
// missing map renders nothing.
function renderReactions(reactions) {
  if (!reactions) return '';
  const entries = Object.entries(reactions).filter(([, s]) => s && s.length);
  if (!entries.length) return '';
  const chips = entries.map(([emoji, senders]) => {
    const count = senders.length > 1 ? ` ${senders.length}` : '';
    return `<span class="reaction-chip">${escapeHtml(emoji)}${count}</span>`;
  }).join('');
  return `<div class="reactions">${chips}</div>`;
}

// Radio metadata for incoming messages: hops, RSSI, SNR, and dupe count.
// Returns an HTML fragment for the meta line. Outgoing rows and legacy
// rows (saved before these fields were added) return empty.
function renderIncomingRxMeta(msg) {
  if (msg.direction !== 'incoming') return '';
  const parts = [];
  if (msg.propagated) parts.push('synced');
  if (typeof msg.hops === 'number') parts.push(hopsLabel(msg.hops, msg.meshHops));
  if (typeof msg.rssi === 'number') parts.push(`${msg.rssi} dBm`);
  if (typeof msg.snr === 'number') parts.push(`SNR ${msg.snr}`);
  if (msg.dupeCount > 1) parts.push(`×${msg.dupeCount}`);
  if (parts.length === 0) return '';
  return ` <span class="rx-meta">${escapeHtml(parts.join(' · '))}</span>`;
}

// Live Resource-transfer progress for outgoing rows, keyed by DB row id.
// Written by sendLxmfOverLink's onProgress, painted in place on the bubble's
// state icon (no full thread re-render per part \u2014 at LoRa rates that's an
// update every ~1.2s for minutes). Cleared when the transfer settles.
const activeSendProgress = new Map();

function fmtBytesShort(n) {
  if (!Number.isFinite(n) || n < 0) return '?';
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function fmtDurationShort(sec) {
  if (!Number.isFinite(sec) || sec < 0) return '?';
  if (sec < 90) return `${Math.round(sec)}s`;
  return `${Math.round(sec / 60)} min`;
}

// Patch the sending bubble's state icon in place with current progress.
function paintSendProgress(rowId) {
  const el = document.querySelector(`.message[data-row-id="${rowId}"] .message-state.sending`);
  if (!el) return;
  const p = activeSendProgress.get(rowId);
  if (!p) { el.textContent = '\u2191'; el.title = ''; return; }
  el.textContent = `\u2191 ${p.pct}% \u00B7 ${fmtBytesShort(p.rate)}/s`;
  el.title = p.detail;
}

// Small state indicator for outgoing rows. Returns HTML that lives
// inline next to the timestamp in the message meta line. Incoming
// rows and legacy outgoing rows (saved before the retry queue
// landed, no `state` field) return an empty string.
function renderOutgoingStateIcon(msg) {
  if (msg.direction !== 'outgoing' || !msg.state) return '';
  const labels = {
    [MSG_STATE_PENDING]:   ['\u23F3', 'pending'],    // hourglass
    [MSG_STATE_SENDING]:   ['\u2191', 'sending'],    // up arrow
    [MSG_STATE_SENT]:      ['\u2713', 'sent'],        // single check
    [MSG_STATE_DELIVERED]: ['\u2713\u2713', 'delivered'],   // double check
    [MSG_STATE_FAILED]:    ['\u2717', 'failed'],      // cross
  };
  const entry = labels[msg.state];
  if (!entry) return '';
  let [glyph, cls] = entry;
  let title = msg.state === MSG_STATE_FAILED && msg.lastError
    ? ` title="${escapeHtml(msg.lastError)}"`
    : '';
  // A row mid-Resource-transfer renders with its live progress so a
  // re-render (new message, reaction) doesn't wipe the readout.
  const p = msg.state === MSG_STATE_SENDING && msg.id != null ? activeSendProgress.get(msg.id) : null;
  if (p) {
    glyph = `\u2191 ${p.pct}% \u00B7 ${fmtBytesShort(p.rate)}/s`;
    title = ` title="${escapeHtml(p.detail)}"`;
  }
  return ` <span class="message-state ${cls}"${title}>${glyph}</span>`;
}

// Format a message timestamp. Shows "HH:MM" for messages from today,
// "MMM D, HH:MM" for older messages in the current year, and the full
// date for anything older than that. 24-hour time throughout so the
// earlier AM/PM confusion can't recur.
function formatMessageTime(ms) {
  const d = new Date(ms);
  const now = new Date();
  const sameDay = d.getFullYear() === now.getFullYear() &&
                  d.getMonth() === now.getMonth() &&
                  d.getDate() === now.getDate();
  const hhmm = d.toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit' });
  if (sameDay) return hhmm;
  if (d.getFullYear() === now.getFullYear()) {
    return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }) + ' ' + hhmm;
  }
  return d.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' }) + ' ' + hhmm;
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

// Escape text and turn bare http(s) URLs into anchors that open in a new
// tab. Only http/https schemes are matched, so no javascript: injection;
// everything (including the URL itself) still passes through escapeHtml.
const LINKIFY_RE = /https?:\/\/[^\s<>"']+/g;
function linkifyEscaped(str) {
  let html = '';
  let last = 0;
  for (const m of str.matchAll(LINKIFY_RE)) {
    let url = m[0];
    // Trailing sentence punctuation is almost never part of the URL.
    const trail = url.match(/[)\].,;:!?'"]+$/);
    if (trail) url = url.slice(0, -trail[0].length);
    html += escapeHtml(str.slice(last, m.index));
    html += `<a href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(url)}</a>`;
    if (trail) html += escapeHtml(trail[0]);
    last = m.index + m[0].length;
  }
  html += escapeHtml(str.slice(last));
  return html;
}

// ---- DOM mirror helpers ---------------------------------------------
// Several pieces of state are shown in more than one place (sidebar,
// right panel, settings). Each helper here writes the canonical element
// by id and then fans out to any `.js-*` mirror elements in the DOM.

function initialsFor(name) {
  if (!name) return '??';
  const clean = String(name).trim();
  if (!clean) return '??';
  const parts = clean.split(/\s+/);
  if (parts.length >= 2 && parts[0][0] && parts[1][0]) {
    return (parts[0][0] + parts[1][0]).toUpperCase();
  }
  return clean.substring(0, 2).toUpperCase();
}

// Hash-seeded avatar background (Meshtastic/reticulum-mobile-app style): every
// destination gets a stable, distinct chip color derived from its hash hex.
function avatarColor(seed) {
  let h = 0;
  const s = String(seed || '');
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
  return `hsl(${h % 360} 55% 45%)`;
}

// Short fingerprint shown on list rows — first8…last8 of the hash hex. Full
// hashes live only in the detail sheet ("lead with the human, hide the machine").
function shortFingerprint(hex) {
  if (!hex) return '';
  return hex.length > 18 ? `${hex.slice(0, 8)}…${hex.slice(-8)}` : hex;
}

function setConnectionState(on, label) {
  const dot = $('conn-dot');
  if (dot) dot.classList.toggle('on', on);
  const text = $('conn-text');
  if (text) text.textContent = label;
  document.querySelectorAll('.js-conn-dot').forEach(el => el.classList.toggle('on', on));
  document.querySelectorAll('.js-conn-text').forEach(el => el.textContent = label);
}

// What the node says it can reach over LoRa (ALN nodes report it about once a minute).
// null clears it: not connected, or a node that sends no such report.
let meshLinkLast = null;
function setMeshLink(link) {
  const state = link ? meshLinkState(link) : null;
  document.querySelectorAll('.js-mesh-link').forEach(el => {
    el.classList.toggle('hidden', !link);
    el.textContent = link ? meshLinkLabel(link) : '';
    el.title = link ? meshLinkDetail(link) : '';
    if (state) el.dataset.mesh = state; else delete el.dataset.mesh;
  });
  meshLinkLast = state;
}

function onMeshLink(link) {
  const state = meshLinkState(link), before = meshLinkLast;
  setMeshLink(link);
  // Every report goes to the log, so a drive can be read back afterwards. A change
  // that matters for sending stands out.
  const cls = state === 'up' ? (before && before !== 'up' ? 'ok' : 'info') : (before === state ? 'info' : 'err');
  const note = state === 'none' ? '. Messages will not get out until a node is in reach'
    : state === 'oneway' ? '. Messages or their receipts will be lost' : '';
  log(cls, meshLinkDetail(link) + (cls === 'err' ? note : ''));
}

function setRadioStatus(text, on) {
  const main = $('radio-status');
  if (main) {
    main.textContent = text;
    main.className = `js-radio-status ${on ? 'status-on' : 'status-muted'}`;
  }
  document.querySelectorAll('.js-radio-status').forEach(el => {
    if (el === main) return;
    el.textContent = text || '—';
    el.classList.toggle('status-on', !!on);
  });
}

function setMyAddress(hex) {
  const el = $('my-address');
  if (el) el.textContent = hex;
  const short = hex && hex.length > 12
    ? `${hex.substring(0, 6)}…${hex.substring(hex.length - 4)}`
    : (hex || '—');
  document.querySelectorAll('.js-address-short').forEach(el => { el.textContent = short; });
  updateAvatars();
}

function updateAvatars() {
  const name = ($('my-name')?.value || 'WebClient');
  const initials = initialsFor(name);
  ['my-avatar', 'my-avatar-rp'].forEach(id => {
    const el = $(id);
    if (el) el.textContent = initials;
  });
  ['my-name-display', 'my-name-display-rp'].forEach(id => {
    const el = $(id);
    if (el) el.textContent = name;
  });
}

// ---- View switching --------------------------------------------------

function switchView(name) {
  _activeView = name;
  document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
  const target = document.querySelector(`.view-${name}`);
  if (target) target.classList.add('active');
  document.querySelectorAll('[data-view]').forEach(n => {
    n.classList.toggle('active', n.dataset.view === name);
  });
  // Catch up the open thread on return: renders that fired while this
  // view was hidden deliberately did not mark anything read.
  if (name === 'messages' && activeContactHash) {
    renderMessages(activeContactHash).catch(() => { /* best effort */ });
  }
  // Leaflet needs a sized container to lay out. The first time the
  // Nodes view is opened we create the map; on every subsequent
  // visit we invalidate its size so it recomputes against whatever
  // the CSS flex layout has handed it (important after a resize or
  // an orientation change).
  if (name === 'nodes') {
    // Catch up on any announces that arrived while this view was hidden
    // (scheduleRenderNodesList deferred them). Paints the cached list
    // instantly if data is already loaded.
    if (_nodesDirty || _nodeEntries === null) { _nodesDirty = false; renderNodesList(); }
    initNodesMap().then((map) => {
      if (map) setTimeout(() => map.invalidateSize(), 50);
    }).catch(() => { /* handled inside initNodesMap */ });
  }
  if (name === 'nomadnet') {
    renderNomadNetSidebar().catch(() => { /* best effort */ });
  }
}

// ---- Theme -----------------------------------------------------------

const THEME_KEY = 'reticulum-theme';

function applyTheme(choice) {
  const effective = choice === 'system'
    ? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')
    : choice;
  document.documentElement.dataset.theme = effective;
  document.querySelectorAll('#theme-seg .seg-btn').forEach(b => {
    b.classList.toggle('active', b.dataset.theme === choice);
  });
}

function setTheme(choice) {
  localStorage.setItem(THEME_KEY, choice);
  applyTheme(choice);
}

// ---- Event wiring ----------------------------------------------------

// Helpers: connect buttons live in three places (sidebar quick-connect,
// mobile hero, settings). Toggle them all at once by class so they
// stay in sync regardless of which one the user clicked.
function setConnectButtonsDisabled(disabled) {
  document.querySelectorAll('.js-connect-btn, .js-tcp-connect').forEach(b => { b.disabled = disabled; });
}
function setConnectButtonsHidden(hidden) {
  document.querySelectorAll('.js-connect-btn, .js-tcp-connect').forEach(b => {
    b.classList.toggle('hidden', hidden);
  });
}

// Show or remove the ws:// security warning banner. If the user
// connects to a remote host over unencrypted ws:// (as opposed to
// wss:// or localhost), a notice is injected at the top of the
// Settings connect card so it is visible in the same view where
// they entered the URL. Removed on disconnect.
function checkWsSecurityWarning(url) {
  document.querySelector('.ws-security-warning')?.remove();
  try {
    const parsed = new URL(url);
    const isLocal = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(parsed.hostname);
    const isSecure = parsed.protocol === 'wss:';
    if (isLocal || isSecure) return;
    const banner = document.createElement('div');
    banner.className = 'ws-security-warning notice err';
    banner.innerHTML =
      `<strong>Unencrypted WebSocket connection.</strong> ` +
      `Connected to <code>${escapeHtml(parsed.host)}</code> over ` +
      `<code>ws://</code>. Reticulum packet headers (destination hashes, ` +
      `packet types) are visible to network observers on this path. ` +
      `Message content remains end-to-end encrypted. Use <code>wss://</code> ` +
      `for remote connections if your bridge supports TLS.`;
    const card = document.querySelector('.view-settings .settings-card');
    if (card) card.prepend(banner);
    log('err', `WARNING: ws:// to remote host ${parsed.host} — packet headers are unencrypted on this path`);
  } catch (_) { /* URL parse failed — let connect() fail on its own */ }
}

// ---- WebSocket bridge helper ----------------------------------------
//
// Browsers can't open raw TCP, so a local ws_bridge process must be
// running to reach a Reticulum daemon over TCP. When a connection to a
// localhost bridge fails, we surface a one-click, OS-detected download of
// the prebuilt bridge and auto-reconnect the instant it comes up. (We
// cannot launch the binary from the browser — no web API can — so running
// the downloaded file is the one unavoidable manual step.)

// Curated rotation of public Reticulum TCP transport entrypoints. The live
// list is fetched from hubs.json at startup (so it can be edited without an
// app.js change/deploy, and shared with the mobile app's KnownTcpNodes);
// this baked-in copy is the offline fallback used until/unless that fetch
// succeeds. A fresh install picks one at random so new-user attach load
// spreads across hubs instead of concentrating on one; the pick is
// persisted so it stays put across reloads. Users can re-roll (↻) or type
// their own host:port. Keep this in sync with hubs.json when editing.
const RNS_HUBS_FALLBACK = [
  { host: 'RNS.MichMesh.net',         port: 7822, note: 'Mich, US' },
  { host: 'dfw.us.g00n.cloud',        port: 6969, note: 'g00n.cloud, US East' },
  { host: 'use.inertia.chat',         port: 4242, note: 'Inertia.Chat, US' },
  { host: 'rns.wisco.network',        port: 4242, note: 'wisco.network, US' },
  { host: 'rns.beleth.net',           port: 4242, note: 'Beleth RNS Hub' },
  { host: 'rns.dismail.de',           port: 7822, note: 'dismail, DE' },
  { host: 'vps001.vanheusden.com',    port: 4242, note: 'vanheusden, NL' },
  { host: 'phantom.mobilefabrik.com', port: 4242, note: 'mobilefabrik' },
  { host: 'reticulum.hardenedbsd.org', port: 4242, note: 'HardenedBSD' },
  { host: 'istanbul.reserve.network', port: 9034, note: 'R-Net, Turkey' },
  { host: 'sydney.reticulum.au',      port: 4242, note: 'Sydney, AU' },
  { host: '103.195.4.226',            port: 4242, note: 'ZHULONG1, Hong Kong' },
];
// Active list — replaced by the hubs.json fetch if it returns valid data.
let rnsHubs = RNS_HUBS_FALLBACK.slice();
const hubTarget = (h) => `${h.host}:${h.port}`;
function pickRandomHubTarget() {
  return hubTarget(rnsHubs[Math.floor(Math.random() * rnsHubs.length)]);
}
// Pick a hub other than `current` (falls back to any when `current` is a
// custom/unknown target or the list has one entry).
function pickDifferentHubTarget(current) {
  const pool = rnsHubs.map(hubTarget).filter(t => t !== current);
  const from = pool.length ? pool : rnsHubs.map(hubTarget);
  return from[Math.floor(Math.random() * from.length)];
}
// Validate one fetched hub entry before trusting it.
function isValidHub(h) {
  return h && typeof h.host === 'string' && h.host.length > 0 && Number.isFinite(Number(h.port));
}

const BRIDGE = {
  version: '0.6.0',
  releaseUrl: 'https://github.com/thatSFguy/reticulum-webclient/releases/tag/bridge-v0.6.0',
  // Binaries are mirrored to the Pages site (deploy.yml) under /bridge/ at a
  // stable, version-independent path. Downloading from a fixed URL — instead
  // of GitHub's rotating release-asset SAS URLs — is what lets a SmartScreen
  // "report as safe" attach to a URL that actually recurs.
  base: 'https://thatsfguy.github.io/reticulum-webclient/bridge',
  assets: {
    windows: 'ws_bridge-windows-amd64.exe',
    mac: 'ws_bridge-darwin-arm64',
    linux: 'ws_bridge-linux-amd64',
  },
  osLabel: { windows: 'Windows (64-bit)', mac: 'macOS (Apple Silicon)', linux: 'Linux (64-bit)' },
};

let bridgePollTimer = null;

function detectOS() {
  const p = (navigator.userAgentData?.platform || navigator.platform || navigator.userAgent || '').toLowerCase();
  if (p.includes('win')) return 'windows';
  if (p.includes('mac') || p.includes('iphone') || p.includes('ipad')) return 'mac';
  if (p.includes('linux') || p.includes('android')) return 'linux';
  return null;
}

function isLocalWs(wsUrl) {
  try {
    const h = new URL(wsUrl).hostname.toLowerCase();
    return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]';
  } catch { return false; }
}

// Build the full WebSocket URL from the ws-url + ws-rnsd fields, appending
// the Go bridge's required ?host=X&port=Y query params. Returns
// { baseUrl, rnsdTarget, url } or { error }. Shared by connect() and the
// bridge liveness probe so both hit the bridge the same way — the Go bridge
// rejects (HTTP 400) any WS without host/port, so probing the bare baseUrl
// would always look "down" even with the bridge running.
function buildWsTarget() {
  const baseUrl = ($('ws-url')?.value || '').trim();
  const rnsdTarget = ($('ws-rnsd')?.value || '').trim();
  if (!baseUrl) return { error: 'WebSocket URL is empty' };
  let url = baseUrl;
  if (rnsdTarget) {
    const colonIx = rnsdTarget.lastIndexOf(':');
    if (colonIx <= 0) return { error: `Reticulum daemon target must be host:port (got "${rnsdTarget}")` };
    const host = rnsdTarget.slice(0, colonIx);
    const port = rnsdTarget.slice(colonIx + 1);
    if (!/^\d+$/.test(port)) return { error: `Reticulum daemon port must be numeric (got "${port}")` };
    const sep = baseUrl.includes('?') ? '&' : '?';
    url = `${baseUrl}${sep}host=${encodeURIComponent(host)}&port=${encodeURIComponent(port)}`;
  }
  return { baseUrl, rnsdTarget, url };
}

// Resolve true if a WebSocket to baseUrl reaches the open state within
// timeoutMs (i.e. the bridge is listening). No query params — we only
// want a liveness check, not to make the bridge dial the rnsd.
function probeBridge(baseUrl, timeoutMs = 1500) {
  return new Promise((resolve) => {
    let ws, done = false;
    const finish = (ok) => { if (done) return; done = true; try { ws && ws.close(); } catch {} resolve(ok); };
    try { ws = new WebSocket(baseUrl); } catch { resolve(false); return; }
    ws.addEventListener('open', () => finish(true), { once: true });
    ws.addEventListener('error', () => finish(false), { once: true });
    setTimeout(() => finish(false), timeoutMs);
  });
}

function stopBridgePoll() { if (bridgePollTimer) { clearInterval(bridgePollTimer); bridgePollTimer = null; } }

function hideBridgeModal() { stopBridgePoll(); $('bridge-modal')?.classList.add('hidden'); }

async function attemptBridgeReconnect(probeUrl) {
  if (!probeUrl) return false;
  if (await probeBridge(probeUrl)) {
    hideBridgeModal();
    connect('ws');
    return true;
  }
  return false;
}

// `baseUrl` is shown to the user; `probeUrl` (with ?host&port) is what we
// actually poll so the Go bridge accepts the upgrade.
function showBridgeModal(baseUrl, probeUrl) {
  const modal = $('bridge-modal');
  if (!modal) return;
  $('bridge-target').textContent = baseUrl;

  const os = detectOS();
  const dl = $('bridge-download');
  const note = $('bridge-os-note');
  const asset = os ? BRIDGE.assets[os] : null;
  if (asset) {
    dl.href = `${BRIDGE.base}/${asset}`;
    dl.setAttribute('download', asset);
    dl.removeAttribute('target');
    note.textContent = `for ${BRIDGE.osLabel[os]} · v${BRIDGE.version}`;
  } else {
    dl.href = BRIDGE.releaseUrl;
    dl.removeAttribute('download');
    dl.setAttribute('target', '_blank');
    note.textContent = 'choose your platform';
  }
  const all = $('bridge-all');
  if (all) all.href = BRIDGE.releaseUrl;   // keep in sync with the version

  modal.classList.remove('hidden');
  // Auto-reconnect the moment the bridge starts listening.
  stopBridgePoll();
  bridgePollTimer = setInterval(() => { attemptBridgeReconnect(probeUrl || baseUrl); }, 2500);
}

// ---- TCP connect dialog (main-screen entry point) -------------------
//
// Lets the user connect over TCP without opening Settings. Mirrors the
// entered values into the canonical ws-url/ws-rnsd fields that connect()
// reads (and persists), then connects.

function openTcpModal() {
  const m = $('tcp-modal');
  if (!m) return;
  // Prefill from the persisted Settings fields so nothing is re-typed.
  const url = ($('ws-url')?.value || '').trim();
  const rnsd = ($('ws-rnsd')?.value || '').trim();
  if (url) $('tcp-url').value = url;
  if (rnsd) $('tcp-rnsd').value = rnsd;
  m.classList.remove('hidden');
  setTimeout(() => $('tcp-rnsd')?.focus(), 50);
}

function hideTcpModal() { $('tcp-modal')?.classList.add('hidden'); }

function tcpConnect() {
  const url = ($('tcp-url')?.value || '').trim();
  const rnsd = ($('tcp-rnsd')?.value || '').trim();
  if (!url) { log('err', 'WebSocket bridge URL is empty'); return; }
  // connect('ws') reads these two fields and persists them to localStorage.
  if ($('ws-url')) $('ws-url').value = url;
  if ($('ws-rnsd')) $('ws-rnsd').value = rnsd;
  hideTcpModal();
  connect('ws');
}

let transportGeneration = 0;

function resetDisconnectedState() {
  setMeshLink(null);
  if (announceTimer) { clearInterval(announceTimer); announceTimer = null; }
  if (outboundRetryTimer) { clearInterval(outboundRetryTimer); outboundRetryTimer = null; }
  pnStopTimers();
  pathTable.clear();
  upstreamTransportId = null;
  for (const [, p] of pendingPathRequests) clearTimeout(p.timer);
  pendingPathRequests.clear();
  for (const [, entry] of initiatorLinks) {
    clearTimeout(entry.timer);
    entry.reject(new Error('transport disconnected'));
  }
  initiatorLinks.clear();
  links.clear();
  nnState.link = null;
  nnState.destHashHex = null;
  setConnectionState(false, 'Disconnected');
  $('btn-disconnect').classList.add('hidden');
  setConnectButtonsHidden(false);
  setConnectButtonsDisabled(false);
  $('ws-url-row').classList.remove('hidden');
  document.querySelector('.ws-security-warning')?.remove();
  radioOn = false;
  setRadioStatus('', false);
}

const wsReconnect = new ReconnectController({
  connect: () => connectTransport('ws'),
  disconnect: () => {
    if (activeTransport !== 'ws') return;
    transportGeneration++;
    rnode._onDisconnect = null;
    const closing = rnode.disconnect();
    resetDisconnectedState();
    return closing;
  },
  isConnected: () => activeTransport === 'ws' && rnode.connected,
  checkSession: async () => true,
  onState: (state, seconds) => {
    if (state === 'connected') return;
    const labels = { connecting: 'Reconnecting…', paused: 'Paused — reconnects on return',
      offline: 'Offline — waiting for network', authentication: 'Sign in required', disconnected: 'Disconnected' };
    setConnectionState(false, state === 'retry' ? `Reconnecting in ${seconds}s…` : labels[state] || 'Disconnected');
  },
});

// Preserve explicit connection intent across visibility changes and refreshes.
async function connect(transportType) {
  // Dedicated-bridge mode: unless the user opened Advanced connections to
  // use a custom URL, WebSocket always means this node's own bridge.
  if (transportType === 'ws' && bridgeConfig && !advancedConnectionsOn()) applyBridgeFields();
  if (transportType === 'ws') return wsReconnect.start();
  wsReconnect.stop();
  return connectTransport(transportType);
}

async function connectTransport(transportType) {
  const generation = ++transportGeneration;
  try {
    if (!myDestHash) throw new Error('Identity is still loading');
    setConnectButtonsDisabled(true);
    activeTransport = transportType;  // drives the per-transport announce cadence

    // Pick the right interface based on transport type.
    //   'ble' / 'serial' → RNode-over-KISS (owns a radio)
    //   'ws'             → rnsd-over-HDLC (no radio, direct to a Reticulum daemon)
    if (transportType === 'ws') {
      // The Go bridge takes the rnsd target per-connection via query params
      // (?host=X&port=Y) and REJECTS a WS with no target (HTTP 400). The
      // Python bridge ignores the query and uses its own flags, so the same
      // URL works against either. buildWsTarget() assembles it.
      const t = buildWsTarget();
      if (t.error) { log('err', t.error); return; }
      const { baseUrl, rnsdTarget, url } = t;
      if (!rnsdTarget && !bridgeConfig) {
        log('err', 'No Reticulum daemon target set. The bundled (Go) bridge needs a host:port — enter it in the TCP dialog or Settings (e.g. localhost:4242).');
      }

      // Persist both fields so the user doesn't re-type on every reload.
      try {
        localStorage.setItem('rlw.wsUrl', baseUrl);
        localStorage.setItem('rlw.wsRnsd', rnsdTarget);
      } catch (_) { /* private mode — non-fatal */ }

      rnode = new RnsdInterface(url);
      checkWsSecurityWarning(url);
    } else {
      rnode = new RNode(transportType);
    }
    rnode._onLog = (msg) => log('info', msg);
    rnode._onPacket = onPacket;
    rnode._onMeshLink = onMeshLink;
    const connectingInterface = rnode;
    rnode._onDisconnect = () => {
      if (rnode !== connectingInterface || generation !== transportGeneration) return;
      log('err', 'Transport disconnected unexpectedly');
      resetDisconnectedState();
      if (transportType === 'ws') wsReconnect.lost();
    };

    await connectingInterface.connect();
    if (generation !== transportGeneration) {
      connectingInterface._onDisconnect = null;
      await connectingInterface.disconnect();
      return false;
    }
    hideBridgeModal();  // dismiss the helper if it was open

    setConnectionState(true, `Connected (${transportType.toUpperCase()})`);
    $('btn-disconnect').classList.remove('hidden');
    setConnectButtonsHidden(true);
    $('ws-url-row').classList.add('hidden');

    // Interfaces with an RNode on the other side (BLE/Serial) need
    // the full detect/fw/battery/radio-config sequence. Interfaces
    // that talk directly to a Reticulum daemon via WebSocket skip
    // all of that — there is no radio to configure.
    const usesRnode = rnode.capabilities?.rnodeControl !== false;

    if (usesRnode) {
      const detected = await rnode.detect();
      if (!detected) { log('err', 'RNode detect failed'); return; }
      const fw = await rnode.getFirmwareVersion();
      const battery = await rnode.getBattery();
      log('ok', `RNode FW ${fw?.major}.${fw?.minor}, Bat ${battery}%`);
      await startRadio();
    } else {
      // No-radio path (WebSocket→rnsd): no radio config,
      // no detect, no battery. Go straight to the "ready for messaging" state
      // that startRadio would have reached for the RNode path.
      log('ok', 'Connected to Reticulum network via WebSocket');
      // A new interface needs a fresh route even after a short phone lock.
      if (transportType === 'ws') lastAnnounceAt = 0;
      markInterfaceReady();
    }
    return true;
  } catch (e) {
    if (generation !== transportGeneration) return false;
    log('err', 'Connect: ' + e.message);
    // A stale Bluetooth pairing needs the user to act; the log may be hidden.
    if (e.stalePairing) { try { alert(e.message); } catch (_) { /* no-op */ } }
    // A failed connection to a local bridge almost always means the
    // bridge isn't running — offer the one-click download + auto-retry.
    // Not for a dedicated-bridge node's own bridge: that one is the node's
    // job to run, and the reconnect status already says we're retrying.
    if (transportType === 'ws') {
      const t = buildWsTarget();
      const nodeBridge = bridgeConfig && t.baseUrl === bridgeConfig.url;
      if (t.baseUrl && isLocalWs(t.baseUrl) && !nodeBridge) showBridgeModal(t.baseUrl, t.url);
    }
    return false;
  } finally {
    if (generation === transportGeneration) setConnectButtonsDisabled(false);
  }
}

// Flip the "we are ready to send and receive" bit, fire the startup
// auto-announce, start the periodic announce timer, and start the
// outbound retry tick. Called from both the RNode path (after
// startRadio reports the radio is on) and the WebSocket path (after
// the socket is up — there is no radio to wait for).
function markInterfaceReady() {
  radioOn = true;
  setRadioStatus('Ready', true);
  sendAnnounce().catch(e => log('info', `Startup announce skipped: ${e.message}`));
  const intervalMs = startAnnounceTimer();
  log('info', `Periodic announce every ${Math.round(intervalMs / 60000)} min (${announceClass(activeTransport).toUpperCase()})`);
  if (outboundRetryTimer) clearInterval(outboundRetryTimer);
  startLinkWatchdog();
  outboundRetryTimer = setInterval(() => {
    outboundRetryTick().catch(e => log('info', `Retry tick error: ${e.message}`));
  }, MSG_RETRY_TICK_MS);
  outboundRetryTick().catch(e => log('info', `Retry tick error: ${e.message}`));
  pnStartTimers();
}

// Wire every connect button (sidebar quick-connect, mobile hero,
// settings) through a single listener keyed on data-transport.
document.querySelectorAll('.js-connect-btn').forEach(b => {
  b.addEventListener('click', () => connect(b.dataset.transport));
});

// Restore the NomadNet node-list width the user last dragged to, and
// persist any new drag. CSS resize sets an inline width; a ResizeObserver
// catches the end of the drag. Skip a zero width (sidebar hidden on
// mobile) so a phone session can't clobber the saved desktop width.
(function initNnSidebarResize() {
  const sb = document.querySelector('.nn-sidebar');
  if (!sb || typeof ResizeObserver === 'undefined') return;
  const saved = parseInt(localStorage.getItem('nn-sidebar-width') || '', 10);
  if (saved > 0) sb.style.width = `${saved}px`;
  let t = null;
  new ResizeObserver(() => {
    if (t) clearTimeout(t);
    t = setTimeout(() => {
      const w = Math.round(sb.getBoundingClientRect().width);
      if (w > 0) localStorage.setItem('nn-sidebar-width', String(w));
    }, 250);
  }).observe(sb);
})();

$('btn-disconnect').addEventListener('click', async () => {
  if (activeTransport === 'ws') {
    // Gracefully LINKCLOSE before the socket drops (SPEC §6.7.3), as the
    // non-WS path below does; wsReconnect.stop() then tears the socket down.
    if (radioOn) await closeAllLinks();
    wsReconnect.stop();
    log('info', 'Disconnected');
    return;
  }
  if (announceTimer) { clearInterval(announceTimer); announceTimer = null; }
  if (outboundRetryTimer) { clearInterval(outboundRetryTimer); outboundRetryTimer = null; }
  pnStopTimers();
  // Gracefully LINKCLOSE any active links before the transport drops, so
  // peers don't hold them open until their watchdog expires (SPEC §6.7.3).
  if (radioOn) await closeAllLinks();
  await rnode.disconnect();
  setConnectionState(false, 'Disconnected');
  $('btn-disconnect').classList.add('hidden');
  setConnectButtonsHidden(false);
  $('ws-url-row').classList.remove('hidden');
  document.querySelector('.ws-security-warning')?.remove();
  radioOn = false;
  setRadioStatus('', false);
  log('info', 'Disconnected');
});

// Radio
async function startRadio() {
  try {
    const freq = parseInt($('cfg-freq').value);
    const bw = parseInt($('cfg-bw').value);
    const sf = parseInt($('cfg-sf').value);
    const cr = parseInt($('cfg-cr').value);
    const txp = parseInt($('cfg-txp').value);
    const on = await rnode.configureAndStart({ freq, bw, sf, cr, txp });
    setRadioStatus(on ? 'Radio: ON' : '', on);
    if (on) {
      log('ok', 'Radio on');
      markInterfaceReady();
    } else {
      radioOn = false;
    }
  } catch (e) { log('err', 'Radio: ' + e.message); }
}

$('btn-start-radio').addEventListener('click', startRadio);
$('btn-stop-radio').addEventListener('click', async () => {
  await rnode.setRadioState(false);
  radioOn = false;
  setRadioStatus('Radio: OFF', false);
});

// Identity — wire every announce button (right panel on desktop,
// Identity settings card on mobile) through the same handler.
document.querySelectorAll('.js-announce-btn').forEach(b => {
  b.addEventListener('click', sendAnnounce);
});

// Contact filter bar — search input + pinned-only toggle. The toggle's
// initial pressed state is restored from localStorage so the user's
// last filter choice survives reloads.
const _contactSearchEl = $('contact-search');
if (_contactSearchEl) {
  const renderContactListDebounced = debounce(renderContactList, 120);
  _contactSearchEl.addEventListener('input', (e) => {
    contactSearchTerm = e.target.value || '';
    renderContactListDebounced();
  });
}
const _contactFilterPinnedEl = $('contact-filter-pinned');
if (_contactFilterPinnedEl) {
  _contactFilterPinnedEl.setAttribute('aria-pressed', String(contactFilterPinnedOnly));
  _contactFilterPinnedEl.addEventListener('click', () => {
    contactFilterPinnedOnly = !contactFilterPinnedOnly;
    _contactFilterPinnedEl.setAttribute('aria-pressed', String(contactFilterPinnedOnly));
    try { localStorage.setItem('rlw.filterPinned', String(contactFilterPinnedOnly)); }
    catch (_) { /* private-mode storage refused; toggle still works for the session */ }
    renderContactList();
  });
}
$('btn-new-id').addEventListener('click', async () => {
  if (!confirm('Generate new identity? Your current address will change.')) return;
  myIdentity = new Identity();
  await myIdentity.generate();
  await saveIdentity(myIdentity.exportPrivateKeys());
  myDestHash = await computeDestinationHash('lxmf.delivery', myIdentity.hash);
  setMyAddress(toHex(myDestHash));
  log('ok', `New identity: ${toHex(myDestHash)}`);
  ensureDestStamp().catch(() => {});
});
$('btn-export-id').addEventListener('click', () => {
  const data = JSON.stringify(exportIdentityBackup(myIdentity, $('my-name').value));
  const blob = new Blob([data], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `reticulum-identity-${toHex(myDestHash).substring(0,8)}.json`;
  a.click();
  URL.revokeObjectURL(url);
  log('ok', 'Identity exported');
});

// Load an exported reticulum-identity-*.json back in. Validates, shows the
// resulting address for confirmation (this REPLACES the current identity),
// persists it, then reloads so every identity-derived bit of state
// (dest hash, routing, in-memory caches) reinitialises cleanly.
async function importIdentityFile(file) {
  let obj;
  try {
    obj = JSON.parse(await file.text());
  } catch {
    log('err', 'Identity import failed: not valid JSON');
    try { alert('That file is not valid JSON.'); } catch (_) { /* no-op */ }
    return;
  }
  const reason = validateIdentityImport(obj);
  if (reason) {
    log('err', `Identity import failed: ${reason}`);
    try { alert(`Not a valid identity file: ${reason}`); } catch (_) { /* no-op */ }
    return;
  }

  // Derive the incoming address so the user confirms against a real value.
  const incoming = new Identity();
  await incoming.loadFromPrivateKeys(
    new Uint8Array(obj.encPrivKey),
    new Uint8Array(obj.sigPrivKey),
    obj.ratchetPrivKey ? new Uint8Array(obj.ratchetPrivKey) : null,
    obj.prevRatchets || []               // ring survives export/import round-trips
  );
  if (!incoming.ratchetPrivKey) incoming.generateRatchet();   // pre-ratchet export
  const newDest = await computeDestinationHash('lxmf.delivery', incoming.hash);

  const ok = confirm(
    `Import identity ${toHex(newDest)}?\n\n` +
    (obj.displayName !== undefined ? `Display name: ${obj.displayName}\n\n` : '') +
    `This REPLACES your current identity (${toHex(myDestHash)}). ` +
    `Export the current one first if you want to keep it.\n\n` +
    `The app will reload after importing.`
  );
  if (!ok) return;

  await saveIdentity(incoming.exportPrivateKeys());
  // Missing metadata in legacy backups must not erase the current name.
  if (obj.displayName !== undefined) {
    localStorage.setItem(NAME_KEY, obj.displayName);
    $('my-name').value = obj.displayName;
    updateAvatars();
  }
  log('ok', `Identity imported: ${toHex(newDest)} — reloading…`);
  setTimeout(() => location.reload(), 400);
}

$('btn-import-id')?.addEventListener('click', () => $('import-id-input')?.click());
$('import-id-input')?.addEventListener('change', (e) => {
  const f = e.target.files && e.target.files[0];
  if (f) importIdentityFile(f);
  e.target.value = '';   // allow re-picking the same file
});

// Messaging
const locationSharing = initLocationSharing({
  getRecipient: () => activeContactHash,
  getRecipientName: () => contacts.get(activeContactHash)?.displayName || 'this contact',
});
$('btn-send').addEventListener('click', sendMessage);
$('msg-content').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMessage(); }
});

// Keep the open conversation on its newest message when the layout shifts
// under it — chiefly the on-screen keyboard opening and closing as the
// compose box gains and loses focus. Two separate things moved it:
//  1. The keyboard resizes the conversation pane. A scroll container keeps
//     its offset from the TOP, so a resize slides the newest messages out of
//     view, and only renderMessages() ever scrolled back to the bottom.
//     Fix: while the user is at the bottom ("pinned"), re-pin after every
//     size change. Someone scrolled up reading history is left alone.
//  2. Mobile browsers (iOS Safari especially) scroll the whole DOCUMENT to
//     keep a focused input above the keyboard and don't always scroll it
//     back when the keyboard closes, leaving the app shifted up. The shell
//     is exactly one viewport tall and never scrolls the document itself,
//     so any document scroll after the compose box loses focus is undone.
(function keepConversationAtNewest() {
  const list = $('message-list');
  const input = $('msg-content');
  if (!list) return;
  let pinned = true;
  const isAtBottom = () => list.scrollHeight - list.scrollTop - list.clientHeight < 40;
  list.addEventListener('scroll', () => { pinned = isAtBottom(); }, { passive: true });
  const repin = () => { if (pinned) list.scrollTop = list.scrollHeight; };
  if (typeof ResizeObserver !== 'undefined') new ResizeObserver(repin).observe(list);
  window.visualViewport?.addEventListener('resize', repin);
  const undoDocumentScroll = () => {
    if (window.scrollY !== 0 || document.documentElement.scrollTop !== 0) window.scrollTo(0, 0);
    repin();
  };
  // Run again once the keyboard's close animation (~250-300 ms) has settled.
  input?.addEventListener('blur', () => {
    setTimeout(undoDocumentScroll, 50);
    setTimeout(undoDocumentScroll, 400);
  });
})();
$('reply-cancel')?.addEventListener('click', clearReplyState);
// Attachments: file/image picker → send over a Link as a Resource.
$('btn-attach')?.addEventListener('click', () => $('attach-input')?.click());
$('attach-input')?.addEventListener('change', (e) => {
  const f = e.target.files && e.target.files[0];
  if (f) stageAttachment(f);          // stage; sent (with optional caption) on Send
  e.target.value = '';                // allow re-picking the same file
});

// Log
$('btn-clear-log').addEventListener('click', () => { $('log').innerHTML = ''; });
$('log-traffic').checked = logTrafficOn;
$('log-traffic').addEventListener('change', (e) => {
  logTrafficOn = e.target.checked;
  try { localStorage.setItem(LOG_TRAFFIC_KEY, logTrafficOn ? '1' : '0'); } catch { /* private mode */ }
});

// Nodes panel — clear all forgets every stored non-LXMF announce.
// Fresh announces repopulate the list automatically.
$('btn-clear-nodes').addEventListener('click', async () => {
  if (!confirm('Forget all stored non-LXMF node announces?')) return;
  await deleteAllNodes();
  renderNodesList();
  log('info', 'Cleared all nodes');
});

// Sidebar list filters (Nodes view + NomadNet browser).
$('nodes-search')?.addEventListener('input', debounce(paintNodesList, 120));
$('nn-search')?.addEventListener('input', debounce(() => applyListFilter('nn-nodes', '.nn-side-row', 'nn-search'), 120));

// Nodes-view filter chips (All / Peers / Contacts / Nodes).
document.querySelectorAll('[data-nodefilter]').forEach((b) => b.addEventListener('click', () => {
  nodeFilter = b.dataset.nodefilter;
  document.querySelectorAll('[data-nodefilter]').forEach((x) => x.classList.toggle('active', x === b));
  renderNodesList();
}));

// Destination detail sheet: click the dimmed backdrop (not the card) to close.
$('dest-modal')?.addEventListener('click', (e) => { if (e.target === $('dest-modal')) hideDestModal(); });

// Add / share contact modal.
$('btn-add-dest')?.addEventListener('click', openAddModal);
$('add-cancel')?.addEventListener('click', hideAddModal);
$('add-submit')?.addEventListener('click', submitAddDest);
$('add-scan')?.addEventListener('click', startQrScan);
$('add-modal')?.addEventListener('click', (e) => { if (e.target === $('add-modal')) hideAddModal(); });

// ---- Destruct (panic wipe) -------------------------------------------

function showDestructModal() { $('destruct-modal')?.classList.remove('hidden'); }
function hideDestructModal() { $('destruct-modal')?.classList.add('hidden'); }

// Wipe everything stored on this device and reload to a clean slate, with a
// full-screen flame sweep over the wipe. Stops inbound traffic first so an
// arriving message can't re-open and re-seed the database mid-wipe.
async function runDestruct() {
  hideDestructModal();

  // Kick off the flame sweep (purely cosmetic — never let it gate the wipe).
  const overlay = document.createElement('div');
  overlay.className = 'destruct-overlay';
  overlay.innerHTML = '<div class="destruct-flames"></div>';
  document.body.appendChild(overlay);

  // Silence anything that writes to storage.
  try { if (announceTimer) { clearInterval(announceTimer); announceTimer = null; } } catch (_) {}
  try { if (outboundRetryTimer) { clearInterval(outboundRetryTimer); outboundRetryTimer = null; } } catch (_) {}
  try { if (rnode && radioOn) await rnode.disconnect(); } catch (_) {}
  radioOn = false;

  // Wipe IndexedDB + web storage + any PWA caches. Each guarded so one
  // failure can't abort the rest.
  try { await deleteDatabase(); } catch (_) {}
  try { localStorage.clear(); } catch (_) {}
  try { sessionStorage.clear(); } catch (_) {}
  try {
    if (window.caches) {
      const keys = await caches.keys();
      await Promise.all(keys.map(k => caches.delete(k)));
    }
  } catch (_) {}

  // Let the flames finish their sweep, then reload into a fresh identity.
  await new Promise(r => setTimeout(r, 1300));
  location.reload();
}

$('btn-destruct')?.addEventListener('click', showDestructModal);
$('destruct-cancel')?.addEventListener('click', hideDestructModal);
$('destruct-confirm')?.addEventListener('click', runDestruct);
$('destruct-modal')?.addEventListener('click', (e) => { if (e.target === $('destruct-modal')) hideDestructModal(); });
$('my-card-copy')?.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(myContactCardString());
    const b = $('my-card-copy'); b.textContent = 'Copied'; setTimeout(() => { b.textContent = 'Copy'; }, 1200);
  } catch { /* clipboard blocked */ }
});

// TCP connect dialog (opened from the main-screen "Connect via TCP" buttons).
// In dedicated-bridge mode the same buttons connect straight to the node's bridge.
document.querySelectorAll('.js-tcp-connect').forEach(b => b.addEventListener('click', () => {
  if (bridgeConfig) connect('ws'); else openTcpModal();
}));
$('tcp-cancel')?.addEventListener('click', hideTcpModal);
$('tcp-connect')?.addEventListener('click', tcpConnect);
['tcp-url', 'tcp-rnsd'].forEach(id => $(id)?.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); tcpConnect(); }
}));

// Bridge-not-running modal controls.
$('bridge-close')?.addEventListener('click', hideBridgeModal);
$('bridge-retry')?.addEventListener('click', () => {
  attemptBridgeReconnect(($('ws-url').value || '').trim());
});

// NomadNet browser controls.
$('nn-go')?.addEventListener('click', nnGoToAddress);
$('nn-address')?.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); nnGoToAddress(); } });
$('nn-back')?.addEventListener('click', nnGoBack);
$('nn-forward')?.addEventListener('click', nnGoForward);
$('nn-reload')?.addEventListener('click', () => { if (nnState.destHashHex && nnState.path) nnNavigate(nnState.destHashHex, nnState.path, { push: false }); });
$('nn-bookmark')?.addEventListener('click', nnBookmarkCurrent);

// Browser check — disable buttons for unsupported transports. Every
// connect surface (sidebar, mobile hero, settings) is selected by
// data-transport, so all of them get disabled together.
function disableTransport(name, label) {
  document.querySelectorAll(`[data-transport="${name}"]`).forEach(b => {
    b.disabled = true;
    if (b.id) b.textContent = label;  // only the settings button has the long label
  });
}
if (!navigator.bluetooth) disableTransport('ble', 'Connect (BLE — not supported)');
if (!navigator.serial) disableTransport('serial', 'Connect (Serial — not supported)');
if (typeof WebSocket === 'undefined') disableTransport('ws', 'Connect (WebSocket — not supported)');
if (!navigator.bluetooth && !navigator.serial && typeof WebSocket === 'undefined') {
  $('unsupported').classList.remove('hidden');
}

// ---- View / theme / misc UI wiring ----------------------------------

// Sidebar nav + mobile bottom-nav: both carry data-view="messages|nodes|settings"
document.querySelectorAll('[data-view]').forEach(n => {
  n.addEventListener('click', () => switchView(n.dataset.view));
});

// Mobile back button clears the active contact so the list re-appears.
$('btn-back')?.addEventListener('click', () => {
  activeContactHash = null;
  $('conv-title').textContent = 'Select a contact';
  $('compose-area').classList.add('hidden');
  $('message-list').innerHTML = '';
  renderContactList();
});

// Persist display name across sessions. Restore from localStorage on
// load so the user doesn't have to re-type it after every page reload,
// and save on every keystroke so it's always up to date.
const NAME_KEY = 'reticulum-display-name';
const savedName = localStorage.getItem(NAME_KEY);
if (savedName !== null && $('my-name')) {
  $('my-name').value = savedName;
}
$('my-name')?.addEventListener('input', () => {
  localStorage.setItem(NAME_KEY, $('my-name').value);
  updateAvatars();
});

// Mobile scroll hint: shown by CSS on narrow viewports. Dismiss on
// first scroll (user has seen it and acted on it) or after 6 seconds
// (they've seen it and are ignoring it). The hint element itself is
// CSS display:none on desktop so the listeners are no-ops there.
(function wireScrollHint() {
  const hint = $('scroll-hint');
  if (!hint) return;
  let dismissed = false;
  const dismiss = () => {
    if (dismissed) return;
    dismissed = true;
    hint.classList.add('dismissed');
    setTimeout(() => hint.remove(), 400);
  };
  window.addEventListener('scroll', dismiss, { once: true, passive: true });
  // Also pick up scrolls on inner containers (message-list, nodes-list)
  // since the outer document may not move much on mobile.
  document.addEventListener('touchmove', dismiss, { once: true, passive: true });
  setTimeout(dismiss, 6000);
})();

// Theme: stored choice in localStorage, 'system' follows OS preference.
const storedTheme = localStorage.getItem(THEME_KEY) || 'system';
applyTheme(storedTheme);
document.querySelectorAll('#theme-seg .seg-btn').forEach(b => {
  b.addEventListener('click', () => setTheme(b.dataset.theme));
});
$('theme-toggle')?.addEventListener('click', () => {
  const current = document.documentElement.dataset.theme;
  setTheme(current === 'dark' ? 'light' : 'dark');
});
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
  if ((localStorage.getItem(THEME_KEY) || 'system') === 'system') applyTheme('system');
});

// (Re)fill the public-hub datalist (shared by the Settings + TCP-modal
// rnsd inputs) from the current `rnsHubs`.
function populateHubDatalist() {
  const dl = $('rns-hubs');
  if (!dl) return;
  dl.replaceChildren();
  for (const h of rnsHubs) {
    const opt = document.createElement('option');
    opt.value = hubTarget(h);
    opt.label = `${hubTarget(h)} — ${h.note}`;
    dl.appendChild(opt);
  }
}

// Wire the shuffle buttons, render the fallback list immediately, then
// refresh from hubs.json in the background. The fetch only updates the
// dropdown/reroll pool — the already-seeded field value is left alone — and
// a 404/parse error is non-fatal (we keep the baked-in fallback).
(function initRnsHubs() {
  populateHubDatalist();
  document.querySelectorAll('.js-hub-shuffle').forEach(btn => {
    btn.addEventListener('click', () => {
      const input = $(btn.dataset.target);
      if (!input) return;
      input.value = pickDifferentHubTarget(input.value.trim());
      input.dispatchEvent(new Event('input', { bubbles: true }));
    });
  });
  fetch('hubs.json', { cache: 'no-cache' })
    .then(r => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
    .then(data => {
      const list = Array.isArray(data) ? data : (data && Array.isArray(data.hubs) ? data.hubs : []);
      const valid = list.filter(isValidHub).map(h => ({
        host: String(h.host), port: Number(h.port), note: h.note ? String(h.note) : '',
      }));
      if (valid.length) { rnsHubs = valid; populateHubDatalist(); }
    })
    .catch(() => { /* offline / 404 / bad JSON — keep the baked-in fallback */ });
})();

// ---- Dedicated-bridge deployment (issue #23) ----------------------------
//
// A node that serves this page AND runs its own WebSocket bridge declares
// it in the page it serves:
//
//   <meta name="rlw-bridge" content="same-origin">          ws(s)://<this host>/ws
//   <meta name="rlw-bridge" content="/rns/ws">              path on this host
//   <meta name="rlw-bridge" content="wss://node.example/ws"> explicit URL
//   <meta name="rlw-bridge-rnsd" content="localhost:4242">  optional ?host=&port=
//
// (rlw-bridge-rnsd is only needed for a bridge that takes the daemon target
// per connection, like tools/ws_bridge.go; a bridge pinned to the node's own
// gateway needs none.) The page then connects to that bridge on load and
// shows a single Connect control; the radio bearers and the manual URL /
// daemon fields sit behind an "Advanced connections" toggle. Without the
// meta tag (e.g. GitHub Pages) nothing changes. The meta comes from the
// page's own origin, so it is as trusted as the page itself.
function readBridgeConfig() {
  const raw = (document.querySelector('meta[name="rlw-bridge"]')?.content || '').trim();
  if (!raw) return null;
  let url;
  try {
    url = raw === 'same-origin' ? new URL('/ws', location.href)
        : raw.startsWith('/') ? new URL(raw, location.href)
        : new URL(raw);
  } catch (_) { return null; }
  if (url.protocol === 'https:') url.protocol = 'wss:';
  else if (url.protocol === 'http:') url.protocol = 'ws:';
  if (url.protocol !== 'ws:' && url.protocol !== 'wss:') return null;
  const rnsd = (document.querySelector('meta[name="rlw-bridge-rnsd"]')?.content || '').trim();
  return { url: url.href, rnsd };
}
const bridgeConfig = readBridgeConfig();
const ADV_CONN_KEY = 'rlw.advancedConnections';

function advancedConnectionsOn() {
  return document.body.classList.contains('show-advanced-conn');
}

// Point the canonical ws-url / ws-rnsd fields (what connectTransport reads)
// at the node's bridge.
function applyBridgeFields() {
  if ($('ws-url')) $('ws-url').value = bridgeConfig.url;
  if ($('ws-rnsd')) $('ws-rnsd').value = bridgeConfig.rnsd;
}

function setAdvancedConnections(on) {
  document.body.classList.toggle('show-advanced-conn', on);
  if ($('adv-conn-toggle')) $('adv-conn-toggle').checked = on;
  // With the radios hidden the Settings WebSocket button is THE connect button.
  // (Left alone when disabled: it then carries the "not supported" label.)
  if ($('btn-connect-ws') && !$('btn-connect-ws').disabled) {
    $('btn-connect-ws').textContent = on ? 'Connect (WebSocket)' : 'Connect';
  }
  try { localStorage.setItem(ADV_CONN_KEY, on ? '1' : '0'); } catch (_) { /* private mode */ }
}

// Connect on load unless the user's last choice was Disconnect. Intent is
// remembered exactly as in the default deployment (rlw.wsKeepConnected);
// the difference is that a first visit, with no remembered intent, connects.
function bridgeAutoConnect() {
  let intent = null;
  try { intent = localStorage.getItem('rlw.wsKeepConnected'); } catch (_) { /* private mode */ }
  if (intent === '0') return;
  return connect('ws');
}

// Restore the WS bridge URL and the rnsd target from the previous session.
// Plain text fields, no validation here — connect() validates. On a fresh
// install (no saved target) seed one public hub at random so a new user can
// connect immediately, and persist it so the pick is stable across reloads.
try {
  const savedWsUrl = localStorage.getItem('rlw.wsUrl');
  if (savedWsUrl && $('ws-url')) $('ws-url').value = savedWsUrl;
} catch (_) { /* private mode — non-fatal */ }
{
  let savedRnsd = null;
  try { savedRnsd = localStorage.getItem('rlw.wsRnsd'); } catch (_) { /* private mode */ }
  if (!savedRnsd) {
    savedRnsd = pickRandomHubTarget();
    try { localStorage.setItem('rlw.wsRnsd', savedRnsd); } catch (_) { /* private mode */ }
  }
  if ($('ws-rnsd')) $('ws-rnsd').value = savedRnsd;
}

if (bridgeConfig) {
  document.body.classList.add('bridge-mode');
  document.querySelectorAll('.js-ws-label').forEach(el => { el.textContent = 'Connect'; });
  let adv = false;
  try { adv = localStorage.getItem(ADV_CONN_KEY) === '1'; } catch (_) { /* private mode */ }
  setAdvancedConnections(adv);
  // Advanced mode keeps whatever custom URL the user last connected with.
  if (!adv) applyBridgeFields();
  $('adv-conn-toggle')?.addEventListener('change', (e) => setAdvancedConnections(e.target.checked));
}

// Restore the per-transport announce intervals into the Settings inputs and
// persist any edit. Editing while connected restarts the live timer so the new
// cadence takes effect without a reconnect.
(function initAnnounceIntervalUI() {
  const fields = [
    { id: 'cfg-announce-lora', cls: 'lora' },
    { id: 'cfg-announce-tcp',  cls: 'tcp' },
  ];
  for (const f of fields) {
    const el = $(f.id);
    if (!el) continue;
    try {
      const saved = localStorage.getItem(ANNOUNCE_INTERVAL_KEYS[f.cls]);
      if (saved !== null && saved !== '') el.value = saved;
    } catch (_) { /* private mode — keep the HTML default */ }
    el.addEventListener('change', () => {
      let mins = parseFloat(el.value);
      if (!Number.isFinite(mins) || mins < ANNOUNCE_INTERVAL_MIN) mins = ANNOUNCE_INTERVAL_MIN;
      if (mins > ANNOUNCE_INTERVAL_MAX) mins = ANNOUNCE_INTERVAL_MAX;
      el.value = String(mins);
      try { localStorage.setItem(ANNOUNCE_INTERVAL_KEYS[f.cls], String(mins)); } catch (_) { /* private mode */ }
      // Apply live if the running timer belongs to this transport class.
      if (announceTimer && radioOn && announceClass(activeTransport) === f.cls) {
        startAnnounceTimer();
        log('info', `Announce cadence updated to ${mins} min (${f.cls.toUpperCase()})`);
      }
    });
  }
})();

// ---- Init ------------------------------------------------------------
updateAvatars();
initIdentity().then(() => (bridgeConfig ? bridgeAutoConnect() : wsReconnect.restore())).catch(e => log('err', 'Identity init: ' + e.message));
