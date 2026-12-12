// Restore an explicitly requested WebSocket connection, never background iOS.
//
// A hidden tab stays connected: desktop and Android browsers keep
// WebSockets open in background tabs (they only throttle timers), and a
// messaging client that drops off the network whenever its window isn't
// in front loses every message sent to it meanwhile (issue #23). We pause
// only when the page is really suspended — the Page Lifecycle `freeze`
// event, or `pagehide` into the back/forward cache — and reconnect on
// `resume` / `pageshow` / becoming visible if the socket died.
//
// iOS is the exception: it silently kills a backgrounded page's sockets,
// so there we still pause whenever the page is hidden and reconnect when
// it comes back.
'use strict';

function detectIOS(navigator) {
  const ua = String(navigator?.userAgent || '');
  // iPadOS 13+ reports itself as a Mac; touch support gives it away.
  return /iP(hone|ad|od)/.test(ua) ||
    (navigator?.platform === 'MacIntel' && Number(navigator?.maxTouchPoints) > 1);
}

export class ReconnectController {
  constructor({ connect, disconnect, isConnected, checkSession, onState,
    storage = globalThis.localStorage, document = globalThis.document, window = globalThis.window,
    navigator = globalThis.navigator, setTimer = (...args) => globalThis.setTimeout(...args),
    clearTimer = id => globalThis.clearTimeout(id), jitter = Math.random, now = Date.now,
    isIOS = detectIOS(navigator) }) {
    Object.assign(this, { connect, disconnect, isConnected, checkSession, onState, storage,
      document, window, navigator, setTimer, clearTimer, jitter, now, isIOS });
    this.wanted = false;
    this.connecting = false;
    this.authPaused = false;
    this.generation = 0;
    this.failures = 0;
    this.timer = null;
    this.connectedAt = null;
    this.suspended = false;   // page frozen or parked in the bfcache
    const wake = () => { this.suspended = false; this.resume(); };
    this.document.addEventListener('visibilitychange', () => {
      if (!this.document.hidden) wake();
      else if (this.isIOS) this.pause('paused');
    });
    this.document.addEventListener('freeze', () => { this.suspended = true; this.pause('paused'); });
    this.document.addEventListener('resume', wake);
    // A non-persisted pagehide is the page unloading; its socket goes with it.
    this.window.addEventListener('pagehide', (e) => {
      if (e?.persisted || this.isIOS) { this.suspended = !!e?.persisted; this.pause('paused'); }
    });
    this.window.addEventListener('pageshow', wake);
    this.window.addEventListener('offline', () => this.pause('offline'));
    this.window.addEventListener('online', () => this.resume());
  }

  usable() {
    if (this.suspended || this.navigator.onLine === false) return false;
    return !(this.isIOS && this.document.hidden);
  }

  persist() {
    // This flag is connection intent, never an authentication secret.
    try { this.storage.setItem('rlw.wsKeepConnected', this.wanted ? '1' : '0'); } catch (_) {}
  }

  restore() {
    try { if (this.storage.getItem('rlw.wsKeepConnected') === '1') return this.start(); } catch (_) {}
  }

  start() {
    this.wanted = true;
    this.persist();
    return this.resume();
  }

  stop() {
    this.wanted = false;
    this.persist();
    this.pause('disconnected');
  }

  pause(state) {
    this.generation++;
    if (this.timer !== null) this.clearTimer(this.timer);
    this.timer = null;
    this.connectedAt = null;
    this.failures = 0;
    if (this.wanted || state === 'disconnected') {
      Promise.resolve(this.disconnect()).catch(() => {});
      this.onState(state);
    }
  }

  resume() {
    if (!this.wanted) return;
    if (!this.usable()) { this.pause(this.navigator.onLine === false ? 'offline' : 'paused'); return; }
    this.authPaused = false;
    if (this.timer !== null) this.clearTimer(this.timer);
    this.timer = null;
    if (!this.isConnected()) return this.run();
  }

  lost() {
    // An upgrade followed immediately by a backend failure is not recovery.
    if (this.connectedAt !== null && this.now() - this.connectedAt >= 10000) this.failures = 0;
    this.connectedAt = null;
    if (!this.connecting) this.schedule();
  }

  schedule(immediate = false) {
    if (!this.wanted || !this.usable() || this.authPaused || this.timer !== null) return;
    const delay = immediate ? 0 : Math.min(60000, 1000 * 2 ** Math.min(this.failures++, 6)) + Math.floor(this.jitter() * 300);
    this.onState('retry', Math.ceil(delay / 1000));
    this.timer = this.setTimer(() => { this.timer = null; this.run(); }, delay);
  }

  async run() {
    if (this.connecting || !this.wanted || !this.usable() || this.isConnected()) return;
    const generation = this.generation;
    const current = () => generation === this.generation && this.wanted && this.usable();
    this.connecting = true;
    let failed = false;
    try {
      if (!await this.checkSession()) {
        if (current()) { this.authPaused = true; this.onState('authentication'); }
        return;
      }
      if (!current()) return;
      this.onState('connecting');
      const connected = await this.connect();
      if (!current()) return;
      if (connected && this.isConnected()) {
        this.connectedAt = this.now();
        this.onState('connected');
      } else failed = true;
    } catch (_) {
      if (current()) failed = true;
    } finally {
      this.connecting = false;
      if (current() && failed) this.schedule();
      else if (generation !== this.generation && this.wanted && this.usable() && !this.isConnected()) this.schedule(true);
    }
  }
}
