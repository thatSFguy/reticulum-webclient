import assert from 'node:assert/strict';
import test from 'node:test';
import { ReconnectController } from '../js/reconnect.js';

function fixture({ remembered = false, session = true, isIOS = false } = {}) {
  const document = new EventTarget(); document.hidden = false;
  const window = new EventTarget();
  const navigator = { onLine: true };
  const saved = new Map(remembered ? [['rlw.wsKeepConnected', '1']] : []);
  const timers = new Map(); let nextTimer = 0;
  const state = { connects: 0, disconnects: 0, connected: false, session, fail: false, states: [], time: 0 };
  const controller = new ReconnectController({
    connect: async () => { state.connects++; state.connected = !state.fail; return state.connected; },
    disconnect: () => { state.disconnects++; state.connected = false; },
    isConnected: () => state.connected,
    checkSession: async () => state.session,
    onState: (name, delay) => state.states.push([name, delay]),
    storage: { getItem: key => saved.get(key), setItem: (key, value) => saved.set(key, value) },
    document, window, navigator, jitter: () => 0, now: () => state.time,
    setTimer: (fn, delay) => { const id = ++nextTimer; timers.set(id, { fn, delay }); return id; },
    clearTimer: id => timers.delete(id), isIOS,
  });
  return { controller, state, document, window, navigator, saved, timers };
}
const flush = async () => { for (let i = 0; i < 8; i++) await Promise.resolve(); };

test('refresh restores only a previously requested connection', async () => {
  const fresh = fixture(); await fresh.controller.restore();
  assert.equal(fresh.state.connects, 0);
  const remembered = fixture({ remembered: true }); await remembered.controller.restore();
  assert.equal(remembered.state.connects, 1);
  assert.ok(remembered.state.connected);
});

test('desktop: a hidden tab stays connected (issue #23)', async () => {
  const f = fixture(); await f.controller.start();
  f.document.hidden = true; f.document.dispatchEvent(new Event('visibilitychange'));
  assert.ok(f.state.connected);
  assert.equal(f.state.disconnects, 0);
  // A socket that drops while hidden is retried, not left down.
  f.state.connected = false; f.controller.lost();
  assert.equal(f.timers.size, 1);
  const [id, timer] = [...f.timers][0]; f.timers.delete(id); timer.fn(); await flush();
  assert.ok(f.state.connected);
  f.document.hidden = false; f.document.dispatchEvent(new Event('visibilitychange')); await flush();
  assert.equal(f.state.connects, 2);
});

test('freeze pauses without retries; resume reconnects', async () => {
  const f = fixture(); await f.controller.start();
  f.document.dispatchEvent(new Event('freeze'));
  assert.equal(f.state.connected, false);
  f.state.connected = false; f.controller.lost();
  assert.equal(f.timers.size, 0);
  f.document.dispatchEvent(new Event('resume')); await flush();
  assert.equal(f.state.connects, 2);
  assert.ok(f.state.connected);
});

test('bfcache pagehide pauses; plain unload pagehide does not', async () => {
  const f = fixture(); await f.controller.start();
  const unload = new Event('pagehide'); unload.persisted = false;
  f.window.dispatchEvent(unload);
  assert.equal(f.state.disconnects, 0);
  const cached = new Event('pagehide'); cached.persisted = true;
  f.window.dispatchEvent(cached);
  assert.equal(f.state.connected, false);
  f.window.dispatchEvent(new Event('pageshow')); await flush();
  assert.ok(f.state.connected);
});

test('iOS: locking pauses without retries; returning reconnects once', async () => {
  const f = fixture({ isIOS: true }); await f.controller.start();
  f.document.hidden = true; f.document.dispatchEvent(new Event('visibilitychange'));
  assert.equal(f.state.connected, false);
  assert.equal(f.timers.size, 0);
  f.document.hidden = false; f.document.dispatchEvent(new Event('visibilitychange'));
  f.window.dispatchEvent(new Event('pageshow'));
  await flush();
  assert.equal(f.state.connects, 2);
  assert.ok(f.state.connected);
});

test('manual Disconnect stays disconnected through resume and refresh', async () => {
  const f = fixture(); await f.controller.start(); f.controller.stop();
  f.window.dispatchEvent(new Event('pageshow'));
  await f.controller.restore(); await flush();
  assert.equal(f.state.connects, 1);
  assert.equal(f.saved.get('rlw.wsKeepConnected'), '0');
  assert.equal(f.timers.size, 0);
});

test('network failures use bounded exponential backoff', async () => {
  const f = fixture(); f.state.fail = true; await f.controller.start();
  for (const delay of [1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000]) {
    assert.equal(f.timers.size, 1);
    const [id, timer] = [...f.timers][0];
    assert.equal(timer.delay, delay);
    f.timers.delete(id); timer.fn(); await flush();
  }
  f.controller.stop(); assert.equal(f.timers.size, 0);
});

test('offline waits for online instead of retrying', async () => {
  const f = fixture(); f.navigator.onLine = false; await f.controller.start();
  assert.equal(f.state.connects, 0);
  assert.equal(f.timers.size, 0);
  f.navigator.onLine = true; f.window.dispatchEvent(new Event('online')); await flush();
  assert.equal(f.state.connects, 1);
});

test('rapid open/close flapping keeps backing off until a connection is stable', async () => {
  const f = fixture(); await f.controller.start();
  for (const delay of [1000, 2000, 4000]) {
    f.state.connected = false; f.controller.lost();
    const [id, timer] = [...f.timers][0]; assert.equal(timer.delay, delay);
    f.timers.delete(id); timer.fn(); await flush();
  }
  f.state.time += 10000; f.state.connected = false; f.controller.lost();
  assert.equal([...f.timers.values()][0].delay, 1000);
  f.controller.stop();
});

test('expired login requests a single sign-in, not repeated authentication attempts', async () => {
  const f = fixture({ session: false }); await f.controller.start();
  assert.equal(f.state.connects, 0);
  assert.equal(f.timers.size, 0);
  assert.ok(f.state.states.some(([name]) => name === 'authentication'));
  f.state.session = true; await f.controller.resume();
  assert.equal(f.state.connects, 1);
});

test('a late session check cannot connect after manual disconnect', async () => {
  const f = fixture(); let resolve;
  f.controller.checkSession = () => new Promise(done => { resolve = done; });
  const pending = f.controller.start(); f.controller.stop(); resolve(true); await pending;
  assert.equal(f.state.connects, 0);
  assert.equal(f.timers.size, 0);
});
