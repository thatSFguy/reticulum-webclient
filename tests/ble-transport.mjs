// Web Bluetooth transport: the link often drops while it is being opened.
import assert from 'node:assert/strict';
import test from 'node:test';
import { BleTransport } from '../js/ble-transport.js';

const drop = () => new DOMException('GATT Server is disconnected. Cannot retrieve services.', 'NetworkError');

// A device whose first connections fail as listed: 'link' | 'service' | 'notify' | an Error.
class FakeDevice extends EventTarget {
  constructor(failures = []) {
    super(); this.name = 'RNode Test'; this.id = 'x'; this.failures = failures; this.opened = 0; this.released = 0;
    const dev = this;
    this.gatt = { connected: false,
      async connect() { dev.opened++; dev.fail = dev.failures.shift(); if (dev.fail === 'link') throw drop(); this.connected = true; return this; },
      disconnect() { dev.released++; if (this.connected) dev.lose(); },
      async getPrimaryService() {
        if (dev.fail instanceof Error) throw dev.fail;
        if (dev.fail === 'service') { dev.lose(); throw drop(); }
        return { getCharacteristic: async uuid => dev.char = Object.assign(new EventTarget(), { uuid, startNotifications: async () => {
          if (dev.hold) await dev.hold; if (dev.fail === 'notify') dev.lose(); } }) }; } };
  }
  lose() { this.gatt.connected = false; this.dispatchEvent(new Event('gattserverdisconnected')); }
}
function setup(failures) {
  const device = new FakeDevice(failures), t = new BleTransport({ retryDelayMs: 1 }), seen = { prompts: 0, lost: 0, log: [] };
  Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { bluetooth: { requestDevice: async () => { seen.prompts++; return device; } } } });
  t._onDisconnect = () => seen.lost++; t._onLog = m => seen.log.push(m);
  return { device, t, seen };
}

test('drops while connecting are retried and stay quiet; a later drop is reported once', async () => {
  const { device, t, seen } = setup(['link', 'service', 'notify']);
  await t.connect();
  assert.equal(t.connected, true); assert.equal(device.opened, 4); assert.equal(seen.prompts, 1); assert.equal(seen.lost, 0);
  let got; t._onReceive = b => { got = [...b]; };
  device.char.value = { buffer: new Uint8Array([1, 2]).buffer }; device.char.dispatchEvent(new Event('characteristicvaluechanged'));
  assert.deepEqual(got, [1, 2], 'data arrives over the last attempt');
  device.lose();
  assert.equal(seen.lost, 1); assert.equal(t.connected, false);
  assert.equal(seen.log.filter(m => m === 'BLE disconnected').length, 1);
});

test('reconnecting to the same device does not pile up disconnect reports', async () => {
  const { device, t, seen } = setup();
  for (let i = 1; i <= 3; i++) { await t.connect(); device.lose(); assert.equal(seen.lost, i); }
});

test('it gives up after four drops, says the pairing is likely stale, and releases the link', async () => {
  const { device, t } = setup(Array(9).fill('service'));
  await assert.rejects(t.connect(), (e) => e.stalePairing === true && /pairing is stale/.test(e.message) && /Cannot retrieve services/.test(e.cause.message));
  assert.equal(device.opened, 4); assert.equal(device.gatt.connected, false); assert.equal(t.connected, false);
});

test('errors that a retry cannot cure are not retried, and the link is released', async () => {
  for (const e of [new DOMException('Authentication failed.', 'NetworkError'), new DOMException('No Services found', 'NotFoundError')]) {
    const { device, t } = setup([e]);
    await assert.rejects(t.connect(), x => x === e);
    assert.equal(device.opened, 1); assert.equal(device.released, 1); assert.equal(device.gatt.connected, false);
  }
});

test('disconnect during connecting cancels it and starts no new attempt', async () => {
  const { device, t, seen } = setup();
  let go; device.hold = new Promise(r => { go = r; });
  const pending = assert.rejects(t.connect(), /cancelled/);
  while (!device.char) await new Promise(r => setTimeout(r, 1));
  await t.disconnect(); go(); await pending;
  assert.equal(device.opened, 1); assert.equal(t.connected, false); assert.equal(seen.lost, 0);
});
