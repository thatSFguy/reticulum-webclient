// js/ble-transport.js — Web Bluetooth NUS (Nordic UART Service) transport.
//
// Provides a byte-stream interface over BLE GATT. Handles device
// discovery, connect/disconnect, notification subscription, and
// write chunking for the NUS TX characteristic.

'use strict';

const NUS_SERVICE_UUID = '6e400001-b5a3-f393-e0a9-e50e24dcca9e';
const NUS_TX_UUID      = '6e400002-b5a3-f393-e0a9-e50e24dcca9e'; // write (phone → device)
const NUS_RX_UUID      = '6e400003-b5a3-f393-e0a9-e50e24dcca9e'; // notify (device → phone)

// Right after a node restarts, and at random otherwise, the link often drops
// within a second of opening and holds on a later try. So opening it is tried
// this many times, with a growing pause, before the user is told it failed.
const CONNECT_ATTEMPTS = 4;
const RETRY_DELAY_MS = 500;

// Every attempt opened and then dropped: that is not a flaky link but a pairing
// the node no longer accepts (its keys and this computer's differ), which no
// retry cures. Say what to do instead of passing on the GATT error.
export const STALE_PAIRING_MESSAGE =
  'The node closed the Bluetooth link on every attempt. This usually means the pairing is stale. ' +
  'Remove the node in this device\'s Bluetooth settings, clear the node\'s pairings ' +
  '(`ble unbond` on an ALN node, or restart it), then connect again and enter the PIN.';

const wait = (ms) => new Promise(resolve => setTimeout(resolve, ms));

// A dropped link is worth another try. A refused or cancelled pairing is not:
// it would only bring the PIN prompt back.
function isLinkDrop(e) {
  return e?.name === 'NetworkError' && !/authenticat|pair/i.test(e.message || '');
}

export class BleTransport {
  constructor({ retryDelayMs = RETRY_DELAY_MS } = {}) {
    this._retryDelayMs = retryDelayMs;
    this._run = 0;       // bumped by connect() and disconnect(); a stale connect stops
    this._onNotify = (event) => {
      const value = new Uint8Array(event.target.value.buffer);
      if (this._onReceive) this._onReceive(value);
    };
    this.device = null;
    this.server = null;
    this.service = null;
    this.txChar = null;  // write to device
    this.rxChar = null;  // notifications from device
    this.mtu = 20;       // effective write size (MTU - 3), updated after connect
    this._onReceive = null;
    this._onDisconnect = null;
    this._onLog = null;
  }

  get connected() {
    return this.server !== null && this.server.connected;
  }

  _log(msg) {
    if (this._onLog) this._onLog(msg);
  }

  // Request a BLE device that advertises NUS, connect, and subscribe.
  async connect() {
    if (!navigator.bluetooth) {
      throw new Error('Web Bluetooth not supported in this browser');
    }

    this._log('Requesting BLE device with NUS service...');
    this.device = await navigator.bluetooth.requestDevice({
      filters: [{ services: [NUS_SERVICE_UUID] }],
      optionalServices: [NUS_SERVICE_UUID],
    });

    if (!this.device) throw new Error('No device selected');
    this._log(`Selected: ${this.device.name || 'unnamed'} (${this.device.id})`);

    const run = ++this._run;
    for (let attempt = 1; ; attempt++) {
      try {
        await this._open(this.device, run);
        break;
      } catch (e) {
        // Release the link: while it is open the node does not advertise, so
        // nothing could connect to it.
        this._release(this.device);
        if (run !== this._run) throw new Error('Connect cancelled');
        if (!isLinkDrop(e)) throw e;
        if (attempt >= CONNECT_ATTEMPTS) {
          const err = new Error(STALE_PAIRING_MESSAGE, { cause: e });
          err.stalePairing = true;
          throw err;
        }
        this._log(`BLE link dropped while connecting, trying again (${attempt + 1} of ${CONNECT_ATTEMPTS})...`);
        await wait(this._retryDelayMs * attempt);
        if (run !== this._run) throw new Error('Connect cancelled');
      }
    }
    this._log(`Connected to ${this.device.name || 'RNode'}`);
  }

  // One attempt: GATT link, NUS service, both characteristics, notifications.
  async _open(device, run) {
    this._log('Connecting GATT...');
    const server = await device.gatt.connect();

    this._log('Discovering NUS service...');
    const service = await server.getPrimaryService(NUS_SERVICE_UUID);
    const txChar = await service.getCharacteristic(NUS_TX_UUID);
    const rxChar = await service.getCharacteristic(NUS_RX_UUID);

    // Subscribe to notifications (device → phone)
    rxChar.addEventListener('characteristicvaluechanged', this._onNotify);
    await rxChar.startNotifications();
    if (run !== this._run) throw new Error('Connect cancelled');
    if (!server.connected) throw new DOMException('The link dropped after connecting.', 'NetworkError');

    Object.assign(this, { server, service, txChar, rxChar });

    // Only from here on is a drop "unexpected"; before, the attempt itself fails.
    // The browser hands out the same device object every time, so the listener
    // goes away with its connection.
    device.addEventListener('gattserverdisconnected', () => {
      this._log('BLE disconnected');
      this._cleanup();
      if (this._onDisconnect) this._onDisconnect();
    }, { once: true });
  }

  _release(device) {
    try { device.gatt.disconnect(); } catch (_) { /* already gone */ }
  }

  async disconnect() {
    this._run++;
    if (this.device && this.device.gatt.connected) {
      this.device.gatt.disconnect();
    }
    this._cleanup();
  }

  _cleanup() {
    this.server = null;
    this.service = null;
    this.txChar = null;
    this.rxChar = null;
  }

  // Write bytes to the device (phone → device via NUS TX characteristic).
  // Chunks data into MTU-sized pieces if needed.
  async write(data) {
    if (!this.txChar) throw new Error('Not connected');
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);

    // Write in chunks of MTU size. Web Bluetooth handles MTU
    // negotiation internally; writeValueWithoutResponse is limited
    // to the negotiated MTU - 3. Use 20 bytes as safe default.
    const chunkSize = this.mtu;
    for (let offset = 0; offset < bytes.length; offset += chunkSize) {
      const chunk = bytes.subarray(offset, Math.min(offset + chunkSize, bytes.length));
      await this.txChar.writeValueWithoutResponse(chunk);
    }
  }
}
