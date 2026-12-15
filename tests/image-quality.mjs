// Picture size tiers: the same budgets and ladders as the mobile app.
import assert from 'node:assert/strict';
import test from 'node:test';
import { IMAGE_TIERS, MAX_SINGLE_RESOURCE, compressToTier, fitWithin, tierBudgetLabel } from '../js/image-quality.js';

const tier = (id) => IMAGE_TIERS.find((t) => t.id === id);

test('the four tiers match the mobile app, largest first', () => {
  assert.deepEqual(IMAGE_TIERS.map((t) => t.label), ['Full', 'Medium', 'Small', 'Micro']);
  assert.deepEqual(IMAGE_TIERS.map(tierBudgetLabel), ['1 MB', '500 KB', '100 KB', '20 KB']);
  assert.deepEqual(tier('micro').steps, [[512, 60], [512, 40], [384, 25]]);
  assert.deepEqual(tier('full').steps[0], [2560, 92]);
});

test('Full leaves room for the LXMF envelope inside one Resource segment', () => {
  assert.ok(tier('full').budget + 16 * 1024 <= MAX_SINGLE_RESOURCE);
});

test('fitWithin keeps the aspect ratio and never enlarges', () => {
  assert.deepEqual(fitWithin(4000, 3000, 512), { width: 512, height: 384 });
  assert.deepEqual(fitWithin(3000, 4000, 512), { width: 384, height: 512 });
  assert.deepEqual(fitWithin(300, 200, 512), { width: 300, height: 200 });
});

test('the first rung within budget is used', async () => {
  const calls = [];
  // Size grows with pixels and quality, like a real encoder.
  const encode = async (w, h, q) => { calls.push([w, h, q]); return { size: Math.round(w * h * q / 1000) }; };
  const r = await compressToTier(4000, 3000, tier('micro'), encode);
  // 512x384 q60 = 11796 bytes, inside 20 KB.
  assert.deepEqual(calls, [[512, 384, 60]]);
  assert.equal(r.quality, 60);
});

test('it walks down the ladder, and gives up after the last rung', async () => {
  const calls = [];
  const huge = async (w, h, q) => { calls.push(q); return { size: 10 * 1024 * 1024 }; };
  assert.equal(await compressToTier(4000, 3000, tier('small'), huge), null);
  assert.deepEqual(calls, [70, 55, 45, 35]);
});
