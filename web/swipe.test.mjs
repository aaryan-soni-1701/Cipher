// Run with: node --test 'web/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decide, pickTarget, upwardSpeed, SEND_FRACTION, FLICK_SPEED, MIN_FLICK } from './swipe.mjs';

const H = 1000; // window height
const one = [{ id: 'a', x: 500 }];
const three = [{ id: 'a', x: 200 }, { id: 'b', x: 500 }, { id: 'c', x: 800 }];

// A slow, steady drag: 0.1 px/ms upward.
function slow(fromY, toY) {
  const s = [];
  for (let y = fromY, t = 0; y >= toY; y -= 10, t += 100) s.push({ t, y });
  return s;
}

test('drag past 35% of the height sends', () => {
  const r = decide({ startY: 900, endY: 900 - SEND_FRACTION * H - 1, height: H, samples: slow(900, 549), targets: one, x: 500 });
  assert.equal(r.action, 'send');
  assert.equal(r.target, 'a');
});

test('slow drag below the threshold springs back', () => {
  const r = decide({ startY: 900, endY: 700, height: H, samples: slow(900, 700), targets: one, x: 500 });
  assert.equal(r.action, 'back');
});

test('a fast upward flick sends even if short', () => {
  const samples = [{ t: 0, y: 900 }, { t: 50, y: 880 }, { t: 100, y: 800 }];
  assert.ok(upwardSpeed(samples) >= FLICK_SPEED);
  const r = decide({ startY: 900, endY: 800, height: H, samples, targets: one, x: 500 });
  assert.equal(r.action, 'send');
});

test('a tiny twitch is not a flick', () => {
  const samples = [{ t: 0, y: 900 }, { t: 5, y: 900 - (MIN_FLICK - 1) }];
  const r = decide({ startY: 900, endY: 900 - (MIN_FLICK - 1), height: H, samples, targets: one, x: 500 });
  assert.equal(r.action, 'back');
});

test('speed counts only the last ~100 ms', () => {
  // Fast at first, then the pointer stops for 200 ms before release.
  const samples = [{ t: 0, y: 900 }, { t: 50, y: 800 }, { t: 250, y: 800 }];
  assert.ok(upwardSpeed(samples) < FLICK_SPEED);
  const r = decide({ startY: 900, endY: 800, height: H, samples, targets: one, x: 500 });
  assert.equal(r.action, 'back');
});

test('a downward flick never sends', () => {
  const samples = [{ t: 0, y: 500 }, { t: 50, y: 600 }];
  assert.ok(upwardSpeed(samples) < 0);
});

test('released below the start point cancels, even after going high', () => {
  const r = decide({ startY: 900, endY: 905, height: H, samples: slow(900, 300).concat([{ t: 9e3, y: 905 }]), targets: one, x: 500 });
  assert.equal(r.action, 'cancel');
});

test('no paired device blocks the swipe', () => {
  const r = decide({ startY: 900, endY: 100, height: H, samples: slow(900, 100), targets: [], x: 500 });
  assert.equal(r.action, 'blocked');
});

test('one device: straight up goes to it wherever released', () => {
  assert.equal(pickTarget(one, 0), 'a');
  assert.equal(pickTarget(one, 9999), 'a');
});

test('several devices: the nearest bubble horizontally wins', () => {
  assert.equal(pickTarget(three, 210), 'a');
  assert.equal(pickTarget(three, 640), 'b');
  assert.equal(pickTarget(three, 660), 'c');
  assert.equal(pickTarget(three, -50), 'a');
  assert.equal(pickTarget(three, 5000), 'c');
  const r = decide({ startY: 900, endY: 100, height: H, samples: slow(900, 100), targets: three, x: 790 });
  assert.equal(r.target, 'c');
});

test('bad input is handled', () => {
  assert.equal(upwardSpeed([]), 0);
  assert.equal(upwardSpeed([{ t: 0, y: 1 }]), 0);
  assert.equal(upwardSpeed([{ t: 5, y: 100 }, { t: 5, y: 0 }]), 0); // no time passed
  assert.equal(pickTarget([], 1), null);
  assert.equal(decide({ startY: 900, endY: 100, height: 0, samples: [], targets: one, x: 0 }).action, 'back');
});
