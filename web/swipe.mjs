// Swipe-to-send decisions, as pure functions (no DOM), so they can be unit
// tested with `node --test 'web/*.test.mjs'`. app.js feeds them pointer data.

export const SEND_FRACTION = 0.35; // release above 35% of the window height sends
export const FLICK_SPEED = 0.8;    // px/ms upward over the last FLICK_WINDOW ms also sends
export const FLICK_WINDOW = 100;   // ms
export const MIN_FLICK = 20;       // px: shorter moves are never a flick (a click's twitch)

// upwardSpeed returns the pointer's upward speed in px/ms over the last
// FLICK_WINDOW ms of samples ([{t, y}], oldest first). Negative = downward.
export function upwardSpeed(samples) {
  if (!samples || samples.length < 2) return 0;
  const last = samples[samples.length - 1];
  let first = last;
  for (const s of samples) {
    if (s.t >= last.t - FLICK_WINDOW) { first = s; break; }
  }
  const dt = last.t - first.t;
  if (dt <= 0) return 0;
  return (first.y - last.y) / dt; // screen y grows downward
}

// pickTarget returns the id of the target ([{id, x}], x = bubble centre)
// horizontally nearest to x, or null when there are none.
export function pickTarget(targets, x) {
  let best = null, bestD = Infinity;
  for (const t of targets) {
    const d = Math.abs(t.x - x);
    if (d < bestD) { best = t.id; bestD = d; }
  }
  return best;
}

// decide says what releasing the card means:
//   blocked - no paired device to send to
//   cancel  - released below where the drag started
//   send    - far enough up, or flicked up fast enough (target = device id)
//   back    - otherwise: spring back, nothing sent
export function decide({ startY, endY, height, samples, targets, x }) {
  if (!targets || targets.length === 0) return { action: 'blocked', target: null };
  if (endY > startY) return { action: 'cancel', target: null };
  const travel = startY - endY;
  const far = height > 0 && travel >= SEND_FRACTION * height;
  const flick = travel >= MIN_FLICK && upwardSpeed(samples) >= FLICK_SPEED;
  if (far || flick) return { action: 'send', target: pickTarget(targets, x) };
  return { action: 'back', target: null };
}

// progress of the drag toward the send threshold, 0..1 (for scaling the
// card and brightening the target's glow).
export function dragProgress(startY, y, height) {
  if (height <= 0) return 0;
  return Math.max(0, Math.min(1, (startY - y) / (SEND_FRACTION * height)));
}
