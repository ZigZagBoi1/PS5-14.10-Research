/*
 * Offline dry-run of the p575b mw=2 block (no console needed).
 *
 * Extracts the REAL `mw=2` block from the probe source and executes it
 * inside a harness that simulates the engine side of the deal:
 *   - style-read (qA/__readStyle) returns a fixed FO head template
 *   - Array.from(document.fonts) iterates faces; for the LANE face the
 *     simulator follows the planted m_wrapper slot (+0x68) -> fake impl
 *     -> m_ptr, then executes the devirtualized ref() = ++u32@ (m_ptr+0)
 *     with refCountIncrement = 2 (14.10 measured). Poison m_ptr kills.
 *
 * Verifies:
 *   CTRL: no plant -> no increment, CTRL-n=2
 *   A:    lane rc word moves by +2 -> scan finds it -> DELTA=2 ->
 *         REFCOUNT-INCREMENT-CONFIRMED beacon, correct planted geometry
 *   B:    poison m_ptr -> simulated death -> no B-AFTER beacon
 *   C:    only reached when A is silent (NOMOVE path)
 *
 * Run: node tools/tests/test_mw2_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const PROBE = path.resolve(__dirname, '../../probes/phase13_webkit/p575b-canvas-oracle-synth.html');
const html = fs.readFileSync(PROBE, 'utf8');

/* --- extract the real mw=2 block from the probe --- */
const startAnchor = "if(qint('mw',0)===2){";
const endAnchor = '/* ==== JSC ARGS-CHANNEL TEST';
const s = html.indexOf(startAnchor);
if (s < 0) { console.error('FAIL: mw=2 block not found in probe'); process.exit(1); }
const e = html.indexOf(endAnchor, s);
if (e < 0) { console.error('FAIL: mw=2 end anchor not found'); process.exit(1); }
const block = html.slice(s, e);
if (!block.includes('F3-MW2-A-DELTA')) { console.error('FAIL: extracted block incomplete (no A-DELTA beacon)'); process.exit(1); }
console.log(`extracted mw=2 block: ${block.length} chars`);

/* --- helpers copied verbatim from the probe (lines 76-78) --- */
function put64(u, o, x) { for (var k = 0; k < 8; k++) { u[o + k] = Number((x >> BigInt(8 * k)) & 0xFFn); } }
function put32(u, o, x) { u[o] = x & 0xFF; u[o + 1] = (x >>> 8) & 0xFF; u[o + 2] = (x >>> 16) & 0xFF; u[o + 3] = (x >>> 24) & 0xFF; }
function hex(x) { return '0x' + x.toString(16); }

/* --- mock environment --- */
const beacons = [];
const bs = m => { beacons.push(m); };

const SELF = 0x1000010000n;
const FO = 0x1000020000n;

/* 4 sprayed buffers; buffer index 2 is the lane (the sim knows) */
const snap = new Uint8Array(192);
put64(snap, 0x68, 0x10000abcde0n); /* engine impl pointer in the snap */
put32(snap, 0x00, 5);
const bufs = [];
for (let i = 0; i < 4; i++) { const b = new Uint8Array(192); bufs.push([b]); }
const bufsL = bufs;
function restoreBufs() {
  for (var rci = 0; rci < bufsL.length; rci++) { var rcv = bufsL[rci][0]; if (!rcv) continue;
    for (var rcd = 0; rcd < 192; rcd++) rcv[rcd] = snap[rcd]; }
}

/* style-read mock: returns a fixed FO head (rc=5, vptr, ...) as hex */
const foHead = new Uint8Array(0x40);
put32(foHead, 0, 5);                       /* m_refCount = 5 */
put64(foHead, 8, 0x8370000000n);           /* vptr */
put64(foHead, 0x10, 0x1000030000n);        /* ScriptExecutionContext */
put64(foHead, 0x18, 0n);                   /* pendingActivity */
put64(foHead, 0x20, 0x8370001000n);        /* Client vptr */
const headHex = Buffer.from(foHead).toString('hex');
function qA() {}
const readStyle = () => headHex;

/* engine simulation: one wrapper() call per face; face #1 is the lane */
const REFCOUNT_INCREMENT = 2;
let simDead = false;
function engineFacePass(isLane) {
  if (!isLane) { return { family: 'other' }; }        /* the non-lane face wraps normally */
  if (simDead) { throw new Error('SIM-CRASH'); }
  /* the lane = bufs[2][0]; the engine reads its m_wrapper slot at +0x68 */
  const lane = bufs[2][0];
  const lo = lane[0x68] | (lane[0x69] << 8) | (lane[0x6a] << 16) | (lane[0x6b] << 24);
  const hi = lane[0x6c] | (lane[0x6d] << 8) | (lane[0x6e] << 16) | (lane[0x6f] << 24);
  const m_wrapper = (BigInt(hi) << 32n) | BigInt(lo >>> 0);
  if (m_wrapper === 0x10000abcde0n) { return { family: 'lane' }; }  /* engine's own impl: normal wrap, no touch */
  /* our fake impl: read m_ptr at impl+0x08 */
  const implOff = Number(m_wrapper - SELF);
  if (implOff < 0 || implOff + 16 > 192) { simDead = true; throw new Error('SIM-CRASH'); }
  const plo = lane[implOff + 8] | (lane[implOff + 9] << 8) | (lane[implOff + 10] << 16) | (lane[implOff + 11] << 24);
  const phi = lane[implOff + 12] | (lane[implOff + 13] << 8) | (lane[implOff + 14] << 16) | (lane[implOff + 15] << 24);
  const m_ptr = (BigInt(phi) << 32n) | BigInt(plo >>> 0);
  if (m_ptr === 0x400000000000n) { simDead = true; throw new Error('SIM-CRASH'); } /* poison deref */
  if (m_ptr === 0n) { return { family: 'lane' }; }                           /* null: skipped silently */
  /* devirtualized FontFace::ref(): ++m_refCount at m_ptr+0 */
  const tgtOff = Number(m_ptr - SELF);
  if (tgtOff < 0 || tgtOff + 4 > 192) { simDead = true; throw new Error('SIM-CRASH'); }
  const cur = (lane[tgtOff] | (lane[tgtOff+1] << 8) | (lane[tgtOff+2] << 16) | (lane[tgtOff+3] << 24)) >>> 0;
  put32(lane, tgtOff, cur + REFCOUNT_INCREMENT);
  return { family: 'lane' };
}
const fakeFontsSet = {
  size: 2,
  add() {},
  has() { return true; },
  [Symbol.iterator]() {
    let i = 0;
    return { next() {
      if (i >= fakeFontsSet.size) return { done: true };
      i++;
      return { done: false, value: engineFacePass(i === 1) };
    } };
  }
};
const document = { fonts: fakeFontsSet };
const faces = [{ family: 'zz0', status: 'unloaded' }];
const window = { __F1: { FO: FO, zi: 0, fam: 'zz0' }, __readStyle: readStyle };
function qint(n, d) { return n === 'mw' ? 2 : d; }
const setTimeout = () => {};

/* --- run the real block with the mock deps --- */
const fn = new Function(
  'bs', 'qint', 'put32', 'put64', 'hex', 'bufsL', 'selfL', 'restoreBufs',
  'qA', 'window', 'faces', 'document', 'setTimeout',
  block + '\n'
);
fn(bs, qint, put32, put64, hex, bufsL, SELF, restoreBufs, qA, window, faces, document, setTimeout);

/* --- assertions --- */
function must(tag) {
  const hit = beacons.some(b => b.includes(tag));
  console.log((hit ? 'PASS' : 'FAIL') + ': ' + tag);
  return hit;
}
let ok = true;
ok = must('F3-MW2-HEAD-rc=5') && ok;
ok = must('F3-MW2-ADD-true') && ok;
ok = must('F3-MW2-CTRL-n=2') && ok;
ok = must('F3-MW2-A-PLANTED') && ok;
ok = must('F3-MW2-A-AFTER-ITER-n=2') && ok;
ok = must('F3-MW2-A-RCBUF-q=2-rc=7') && ok;          /* lane is buf 2, rc 5+2=7 */
ok = must('F3-MW2-A-DELTA=2-REFCOUNT-INCREMENT-CONFIRMED') && ok;
ok = must('F3-MW2-B-GO') && ok;
/* NOTE: a native crash from the poison deref cannot be simulated in Node
 * (the probe's try/catch would swallow a JS throw; a SIGSEGV would not).
 * On device the expected reading is: beacons stop at B-GO, no B-AFTER,
 * no liveness timers. Here we verify the poison PLANT geometry instead. */
const cRan = beacons.some(b => b.includes('F3-MW2-C-PLANTED'));
console.log((cRan ? 'FAIL' : 'PASS') + ': ARM C not reached (A succeeded)');
ok = !cRan && ok;
/* geometry: verify planted bytes on the lane */
const lane = bufs[2][0];
const slot = (BigInt(lane[0x6f] << 24 | lane[0x6e] << 16 | lane[0x6d] << 8 | lane[0x6c]) << 32n) | BigInt((lane[0x6b] << 24 | lane[0x6a] << 16 | lane[0x69] << 8 | lane[0x68]) >>> 0);
console.log((slot === SELF + 0xA0n ? 'PASS' : 'FAIL') + ': m_wrapper slot +0x68 = SELF+0xA0 (was ' + hex(slot) + ')');
ok = (slot === SELF + 0xA0n) && ok;
const implRC = (lane[0xA0] | (lane[0xA1] << 8) | (lane[0xA2] << 16) | (lane[0xA3] << 24)) >>> 0;
console.log((implRC === 0x1000 ? 'PASS' : 'FAIL') + ': fake impl rc = 0x1000 (got 0x' + implRC.toString(16) + ')');
ok = (implRC === 0x1000) && ok;
/* poison geometry (last plant = ARM B): m_ptr at impl+0x08 must be 0x400000000000 */
const pLO = (lane[0xA8] | (lane[0xA9] << 8) | (lane[0xAA] << 16) | (lane[0xAB] << 24)) >>> 0;
const pHI = (lane[0xAC] | (lane[0xAD] << 8) | (lane[0xAE] << 16) | (lane[0xAF] << 24)) >>> 0;
const poisonPtr = (BigInt(pHI) << 32n) | BigInt(pLO);
console.log((poisonPtr === 0x400000000000n ? 'PASS' : 'FAIL') + ': ARM B poison m_ptr = 0x400000000000 (got ' + hex(poisonPtr) + ')');
ok = (poisonPtr === 0x400000000000n) && ok;

console.log('\n--- beacon trace ---');
beacons.forEach(b => console.log('  ' + b));
console.log(ok ? '\nALL PASS' : '\nFAILURES PRESENT');
process.exit(ok ? 0 : 1);
