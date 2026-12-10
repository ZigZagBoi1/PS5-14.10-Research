/*
 * Independent double-validation of the cold-boot slide dataset (2026-12-10).
 * Re-extracts the raw POC_OUT hexes from BOTH host logs, decodes every canonical
 * offset mechanically, and computes per-boot deltas with BigInt. No hand-decoding.
 * Run: node tools/tests/validate_slides.js
 */
'use strict';
const fs = require('fs');

const LOGS = {
  night: process.env.TEMP + '\\galb_run2.log',   // warm console (2026-12-09 night, pid 217/218/219)
  cold1_2: process.env.TEMP + '\\galb_run3.log' // cold boots #1 and #2 (2026-12-10 morning)
};

function parseRuns(path) {
  // Beacons arrive OUT OF ORDER (async buffering). A probe run emits one rep_108 and
  // one rep_148 (plus 0c8/188) in a near-adjacent burst. Pair them by proximity:
  // a rep_108 opens a pair; the NEXT rep_148 before another rep_108 closes it.
  const pairs = [];
  let open = null;
  for (const line of fs.readFileSync(path, 'utf8').split('\n')) {
    const r108 = line.match(/POC_OUT tag=rep_108\|.*\|hex=([0-9a-f]+)/);
    if (r108) { if (open) pairs.push(open); open = { rep108: r108[1], rep148: null }; continue; }
    const r148 = line.match(/POC_OUT tag=rep_148\|.*\|hex=([0-9a-f]+)/);
    if (r148 && open && !open.rep148) { open.rep148 = r148[1]; pairs.push(open); open = null; continue; }
  }
  if (open && open.rep148) pairs.push(open);
  return pairs.filter(p => p.rep108 && p.rep148);
}

function qwordAt(hex, byteOffset) {
  const s = hex.substr(byteOffset * 2, 16);
  const b = s.match(/../g).reverse().join('');
  return BigInt('0x' + b);
}

// canonical offsets, relative to the reply buffer:
// +0x108, +0x110, +0x138 live in the rep_108 window (window base = reply+0x108)
// +0x148, +0x170, +0x180 live in the rep_148 window (window base = reply+0x148)
function decode(run) {
  return {
    verdict: run.verdict,
    p108: qwordAt(run.rep108, 0x00),
    p110: qwordAt(run.rep108, 0x08),
    p138: qwordAt(run.rep108, 0x30),
    p148: qwordAt(run.rep148, 0x00),
    p170: qwordAt(run.rep148, 0x28),
    p180: qwordAt(run.rep148, 0x38)
  };
}

const all = [];
for (const [name, path] of Object.entries(LOGS)) {
  const runs = parseRuns(path);
  console.log(`${name}: ${runs.length} probe burst(s) extracted`);
  for (const r of runs) all.push(decode(r));
}

// dedupe consecutive identical boots (same canonical triple = same console boot)
const boots = [];
for (const d of all) {
  const last = boots[boots.length - 1];
  if (!last || last.p110 !== d.p110 || last.p138 !== d.p138 || last.p170 !== d.p170) boots.push(d);
}
console.log(`\ndistinct console boots: ${boots.length}\n`);

const hex = v => '0x' + v.toString(16);
console.log('boot | verdict | +0x110 | +0x138 | +0x170 | low16 (110/138/170) | +0x180 | 180-108 delta');
for (let i = 0; i < boots.length; i++) {
  const b = boots[i];
  console.log(`#${i} | ${b.verdict} | ${hex(b.p110)} | ${hex(b.p138)} | ${hex(b.p170)} | ` +
    `${(b.p110 & 0xffffn).toString(16)}/${(b.p138 & 0xffffn).toString(16)}/${(b.p170 & 0xffffn).toString(16)} | ` +
    `${hex(b.p180)} | ${hex(b.p180 - b.p108)}`);
}

console.log('\nper-boot slide deltas (110 / 138 / 170) — uniform check:');
for (let i = 1; i < boots.length; i++) {
  const a = boots[i - 1], b = boots[i];
  const d110 = b.p110 - a.p110, d138 = b.p138 - a.p138, d170 = b.p170 - a.p170;
  const uniform = (d110 === d138 && d138 === d170) ? 'UNIFORM' : 'DIVERGENT';
  console.log(`boot#${i - 1} -> boot#${i}: ${hex(d110)} / ${hex(d138)} / ${hex(d170)}  => ${uniform}`);
}

console.log('\nlow16 preservation across all boots:');
const l16 = boots.map(b => [b.p110 & 0xffffn, b.p138 & 0xffffn, b.p170 & 0xffffn]);
const ok = l16.every(t => t[0] === l16[0][0] && t[1] === l16[0][1] && t[2] === l16[0][2]);
console.log(`all boots share low16 ${l16[0].map(x => x.toString(16)).join('/')}: ${ok ? 'YES' : 'NO'}`);
