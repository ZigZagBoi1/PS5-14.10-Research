/*
 * kills_census.js -- recount the 14.10 "kills" slots against the SIG_IGN re-probes.
 * Reads three upstream files (via git show upstream/master:<path>) and joins them by number.
 *   findings/SYSENT_PRESENCE_14_10.md        -- the six-zero sweep (result, status)
 *   findings/ARG1_CLASSES_BSD_14_10.md       -- arg1 sweep 1..531
 *   findings/ARG1_CLASSES_14_10.md           -- arg1 sweep 532..676
 * A "kills" slot counts as RESOLVED if a later sweep recorded ENOSYS(78) for it, as
 * UNRESOLVED otherwise. Output: the unresolved list, which is the only set worth a boot.
 *
 * usage: node kills_census.js
 */
'use strict';
const { execFileSync } = require('child_process');
const ROOT = 'C:/Users/renat/Projects/PS5-14.10-Research';
const show = p => execFileSync('git', ['show', 'upstream/master:' + p], { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 << 20 });

/* --- row parser: | n | name | result | status | ... --- */
function rows(text) {
  const out = new Map();
  for (const m of text.matchAll(/^\|\s*(\d+)\s*\|\s*([^|]*)\|\s*([^|]*)\|\s*([^|]*)\|/gm)) {
    const n = Number(m[1]);
    if (!out.has(n)) out.set(n, { n, name: m[2].trim(), col3: m[3].trim(), col4: m[4].trim() });
  }
  return out;
}
const presence = rows(show('findings/SYSENT_PRESENCE_14_10.md'));
const bsd = rows(show('findings/ARG1_CLASSES_BSD_14_10.md'));
const sony = rows(show('findings/ARG1_CLASSES_14_10.md'));

const kills = [...presence.values()].filter(r => r.col4 === 'kills');
console.log('presence rows: ' + presence.size + '   kills: ' + kills.length);

const byBand = { le676: 0, gt676: 0 };
for (const k of kills) byBand[k.n <= 676 ? 'le676' : 'gt676']++;
console.log('  at or below 676: ' + byBand.le676 + '   above 676: ' + byBand.gt676 + '  (the file retires 677+ as ENOSYS under SIG_IGN, L715-719)');

/* --- did a later sweep record ENOSYS for this number? --- */
const ENOSYS = /ENOSYS|errno\s*=?\s*78|\b78\b/;
function resolvedBy(n) {
  for (const tbl of [bsd, sony]) {
    const r = tbl.get(n);
    if (!r) continue;
    const blob = r.col3 + ' ' + r.col4;
    if (ENOSYS.test(blob)) return 'ENOSYS';
  }
  return null;
}

const unresolved = [];
let enosys = 0;
for (const k of kills) {
  if (k.n > 676) { enosys++; continue; }               // retired by the presence file itself
  const r = resolvedBy(k.n);
  if (r === 'ENOSYS') enosys++;
  else unresolved.push(k);
}
console.log('\nkills already explained as ENOSYS: ' + enosys);
console.log('kills NOT yet explained (<= 676, no ENOSYS row found by this join): ' + unresolved.length);
const named = unresolved.filter(k => !/^`?#\d+`?$/.test(k.name));
console.log('  of which named: ' + named.length + '   placeholder (#NNN): ' + (unresolved.length - named.length));
console.log('\nnumber  name                         arg1 row found?');
for (const k of unresolved.sort((a, b) => a.n - b.n)) {
  const r = bsd.get(k.n) || sony.get(k.n);
  console.log(String(k.n).padStart(6) + '  ' + k.name.padEnd(26) + '  ' + (r ? ('yes: ' + (r.col3 + ' / ' + r.col4).slice(0, 44)) : 'no'));
}
console.log('\nNOTE: this join reads two files by regex. Where it says "no row found", the number may');
console.log('still be covered in a capture under details/ -- treat the list as the START of a check,');
console.log('not as proof that the slot was never re-probed.');
