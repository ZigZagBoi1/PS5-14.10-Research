/*
 * verify_1400_five.js -- mechanically verify the FIVE 14.00 boots posted on #357
 * (sanechkin79, comments 7612318378 and 7621281071): every SHA-256, every header, the
 * canonical qwords, the echo boundary, and the per-boot slide.
 * Hex comes straight from the GitHub API. The second comment embeds its code fences with
 * LITERAL backslash-n sequences, so blocks are matched on their content only.
 *
 * usage: node tools/tests/verify_1400_five.js
 */
'use strict';
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const REPO = 'ZigZagBoi1/PS5-14.10-Research';
const body = id => execFileSync('gh', ['api', 'repos/' + REPO + '/issues/comments/' + id, '--jq', '.body'], { encoding: 'utf8' });

const sha = h => crypto.createHash('sha256').update(Buffer.from(h, 'hex')).digest('hex');
const u16 = (b, o) => b.readUInt16LE(o);
const u32 = (b, o) => b.readUInt32LE(o);
const q = (b, o) => '0x' + b.readBigUInt64LE(o).toString(16).padStart(16, '0');
const hex = (b, o, n) => b.slice(o, o + n).toString('hex');

const results = [];
const check = (tag, cond, detail) => { results.push(!!cond); console.log((cond ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined ? '  [' + detail + ']' : '')); };

/* ---------- collect hex blocks and the SHA-256 stated next to each ---------- */
function parse(text) {
  const out = [];
  // any run of >= 400 hex chars is a block; capture what follows it up to the next block
  const re = /([0-9a-f]{400,})/g;
  let m; const blocks = [];
  while ((m = re.exec(text))) blocks.push({ hex: m[1], at: m.index + m[1].length });
  for (let i = 0; i < blocks.length; i++) {
    const tail = text.slice(blocks[i].at, i + 1 < blocks.length ? blocks[i + 1].at - 400 : undefined);
    const s = /SHA-256[^0-9a-f]*([0-9a-f]{64})/.exec(tail);
    out.push({ hex: blocks[i].hex, sha: s ? s[1] : null });
  }
  return out;
}
const all = parse(body('7612318378')).concat(parse(body('7621281071')));
console.log('hex blocks found across both comments: ' + all.length + '  (' + all.map(b => b.hex.length / 2).join(', ') + ' bytes)');

const REQ = all[0];
// the second comment repeats boot A verbatim (same bytes, same SHA). Keep the FIRST copy of
// each distinct reply so the set is exactly the distinct boots, in posting order.
const seen = new Set(); const distinct = [];
for (const r of all.slice(1)) { if (seen.has(r.sha)) { console.log('duplicate reply block ignored (same SHA as an earlier boot): ' + r.sha.slice(0, 12)); continue; } seen.add(r.sha); distinct.push(r); }
const replies = distinct;
console.log('distinct replies: ' + replies.length);
const req = Buffer.from(REQ.hex, 'hex');

console.log('\n--- request (stated once; the comment says every boot sent the same) ---');
check('request is 496 bytes', req.length === 0x1f0, req.length);
check('request SHA-256 recomputes', sha(REQ.hex) === REQ.sha, REQ.sha ? sha(REQ.hex).slice(0, 16) + '...' : 'no SHA stated');
check('rtm_msglen 0x1f0, v5, RTM_GET, addrs 0x41, seq 0x1234', u16(req, 0) === 0x1f0 && req[2] === 5 && req[3] === 4 && u32(req, 12) === 0x41 && u32(req, 20) === 0x1234, '');
check('RTA_DST sa_len 0x58 AF_INET 127.0.0.1; RTA_AUTHOR sa_len 0xff AF_INET6', req[0x98] === 0x58 && req[0x99] === 2 && u32(req, 0x9c) === 0x0100007f && req[0xf0] === 0xff && req[0xf1] === 28, hex(req, 0x98, 8) + ' ' + hex(req, 0xf0, 4));

console.log('\n--- five replies ---');
const LABEL = ['A', 'B', 'C', 'D', 'E'];
const SITE = [0x110, 0x138, 0x170, 0x180];
const decoded = [];
const kernel4 = [];
replies.forEach((r, i) => {
  const b = Buffer.from(r.hex, 'hex');
  const tag = 'boot ' + LABEL[i];
  const okSha = r.sha !== null && sha(r.hex) === r.sha;
  check(tag + ' reply SHA-256 recomputes to the stated value', okSha, r.sha ? sha(r.hex) : 'no SHA stated');
  check(tag + ' 496-byte buffer; rtm_msglen 0x1c8; v5 type 4; addrs 0x47; seq echoed', b.length === 0x1f0 && u16(b, 0) === 0x1c8 && b[2] === 5 && b[3] === 4 && u32(b, 12) === 0x47 && u32(b, 20) === 0x1234, 'len=' + b.length + ' msglen=0x' + u16(b, 0).toString(16) + ' addrs=0x' + u32(b, 12).toString(16));
  // echo boundary, same rule as verify_1400_api.js
  let e = 0; while (e < 0x60 && req[0xf0 + e] === b[0xc8 + e]) e++;
  check(tag + ' echo is 28 bytes (+0xc8..+0xe3), kernel data from +0xe4', e === 28, 'matched ' + e);
  // +0xe0 = our marker #2 tail (4 bytes, always 02000000) followed by 4 bytes of kernel stack.
  // Those 4 bytes are NOT constant: 80ffffff on four boots, 00000000 on boot C. Only the
  // structure is invariant, so that is all that is asserted.
  check(tag + ' +0xe0 is the mixed qword: our 02000000 then kernel bytes', hex(b, 0xe0, 4) === '02000000', hex(b, 0xe0, 8));
  kernel4.push(hex(b, 0xe4, 4));
  const vals = SITE.map(o => q(b, o));
  decoded.push(vals);
  console.log('    ' + vals.map((v, k) => '+0x' + SITE[k].toString(16) + '=' + v).join('  '));
});

console.log('\n--- structure across the five boots ---');
const low = v => v.slice(-4);
const expectedLow = ['3db7', 'd910', 'c310', '8650'];
SITE.forEach((o, k) => {
  const lows = decoded.map(d => low(d[k]));
  check('low16 at +0x' + o.toString(16) + ' is ' + expectedLow[k] + ' on all five boots', lows.every(l => l === expectedLow[k]), lows.join(' '));
});
// the slide between any two boots must be identical at the three canonical sites
let uniform = true;
for (let i = 1; i < 5; i++) {
  const d = k => BigInt(decoded[i][k]) - BigInt(decoded[0][k]);
  const d110 = d(0), d138 = d(1), d170 = d(2), d180 = d(3);
  const ok3 = d110 === d138 && d138 === d170;
  uniform = uniform && ok3;
  const out = [d110, d138, d170].map(x => (x >= 0n ? '+0x' : '-0x') + (x >= 0n ? x : -x).toString(16));
  const d180rel = d180 - d110;
  // MEASURED, not assumed. The poster states that +0x180 sits 0x80000 below the common slide
  // "on all five boots". What the bytes show is reported as it is, either way.
  const offset180 = d180rel === 0n ? 'none (tracks the common slide exactly)' : (d180rel > 0n ? '+0x' : '-0x') + (d180rel > 0n ? d180rel : -d180rel).toString(16);
  console.log('    boot ' + LABEL[i] + ' vs A: ' + out.join(' ') + (ok3 ? '  (uniform)' : '  (NOT uniform)') + '   +0x180 offset from the common slide: ' + offset180);
  check('boot ' + LABEL[i] + ' slide is uniform across +0x110/+0x138/+0x170', ok3, out[0]);
  check('boot ' + LABEL[i] + ' +0x180 moves with the common slide (measured offset is zero)', d180rel === 0n, offset180);
}
check('every boot moves the three canonical sites by the same amount', uniform);
console.log('  kernel bytes at +0xe4 per boot: ' + kernel4.join(' ') + '  (variable; not a signature)');

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
