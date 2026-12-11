/*
 * verify_1400_api.js -- same checks as verify_1400.js, but the hex comes straight from
 * the GitHub API (the posted comment), never from a hand copy.
 * usage: node verify_1400_api.js
 */
'use strict';
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const body = execFileSync('gh', ['api', 'repos/ZigZagBoi1/PS5-14.10-Research/issues/comments/7612318378', '--jq', '.body'], { encoding: 'utf8' });
const blocks = [...body.matchAll(/```[a-z]*\n([0-9a-f]+)\n```/g)].map(m => m[1]);
console.log('hex blocks found in the posted comment: ' + blocks.length + '  (' + blocks.map(b => b.length / 2 + ' bytes').join(', ') + ')');
if (blocks.length !== 2) { console.error('expected exactly 2 hex blocks (request, reply)'); process.exit(2); }
const [REQ, REP] = blocks;

const sha = hex => crypto.createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex');
const u16 = (b, o) => b.readUInt16LE(o);
const u32 = (b, o) => b.readUInt32LE(o);
const q = (b, o) => '0x' + b.readBigUInt64LE(o).toString(16).padStart(16, '0');
const hex = (b, o, n) => b.slice(o, o + n).toString('hex');

const ok = [];
const check = (tag, cond, detail) => { ok.push(!!cond); console.log((cond ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined ? '  [' + detail + ']' : '')); };

const req = Buffer.from(REQ, 'hex');
const rep = Buffer.from(REP, 'hex');

console.log('\n--- request, as posted (14.00, boot A) ---');
check('request length is 496 (0x1f0)', req.length === 0x1f0, req.length);
check('request SHA-256 == the posted 8463a9b1...e63db4f', sha(REQ) === '8463a9b1a656ba8374045fa1f0fe79704a61933a613c5309eda2f107ce63db4f', sha(REQ));
check('rtm_msglen field == 0x1f0', u16(req, 0) === 0x1f0, '0x' + u16(req, 0).toString(16));
check('version 5, type 4 (RTM_GET)', req[2] === 5 && req[3] === 4, req[2] + '/' + req[3]);
check('rtm_addrs == 0x41 (RTA_DST | RTA_AUTHOR)', u32(req, 12) === 0x41, '0x' + u32(req, 12).toString(16));
check('rtm_seq == 0x1234', u32(req, 20) === 0x1234, '0x' + u32(req, 20).toString(16));
check('RTA_DST @+0x98: sa_len 0x58, AF_INET(2), 127.0.0.1', req[0x98] === 0x58 && req[0x99] === 2 && u32(req, 0x9c) === 0x0100007f, hex(req, 0x98, 8));
check('RTA_AUTHOR @+0xf0: sa_len 0xff, AF_INET6(28)', req[0xf0] === 0xff && req[0xf1] === 28, hex(req, 0xf0, 4));
let markers = 0; for (let k = 0; k < 14; k++) if (req.readBigUInt64LE(0xf8 + 8 * k) === BigInt('0xdead00000000') + BigInt(k)) markers++;
check('14 markers 0x0000dead000N at +0xf8', markers === 14, markers + '/14');

console.log('\n--- reply buffer, as posted ---');
check('reply buffer length is 496', rep.length === 0x1f0, rep.length);
check('reply SHA-256 == the posted 7efcba50...b673c49f', sha(REP) === '7efcba503e91f77c4f888425a48560072a757832d28dabef85c7de50b673c49f', sha(REP));
check('rtm_msglen in reply == 0x1c8 (== recv return)', u16(rep, 0) === 0x1c8, '0x' + u16(rep, 0).toString(16));
check('version 5, type 4', rep[2] === 5 && rep[3] === 4, rep[2] + '/' + rep[3]);
check('rtm_addrs 0x47 -- bit 6 (RTA_AUTHOR) set by the kernel', u32(rep, 12) === 0x47, '0x' + u32(rep, 12).toString(16));
check('rtm_seq echoed', u32(rep, 20) === 0x1234, '0x' + u32(rep, 20).toString(16));

console.log('\n--- echo boundary ---');
// RULE, stated because two honest counts disagreed: the echo is the longest prefix of the
// reply at +0xc8, counted in BYTES, equal to the request at +0xf0. Kernel data starts at the
// first differing byte. (Counted in aligned qwords instead, +0xe0 reads as "mixed".)
let i = 0; while (i < 0x60 && req[0xf0 + i] === rep[0xc8 + i]) i++;   // i = echo length in bytes
check('echo is 28 bytes (+0xc8..+0xe3); kernel data starts at +0xe4', i === 28, 'matched ' + i + ' bytes');
check('the 28 echoed bytes are exactly request[0xf0..0x10b]', hex(rep, 0xc8, 28) === hex(req, 0xf0, 28), hex(rep, 0xc8, 28));
console.log('  qwords around the boundary (note +0xe0 is MIXED: 4 of our bytes then 4 of the kernel\'s):');
for (const off of [0xd8, 0xe0, 0xe8, 0xf0]) console.log('    +0x' + off.toString(16) + ' = ' + q(rep, off));
check('aligned view: +0xd8 is the last wholly-ours qword (marker #1: bytes 01000000 adde0000), +0xe0 is mixed (marker #2 tail + 4 kernel bytes)',
  hex(rep, 0xd8, 8) === '01000000adde0000' && hex(rep, 0xe0, 4) === '02000000', hex(rep, 0xe0, 8));
check('kernel data begins at +0xe4 with 80ffffff', hex(rep, 0xe4, 4) === '80ffffff', hex(rep, 0xe4, 8));
let back = 0; for (let k = 0; k < 14; k++) { const v = req.readBigUInt64LE(0xf8 + 8 * k); for (let o = 0xc8; o + 8 <= 0x1c8; o += 8) if (rep.readBigUInt64LE(o) === v) { back++; break; } }
check('exactly 2 of our 14 markers come back in the reply (same as 14.10)', back === 2, back);

console.log('\n--- canonical sites: their 14.00 (boot A) vs our 14.10 (warm, pid 217) ---');
const ours = { 0x110: '0xffffffffd3643db7', 0x138: '0xffffffffd53dd910', 0x170: '0xffffffffd67bc310', 0x180: '0xffffffffd3968650' };
const posted = { 0x110: '0xffffffff8cfb3db7', 0x138: '0xffffffff8ed4d910', 0x170: '0xffffffff9012c310', 0x180: '0xffffffff8d2d8650' };
const low = s => s.slice(-4);
for (const off of Object.keys(posted).map(Number)) {
  const v = q(rep, off);
  check('+0x' + off.toString(16) + ' decodes to the value in their table', v === posted[off], v);
  check('+0x' + off.toString(16) + ' low16 identical on 14.00 and 14.10', low(v) === low(ours[off]), low(v) + ' vs ' + low(ours[off]));
}
const d = off => BigInt(posted[off]) - BigInt(ours[off]);
check('uniform 14.00->14.10 delta at +0x110/+0x138/+0x170', d(0x110) === d(0x138) && d(0x138) === d(0x170), d(0x110) >= 0n ? '+0x' + d(0x110).toString(16) : '-0x' + (-d(0x110)).toString(16));
const d180 = d(0x180);
check('+0x180 tracks the same delta (the -0x80000 outlier is NOT present in this boot A capture)', d180 === d(0x110), (d180 >= 0n ? '+0x' : '-0x') + (d180 >= 0n ? d180 : -d180).toString(16));

const failed = ok.filter(x => !x).length;
console.log('\n' + ok.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
