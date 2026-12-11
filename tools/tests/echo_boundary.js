/* echo_boundary.js -- where exactly does OUR data end and kernel data begin?
 * Compares both captures (their 14.00 boot A from the API; our 14.10 from the host log)
 * on the same rule and prints every byte around the boundary, so the count is read
 * off the bytes instead of asserted. */
'use strict';
const { execFileSync } = require('child_process');
const fs = require('fs');

const body = execFileSync('gh', ['api', 'repos/ZigZagBoi1/PS5-14.10-Research/issues/comments/7612318378', '--jq', '.body'], { encoding: 'utf8' });
const [reqHex, repHex] = [...body.matchAll(/```[a-z]*\n([0-9a-f]+)\n```/g)].map(m => m[1]);
const theirReq = Buffer.from(reqHex, 'hex'), theirRep = Buffer.from(repHex, 'hex');

// ours: the two windows that straddle the boundary, pid 217 (burst base 0x10002b3400)
const lines = fs.readFileSync(process.env.TEMP + '\\galb_run2.log', 'utf8').split('\n');
const pick = (tag, baseTail) => { for (const l of lines) { const m = l.match(new RegExp('POC_OUT tag=' + tag + '\\|addr=0x([0-9a-f]+)\\|len=\\d+\\|hex=([0-9a-f]+)')); if (m && m[1].endsWith(baseTail)) return { off: parseInt(tag.slice(4), 16), hex: m[2] }; } return null; };
const ourReq = pick('req_0f0', '2b30f0'), ourRep = pick('rep_0c8', '2b34c8');

console.log('=== byte-by-byte around the boundary ===');
console.log('offset   their14.00(req)  their14.00(rep)     our14.10(req)   our14.10(rep)');
const theirReqAt = o => theirReq[0xf0 + (o - 0xc8)];
const theirRepAt = o => theirRep[o];
const ourReqAt = o => ourReq ? parseInt(ourReq.hex.substr((o - 0xf0) * 2, 2), 16) : null;
const ourRepAt = o => ourRep ? parseInt(ourRep.hex.substr((o - 0xc8) * 2, 2), 16) : null;
const h = v => v === null || v === undefined ? '  --' : v.toString(16).padStart(2, '0');
for (let o = 0xc8; o < 0xf0; o++) {
  const isOurs_t = theirReqAt(o) === theirRepAt(o);
  const isOurs_o = ourReqAt(o) !== null && ourReqAt(o) === ourRepAt(o);
  console.log('+0x' + o.toString(16) + '     ' + h(theirReqAt(o)) + '              ' + h(theirRepAt(o)) + (isOurs_t ? ' =req' : '    ') + '          ' + h(ourReqAt(o)) + '             ' + h(ourRepAt(o)) + (isOurs_o ? ' =req' : '    '));
}

const run = (label, reqAt, repAt) => {
  let n = 0; while (reqAt(0xc8 + n) === repAt(0xc8 + n)) n++;          // longest prefix equal to the request
  let m = 0; while (m < 0x28 && reqAt(0xc8 + m) !== null && reqAt(0xc8 + m) === repAt(0xc8 + m)) m++; // same, capped
  const lastEcho = 0xc8 + n - 1;
  console.log('\n' + label + ': reply equals the request for the first ' + n + ' bytes (+0xc8..+0x' + lastEcho.toString(16) + '); first differing byte at +0x' + (0xc8 + n).toString(16));
  console.log('  qword-aligned view: last fully-echoed qword at +0x' + (0xc8 + 8 * Math.floor(n / 8) - 8).toString(16) + '; the qword at +0x' + (0xc8 + 8 * Math.floor(n / 8)).toString(16) + ' is mixed (' + (n % 8) + ' echoed bytes then kernel data)');
  return n;
};
const nt = run('their 14.00 boot A', theirReqAt, theirRepAt);
if (ourReq && ourRep) { const no = run('our 14.10 pid 217', ourReqAt, ourRepAt); console.log('\nsame boundary on both builds: ' + (nt === no)); }
else console.log('\n(our 14.10 windows not found in the log -- check the address tails)');
