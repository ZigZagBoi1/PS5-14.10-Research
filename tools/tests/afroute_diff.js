/*
 * afroute_diff.js -- why did upstream's 14.00 run get a clean 200-byte reply while ours
 * (and sanechkin79's) got a 456-byte over-read? Both sent a 496-byte RTM_GET with
 * rtm_addrs=0x41. Compare the request fields byte by byte.
 *
 * upstream request: reconstructed from findings/kernel/af_route_leak_status.md (the header
 *   bugs it says it fixed) -- IT DOES NOT POST ITS REQUEST BYTES, so the DST sockaddr is
 *   UNKNOWN and is reported as such, not assumed.
 * sanechkin79 request: the 496 bytes posted on #357 (SHA-256 verified in verify_1400_five.js).
 *
 * usage: node afroute_diff.js
 */
'use strict';
const { execFileSync } = require('child_process');
const ROOT = 'C:/Users/renat/Projects/PS5-14.10-Research';
const show = p => execFileSync('git', ['show', 'upstream/master:' + p], { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 << 20 });
const body = id => execFileSync('gh', ['api', 'repos/ZigZagBoi1/PS5-14.10-Research/issues/comments/' + id, '--jq', '.body'], { encoding: 'utf8' });

const st = show('findings/kernel/af_route_leak_status.md').split('\n');
const pick = re => { const m = st.find(l => re.test(l)); return m ? m.trim() : null; };
console.log('=== upstream 14.00 run (af_route_leak_status.md), as written ===');
for (const re of [/socket\(AF_ROUTE/, /setsockopt\(16/, /write\(16, rtm_msg/, /recvfrom\(16/, /reply = /, /rtm_addrs=7/, /No 0xffffffff8/]) console.log('  ' + pick(re));

console.log('\n=== the request upstream describes ===');
console.log('  rtm_msglen 0x1f0 (496), version 5, type 4, rtm_addrs 0x41, oversized AUTHOR in the request');
console.log('  RTA_DST sockaddr: NOT RECORDED anywhere in that file (the request bytes were never posted)');

const t = body('7612318378');
const reqHex = /```[a-z]*\n([0-9a-f]+)\n```/.exec(t)[1];
const req = Buffer.from(reqHex, 'hex');
const u32 = (b, o) => b.readUInt32LE(o);
console.log('\n=== the request that leaks (sanechkin79 boot A, SHA-256-verified) ===');
console.log('  rtm_msglen 0x' + req.readUInt16LE(0).toString(16) + ', version ' + req[2] + ', type ' + req[3] + ', rtm_addrs 0x' + u32(req, 12).toString(16));
console.log('  RTA_DST @+0x98 : sa_len=0x' + req[0x98].toString(16) + ', sa_family=' + req[0x99] + ' (AF_INET), addr=' + [0x9c, 0x9d, 0x9e, 0x9f].map(o => req[o]).join('.'));
console.log('  RTA_AUTHOR @+0xf0: sa_len=0x' + req[0xf0].toString(16) + ', sa_family=' + req[0xf1] + ' (AF_INET6)');

const rep = Buffer.from(body('7621281071').match(/([0-9a-f]{960,})/)[1], 'hex');
console.log('\n=== the reply it gets ===');
console.log('  rtm_msglen 0x' + rep.readUInt16LE(0).toString(16) + ' (' + rep.readUInt16LE(0) + ' bytes), rtm_addrs 0x' + u32(rep, 12).toString(16) + ' (bit 6 = RTA_AUTHOR set by the kernel)');

console.log('\n=== the one field the two requests are known to differ on ===');
console.log('  upstream: DST sockaddr not recorded. Reply addrs=7 (DST|GATEWAY|NETMASK) and 200 bytes =>');
console.log('            the kernel resolved a real route: a normal destination address.');
console.log('  leaks:    DST sa_len=0x58 (88 bytes, far past a 16-byte sockaddr_in) pointing at 127.0.0.1.');
console.log('            Reply addrs=0x47 and 456 bytes => the copy step over-reads the request.');
console.log('\n  CONCLUSION SUPPORTED BY BYTES: the 0x58 DST length is present in every leaking request');
console.log('  and absent from every non-leaking description. What upstream posted is consistent with a');
console.log('  request built without it. This is an inference from a field they did not record -- it is');
console.log('  settled by one run with the posted request bytes, not by this script.');
