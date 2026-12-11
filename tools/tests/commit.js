/*
 * commit.js -- commit staged changes with a message from a file, byte-exactly.
 *   node tools/tests/commit.js <message-file> [<path> ...]
 * Paths are staged before committing; if none are given, only what is already staged is used.
 * The message is normalized (UTF-16 -> UTF-8, CRLF -> LF, typographic punctuation folded)
 * and must be pure ASCII: a quote or an em-dash in a commit message split two commits today.
 * The message reaches git with -F <file>, never as an argument.
 */
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const FOLD = { '\u2014': '--', '\u2013': '-', '\u00a0': ' ', '\u2026': '...', '\u2018': "'", '\u2019': "'", '\u201c': '"', '\u201d': '"', '\u00b4': "'" };
const [msgFile, ...paths] = process.argv.slice(2);
if (!msgFile) { console.error('usage: node commit.js <message-file> [<path> ...]'); process.exit(2); }

let b = fs.readFileSync(msgFile);
if (b.length >= 2 && b[1] === 0 && b[0] !== 0) b = Buffer.from(b.toString('utf16le'), 'utf8');
let msg;
try { msg = new TextDecoder('utf-8', { fatal: true }).decode(b); } catch (e) { console.error('REFUSED: message is not valid UTF-8/UTF-16LE'); process.exit(1); }
msg = msg.replace(/\r\n/g, '\n');
for (const [k, v] of Object.entries(FOLD)) msg = msg.split(k).join(v);
const left = msg.match(/[^\x00-\x7f]/g);
if (left) { console.error('REFUSED: non-ASCII in commit message: ' + [...new Set(left)].map(c => 'U+' + c.codePointAt(0).toString(16).toUpperCase()).join(' ')); process.exit(1); }
if (msg.includes('\u0000')) { console.error('REFUSED: NUL in commit message'); process.exit(1); }
const first = msg.split('\n')[0];
if (!first.trim()) { console.error('REFUSED: empty subject line'); process.exit(1); }
// A note is not an error. It goes to stdout: on PowerShell a native command's stderr is
// surfaced as an ErrorRecord, and a caller that truncates on the first error record
// (e.g. `| Select-Object -First 1`) kills this process before git commit runs.
if (first.length > 72) console.log('note: subject is ' + first.length + ' chars (longer than 72)');

function git(args) {
  const r = spawnSync('git', args, { encoding: 'utf8' });
  if (r.status !== 0) { process.stderr.write(r.stderr || ''); process.exit(r.status || 1); }
  return (r.stdout || '').trim();
}

if (paths.length) git(['add', '--', ...paths]);
const staged = git(['diff', '--cached', '--name-only']);
if (!staged) { console.error('REFUSED: nothing staged'); process.exit(1); }

const tmp = path.join(os.tmpdir(), 'commitmsg_' + process.pid + '.txt');
fs.writeFileSync(tmp, Buffer.from(msg.replace(/\n*$/, '\n'), 'utf8'));
git(['commit', '-F', tmp]);
fs.unlinkSync(tmp);

const head = git(['log', '-1', '--format=%H']);
const subject = git(['log', '-1', '--format=%s']);
if (subject !== first.trim()) { console.error('MISMATCH: committed subject differs from the message file'); process.exit(1); }
const stat = git(['show', '--stat', '--format=', 'HEAD']);
console.log('committed ' + head.slice(0, 8) + '  ' + first);
console.log(stat);
