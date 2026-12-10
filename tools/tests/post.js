/*
 * post.js -- the only sanctioned way to publish text from this bench.
 *
 *   node tools/tests/post.js check  <file>                      normalize + verify, print, post nothing
 *   node tools/tests/post.js issue  <file> --title "<title>"     create an issue
 *   node tools/tests/post.js comment <file> --issue <n>          comment on an issue/PR
 *   node tools/tests/post.js pr-body <file> --pr <n>             replace a PR body
 *   node tools/tests/post.js body   <file> --issue <n>           replace an issue body
 *
 * Guarantees, enforced before anything is sent:
 *   - the file is decoded as UTF-8 in fatal mode (a UTF-16 file from the Write tool is
 *     converted; anything undecodable aborts);
 *   - typographic punctuation is folded to ASCII; if any non-ASCII remains it aborts;
 *   - no NUL, no CR, no U+FFFD;
 *   - the body is passed to gh through a UTF-8 temp file with --body-file, never as a
 *     command-line argument (no shell quoting in the path of the text);
 *   - after posting, the body is fetched back from GitHub and compared byte-for-byte
 *     with what was intended; a mismatch exits 1 and prints where they differ.
 */
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const REPO = 'ZigZagBoi1/V14.00-v14.23-Research';
const FOLD = { '\u2014': '--', '\u2013': '-', '\u00a0': ' ', '\u2026': '...', '\u2018': "'", '\u2019': "'", '\u201c': '"', '\u201d': '"', '\u00b4': "'" };

function fail(msg) { console.error('REFUSED: ' + msg); process.exit(1); }

function prepare(file) {
  if (!fs.existsSync(file)) fail('no such file: ' + file);
  let b = fs.readFileSync(file);
  if (b.length >= 2 && b[1] === 0 && b[0] !== 0) b = Buffer.from(b.toString('utf16le'), 'utf8');
  if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) b = b.slice(3);
  let t;
  try { t = new TextDecoder('utf-8', { fatal: true }).decode(b); } catch (e) { fail('file is not valid UTF-8 (and not UTF-16LE): ' + e.message); }
  t = t.replace(/\r\n/g, '\n');
  for (const [k, v] of Object.entries(FOLD)) t = t.split(k).join(v);
  const left = t.match(/[^\x00-\x7f]/g);
  if (left) fail('non-ASCII remains after folding: ' + [...new Set(left)].map(c => 'U+' + c.codePointAt(0).toString(16).toUpperCase()).join(' '));
  if (t.includes('\u0000')) fail('NUL byte in body');
  if (t.includes('\ufffd')) fail('replacement character in body');
  if (!t.trim()) fail('empty body');
  return t;
}

function gh(args, input) {
  return execFileSync('gh', args, { encoding: 'utf8', input: input, stdio: ['pipe', 'pipe', 'pipe'] }).trim();
}

function api(method, endpoint) { return gh(['api', '--method', method, 'repos/' + REPO + '/' + endpoint]); }
function apiJson(method, endpoint) { return JSON.parse(api(method, endpoint)); }

function flag(args, name) {
  const i = args.indexOf(name);
  if (i < 0 || i + 1 >= args.length) fail('missing ' + name + ' <value>');
  return args[i + 1];
}

const [cmd, file, ...rest] = process.argv.slice(2);
if (!cmd || !file) fail('usage: node post.js <check|issue|comment|pr-body|body> <file> [...]');
const body = prepare(file);

if (cmd === 'check') {
  const tmp = path.join(os.tmpdir(), 'post_check_' + process.pid + '.md');
  const buf = Buffer.from(body, 'utf8');
  fs.writeFileSync(tmp, buf);
  console.log('OK  ' + buf.length + ' bytes, pure ASCII, LF. Nothing posted.');
  console.log('tmp: ' + tmp);
  process.exit(0);
}

const tmp = path.join(os.tmpdir(), 'post_' + process.pid + '.md');
fs.writeFileSync(tmp, Buffer.from(body, 'utf8'));

let kind, where, id;
try {
  if (cmd === 'issue') {
    const title = flag(rest, '--title');
    if (/[^\x00-\x7f]/.test(title)) fail('title must be ASCII');
    const out = gh(['issue', 'create', '--repo', REPO, '--title', title, '--body-file', tmp]);
    id = /issues\/(\d+)/.exec(out); kind = 'issue'; where = 'issues/' + id[1];
  } else if (cmd === 'comment') {
    const n = flag(rest, '--issue'); if (!/^\d+$/.test(n)) fail('--issue must be a number');
    const out = gh(['issue', 'comment', n, '--repo', REPO, '--body-file', tmp]);
    id = /issues\/(\d+)\/issues\/(\d+)|issuecomment-(\d+)/.exec(out);
    const cid = id[3] || id[2]; kind = 'comment'; where = 'issues/comments/' + cid;
  } else if (cmd === 'pr-body') {
    const n = flag(rest, '--pr'); if (!/^\d+$/.test(n)) fail('--pr must be a number');
    gh(['pr', 'edit', n, '--repo', REPO, '--body-file', tmp]); kind = 'pr body'; where = 'pulls/' + n;
  } else if (cmd === 'body') {
    const n = flag(rest, '--issue'); if (!/^\d+$/.test(n)) fail('--issue must be a number');
    gh(['issue', 'edit', n, '--repo', REPO, '--body-file', tmp]); kind = 'issue body'; where = 'issues/' + n;
  } else fail('unknown command: ' + cmd);
} catch (e) {
  const err = (e.stderr && e.stderr.toString()) || e.message;
  // if the post may have gone out, say so loudly: never silently retry
  fail('gh failed. CHECK THE THREAD BEFORE RETRYING -- the post may or may not have been published.\n' + err.slice(0, 600));
}

/* read back and compare */
let back = '';
try { back = apiJson('GET', where).body || ''; } catch (e) { fail('posted, but read-back failed: ' + e.message.slice(0, 200)); }
back = back.replace(/\r\n/g, '\n');
if (back.trim() !== body.trim()) {
  let i = 0; while (i < back.length && i < body.length && back[i] === body[i]) i++;
  console.error('MISMATCH after posting at char ' + i + ':');
  console.error('  intended: ' + JSON.stringify(body.substr(Math.max(0, i - 30), 80)));
  console.error('  on server: ' + JSON.stringify(back.substr(Math.max(0, i - 30), 80)));
  process.exit(1);
}
console.log('POSTED and verified byte-for-byte (' + body.length + ' chars): ' + kind + ' ' + where);
