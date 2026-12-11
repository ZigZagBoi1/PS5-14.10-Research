/*
 * post_selftest.js -- exercise tools/tests/post.js check mode WITHOUT posting anything.
 * Builds the three inputs that bit this bench today and asserts the outcome.
 * usage: node tools/tests/post_selftest.js
 */
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const here = __dirname;
const post = path.join(here, 'post.js');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'posttest-'));
let failed = 0;

function run(file) {
  const r = spawnSync(process.execPath, [post, 'check', file], { encoding: 'utf8' });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
}
function expect(tag, cond, detail) {
  console.log((cond ? 'PASS' : 'FAIL') + ': ' + tag + (detail ? '  [' + String(detail).trim().split('\n')[0].slice(0, 110) + ']' : ''));
  if (!cond) failed++;
}

/* A -- a UTF-16LE file, exactly as the Write tool emits it */
const a = path.join(dir, 'a.md');
fs.writeFileSync(a, Buffer.from('## Heading\n\nBody with -- dashes.\n\n```\nx = 1;\n```\n', 'utf16le'));
const ra = run(a);
expect('A UTF-16LE input is converted and accepted', ra.code === 0, ra.out);

/* B -- typographic punctuation must be folded to ASCII */
const b = path.join(dir, 'b.md');
fs.writeFileSync(b, Buffer.from('Dash \u2014 and en-dash \u2013 and ellipsis \u2026 and \u201cquoted\u201d text.\n', 'utf8'));
const rb = run(b);
expect('B typographic punctuation is folded and accepted', rb.code === 0, rb.out);
if (rb.code === 0) {
  const tmpOut = /tmp: (.+)/.exec(rb.out);
  const txt = fs.readFileSync(tmpOut[1].trim(), 'utf8');
  expect('B folded text reads as plain ASCII', txt === 'Dash -- and en-dash - and ellipsis ... and "quoted" text.\n', JSON.stringify(txt));
}

/* C -- real mojibake (non-Latin-1 letter) must be REFUSED */
const c = path.join(dir, 'c.md');
fs.writeFileSync(c, Buffer.from('caf\u00e9 and \u30bd\u30af\u30c8\n', 'utf8'));
const rc = run(c);
expect('C non-foldable non-ASCII is refused (exit 1, nothing written)', rc.code === 1 && /REFUSED/.test(rc.out), rc.out);

/* D -- a body with a NUL must be refused; E -- an empty body must be refused */
const d = path.join(dir, 'd.md'); fs.writeFileSync(d, Buffer.from('ok\u0000bad\n', 'utf8'));
const rd = run(d);
expect('D NUL byte is refused', rd.code === 1 && /NUL/.test(rd.out), rd.out);
const e = path.join(dir, 'e.md'); fs.writeFileSync(e, Buffer.from('   \n\n', 'utf8'));
const re = run(e);
expect('E empty body is refused', re.code === 1 && /empty/.test(re.out), re.out);

/* F -- a line containing the PowerShell poison characters survives byte-for-byte */
const f = path.join(dir, 'f.md');
const poison = 'Line with "double", \'single\', `backtick`, $var, & amp, | pipe; #hash, %pct, {brace}\n';
fs.writeFileSync(f, Buffer.from(poison, 'utf8'));
const rf = run(f);
if (rf.code === 0) {
  const tmpOut = /tmp: (.+)/.exec(rf.out);
  const txt = fs.readFileSync(tmpOut[1].trim(), 'utf8');
  expect('F shell-poison characters pass through unchanged', txt === poison, JSON.stringify(txt));
} else expect('F shell-poison characters pass through unchanged', false, rf.out);

/* G -- every tool in this directory must parse, and must survive being run on itself
 * (the case that broke toascii.js on master: its own table contained a literal backtick) */
const files = fs.readdirSync(here).filter(f => f.endsWith('.js')).sort();
for (const f of files) {
  const r = spawnSync(process.execPath, ['--check', path.join(here, f)], { encoding: 'utf8' });
  expect('G ' + f + ' parses', r.status === 0, (r.stderr || '').split('\n').filter(Boolean)[0]);
}
for (const f of ['toascii.js', 'post.js', 'commit.js', 'validate_slides.js']) {
  const copy = path.join(dir, f);
  fs.copyFileSync(path.join(here, f), copy);
  const before = fs.readFileSync(path.join(here, f));
  const r = spawnSync(process.execPath, [copy, f === 'validate_slides.js' ? process.env.TEMP + '\\galb_run2.log' : copy], { encoding: 'utf8', cwd: here });
  const same = Buffer.compare(before, fs.readFileSync(path.join(here, f))) === 0;
  expect('G ' + f + ' survives being run on its own copy (source untouched, exit ' + r.status + ')', same, (r.stderr || '').split('\n').filter(Boolean)[0]);
}

console.log('\n' + (failed ? failed + ' FAILED' : 'all passed') + ' -- nothing was posted');
process.exit(failed ? 1 : 0);
