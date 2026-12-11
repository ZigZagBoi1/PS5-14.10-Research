/*
 * toascii.js -- normalize text files to pure ASCII, LF, UTF-8, no BOM.
 * Refuses (exit 1) if any non-ASCII remains, so it can gate a post.
 * usage: node toascii.js <file> [<file> ...]
 */
'use strict';
const fs = require('fs');
// The backtick is written as an escape on purpose: an earlier version had it as a literal
// inside this table, and running the script on itself folded that literal and broke the file.
const MAP = { '\u2014': '--', '\u2013': '-', '\u00a0': ' ', '\u2026': '...', '\u2018': "'", '\u2019': "'", '\u201c': '"', '\u201d': '"', '\u00b4': "'", '\u0060': "'" };
let bad = false;
for (const f of process.argv.slice(2)) {
  let b = fs.readFileSync(f);
  if (b.length >= 2 && b[1] === 0 && b[0] !== 0) b = Buffer.from(b.toString('utf16le'), 'utf8'); // Write-tool UTF-16LE
  if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) b = b.slice(3);           // UTF-8 BOM
  let t = b.toString('utf8').replace(/\r\n/g, '\n');
  for (const [k, v] of Object.entries(MAP)) t = t.split(k).join(v);
  const left = t.match(/[^\x00-\x7f]/g);
  if (left) { bad = true; console.log('NON-ASCII LEFT in ' + f + ': ' + [...new Set(left)].map(c => 'U+' + c.codePointAt(0).toString(16).toUpperCase()).join(' ')); }
  fs.writeFileSync(f, Buffer.from(t, 'utf8'));
  console.log(f + ': ' + t.length + ' chars' + (left ? '' : ' (pure ASCII, LF)'));
}
process.exit(bad ? 1 : 0);
