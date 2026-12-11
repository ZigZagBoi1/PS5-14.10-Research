/*
 * Offline dry-run of probes/phase13_webkit/p900_sys622_reachability.js -- no console.
 *
 * Runs the REAL payload round by round against a kernel model, reusing the real arena.js
 * helpers. Three scenarios, because the interesting result is a REFUSAL:
 *   dispatched  -- the handler runs, returns 0, writes a status into buf[0]
 *   enosys      -- returns -1 (0xffffffffffffffff): no handler for this process
 *   lethal      -- the model kills the process on the call (what the table says happens
 *                  with the wrong shape); the harness must report that, not hang
 * And a SAFETY model that refuses to even forward a call it considers dangerous:
 *   any zero-argument call, any size > 0x40, any size in a slot other than arg5, or any
 *   cmd in 0x400..0x493 throws SAFETY-VIOLATION -- so the test fails if the payload ever
 *   drifts into the shape the upstream notes say kills the process.
 *
 * usage: node tools/tests/test_p900_sys622_logic.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const GALB = process.env.GALBERIK_DIR || 'C:/Users/renat/Projects/galberik-userland/document/en/ps5/src';
const payloadSrc = fs.readFileSync(path.join(ROOT, 'probes', 'phase13_webkit', 'p900_sys622_reachability.js'), 'utf8');
const arenaSrc = fs.readFileSync(path.join(GALB, 'native', 'arena.js'), 'utf8');
const coreSrc = fs.readFileSync(path.join(GALB, 'core.js'), 'utf8');
const convSrc = coreSrc.slice(coreSrc.indexOf('function to_number'), coreSrc.indexOf('//#endregion', coreSrc.indexOf('function to_number')));

const STAGE_SIZE = 0x20000, BACKING = 0x10003a6000;
const T = { syscall_wrapper: 0x820000000n };
const SYSCALL = { getpid: 0x14 };
const NEG1 = 0xffffffffffffffffn;

function makeKernel(mode) {
  return {
    dead: false, calls: 0,
    sys(rax, args) {
      if (this.dead) throw new Error('SYSCALL-ON-DEAD-PROCESS');
      if (rax === SYSCALL.getpid) return 0x7bn;
      if (rax !== 622) throw new Error('UNEXPECTED-SYSCALL-' + rax.toString(16));
      this.calls++;
      /* SAFETY: the shape the upstream notes call lethal must never leave the payload */
      if (args.length !== 6) throw new Error('SAFETY-VIOLATION: not six arguments');
      if (args.every(a => Number(a) === 0)) throw new Error('SAFETY-VIOLATION: six zeros');
      const cmd = Number(args[0]), size = Number(args[4]);
      if (size > 0x40) throw new Error('SAFETY-VIOLATION: size 0x' + size.toString(16) + ' > 0x40');
      if (Number(args[3]) !== 0 && Number(args[3]) !== size) throw new Error('SAFETY-VIOLATION: a size-like value in a slot other than arg5');
      if (cmd >= 0x400 && cmd <= 0x493) throw new Error('SAFETY-VIOLATION: cmd in the lethal table-4 range');
      if (cmd < 0x100 || cmd > 0x133) throw new Error('SAFETY-VIOLATION: cmd outside the table-1 status range');
      if (mode === 'lethal') { this.dead = true; throw new Error('PROCESS-KILLED-BY-SYSCALL'); }
      if (mode === 'enosys') return NEG1;
      /* dispatched: writes an IPMI status at buf[0], leaves the rest alone */
      return { buf: Number(args[2]), status: 0x8002004e, ret: 0n };
    },
  };
}

function runScenario(mode) {
  const stage_buf = new ArrayBuffer(STAGE_SIZE);
  const stage_view = new DataView(stage_buf);
  const kernel = makeKernel(mode);
  const beacons = [];
  const native_context = { stage: { backing: BACKING }, targets: T };
  const gt = {};
  const mk = new Function('STAGE_SIZE', 'native_context', 'stage_view', 'SYSCALL', 'beacon', 'flush_beacons', 'globalThis',
    convSrc + '\n' + arenaSrc + '\n' + payloadSrc + '\n' +
    'return { run: poc_run, done: poc_done, get K() { return globalThis.IPMI; }, gt: globalThis };');
  const api = mk(STAGE_SIZE, native_context, stage_view, SYSCALL, (tag, data) => beacons.push(String(tag) + ' ' + String(data)), () => {}, gt);
  const rounds = [];
  let died = null;
  let prev = [];
  let preCallFirstWord = null;
  try {
    for (let round = 0; round < 12; round++) {            // 12: the real boot.js clamp
      if (round > 0) { api.gt.POC_ROUND = round; api.gt.POC_PREV = prev; }
      const plan = api.run() || [];
      const calls = [{ rax: SYSCALL.getpid, args: [] }].concat(plan);
      // record the plan BEFORE running it: if the call kills the process the round never
      // completes, and the plan must still be inspectable (the payload beacons it first)
      rounds.push({ round, plan, completed: false });
      if (round === 0) preCallFirstWord = api.K ? stage_view.getUint32(api.K.buf - BACKING, true) : null;
      const results = [];
      for (const c of calls) {
        const v = kernel.sys(Number(c.rax), c.args);
        if (v && typeof v === 'object') { stage_view.setUint32(v.buf - BACKING, v.status, true); results.push(v.ret); }
        else results.push(v);
      }
      rounds[rounds.length - 1].completed = true;
      prev = results;
      if (api.done() === true) break;
    }
  } catch (e) { died = String(e.message || e); }
  const sum = beacons.find(b => b.indexOf('IPMI_SUM ') === 0) || null;
  return { beacons, rounds, kernel, died, sum, K: api.K, gt: api.gt, stage_view, preCallFirstWord };
}

const results = [];
const check = (tag, ok, detail) => { results.push(!!ok); console.log((ok ? 'PASS' : 'FAIL') + ': ' + tag + (detail !== undefined ? '  [' + detail + ']' : '')); };

/* the plan itself -- checked in every scenario because it is the safety-critical part */
for (const mode of ['dispatched', 'enosys', 'lethal']) {
  const s = runScenario(mode);
  const tag = '[' + mode + '] ';
  const p0 = s.rounds[0] && s.rounds[0].plan[0];
  check(tag + 'round 0 issues exactly one call: syscall 622', p0 && Number(p0.rax) === 622 && s.rounds[0].plan.length === 1, p0 ? 'rax=' + p0.rax : 'none');
  check(tag + 'six arguments', p0 && p0.args.length === 6, p0 ? p0.args.length : '');
  check(tag + 'cmd 0x100, sub 0, extra 0, size 0x40 in ARG5, arg6 0', p0 && Number(p0.args[0]) === 0x100 && Number(p0.args[1]) === 0 && Number(p0.args[3]) === 0 && Number(p0.args[4]) === 0x40 && Number(p0.args[5]) === 0,
    p0 ? p0.args.map(a => typeof a === 'bigint' ? a.toString(16) : String(a)).join(' ') : '');
  check(tag + 'arg3 is a stage address (mapped, writable)', p0 && Number(p0.args[2]) > BACKING && Number(p0.args[2]) < BACKING + STAGE_SIZE, p0 ? '0x' + Number(p0.args[2]).toString(16) : '');
  check(tag + 'arg3 is exactly the buffer the payload allocated', p0 && s.K && Number(p0.args[2]) === s.K.buf, p0 && s.K ? 'buf=0x' + s.K.buf.toString(16) : '');
  check(tag + 'never issued a call outside the safe shape', !/SAFETY-VIOLATION/.test(s.died || ''), s.died || '');
  /* the pre-fill is checked on the LAST word, which the handler does not touch; the first
     word is checked before the call in the dispatched scenario below (it changes after) */
  const filledLast = s.K ? s.stage_view.getUint32(s.K.buf - BACKING + 0x1fc, true) : null;
  check(tag + 'the buffer is pre-filled with 0xdeadbeef (last word, untouched by the handler)', filledLast === 0xdeadbeef, filledLast === null ? '' : 'last=' + filledLast.toString(16));
  check(tag + 'the first word was 0xdeadbeef immediately BEFORE the call', s.preCallFirstWord === 0xdeadbeef, s.preCallFirstWord === null ? '' : 'first=' + s.preCallFirstWord.toString(16));
}

/* dispatched */
{
  const s = runScenario('dispatched');
  check('[dispatched] no death', s.died === null, s.died || '');
  check('[dispatched] IPMI_SUM emitted', !!s.sum, s.sum || 'none');
  check('[dispatched] ret reported as 0x0', !!s.sum && /ret=0x0\b/.test(s.sum), s.sum || '');
  check('[dispatched] buf[0] read back as 8002004e and flagged touched', !!s.sum && /buf0_10=8002004e,/.test(s.sum) && /touched=1/.test(s.sum), s.sum || '');
  check('[dispatched] only one 622 call in the whole run', s.kernel.calls === 1, 'calls=' + s.kernel.calls);
  check('[dispatched] two rounds, then stop', s.rounds.length === 2, 'rounds=' + s.rounds.length);
}

/* enosys -- the result that would close the lead */
{
  const s = runScenario('enosys');
  check('[enosys] no death', s.died === null, s.died || '');
  check('[enosys] IPMI_SUM emitted', !!s.sum, s.sum || '');
  check('[enosys] ret reported as 0xffffffffffffffff (the raw -1), no throw from to_number', !!s.sum && /ret=0xffffffffffffffff\b/.test(s.sum), s.sum || '');
  check('[enosys] buffer untouched', !!s.sum && /touched=0/.test(s.sum), s.sum || '');
}

/* lethal -- the model kills the process: the harness must surface it */
{
  const s = runScenario('lethal');
  check('[lethal] the death is reported as PROCESS-KILLED-BY-SYSCALL, not swallowed', /PROCESS-KILLED-BY-SYSCALL/.test(s.died || ''), s.died || '');
  check('[lethal] no IPMI_SUM is fabricated after the death', !s.sum, s.sum || '(none)');
  check('[lethal] round 0 never completed', s.rounds.length === 1 && s.rounds[0].completed === false, 'rounds=' + s.rounds.length);
  const call = s.beacons.find(b => b.indexOf('IPMI_CALL ') === 0);
  check('[lethal] the call was beaconed BEFORE it ran -- the only record of what was attempted', !!call, call || 'none');
  check('[lethal] that beacon states the exact safe shape', !!call && /sys=622\|cmd=0x100\|sub=0\|size=0x40\|extra=0/.test(call), call || '');
}

const failed = results.filter(x => !x).length;
console.log('\n' + results.length + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
