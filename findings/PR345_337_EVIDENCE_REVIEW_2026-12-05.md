# Evidence review of PRs #345 and #337 — 2026-12-05

Offline evidence review, per `CONTRIBUTING.md` ("Reviewing beacon evidence,
verifying claims against captures, and catching bugs in probe code is the most
impactful work right now" for offline contributors).

**Method and limits.** Reviewed only via `gh pr view` / `gh pr diff`
(no checkout of either PR branch, no GitHub posting, no console run, no edits
to existing files). PR #345 head `1f96fc66` (5 commits, 10 files, +4204);
PR #337 head `11b95e71` (1 commit, 37 files, +2759). Both PRs show only the
loopback `Capture CLI verification` checks green — that workflow does not run
`tools/verify_offline.py`, so offline-gate claims in either PR body are
**UNVERIFIED** by this review (I did not run the gate). The 14.22 kernel ELF
(`kerneldumps/KIMUNAKI_PS5_kernel_1422.elf`, cited by #345) and the galberik
chain sources (cited by #337) are not in this repo, so claims that can only be
checked against those artifacts are marked **UNVERIFIED**, not assumed true.

**Grades** (per `CONTRIBUTING.md`): **[M]** measured on device (beacon/capture
in repo), **[I]** inferred/arithmetic, **[S]** source-derived (published
source or, here, static reading of a named image), **[R]** referenced external,
**UNVERIFIED** = no supporting artifact found in the committed repo or the PR
diff itself. `UNVERIFIED` is a review verdict, not a claim grade in the docs.

## Summary

| PR | Verdict | One-line reason |
|---|---|---|
| #345 (ng643, E9-thunk anchoring + packet-parser audits) | **MERGE-AFTER-FIXES** | Audits are valuable and mostly honestly scoped, but the syscall-id headline contains a hex/dec error, the `0x8e` row is still wrong, the protosw record layout contradicts itself by 8 bytes between two docs, and the PR body/CHANGELOG still describe an earlier, smaller PR. |
| #337 (ng643, WebContent transfer + Remote Play surface) | **MERGE-AFTER-FIXES** | Core beacons (child marker, hinted GPU RW, RP fuzz rounds) support the main claims, but the inventory gate still fails, the p818 "base verified" label conflates text-top with image base, several sub-claims have no lines in their cited captures, and the `nanosleep=27` probe bug undermines the p821 race timing. |

Both PRs already carry a `CHANGES_REQUESTED` review from jsrkamal2002
(#345: the `0x8e` row; #337: inventory + p818 grading). This review confirms
both of those on the current heads and adds further findings below. Neither
PR is merge-ready as-is; neither needs a design discussion — every item in
the fix lists is mechanical or a downgrade/delete of an unsupported sub-claim.

---

## PR #345 — "Anchor stripped kernel handlers through E9 thunk tables; audit ICMPv6 ND input"

Files: `findings/ANCHORING_STRIPPED_KERNEL_14_22.md`, `findings/FRAG6_INPUT_1422.md`,
`findings/ICMP6_ND_INPUT_1422.md`, `findings/IP6_CHAIN_1422.md`, `findings/IPV4_INPUT_1422.md`,
`findings/TCP_INPUT_1422.md`, `findings/SYSCALL_ID_MAP_14_10.md`,
`findings/disasm/frag6_input_1422.txt` (1487 lines), `findings/CHANGELOG.md` (insert),
`tools/resolve_syscall.py`. No probes or results added, so the
`findings/progress.json` inventory (`tools/render_progress.py:47-54`) is correctly
unaffected.

### What checks out

- **The anchoring method is genuinely new to `findings/` and internally
  illustrated.** Claim: "Scanning for the body's thunk instead lands in the
  registration records: proto 58 record `0xffffffff82793bb0` carries the thunk
  for `icmp6_input` `0xffffffff80a61a30`" (PR body). The two-hop method
  (body → E9 thunk → data qword) is described consistently in
  `ANCHORING_STRIPPED_KERNEL_14_22.md:21-40`, and the proto-58 identification
  is cross-checked two ways (record tag + `nd6_na_input`'s single caller,
  lines 56-63) rather than assumed. The four resolved records' spacing is
  self-consistent (record VAs differ by exact multiples of the 0x60 stride).
  Absolute VAs themselves are **UNVERIFIED** offline (image not in repo).
- **The shipped frag6 listing supports spot-checked citations.** I checked
  `FRAG6_INPUT_1422.md` D-references against `findings/disasm/frag6_input_1422.txt`
  (the only listing shipped): e.g. the completion guard at
  `0xffffffff8065a782 lea eax,[r12+r15-0x10030]` is listing line D533 as cited;
  overlap `free(ip6af)` at D433, `m_cat` at D510-512, first-fragment offset
  read at D530 before `free` at D532 — all match. The doc's overlap verdict
  ("drop incoming, no extent coalescing code exists", FRAG6 §2) is argued
  from quoted instructions, not asserted. This is the correct evidence shape
  for a static audit and should be extended to the other four audits, whose
  listings (`.local/tcpdis.txt`, `.local/dz.py` output) are **not** shipped.
- **Most of the syscall map is accurate.** Cross-checked every entry in
  `tools/resolve_syscall.py` against the committed capture
  `findings/sysent-names-13.60.csv`: 54 of 57 BSD/Sony entries match exactly
  (including the useful ones: 134 `shutdown`, 31 `getpeername`, 240
  `nanosleep`, 538 `evf_create`, 549-553/555-556 osem family). The three
  naming diffs are aliases, not errors (`pipe` vs `compat10.pipe` at csv:44,
  `sysctl` vs `__sysctl`, `umtx_op` vs `_umtx_op`) — worth a footnote.
- **Docs state their own limits in most places.** TCP §8 honestly carries
  5 U rows; IPv4 §10 lists undecidable items; IP6_CHAIN row 13 marks sockopt
  validation U; FRAG6 lists 3 UNKNOWNs. The fixes below are mostly about
  making the PR body/CHANGELOG match these in-doc limits.

### Findings

#### F345-1 (must fix, factual): "`0x27` is `recvmsg`" conflates hex and decimal

Claim (PR body item 3; `SYSCALL_ID_MAP_14_10.md:10`; also repeated verbatim
in the resolver docstring, `tools/resolve_syscall.py:10`):

> "`0x27` (39) | `recvmsg` | `nanosleep`"

39 decimal is `getppid` (`findings/sysent-names-13.60.csv:41`: `39,getppid,...`;
also `findings/ARG1_CLASSES_BSD_14_10.md` and `findings/SYSENT_PRESENCE_14_10.md:54`
"27 | `recvmsg`"). `recvmsg` is **27 decimal = 0x1b**, which the PR's own BSD
table correctly lists two sections later (`SYSCALL_ID_MAP_14_10.md:30`,
`0x1b | recvmsg`), and `nanosleep` is 240 = 0xf0 (csv:242), also in its own
table. The resolver itself gets this right (`27` → `recvmsg`; `0x27`/39 →
UNKNOWN, since `getppid` is not in its partial map) — the prose is wrong in
exactly the hex/dec way the tool exists to prevent. This is presumably the
root confusion behind the same bug in PR #337's probes (F337-5).

Fix: rewrite the row as "27 decimal (0x1b) is `recvmsg`; 39 decimal (0x27)
is `getppid`; `nanosleep` is 240 (0xf0) — a timespec passed to 27/39 fails
immediately, it does not sleep", in the doc, the resolver docstring, and the
PR body. Add a regression test (see tool section).

#### F345-2 (must fix, factual): `0x8e` is not `sigprocmask` on this ABI — still present on head

Claim (`SYSCALL_ID_MAP_14_10.md:11`): "`0x8e` (142) | `sigprocmask` on this ABI".

Contradicted by three committed artifacts:

- `findings/sysent-names-13.60.csv:144`: `142,compat.gethostid,0x265760`
  (0x265760 is the nosys handler RVA, so 142 is inert on 13.60).
- `findings/ps5_13.60_sysent.json` entry `"340": {"name": "sigprocmask", ...}`;
  `findings/ARG1_CLASSES_BSD_14_10.md:113` lists 48 as `compat.sigprocmask`
  (ENOSYS) and `:405` lists 340 as `sigprocmask` returning 0 on 14.10.
- The PR's own resolver: `0x8e` is absent from `MAP`, so the tool prints
  `UNKNOWN` while the doc names it — tool and doc disagree (already flagged
  in the existing CHANGES_REQUESTED review on this PR; still true at
  `1f96fc66`).

The headline correction survives (`getpeername` is 31 = 0x1f, csv:33). Fix:
change the row to `compat.gethostid` (142) with the csv as citation, or to
"not `getpeername`; 13.60 name `compat.gethostid` (nosys handler), 14.10
name unconfirmed" — and either way add 142 to the resolver map so doc and
tool agree, or explicitly document that the map omits it.

#### F345-3 (must fix, internal inconsistency): protosw record layout disagrees by 8 bytes between ANCHORING and IP6_CHAIN

`ANCHORING_STRIPPED_KERNEL_14_22.md:35-40` (worked example) puts the thunk
value at `0xffffffff82793bb0` **and** gives the record tag `0x0043003a` for
that same record; its table (lines 44-49) lists that VA as "thunk stored at"
for all four protos. `IP6_CHAIN_1422.md:76-80` instead defines the record
layout as "tag at +0x10 … pr_input thunk at +0x18" with table base
`0xffffffff827939c0`. With 0x60-stride records, IP6_CHAIN's layout puts
proto 58's tag at base+5·0x60+0x10 = `0xffffffff82793bb0` — the exact address
ANCHORING claims holds the thunk. The same 8-byte clash repeats for UDP
(idx 1), TCP (idx 2) and FRAG (idx 8): ANCHORING's VAs equal IP6_CHAIN's
*tag* slots (+0x10), never its *pr_input* slots (+0x18). One address cannot
hold both the tag qword and the thunk qword, so at least one doc's
base/offset definition is off by one qword. (TCP_INPUT_1422.md §1 uses the
ANCHORING VAs, so it inherits the clash.)

The relative spacing is consistent, so this is a labelling/base error, not
a method error — but a reader re-deriving the table (the doc's stated goal,
ANCHORING line 30-31) will land 8 bytes off. Fix: check the image, state one
layout (record base, tag offset, pr_input offset) once, and make ANCHORING's
"record VA" column mean the same thing in both docs.

#### F345-4 (must fix, factual): nd6_options mask bit list is arithmetically wrong

Claim (`ICMP6_ND_INPUT_1422.md:37-40`):

> "`bt r12d,ecx` with `r12d = 0x4036`: … only bits 1, 2, 4, 5, 13 and 14 are
> accepted (SOURCE_LINKADDR, TARGET_LINKADDR, PREFIX_INFO, MTU, RDNSS,
> ROUTE_INFO)".

0x4036 has bits **[1, 2, 4, 5, 14]** set — bit 13 (0x2000) is not in the
mask. The six-name enumeration therefore cannot be right as printed, and
at least the PREFIX_INFO/RDNSS assignments look shifted against the ND
option-type numbering (types are also pre-filtered by `cmp ecx,0xe`, so a
type-25 RDNSS could never reach the mask). Fix: correct the bit list from
the mask, and verify each accepted bit's option name/type against FreeBSD
11.1 `nd6.h` before naming them; if unsure, list bits only. The walker
bounds verdict (zero-len reject, `next ≤ end`, `cmp ecx,0xe` before the
table index) is unaffected and is adequately quoted.

#### F345-5 (must fix, stale PR body/CHANGELOG): scope text describes an earlier draft

The PR body was evidently written when the PR contained two audits and
never updated:

- Verification: "Every address and instruction in the **two** audit docs was
  read back…" — there are now five audit docs (ICMP6_ND, FRAG6, IP6_CHAIN,
  TCP, IPV4).
- Limits: "`ip6_input`'s hop-by-hop chain and `frag6_input`'s overlap
  handling are anchored but **not audited**" — contradicted by items 4-5 of
  the same body and by the docs themselves.
- Item 4/PR-body: "the 16-fragment and 65535-byte ceilings hold" for frag6.
  FRAG6 §3's per-queue cap is an operator sysctl at `0x83dcc1f4` of
  **unknown value** (its own UNKNOWN #1); no fixed 16-fragment ceiling for
  frag6 is established anywhere in the doc. (16/queue is the *IPv4* ceiling
  in IPV4 §5.4.) Fix or attribute.
- `findings/CHANGELOG.md` insert: the ICMP6 bullet ends "The fragment path is
  anchored but not yet audited" directly above bullets that audit it; the
  IPv4 bullet sits under the heading before the "Source:" line that was
  meant to introduce the whole entry. Reorder/reword so the changelog reads
  as one entry describing the final five audits.

#### F345-6 (must fix, overclaim in summary): "every packet parser … read end to end and is clean"

PR body final paragraph. The docs themselves carry open U rows that this
sentence erases: TCP `tcp_reass` internals and `tcp_newtcpcb` init not
disassembled (rows 24-25), teardown/timewait helpers U (rows 26-28);
IP6_CHAIN row 13 sockopt-source validation U; IPV4 §10 deferred
`ip_reass` caller and `ip_fragment` U; FRAG6 UNKNOWNs (sysctl mapping,
`0x10` flag bit consumer, `*offp ≥ 40` caller guarantee). TCP's "30 rows,
0 defect" should read "24 CLEAN, 5 U, 1 N/A" (its own §8 table). Fix the
summary to "no defect found in the audited paths; U-listed helpers remain"
— which is what the docs actually prove, and is still a strong result.

#### F345-7 (should fix): reachability premises cite uncited bench probes, and contradict PR #337

- `TCP_INPUT_1422.md:37-43`: "the bench has proven a WebContent page can
  create AF_INET/AF_INET6 SOCK_DGRAM sockets, bind UDP ports, and
  send/receive datagrams (p960/p962/p962b/p963)" and "a TCP `connect()`
  from the page was never attempted — TCP reachability … is UNKNOWN".
  No p960-series probe/capture exists in the committed repo (grep finds
  none) — **UNVERIFIED** as cited. And "never attempted" is superseded by
  PR #337 from the same bench (see cross-PR note below): connect *was*
  attempted, errno 47.
- `IPV4_INPUT_1422.md:7-12`: "measured on this bench … IPv4 packets carrying
  IP options … two-fragment datagrams that reassemble" and §4.4 "The
  measured live behavior matches: LSRR/SSRR packets were delivered and
  parsed without a crash, then dropped" — again no capture/path cited that
  exists in this repo. Mark these **UNVERIFIED** or cite the captures when
  their PR lands. (Peer-reachability of `ip_input` does not depend on the
  page being able to *send* — PR #337 shows page-originated sendto/connect
  blocked — so the audit stands either way; only the premise prose needs
  fixing.)
- `SYSCALL_ID_MAP_14_10.md:49-63` (Sony extension "measured on 14.10"):
  "`osem_create(name,0,0,1)` returns id `0x9f`, `osem_delete(0x9f)` returns
  0 and the next create returns `0x209f`" and "`osem_wait` is `0x229`".
  The resolver comment cites "details/INDEX.md rows p926/p927" — no such
  rows exist in the committed INDEX. Worse, the committed position is the
  opposite: `findings/DEAD_ENDS.md:109` "osem (549-556) — `549 osem_create`
  returns -1 for eight scalar shapes … and for a NUL-terminated name
  pointer in either slot, so the family is unreachable". A 4-arg shape
  `(name,0,0,1)` may well be the untried shape that works, but as
  committed evidence this is **UNVERIFIED** and reads as contradicting
  DEAD_ENDS. Either cite the p926/p927 captures (presumably in a companion
  PR) or downgrade to "shape to be confirmed; contradicted by 252a/253a
  for other shapes". Also fix `osem_poll` (0x22a) vs the committed name
  `osem_trywait` (csv:556, `SYSENT_PRESENCE_14_10.md:557`) — alias-note or
  correct.

#### F345-8 (should fix): dead/stale cross-references and unshipped artifacts

- `IP6_CHAIN_1422.md:6-7,62-63` cites companion audits as
  `frag6-input-1422.md` / `icmp6-nd-input-1422.md`; actual filenames are
  `FRAG6_INPUT_1422.md` / `ICMP6_ND_INPUT_1422.md`.
- `IPV4_INPUT_1422.md:13-14` cites `findings/dump-audit/ip6-chain-1422.md`,
  `frag6-input-1422.md`, `icmp6-nd-input-1422.md` — none exist under those
  names/paths (there is no `findings/dump-audit/`).
- `TCP_INPUT_1422.md:15-17` and `IPV4_INPUT_1422.md:5,821` cite
  `.local/kdis.py`, `.local/dz.py`, `.local/tcpdis.txt` and
  `kerneldumps/KIMUNAKI_PS5_kernel_1422.elf` — none shipped. Only the frag6
  listing is shipped, so only FRAG6's quotes are re-checkable from the PR
  alone (and, per "What checks out", they largely check out). Either ship
  listings for the other functions or state plainly that re-derivation
  requires a privately held image. Minor: FRAG6 §0 table cites the
  dropfrag-tail `m_freem` at D636-641; in the shipped listing D636-641 is
  inside `frag6_freef` (prologue at D631) and the `m_freem` call is at
  D648 — a one-line correction. The §0 `memmove` swapped-argument claim
  (helper at `0x80461810`, outside the shipped listing's range) is
  **UNVERIFIED** from shipped evidence.
- Self-check counts: IPV4 §9 says "20 sites" then lists 22 VAs; TCP §8
  claims "247 full-form + 14 short-form" quoted VAs were boundary-checked,
  but a plain `0xffffffff…` grep of the doc finds 364 full-form strings —
  the counting method is unstated, so the number is **UNVERIFIED** as
  printed. Clarify the method or drop the precise counts.

#### F345-9 (grading hygiene, should fix)

`ICMP6_ND_INPUT_1422.md:46` grades itself "Grade C (read from bytes, not
exercised)". `C` is not a CONTRIBUTING grade ([M]/[I]/[S]/[R]) and collides
with the docs' own "CLEAN" rows. Use e.g. "**[S]** static image read, not
exercised on hardware" (matching the CHANGELOG's "grade S" for frag6, which
is defensible: primary artifact is the image, FreeBSD 11.1 used only to
name offsets). Apply consistently across the five audits.

### `tools/resolve_syscall.py` (assessed from the diff)

Small, stdlib-only, readable. Good: unknown numbers/names fail closed
(print `UNKNOWN`/error, return 1 — lines 66-72); name lookup is
case-insensitive (line 60); `--list` is sorted. No tests are added by the
PR, and the tool is not wired into `tools/verify_offline.py`'s explicit
module list (`SAFE_TEST_MODULES`, lines 20-61 of the committed file) —
given F345-1/F345-2, an untested resolver for exactly this error class
will drift again.

Fail-open / sharp edges visible in the diff text:

1. `--grep` with no argument: line 53 `pat = argv[1].lower()` is unguarded
   → traceback (IndexError) instead of usage text. `--grep` with no
   matches returns 0 silently (lines 52-57 fall through to `return 0`) —
   a script grepping for a typo'd name succeeds with empty output.
2. `--list extra` / `--grep x extra`: extra args silently ignored.
   `--help` only works as the first argument (`0x86 --help` → "not a
   number", rc 1). No arguments at all prints the docstring and returns 0
   (lines 45-47) — success exit for a usage error.
3. Number parsing via `int(a, 0)` (line 64) silently accepts forms a
   probe author may not intend: `+27`, `1_0` (=10, `unlink`), `0o17`;
   rejects `010`. Negative input formats as `0x-1 (-1) = UNKNOWN`.
   None of this is documented.
4. `BYNAME = {v: k for k, v in MAP.items()}` (line 41) silently drops
   duplicates if two numbers ever share a name; currently all values are
   unique, but nothing enforces it.
5. The map is a partial subset (e.g. 39 `getppid`, 48 `compat.sigprocmask`,
   340 `sigprocmask`, 430 `thr_create` absent) — fine if stated, but the
   docstring presents it as "the map" for the misread-id problem, and
   430/27-style ids are precisely the ones #337's probes misused.

Suggested exact test cases for a new `tools/test_resolve_syscall.py`
(registered in `verify_offline.SAFE_TEST_MODULES` by the PR author):

| Case | Expected |
|---|---|
| `0x86`, `134` | `shutdown` (regression: not `recvfrom`) |
| `27`, `0x1b` | `recvmsg`; `39`, `0x27` → `getppid` if added, else documented UNKNOWN — **never** `recvmsg` |
| `0x8e`, `142` | `compat.gethostid` (per csv:144); `340`/`0x154` → `sigprocmask` |
| `0x1f`, `31` | `getpeername`; `0xf0`, `240` → `nanosleep` |
| `recvfrom`, `RECVFROM`, `RecvMsg` | reverse lookup, case-insensitive |
| `0x21a`/`538` → `evf_create`; `554` | `osem_trywait` (deliberate alias decision, pinned) |
| unknown `0x9999`, unknown name `nosuchcall` | output + rc 1, known args still printed |
| `--grep` (no arg) | usage to stderr, rc 2, no traceback |
| `--grep zzzqqq` | rc 1 (or documented rc 0 — pin one behaviour) |
| no args; `0x86 --help`; `--list extra` | usage/rc pinned by test |
| `-1`, `0`, `010`, `1_0`, `+27`, `12x` | pinned outcomes (no `0x-1` formatting) |
| round-trip | every `MAP` value unique; `BYNAME[MAP[k]] == k`; sorted `--list` |
| subset-vs-csv | every `MAP` entry with a csv counterpart matches `findings/sysent-names-13.60.csv` or is in an explicit alias allowlist (`pipe`, `sysctl`, `umtx_op`) |

### #345 verdict: MERGE-AFTER-FIXES

Exact fixes for the author:

1. Correct the `0x27`/`recvmsg` row (doc, resolver docstring, PR body) per F345-1.
2. Correct the `0x8e` row per F345-2 and sync the resolver map.
3. Resolve the 8-byte record-layout contradiction (F345-3) against the image; use one layout everywhere.
4. Correct the nd6 mask bit list/names (F345-4).
5. Rewrite PR body summary/limits/verification and the CHANGELOG insert to describe the final five audits; drop/fix the frag6 "16-fragment" claim (F345-5).
6. Soften "read end to end and is clean" to match the U rows; state TCP row counts correctly (F345-6).
7. Downgrade or cite the p926/p927/p941/p960-class bench claims and the osem "measured" paragraph; reconcile with `DEAD_ENDS.md:109` (F345-7).
8. Fix companion-audit filenames and the D641 citation; state which listings/artifacts are not shipped (F345-8).
9. Normalise grades to [M]/[I]/[S]/[R] (no "Grade C") (F345-9).
10. Add `tools/test_resolve_syscall.py` with the cases above and register it in `verify_offline.py`; fix the `--grep` no-arg crash (tool section).

---

## PR #337 — "WebContent primitive transfer + Remote Play external surface (original 2026-11-30 bench)"

Files: `findings/WEBCONTENT_PRIMITIVE_TRANSFER_2026-11-30.md`,
`findings/REMOTE_PLAY_SURFACE_2026-11-30.md`, probes `p819`–`p831` (13 files,
`probes/phase13_webkit/`), 12 captures in `details/phase13_webkit/`, 9 in
`details/phase18_ethernet/` (incl. two DHCP files — see F337-10), and 6 new
`details/INDEX.md` rows.

### What checks out

- **p818 fingerprint arithmetic (single boot).** Capture
  `p818_base_constant_20261130.txt` beacons `VP=0x821411b28`,
  `s0=0x81fd00fb0`, `s1=0x81fd00fe0`, `s2=s4=s5=0x81e1c5750`,
  `BASE-candidate=0x81e1c4000`. Recomputed: `s1-s0=0x30`,
  `s0-BASE=0x1B3CFB0`, `s2-BASE=0x1750`, `VP-BASE=0x324DB28`,
  `VP & 0x3fff = 0x1B28` — all exactly as the doc claims. The slot deltas
  themselves are **[M]** (for this one boot; see F337-2 on "three boots").
- **Child-thread execution (p819) and syscall loop (p820).** Beacons
  `CHILD marker=0xdeadbeefcafe|tid=0x18ed0|EXECUTED` and
  `CHILD ret=0x88|tid=0x18f62|SYS_LOOP` are present in their captures, and
  `0x88` = 136 matches the `pid = 136` LOG line in the same sysloop
  capture, consistent with a `getpid` (20) loop. The probe code's
  marker/sentinel design (result initialised 0, marker non-zero) makes
  these two claims sound — the problem is only the surrounding timing
  prose (F337-5).
- **GPU via p828/p830.** `GPU mmap=0x200bf0000|errno=0` (p828) and
  `RW2 map=0x30000000|stored=0xdeadbeef|head=0x0` (p830) are beaconed as
  claimed; syscall 477 with flags `0x1002` matches the committed primitive
  (`findings/STRATEGY.md:68`). p830 is a clean [M] for "hint honoured + ROP
  store + CSS read-back" — the doc does not overstate this one.
- **Remote Play fuzz rounds (the bulk).** `rp_http_fuzz1`: every 9295
  malformed round answered the identical `403 … 80108bff` (132B) with
  canaries green — supports "pre-auth disciplined" **[M]**. `rp_http_fuzz2`:
  41800 verb echo is bounded (84 bytes echoed for verbs ≥128, measured
  from the capture; `%s`/`%n` echoed literally; 16k header →
  "Request Too Large") **[M]**. `rp_content_fuzz`: all keyboard/DualSense/
  switch/GO_HOME rounds `alive=True canary=ok`, kb-toggle honestly logged
  as `connect failed: no nonce` — the doc's "one honest gap" matches
  **[M]**. `rp_ctrl_fuzz`: unknown types `0xdead`/`0xffff` → empty
  type-0x0 reply **[M]**.
- **sess/init slot reservation (one interval).** `rp_session_capture`
  shows a 200+`RP-Nonce` at t=…186.7, then 403 `80108b10` for every poll
  (including +2s…+27s polls) until the next 200 at …218.8 — a 32.1 s
  half-open holding interval not extended by 5 s polls. **[M] for that
  interval**; the "~30-60 s" generalisation is [I] from it (see F337-9).

### Findings

#### F337-1 (must fix, gate): inventory not re-pinned — offline gate fails on this head

The PR adds 13 JS probes and 21 result `.txt` files but does not touch
`findings/progress.json`. Committed inventory is `js_probe_files: 81,
text_result_files: 4366` (`findings/progress.json`; counting rules in
`tools/render_progress.py:47-54`); this PR makes them 94 and 4387
(`phase_dirs` counts `probes/*` dirs only, so the new `details/phase18_*`
dir correctly leaves it at 60). The head therefore fails
`verify_offline.py` at the inventory assertion — this was already
identified in the existing review/comment thread on the PR, with a
verified two-line fix; it is still absent at `11b95e71`. Fix exactly as
already verified on the PR: set `js_probe_files: 94`,
`text_result_files: 4387`, run `tools/render_progress.py` (footer →
`4025 probes · 4387 results`), then `--check` and `verify_offline.py`.

#### F337-2 (must fix, grading/label): p818 "WebProcess base verified end-to-end" conflates text-top with image base; multi-boot claim unsupported

Doc heading: "Verified per-boot WebProcess base arithmetic (p818)" —
"`BASE = VP - 0x324DB28` is page-aligned on every boot", "verified …
against the leaked slots on **three independent boots**", "the header
page at BASE is not R-readable (reads of it kill the frame)". INDEX row
grades it [M]: "WebProcess base = VP − 0x324DB28 verified end-to-end".

The committed taxonomy already settles this and the PR must follow it:
`findings/VP_RVA_ANCHOR_TAXONOMY_2026-12-02.md:13,38-44` — `0x324DB28` is
**VP − text_top** ("first execute-only page below VP"), consistent with
the [M] `VP − text_base = 0x724DB28` (difference exactly `0x4000000` =
64 MiB .text, cross-checked against
`findings/WEBKIT_TEXT_SIZE_BUILD_ESTIMATE_2026-11-12.md`); the **image base**
remains unresolved between hypotheses A/B (taxonomy lines 52-55), and
"the row's label 'WebProcess base = VP − 0x324DB28' conflates text top
with module base" (lines 43-44). Relative slot deltas cannot select an
absolute base — the repo's fail-closed position
(`findings/DATA_GATHER_FAIL_CLOSED_2026-11-25.md`).

Additionally, from the capture itself: there is exactly **one**
WALK/VT sequence (19:48:13–15), not three boots — "three independent
boots"/"every boot" are **UNVERIFIED** from the committed capture; and
the capture ends at `P817F-ARM-HDR` with **no** subsequent read/kill
beacon, so "header page exec-only (reads kill)" is inferred from
absence, not beaconed. No p818 probe source is included in the PR, so
how `BASE-candidate` was computed cannot be re-derived except by the
arithmetic above. Finally, the name **p818 collides** with the committed
14.00 p818 boundary-scan probes (`findings/VP_RVA_ANCHOR_TAXONOMY_2026-12-02.md:80`,
`details/p818_fw1400_boundary_scan_20261118.txt`) — two different probes
one ledger ID apart in search results.

Fix: retitle to the text-top anchor ("text_top = VP − 0x324DB28, kill
boundary at ARM-HDR; readable side unbracketed; image base unresolved —
see `findings/VP_RVA_ANCHOR_TAXONOMY_2026-12-02.md`"), grade the fingerprint
deltas [M], the text-top identification [M]/[I] per taxonomy, and
"WebProcess/image base" **[I] candidate only**; cross-reference
`0x724DB28` [M] and the unverified rig hardcode `0xC6A1B28`; delete or
evidence "three boots"; give this probe a distinct name (e.g. p818gb) in
the capture filename, INDEX row, and doc.

#### F337-3 (must fix, evidence gap): calibration & PMC tables cannot be mapped from the committed captures

`WEBCONTENT_PRIMITIVE_TRANSFER_2026-11-30.md:31-40` tabulates
`getuid/geteuid=1`, `socket(STREAM)=fd5`, `socket(DGRAM)=fd8`,
`sysctl(kern.ostype)=0`, `sys585=1`, PMC `563-566` pid-path `-1`,
`566 sel-0/567 = 0/-1`, `sysctl(kern.proc.all)=-1`, citing
`webcontent_calibration_20261130.txt` + `webcontent_pmc_pidpath_20261130.txt`.

Those captures contain only opaque chain beacons (`CALL0..CALL9 ret=…`,
`VERDICT '87'`), interleaved out of order, with **multiple identical
rets** (several `0x…0`, two `0x…1`, one `0x…5`, one `0x…8` in the
calibration file; one `0` and five `-1` in the PMC file). No calibration
probe source is included in the PR, so which `CALLn` is which syscall —
and with what arguments (e.g. that the `-1`s are the pid-path shape
`563(88)` rather than any other failing call) — **cannot be determined
from committed evidence**. The INDEX row grades this [M]; as committed
it is an [I] reconstruction at best, UNVERIFIED in its per-call mapping.
(Fd 5 then fd 8 also implies fds 6-7 were occupied in that process —
relevant to F337-6's hardcoded-fd probes.)

Fix: ship the calibration/PMC probe source(s) so CALLn↔call mapping is
checkable, or downgrade the table to the unlabelled rets actually
beaconed and mark the mapping [I].

#### F337-4 (must fix, evidence gap): sandbox-boundary capture does not contain the dynlib/connect evidence cited for it

`galberik_sandbox_recon_20261130.txt` (7 lines) contains exactly:
`errno=47` (connect), `sendto-errno=14`, `ERR2 good=14|bad=14`. The doc
(§"Sandbox boundary", lines 65-80) and INDEX row additionally claim:
per-port connect results, "`dynlib (593)`: Handle 0 = `NKWebProcess.self`,
handle 2 = `libSceLibcInternal.sprx`; handles 1,3,4,5,6 = -1. Neither
reachable record carries a base in the +0x100..0x118 tail (zeros)", and
"sys 592 refused: -1". **None of those beacons are in the capture**
(a grep for `NKWebProcess`, `DL0`, `DLH`, `REC0`, `LOOP1`, `SOE` across
all PR captures finds hits only in the doc/INDEX text). The probe code
that would emit them exists (p823 `LOOP1`, p824 `SOE`, p825 `DL0/DLL`,
p826 `REC0-3`, p827 `DLHn`), so the lines may exist in the author's
server log — but as committed, the dynlib/name-only and 592 claims are
**UNVERIFIED**, and they are the load-bearing half of the sandbox
section. Also qualify: connect/sendto were tested to **loopback only**
(p823/p824 ports on 127.0.0.1; p825/p826 same), so "the family is
refused before any routing decision" / "TCP and UDP are both closed
from WebContent" is an [I] generalisation from errno 47/14, not [M] for
non-loopback destinations.

Fix: append the missing beacon lines to the capture file (from the same
server log the header comment cites), or delete/downgrade those
sub-claims to UNVERIFIED.

#### F337-5 (must fix, probe bug): syscall 27 is not nanosleep — timing claims in p820/p821/p831 and INDEX p819 are wrong

p820, p821 and p831 use `poc_syscall(27, [ts, …])` described as
"nanosleep 1s" (p820:36, p821:56 comment; p831 child chains use rax=27).
On this ABI 27 decimal is **`recvmsg`** (`findings/sysent-names-13.60.csv:29`,
`findings/SYSENT_PRESENCE_14_10.md:54`),
and `nanosleep` is **240** (csv:242; every committed Lua probe uses
`make_syscall(240)`, e.g. `probes/phase16_thr_create_crash/76e_*.lua:33`).
This is the same hex/dec-style misread corrected (incorrectly, see
F345-1) in the companion PR #345.

Consequences, precisely scoped (the headline beacons survive; the
mechanism prose does not):

- **p820**: the parent does not "sleep in-plan" — `recvmsg(ts_ptr_as_fd,0,0)`
  fails fast. The observed 2.3 s gap before the CHILD beacon is the
  probe's `setTimeout(2500)`, not an in-plan sleep. Child getpid-loop
  itself is still [M] (marker design is sound).
- **p821** (blocked-reader race): there is no 1 s delay before
  `close(FD_GUESS)` — close executes immediately after `thr_create`
  returns in-plan, so "child blocks in read, parent closes under the
  blocked reader" timing is **not established**. Worse, the result slot
  is initialised to `0` and EOF also returns `0`, and a still-blocked
  child also leaves `0` — the beacon (`child=0x0`) cannot distinguish
  "clean EOF wake" (doc's claim) from "child never returned". The
  "close-under-blocked-reader shape is dead" conclusion is therefore
  **UNVERIFIED** from this capture/design. Fix requires a non-zero
  sentinel + distinct EOF marker and a real 240 sleep (or in-plan delay
  that demonstrably lands after the child blocks), then a rerun — or
  withdraw the p821 sub-claim.
- **INDEX p819 row**: "child stores marker then parks (**nanosleep
  68y**)" — p819's child parks in a `pop_rsp` spin loop (probe lines
  18-24); there is no nanosleep in p819 at all (the 68-year timespec is
  p831's `tsA/tsB`, also via syscall 27). Correct the row.
- **p831** (staged, not run): children loop `recvmsg` instead of parking
  in nanosleep; `childChain()` ignores its `marker/shared/proof`
  parameters except `ts` (proof slots are allocated, never written);
  there is no barrier — child A is created (and stores) before child B
  exists, so the "race" is sequential by construction; and the parent
  never checks the `mmap` slot actually returned `0x30000000` before
  children store to the hardcoded `0x30001000`. Fix all of this before
  the planned run; the doc's "runs unchanged on the next session" (line
  111-112) should be withdrawn until then.

#### F337-6 (should fix, probe fragility): hardcoded fds and unsequenced slot reads

- p823/p824/p825/p826 hardcode `FD=5` and never read the `socket()`
  return slot. In the calibration capture the DGRAM socket was fd **8**
  (fd 5 was STREAM) — in a fresh process fd 5 may well be the DGRAM
  socket, and the captured errnos suggest the intended socket was used,
  but the probes cannot prove it; if fd allocation shifts, p825's
  `sendto` targets whatever fd 5 is. Same for p821 `FD_GUESS=5` (here the
  capture does beacon `sv=5,8`, so the guess was right that boot) and
  p822's `FD0=5, FD1=8` assumed before `socketpair` runs (capture
  confirms `sv=5,8` that boot). Note as fragility; a rerun should read
  back the socket/socketpair slots where the plan language permits.
- p822 doc: "669 submitA + 663 **mode-0** count-2 control + 669 submitB —
  both waits ret -1, no arming bit" (WEBCONTENT lines 57-60). The probe
  actually runs mode **1** as the control wait for A and mode **0** as
  the bug shape for B (p822 lines 47,49 comment/args). And the waits'
  return values are never beaconed — only `out=0,0,0,0|st=0x1,0x1|
  err=0x80020010,0x80020010`. What the capture **does** support [M]:
  requests queued (state 1), delete refused in-flight with
  `0x80020010` from WebContent — a genuine cross-check of
  `findings/AIO_INFLIGHT_14_10.md:38-43`. "Both waits ret -1 / no arming
  bit" is UNVERIFIED as beaconed; reword to the out/st/err evidence.
  (Request layout offsets/nbyte/buf/fd and cmd `0x1001` match
  `findings/AIO_BATCH_14_10.md:25-27` / `AIO_INFLIGHT:10` — that part is
  consistent with committed evidence.)
- p829: no `RW` beacon exists in `galberik_gpu_rw_20261130.txt`; the run
  ends in the scheduled check throwing `ERR_ERR RangeError: invalid
  read address` (also in the other GPU captures at 22:48:16). The probe
  reads `errno` via `slot(4)` (p829 line 30) where p828's scheme uses
  `slot(2)` for the same second-call position — the extra `store_rax`
  step's slot accounting is at best undocumented and plausibly wrong,
  and `read32(LAST+0x100)` on a stale mapping throws by design of the
  read engine. The doc's "ROP store into the stale address stalls the
  chain without killing the process (return slot stays sentinel)" is
  not in the capture (the chain's own `CALL1 ret=…deadbeef` beacon
  shows the gadget returned `MARK` in rax, which says nothing about
  where/whether the store landed). Mark p829 a failed/inconclusive run;
  p828+p830 carry the GPU claim on their own. (Also note the three GPU
  capture files overlap in time and duplicate each other's lines —
  dedupe or note they are windows of one server log.)

#### F337-7 (must fix, evidence gap): 65535-port sweep, UDP probe list, and health-200 have no captures

`REMOTE_PLAY_SURFACE_2026-11-30.md:12-15`: "Full TCP SYN sweep, all
65535 ports: exactly two open — 9295 and 41800"; "UDP probes:
987/1900/123/9296/9297/8572 answer ICMP type 3 code 3; 5353 and 9302
silent." No sweep output, scanner script, or UDP-probe capture is in
the PR — **UNVERIFIED** as committed. (That 9295/41800 listen is [M]
from every fuzz capture's canary; that *nothing else* listens is the
unsupported part.) Either add the sweep capture or downgrade to "the
two services fuzzed below".

Line 29: "`GET /sce/rc/health` answers 200 to anyone". No health-path
200 exists in any capture (the five `200 OK`s in the session capture
are sess/init nonces and one sess/ctrl). Worse, `rp_http_fuzz1` round
R00 is labelled `baseline-health-9295` and answered
`403 … 80108bff` — if R00 was the health path, the claim is directly
contradicted; if "health" there meant the canary probe, the mapping is
UNVERIFIED either way (fuzz scripts not shipped). Add the health
request/response capture or delete the sentence.

#### F337-8 (must fix, internal consistency): length-ladder coverage and the "slot never freed" line

Doc lines 56-58: "declared lengths 64B / 100B / 1MB / 16MB / 1GB against
8 actual bytes: the console buffers and waits, no crash". The capture
(`rp_len_ladder_20261130.txt`) shows actually-tested-and-alive sizes
64B (×3 runs), 1M, 16M, 1G, plus idle-hang at declared-100 — while
4096, 64k, 128M and max **never connected** ("connect failed: no nonce
(busy slot?…)"), i.e. were not tested in those rounds. The doc's size
list should be the tested set, with the busy-slot failures disclosed.
And the capture's own line after idle-hang — "`slot never freed -
daemon state broken? stopping`" — is a state anomaly the doc's
"both disciplined, zero crashes" framing should acknowledge rather
than omit (the subsequent re-runs recovered, per the same file).
Similarly `rp_ctrl_fuzz`'s `len-lie-huge: alive=False … channel died -
stopping` is fairly described as clean single-connection teardown
(canary ok), but "zero crashes" should keep that qualifier attached
where the summary sentence appears.

#### F337-9 (should fix, grading): TTL generalisations and the key-oracle claim exceed their captures

- Half-open "~30-60s": supported by **one** measured 32.1 s interval
  (above) plus busy-slot waits in ladder/content captures labelled
  "wait ~60s" by the harness script itself (its own guess, printed in
  the capture). Grade the range [I] from that interval, or measure a
  second interval.
- Vanished-client "~20s" (doc line 40-41): no labelled timed sequence
  measures an abandoned control connection's slot release in the
  captures (ctrl fuzz reads are 12 s; session keepalives are 5 s
  heartbeats on a live connection). **UNVERIFIED** as committed.
- "The 200-vs-403 answer also serves as a key-validity oracle for
  guessing registkeys" (lines 45-46): `rp_http_fuzz3` shows **every**
  key shape — including `baseline-valid` — returning the same
  `403 80108b10`, because the slot was busy throughout that run. That
  capture therefore does not demonstrate an oracle; demonstrating one
  needs a free-slot invalid-key control (different code, e.g.
  `80108bff`, on a free slot). The session capture shows valid-key→200
  on a free slot [M], so the oracle is [I] plausible, not [M].
- Frame grammar (line 53, "4-byte big-endian length + 2-byte type +
  payload") is chiaki-derived **[R]** (the doc's own framing cites
  chiaki-ng); session-capture frames are consistent with a length-led
  framing but the doc should not grade the grammar itself [M]. (The
  unknown-type→type-0x0 behaviour is [M] per `rp_ctrl_fuzz`.)

#### F337-10 (must fix, orphan evidence): DHCP captures are included but nowhere documented — and their printouts overclaim

`details/phase18_ethernet/dhcp_fuzz_20261130.txt` (28 OFFER-stage
payloads, all "rejected cleanly") and `dhcp_ack_fuzz_20261130.txt`
(9 ACK-stage rounds) are added by this PR but mentioned in neither
doc, the PR body, nor any INDEX row. Read literally, the ACK file
asserts "CRASH CANDIDATE: no packet for 30s after payload ACK" (×6)
and "silent = lease ACCEPTED, injection persisted to lease file"
(×3) — these are the fuzzer's own print statements interpreting
**silence**, not measured crashes or persisted injections (no
ping/Chiaki/console check is recorded in the capture). As committed
they simultaneously (a) contradict the PR's "zero crashes" surface
narrative and (b) support nothing, being undiscussed. Either document
them honestly (OFFER-stage rejections [M]; ACK-stage silence
UNVERIFIED pending a liveness check) with INDEX rows, or drop the two
files from the PR.

#### F337-11 (must fix, hygiene): INDEX completeness and credentials in the session capture

- Missing INDEX rows: p820, p821, p822 have captures but no rows (only
  p819 is rowed, from the group header). The `rp-lane` row's capture
  column points only at `rp_len_ladder_…` while its claim spans
  `rp_http_fuzz1/2/3`, `rp_session_capture`, `rp_content_fuzz`,
  `rp_ctrl_fuzz`. The p823-p827 grouped row points at the 7-line
  sandbox file (F337-4). Add rows / correct pointers, and fix the p819
  row's mechanism (F337-5). (p831 correctly has no row — staged, not
  run — but then the doc should not promise it "runs unchanged".)
- `rp_session_capture_20261130.txt` publishes live-looking pairing
  material in cleartext throughout: an `RP-Registkey:` value (redacted
  here — present in the PR #337 capture; not republished in this review),
  `RP-Auth: …`, `RP-Did: …`, enterkey material. Even if this is the
  author's own bench console, a pairing registkey should not be
  committed to a public repo. Redact/replace these values (keeping
  lengths/shapes) before merge.

#### F337-12 (probe code, staged): p831 must be fixed before its planned run

Covered in F337-5; collected here as the pre-flight list: syscall 240
not 27; check `slot(1) == 0x30000000` before storing to the hardcoded
shared word; implement the barrier (or accept sequential-store and say
so); write the proof slots the children allocate; use distinct
sentinels (parent reads `shared==0` vs winner markers — currently a
child that never stored is indistinguishable from a lost race, same
class of flaw as p821).

### #337 verdict: MERGE-AFTER-FIXES

Exact fixes for the author:

1. Apply the verified inventory fix (F337-1) and regenerate progress artifacts.
2. Relabel/regrade p818 as the text-top anchor per the taxonomy doc; cross-reference `0x724DB28`/`0xC6A1B28`; remove "three boots" or evidence it; rename to avoid the 14.00 p818 collision (F337-2).
3. Ship calibration/PMC probe source or downgrade F337-3's table mapping to [I].
4. Append the missing DL/REC/LOOP/SOE beacon lines to the sandbox capture or delete/downgrade the dynlib/592/per-port claims; qualify loopback-only scope (F337-4).
5. Correct all `nanosleep=27` uses/prose (doc, INDEX p819 row): p820 timing prose, p821 race claim (withdraw or rerun fixed), p831 pre-flight list (F337-5, F337-12).
6. Reword p822 to the beaconed out/st/err evidence (mode-1 control, mode-0 shape); mark p829 failed/inconclusive (F337-6).
7. Add port-sweep/UDP/health captures or delete/downgrade F337-7's claims.
8. Correct the length-ladder tested-size list, disclose busy-slot failures and the "slot never freed" anomaly (F337-8).
9. Regrade TTL ranges/oracle/grammar per F337-9 (vanished-client ~20 s needs a timed capture or removal).
10. Document or drop the DHCP captures (F337-10).
11. Add missing INDEX rows, fix capture pointers, redact registkey/auth material from the session capture (F337-11).

---

## Cross-PR note (#345 ↔ #337)

The two PRs are from the same bench/author three days apart and read
each other's territory without acknowledging it:

- #345 `TCP_INPUT_1422.md:40-43` says TCP `connect()` from WebContent
  "was never attempted" and raw sockets are not obtainable "on this
  bench"; #337 (2026-11-30, *earlier*) attempted connect (errno 47,
  p824) and created AF_INET STREAM/DGRAM sockets (fd 5/8,
  calibration). Whichever merges second must update the other text —
  the accurate joint statement is: socket() creation permitted,
  loopback connect refused (47), UDP sendto fabricated-EFAULT (14),
  SOCK_RAW not demonstrated.
- Both PRs contain the same 27/39 hex-dec confusion (#345 doc table,
  #337 probes) — fixing the syscall map (F345-1) and adding resolver
  tests is the durable fix for the class.

## Limits of this review

Static reading only. I could not verify: any 14.22 VA/instruction claim
beyond the shipped frag6 listing; the galberik chain's internal slot
semantics (external repo, not shipped); RP/DHCP harness scripts
(not shipped — round labels taken at face value where captures are
self-labelling); either PR's `verify_offline.py` result. Claims
depending on those are marked UNVERIFIED above rather than assumed.
Nothing here disputes the two PRs' central, beacon- or listing-backed
results: E9-thunk anchoring + no-defect-found packet-parser audits
(#345, with U rows intact), and child-thread execution, hinted GPU
RW from WebContent, and a disciplined RP pre-auth/control surface
(#337, with the specific sub-claims listed above evidenced).
