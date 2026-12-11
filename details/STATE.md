# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: PS5 rebooting from rest mode (2026-11-14 12:05 UTC). Chiaki restarted, attempting wake+connect.
- kernel_text: 0xFFFFFFFFD5000000 (measured 2026-11-10, probe 1199b, slide +0x55000000)
- kernel_data: 0xFFFFFFFFD5CE0000 (TEXT + 0xCE0000, SDK v0.45)
- allproc: 0xFFFFFFFFD85B9EA0
- security_flags: 0xFFFFFFFFD6A84064
- rootvnode: 0xFFFFFFFFD8E3B510
- last_probe: eval-1407a-1408a-1409a-offline
- active_question: Browser path exhausted locally (no console). Base anchor settled offline 2026-12-09 as hypothesis C (BASE = VP - 0x324DB28, image base) per findings/ISSUE_339_BASE_ANCHOR_SETTLED_2026-12-09.md / issue #339; A (0x724DB28) is text-base only, B (0xC6A1B28) is 13.60 s0 fingerprint (wrong firmware/provenance). Remaining blockers: module/text write aiming + kernel read primitive; on-device confirmation useful but not blocking anchor.
- race_assessment: ALL DEAD: PKTINFO=embedded struct, SNDBUF=mbuf logical overflow, close+setsockopt=fget blocks, 16 CVEs blocked. See findings/KERNEL_RACE_OFFLINE_ASSESSMENT_2026-11-10.md
- cve_assessment: 17 FreeBSD kernel CVEs (2019-2026) checked; ALL blocked on 14.10 (feature removal, missing prereqs, zone isolation, existing locks). See findings/CVE_KERNEL_RW_ASSESSMENT_2026-11-10.md; CVE-2026-45256 assessed separately: findings/CVE-2026-45256-PS5-14.10.md
- cve_2020_7457: SA-20:20 patch adds INP_WLOCK only around ip6_pcbopts (2292 path). PKTINFO already locked in ip6_ctloutput. Sony blocked 2292 entirely. 91d/92c tested PKTINFO race to 11K+ calls = clean.
- next_action: 2026-12-11: PR #359 (STATE/TODO refresh) open, CI green, awaiting code-owner sign-off. #357 14.00 RTM_GET verdict PARTIAL S (boot A raw-byte-backed; B-E logs outstanding) — reply to sanechkin79 pending approval. #358 mja00 14.22 TSV MERGE-AFTER-FIXES (title 99.27% vs recomputed 99.30%, 176 sub_ rows) — review pending approval. P0 focus: 'Aim module/text write' and 'Build kernel read primitive' are bench-blocked (no 14.10 unit); p832/p567 bench runs pending.
- queued_probes: p832_apng_malformed_decoder.html bench run pending (CRASH_CLASS MODERATE); p567_feature_detect.js residue rows bench pending
- notes: all kernel addresses valid this boot only; if rebooted re-measure with fault oracle first
- ipv6_options: 2292PKTOPTIONS(6)=BLOCKED, PKTINFO(46)=OK, TCLASS(61)=OK, RTHDR(51)=partial, DSTOPTS/HOPOPTS=BLOCKED
- phase34_results: 56 captures examined 2026-11-10; 0 anomalies across all SHM/socket/VM/mmap races
- repo_overhaul: Phases 0-4 COMPLETE 2026-11-11: CLAUDE.md slim, PRs resolved, search index, capability graph, autonomous runner (54 tasks, 3 validated)
- chiaki_mcp: validated 2026-11-12, PostMessage automation working, Enter+2 refresh sequence confirmed
<!-- STATE:END -->

Session start: this block, then the last ten rows of `details/INDEX.md`,
then only the document section the active question names.
