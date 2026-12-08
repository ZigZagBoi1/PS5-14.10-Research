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
- active_question: BROWSER PATH EXHAUSTED locally. Upstream now crowdsourcing the 14.10 VP_RVA measurement via data-gather tester rig (probe-modules.html, p691 walk, BASE=VP-0xC6A1B28 assumed). Our blockers unchanged locally: no console, browser path dead. External dependency: tester SUCCESS beacons give 14.10 VP+slots -> RVA confirm/recompute vs 13.60 capture.
- race_assessment: ALL DEAD: PKTINFO=embedded struct, SNDBUF=mbuf logical overflow, close+setsockopt=fget blocks, 16 CVEs blocked. See docs/KERNEL_RACE_OFFLINE_ASSESSMENT_2026-11-10.md
- cve_assessment: 17 FreeBSD kernel CVEs (2019-2026) checked; ALL blocked on 14.10 (feature removal, missing prereqs, zone isolation, existing locks). See docs/CVE_KERNEL_RW_ASSESSMENT_2026-11-10.md; CVE-2026-45256 assessed separately: docs/CVE-2026-45256-PS5-14.10.md
- cve_2020_7457: SA-20:20 patch adds INP_WLOCK only around ip6_pcbopts (2292 path). PKTINFO already locked in ip6_ctloutput. Sony blocked 2292 entirely. 91d/92c tested PKTINFO race to 11K+ calls = clean.
- next_action: 2026-12-08: posted offline reviews — PR345 APPROVED (ng643 anchor/parsers/resolver; gate 458 OK on head; two polish asks), PR348 APPROVED (jchp05 kernel-base-vs-memory-access clarification; gate 458 OK). Issue #339 closing cross-check written (docs/ISSUE_339_GALBERIK_COMPLETION_CROSSCHECK_2026-12-08.md + ledger row): sanechkin79 galberik ROP completion verified offline against galberik f453bcf (gates make false-positive unlikely; table_shift -6 clamp-saturation caveat; A/B discriminator cautions). Remaining ask to their bench: raw 8-slot 14.00 beacons for the fingerprint gate — the 0x170F978-vs-0x1710B78 delta conflict is the last open cross-firmware question. ArjunD717's four new-origin branches are rebases of merged PRs #221-#224/#232/#252 (content check SAME vs master) — no action. Still pending maintainer review on the PR stack (#329-#347); corpus archive regen deferred.
- queued_probes: p832_apng_malformed_decoder.html bench run pending (CRASH_CLASS MODERATE); p567_feature_detect.js residue rows bench pending
- notes: all kernel addresses valid this boot only; if rebooted re-measure with fault oracle first
- ipv6_options: 2292PKTOPTIONS(6)=BLOCKED, PKTINFO(46)=OK, TCLASS(61)=OK, RTHDR(51)=partial, DSTOPTS/HOPOPTS=BLOCKED
- phase34_results: 56 captures examined 2026-11-10; 0 anomalies across all SHM/socket/VM/mmap races
- repo_overhaul: Phases 0-4 COMPLETE 2026-11-11: CLAUDE.md slim, PRs resolved, search index, capability graph, autonomous runner (54 tasks, 3 validated)
- chiaki_mcp: validated 2026-11-12, PostMessage automation working, Enter+2 refresh sequence confirmed
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
