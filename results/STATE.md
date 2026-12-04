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
- next_action: Anchor taxonomy done 2026-12-02: docs/VP_RVA_ANCHOR_TAXONOMY_2026-12-02.md + ledger row vp-rva-anchor-taxonomy (committed 524ca30f, PR #336); 14.10 text size = 0x4000000 exactly (64.00 MiB) vs Build-wc 64.52 MiB (0.76% skew); image base unresolved A vs B, discriminator = magic reads at VP-0x724DB28 and VP-0xC6A1B28 (p817 rig; #244 merged with the independent #240 evidence review, #243 closed unmerged). #337 follow-up (comment 7344491856) relabels ng643 p818 row as text-top, not module base; exact inventory patch posted 2026-12-04 (js 81->94, results 4366->4387). #339 14.00 iterator/vtable cross-check posted 2026-12-04 (comment 7398629286, PR #346); #345/#342 changes requested. Gate 465 OK. Pending: maintainer review on our PRs.
- queued_probes: 1407a/1408a/1409a assessed DEAD offline 2026-11-17 (SA26_51_54_48_OFFLINE_ASSESSMENT doc); no queued probes remain
- notes: all kernel addresses valid this boot only; if rebooted re-measure with fault oracle first
- ipv6_options: 2292PKTOPTIONS(6)=BLOCKED, PKTINFO(46)=OK, TCLASS(61)=OK, RTHDR(51)=partial, DSTOPTS/HOPOPTS=BLOCKED
- phase34_results: 56 captures examined 2026-11-10; 0 anomalies across all SHM/socket/VM/mmap races
- repo_overhaul: Phases 0-4 COMPLETE 2026-11-11: CLAUDE.md slim, PRs resolved, search index, capability graph, autonomous runner (54 tasks, 3 validated)
- chiaki_mcp: validated 2026-11-12, PostMessage automation working, Enter+2 refresh sequence confirmed
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
