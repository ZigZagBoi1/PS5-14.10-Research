# Maintainer summary — open PR queue (2026-12-04)

**Author:** jsrkamal2002 (offline contributor)
**Scope:** ZigZagBoi1/PS5-14.10-Research open PRs at 2026-12-04 23:30 IST
**Local gate:** `python3 tools/verify_offline.py` OK on every branch listed below (skipped=8 each).

---

## Merge-ready (approved, CI green, clean)

| PR | Title | Review | CI | mergeStateStatus | Notes |
|---|---|---|---|---|---|
| #329 | fix(probes): isolate tester-hub callbacks by run token | APPROVED (ng643) | 3/3 pass | CLEAN | Re-verified 2026-12-04: `verify_offline.py` 463 tests OK, `git diff --check` clean. |
| #330 | fix(vps): validate fresh-host inputs and bootstrap prerequisites | APPROVED (ng643) | 3/3 pass | CLEAN | Re-verified 2026-12-04: `verify_offline.py` 463 tests OK, `git diff --check` clean. |
| #331 | fix(probes): match oracle boundary polarity to helper semantics | APPROVED (ng643) | 3/3 pass | CLEAN | Re-verified 2026-12-04: `verify_offline.py` 461 tests OK, `git diff --check` clean. |

All three are one-commit branches on top of current `origin/master` (`0a1ba342`). No rebase needed. **Action:** merge when ready.

---

## Needs fresh review (was approved, then updated)

| PR | Title | Review | CI | mergeStateStatus | Notes |
|---|---|---|---|---|---|
| #336 | docs: re-score PROGRESS_AUDIT without AIO; fix stale counts, links, contributor info, evidence grades | DISMISSED (ng643, 2026-11-30) | 3/3 pass on `d144a6bf` | BLOCKED | ng643's approval was auto-dismissed by subsequent pushes (`6900262` → `d144a6bf`). Local gate OK (465 tests). Needs a fresh maintainer review on the current head. |

---

## Doc-only, no CI, no reviews yet

| PR | Title | mergeable | Notes |
|---|---|---|---|
| #343 | docs: scope note — kernel census is 13.60 image, contains no getpid; repoint getpid 0x14 evidence | MERGEABLE | No CI reported. One commit, docs only. |
| #344 | docs: evidence bookkeeping notes — grades, append-only INDEX, 93a2 sentinel/incomplete captures, missing raw log | MERGEABLE | No CI reported. One commit, docs only. |

Both are mergeable but have no reviewer comments. **Action:** any maintainer review moves them forward.

---

## Rebased and cleaned up

| PR | Title | mergeable | Notes |
|---|---|---|---|
| #346 | docs: cross-check 14.00 iterator/vtable data (issue #339, 2026-12-03) | MERGEABLE | Was CONFLICTING/DIRTY on 2026-12-04. Rebased onto current `origin/master`; conflicts in `FREEBSD_CVE_TRIAGE_14_10.md`, `INDEX.md`, and `SYS619_706A_ALREADY_RUN_14_10.md` resolved. Most of the original 6 commits were already merged upstream via #311-#316, so after dedupe the branch is a single commit (`d433d97e`) adding the issue-339 cross-check doc. Local gate OK. **Action:** review the rebased head. |

---

## Waiting on contributor (not maintainer)

| PR | Title | Review | Notes |
|---|---|---|---|
| #335 | docs: cross-verify galberik-userland offsets and native-chain claims | APPROVED (ng643) | mergeStateStatus BLOCKED. GitHub reviewDecision is REVIEW_REQUIRED despite ng643's APPROVED state — likely a code-owner rule. **Action:** merge if the rule allows; otherwise needs ZigZagBoi1 sign-off. |
| #337 | WebContent primitive transfer + Remote Play external surface | CHANGES_REQUESTED (jsrkamal2002) | Ask 1 (inventory re-pin) is prepared and verified: `js_probe_files` 81→94, `text_result_files` 4366→4387, `phase_dirs` 60. A ready-to-apply branch is pushed to `jsrkamal2002:pr337/webcontent-primitives-inventory-fix` (commit `9d42c515`). Ask 2 (p818 absolute-base grading [I] + cross-reference the other two candidates) is still open. **Action:** ng643 applies ask 1 + addresses ask 2. |
| #342 | fix(hub): ship the vpwalk stage and guard the tester-hub stage contract | — | Open, not reviewed in this pass. |
| #345 | Anchor stripped kernel handlers through E9 thunk tables; audit ICMPv6 ND input | — | Open, not reviewed in this pass. |

---

## Bottom line for maintainers

1. **Merge now:** #329, #330, #331 (approved, green, clean).
2. **Review and merge:** #336 (fresh review needed on `d144a6bf`), #346 (rebased, clean).
3. **Quick doc reviews:** #343, #344.
4. **Contributor action needed:** #337 (inventory fix ready; ask 2 pending), #342, #345.

No open PR is blocked on CI. Every block is either a review decision or a contributor update.
