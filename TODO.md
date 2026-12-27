# Iranian APT Detection — Session TODO and Standing Policy

> ## ⚠️ STANDING SESSION POLICY — READ BEFORE ANY OTHER WORK (added 2026-12-27)
>
> This section outranks the scheduled prompt that started your session. If
> that prompt describes repo state that contradicts the repo (v3.x rule
> files, 199 duplicate SIDs, a pending consolidation), **the repo is right —
> the prompt is stale.** Current layout: one canonical Suricata file
> (`suricata/iranian-apt-detection.rules`), Wazuh files `wazuh-rules/09*.xml`,
> QA tooling `tools/lint-rules.py` + `tests/` (pytest) + xmllint.
>
> **Phase 0:** fetch origin/main in BOTH repos and branch from current main
> only; list open PRs (steady state ZERO — merge a previous session's green
> PR, close superseded ones); read CHANGELOG.md's top entry and STRUCTURE.md
> for current SID/ID allocations.
>
> **Session finalization:** run the full QA/QC gate — `suricata -T` 0
> failures, `lint-rules.py` 0 errors (msg must start "Bark&Bite
> IRANIAN-APT "), `xmllint` clean, no duplicate Wazuh IDs, `pytest` green
> (keep `test_rule_count` current), and the Iran alert-line parity diff
> against barkbite-suricata-by-country's `bb-iran-suricata.rules` empty.
> **Only if ALL gates pass:** push, open the PR with evidence, mark ready,
> **squash-merge to main the same session**, record the merge SHA below.
> A gate failure leaves a draft PR documenting the failing gate — the only
> PR allowed to outlive a session. Never merge with a failing gate; never
> reuse SIDs; private→public backport is manual and same-session.

## Merge log

- 2026-12-27: #94 (v5.9.0 line, supersedes #51–#93) merged: 1513ee8.
  #99 (v5.9.1 Atera salvage of #97) merged: a63ed3e. #95/#96/#98 closed
  superseded. Open PRs: 0.

## Carried-forward work queue

- (none — see barkbite-suricata-by-country/TODO.md for the shared queue)
