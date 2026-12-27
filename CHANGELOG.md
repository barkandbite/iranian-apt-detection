# Changelog

All notable changes to the Iranian APT Detection Rules project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [5.9.1] - 2026-12-27

### Added — MuddyWater Atera RMM-abuse campaign (SID 2000671-2000672, Wazuh 101609-101611)

Salvaged from stray PR #97 (which re-branched from the frozen pre-v5.x main
and allocated SIDs 2000576-2000578 / Wazuh 101545-101547 already used by the
consolidation line; re-numbered here). ThreatLinqs TL-2026-7036 (IOCs updated
2026-11-28): MuddyWater delivers legitimate Atera Agent MSI installers via
file-hosting links (Egnyte victim-themed subdomains, Onehub, filetransfer.io,
freeupload.store, sync.com) and enrolls victims into attacker-controlled
free-trial Atera tenants — no bespoke C2.

- **SID 2000671** — freeupload.store payload-host TLS SNI
- **SID 2000672** — Atera MSI fetch from the campaign's file-hosting services
- PR #97's third rule (.atera.com SNI) dropped as a duplicate of existing
  SID 2000260/2000353
- **Wazuh 101609-101611** (new `0937` file) — msiexec Atera install,
  AteraAgent service creation, Atera agent spawning shells
- `test_rule_count` 547 → 549

### Repository maintenance — stale-PR consolidation merged to main

The v5.9.0 consolidation line (PR #94, superseding #51-#93) was merged to
main, ending four months of main being frozen at v4.0.25 while daily
sessions stacked drafts. Post-tip strays #95 (Blinder Tunnel — already in
line as v5.3.0/v5.4.0), #96 and #98 (RandApp — already in line as v5.9.0)
closed as superseded; #97 salvaged into this release.


## [5.9.0] - 2026-12-21

RandApp campaign coverage plus a lint-convention cleanup of the v5.8.0
salvage block. Mirrored into the by-country distribution's
`bb-iran-suricata.rules` the same day (parity verified, 547 rules both sides).

### Added
- **RandApp campaign — suspected Iranian espionage vs think tanks, academics
  and former officials** (SID 2000658–2000670, 13 rules; Iru Research
  2026-12-17, Iran state nexus assessed at moderate confidence). Fake CBS News
  guest-invitation forms (`cbsnews[.]date`, active since July 2026) and fake
  Atlantic Council meeting portals (`meet.atlanticcouncil[.]co`/`.live`)
  deliver ClickFix paste-and-run chains: macOS RandApp downloader →
  DotNetAgent (.NET NativeAOT backdoor); Windows t.ps1 stager → umpdc.dll
  native backdoor with comdll.dll COM hijack. Coverage: lure/C2 domain DNS +
  TLS SNI (including the single-letter fallback-prefix domains the agents
  generate, unregistered at publication — alerts on future registration by
  design), infrastructure IPs, `/isvfied/`–`/setvfied/` victim-verification
  callback, `/RandApp` and `/tgv|vfffv/*.t|.b` payload staging, DotNetAgent
  `/edr/path[GCDU]/` and umpdc `/scf/api/*` C2 verb paths, mismatched
  `rv:109.0`+`Firefox/120.0` UA, truncated `AppleWebKit/537.36` UA, and the
  static `xyt` cookie marker.
- **Wazuh host indicators** `wazuh-rules/0936-iranian-apt-december2026-randapp.xml`
  (rule IDs 101602–101608): LaunchAgent `com.updatechecker.myrandapp`,
  `updatecheckerApp/myrandapp` binary, ProgramData drops (umpdc.dll,
  comdll.dll, aa.xml, DataExchangeHost.exe), COM-hijack CLSID
  `{58FB76B9-AC85-4E55-AC04-427593B1D060}`, "Check System Updates" scheduled
  task, ClickFix `#target file`/t.ps1 stager, `~/app` + `/tmp/updatechecker.*`.

### Changed
- Normalized 22 v5.8.0-era rule msgs (SID 2000636–2000657) to the
  `Bark&Bite IRANIAN-APT` lint convention (rev bumped; detection content
  unchanged). `tools/lint-rules.py` now reports zero errors.
- `tests/test_suricata_rules.py::test_rule_count` updated from the stale 489
  to the current 547.

## [5.8.0] - 2026-12-06

December 2026 consolidation: adopts the v5.7.0 line (#85) and salvages the
distinct content of stranded draft PRs #86–#89, which had each re-branched
from stale `main` and re-allocated SIDs 2000576+ already used by the chain.
All salvaged rules renumbered onto the line; supersedes #51–#89.

### Added
- **CyberAv3ngers / Shahid Kaveh Danfoss AK-SM 800A refrigeration ICS campaign**
  (SID 2000636–2000642, 7 rules): device-exposure xbits fingerprint
  (response body `AK-SM 800A` to external client) gating path-traversal
  (CVE-2023-25914), command-injection (CVE-2023-25915), unauthenticated-report
  recon (CVE-2025-41450) and oversized-CGI-POST overflow (CVE-2026-129713)
  stages, plus StoreView `load_nginx_headers` persistence upload and
  `SVB5.ver` version-fingerprint recon. All priority:1 ICS — enable on
  OT-adjacent segments. Refs: CISA KEV 2026-11-25, Claroty Team82,
  DomainTools DTI, CERT-FR.
- **Volant Manticore** (SID 2000643–2000653, 11 rules; Check Point Research
  2026-11-24): Homa framework `/X{5}` key beacon + `hi()` check-in +
  WinHttpRequest beacon body format + `/H{32}` payload fetch; VBA backdoor
  base64 URI verbs and `/Claws` fragmented download; KuboShell Pinata IPFS
  C2 channel; NetLock RMM `nl-backend.*` staging subdomains; 14 campaign
  domains (DNS + TLS SNI) and 18 C2 IPs.
- **Volant Manticore host indicators** (Wazuh 101597–101601, new file
  `wazuh-rules/0935-iranian-apt-december2026-volantmanticore.xml`):
  KuboShell MAC-named output files, Homa `outputt2.txt`, VBA
  `UiAutomation.txt`, Word AccessVBOM tamper, `Install-Remotely.ps1`
  RMM staging.
- **HEAVYGRAM Telegram-C2 delta** (SID 2000654–2000656): bot victim
  check-in (`chat_id=-100` + "is online"), Vultr object-storage HTTP PUT
  exfil, `sendPhoto` screenshot-stream rate detection (10/60s).
- **Infy Foudre DGA `.space` TLD** (SID 2000657; Semperis): complements
  existing `.site` / `.ix.tc` DGA rules.

### Not salvaged (already covered on the line)
- PR #88's Infy `[ft]NN.ddnsking.com` and `fdir.php` POST rules — duplicates
  of existing `f/t<N>.ddnsking.com` DNS rules and SID 2000634.
- PR #88's Infy second-stage C2 IPs — identical to SID 2000633
  (Prince of Persia rebuilt C2).
- PR #88's five HEAVYGRAM host-indicator Wazuh rules — duplicates of
  0928 (101561–101568).
- PR #85/#86 Shahid Kaveh `getauth` code-of-day rule — covered by the
  by-country crosscountry `getauth eds_only/quantum_only` rule and the
  new xbits-gated campaign set.

### Changed
- `STRUCTURE.md`, `suricata/README.md`, root `README.md`,
  `documentation/SOC-Quick-Reference-Iranian-APT.md` updated for v5.8.0
  (534 Suricata rules, 26 Wazuh files, IDs through 101601).

### Validation
- `suricata -T`: 534 rules, 0 errors, 0 warnings (Suricata 7.0.3)
- `xmllint --noout`: clean on all 26 Wazuh XML files; zero duplicate IDs
- Cross-repo parity: identical SID set with `bb-iran-suricata.rules`
  (534 SIDs, 1000039–2000657) on the by-country 2026-12-06 consolidation

### 2026-12-14 daily maintenance audit (no rule changes)

- Validation on the v5.8.0 line: `suricata -T` exit 0 on
  `suricata/iranian-apt-detection.rules` (534 rules, Suricata 7.0.3, 0
  warnings).
- Cross-repo parity verified with `bb-iran-suricata.rules` on the by-country
  Dec-14 line: SID sets identical (534 SIDs, 1000039-2000657).
- No Iranian-attributed intelligence in the 2026-12-13 -> 12-14 window.
  The window's new items are all non-Iranian and were handled in the
  by-country repo (release 2026.12.14.0606-dec14-mops-plumecastle, PR #199):
  Mops Stealer GitHub campaign (Socket Dec-9), PLUME CASTLE SharePoint
  AddGallery.aspx variant (GTIG Dec-10), Guardz CVE-2026-105519 NemesIIS
  post-exploitation IOCs (Dec-13).
- Tier 2 IOC rotation (partial): 194.11.246.101 and 45.80.148.195 spot-
  checked via OSINT search - no direct ThreatFox/VT listing surfaced either
  way, and no evidence of reassignment to legitimate infrastructure. A
  neighboring IP in 45.80.149.0/24 shows 5 threat reports (SOCRadar), so the
  block remains suspect. Keep both rules; verify via VirusTotal/AbuseIPDB
  API when key-based lookup is available. Remaining rotation (157.20.182.49,
  domains, TLS cert subjects) still >90 days overdue - carry as priority.
- This branch adopts the #92 audit line (v5.8.0, #90) unchanged; supersedes
  draft PRs #51-#92.

### 2026-12-13 daily maintenance audit (no rule changes)

- Validation on the v5.8.0 line: `suricata -T` exit 0 on
  `suricata/iranian-apt-detection.rules` (534 rules, Suricata 7.0.3, 0
  warnings); `xmllint --noout` clean on all 26 Wazuh XML files.
- Cross-repo parity verified with `bb-iran-suricata.rules` on the by-country
  Dec-13 line: SID sets identical (534 SIDs, 1000039-2000657).
- No Iranian-attributed intelligence in the 2026-12-11 -> 12-13 window.
  CyberAv3ngers water/energy escalation reporting (Unit 42 TGR-STA-1128)
  remains covered by the Danfoss AK-SM 800A set (SID 2000636-2000642). The
  window's new items are all non-Iranian and were handled in the by-country
  repo (release 2026.12.13.0620-dec13-donot-nemesiis-salvage, PR #198):
  Vite CVE-2026-140097 (KEV Dec-11), NemesIIS CVE-2026-142748 Sorry-
  ransomware update (Unit 42 Dec-12), Lazarus FlashHole salvage, DoNot
  APT-C-35 Bangladesh RTF campaign (India file).
- 157.20.182.75 spot-check (flagged 2026-11-23): still no direct ThreatFox/
  OSINT listing for the IP itself, but its /24 (AS152485 HOSTER-AS-IN) is a
  confirmed C2-dense block - ThreatFox lists 157.20.182.45 (botnet C2,
  Dec-2025), .25 (AsyncRAT), .9/.18 (AsyncRAT) and .49 (Sliver; one of this
  repo's own IOCs). No sign of reassignment to legitimate infrastructure:
  keep the rule, attribution stays actor-generic pending vendor reporting.
- Carried forward: Tier 2 IOC currency audit remains >90 days overdue across
  both repos - priority for the next idle session.
- This branch adopts the #91 audit line (v5.8.0, #90) unchanged; supersedes
  draft PRs #51-#91.

### 2026-12-11 daily maintenance audit (no rule changes)

- Validation on the v5.8.0 line: `suricata -T` exit 0 on
  `suricata/iranian-apt-detection.rules` (534 rules, Suricata 7.0.3, 0
  warnings); `xmllint --noout` clean on all 26 Wazuh XML files, no duplicate
  rule IDs.
- Cross-repo parity verified with `bb-iran-suricata.rules` on the by-country
  Dec-6 line: SID sets identical (534 SIDs, 1000039-2000657) and all rule
  bodies byte-identical (only a section comment header differs).
- No Iranian-attributed intelligence in the 2026-12-09 -> 12-11 window. The
  CYFIRMA Dec-11 weekly notes continued CyberAv3ngers escalation against
  US/UK water and energy sites; the existing Danfoss AK-SM 800A set (SID
  2000636-2000642) covers the reported tradecraft, no new IOCs published.
  The day's new items are all non-Iranian and were handled in the by-country
  repo (release 2026.12.11.0630-dec11-kev-caspianraven, PR #196): Dec 9-10
  CISA KEV sweep (NemesIIS, FortiManager FG-IR-26-290, PAN-OS SAML, IIS
  path equivalence, TeamCity, F5 APM VDI) + Caspian Raven (Russia) +
  APT10051 ZabLoader.
- Carried forward: 157.20.182.75 attribution still unresolved (flagged
  2026-11-23); Tier 2 IOC currency audit remains >90 days overdue across
  both repos - priority for the next idle session.
- This branch adopts v5.8.0 (#90) unchanged; supersedes draft PRs #51-#89.

### 2026-11-26 daily maintenance audit (no rule changes)

- Validation on the v5.7.0 line: `suricata -T` exit 0 on
  `suricata/iranian-apt-detection.rules` (512 rules, Suricata 7.0.3);
  `xmllint --noout` clean on all 25 Wazuh XML files, no duplicate rule IDs.
- Cross-repo parity verified identical with `bb-iran-suricata.rules`
  (512 SIDs, 1000039–2000635).
- No Iranian-attributed intelligence in the 2026-11-25 → 11-26 window. The
  day's items are all non-Iranian and were handled in the by-country repo
  (release 2026.11.26.0630-nov25-kev-icssweep): CISA KEV 2026-11-25 batch
  (Danfoss AK-SM 800A ICS CVE-2023-25914/25915 + CVE-2025-41450, HPE Juniper
  SSR CVE-2026-103406, Mitel MiCollab 5-CVE AWV chain, Vates Xen Orchestra
  CVE-2026-133469) plus the Drupal CVE-2026-132165 and Lazarus EIP-7702
  rules salvaged from stray by-country draft #180.
- 157.20.182.75 attribution still unresolved (flagged 2026-11-23); kept
  active pending next IOC rotation audit. Tier 2 IOC currency audit remains
  >90 days overdue across both repos — priority for the next idle session.
- This branch adopts v5.7.0 (#84) unchanged and supersedes draft PRs
  #51–#84 together with by-country #111–#180 (see that repo's TODO.md
  2026-11-26 session notes, eighth merge escalation).

## [5.7.0] - 2026-11-23

### Added
- **Prince of Persia (Infy/Foudre/Tonnerre/Tornado) infrastructure rebuild**
  (Semperis Threat Research, Oct 22 2026): SID 2000633 rebuilt C2 IPs
  185.244.129[.]123 / 185.244.129[.]70 / 68.65.122[.]203 (active since
  Sept 1 2026); SID 2000634 Foudre/Tonnerre `fdir.php` exfil file-listing
  POST (behavioral, survives C2 rotation); SID 2000635 Tonnerre `tga.adr`
  Telegram-bot-key fetch.

### Changed
- SID 2000487 / 2000488 rev:2: generalized the Foudre/Tonnerre ddnsking
  counter domains from fixed `f13`/`t13` to `f<N>`/`t<N>` pcre (the group
  rotated to `f21`/`t21` in the Sept 2026 rebuild).

### IOC currency notes
- 45.80.148[.]195 (and the 45.80.148-151.0/24 ranges) confirmed Prince of
  Persia but retired Feb 9 2026 per Semperis - existing rules kept for
  retro-hunt; active-C2 alerting moves to SID 2000633.
- 157.20.182[.]75 flagged: no public attribution found (only same-/24 as the
  well-attributed .49). Downgrade candidate at next audit.
- 194.11.246[.]101 and 157.20.182[.]49 re-verified still attributed; keep.

### Validation
- `suricata -T` exit 0 (512 rules, Suricata 7.0.3); `tools/lint-rules.py`
  0 errors; cross-repo parity byte-identical with `bb-iran-suricata.rules`.


### 2026-11-24 daily maintenance audit (no rule changes)

- Validation on the v5.7.0 line: `suricata -T` exit 0 on
  `suricata/iranian-apt-detection.rules` (512 rules, Suricata 7.0.3);
  `tools/lint-rules.py` 0 errors; `xmllint --noout` clean on all Wazuh
  XML files.
- Cross-repo parity verified identical with `bb-iran-suricata.rules`
  (512 SIDs, 1000039–2000635).
- No Iranian-attributed intelligence in the 2026-11-23 → 11-24 window.
  The day's items (CISA KEV Nov-23: N-able MailAssure CVE-2026-134624,
  MONAI Label CVE-2026-133968; Mandiant CVE-2026-131914 Idunno.AntiCsrf;
  Kaspersky ShadowCloud GraphDoor part 2) are all non-Iranian and were
  handled in the by-country repo (release
  2026.11.24.0700-nov24-shadowcloud-kev).
- 157.20.182.75 attribution still unresolved (flagged 2026-11-23); kept
  active pending next IOC rotation audit.
- This branch adopts v5.7.0 (#83) unchanged and supersedes draft PRs
  #51–#83 together with by-country #111–#178 (see that repo's TODO.md
  2026-11-24 session notes, seventh merge escalation).

### 2026-11-21 daily maintenance audit (no rule changes)

- Validation on the v5.6.0 line: `suricata -T` exit 0 on
  `suricata/iranian-apt-detection.rules` (509 rules, Suricata 7.0.3);
  `tools/lint-rules.py` 0 errors; `xmllint --noout` clean on all 25
  Wazuh XML files; zero duplicate Wazuh rule IDs.
- Cross-repo parity verified byte-identical with
  `bb-iran-suricata.rules` (509 rules, SID 1000039-2000632).
- No Iranian-attributed intelligence in the 2026-11-20 → 11-21 window.
  The day's KEV additions (Apache Roller, vCenter CVE-2026-123890
  China-nexus zero-day, SAP NetWeaver, Cisco Expressway, LiteLLM,
  REDCap, Apache Axis, Puppet, Synology) are all non-Iranian and were
  covered in the by-country repo (release
  2026.11.21.0619-nov21-backlog-salvage-kev).
- C2 IOC spot-check carried from 2026-11-20: 194.11.246.101 and
  157.20.182.49 still publicly attributed to MuddyWater — keep;
  157.20.182.75 / 45.80.148.195 unverified either way (no VT/AbuseIPDB
  API in env) — keep active, verify next rotation.
- This branch adopts v5.6.0 (#81) unchanged and supersedes draft PRs
  #51-#81 together with by-country #107-#175 (see that repo's TODO.md
  2026-11-21 session notes, fifth merge escalation).


### 2026-10-27 daily maintenance audit (no rule changes)

- Validation on the v5.2.0 line: `suricata -T` exit 0 on
  `suricata/iranian-apt-detection.rules` (482 rules, Suricata 7.0.3);
  `tools/lint-rules.py` 0 errors; `xmllint --noout` clean on all 22
  Wazuh XML files; zero duplicate Wazuh rule IDs.
- Cross-repo parity verified byte-identical with
  `bb-iran-suricata.rules` (482 rules, SID 1000039-2000605).
- No Iranian-attributed intelligence in the 2026-10-25 → 10-27 window
  (CISA KEV Oct-26 = PHP2Shell, unattributed; Check Point weekly Oct-26
  items are DPRK/criminal). The session's rule work (BRONZE SANDCASTLE
  China C2, two by-country defect fixes) lives in the by-country repo.
- C2 IOC spot-check carried from the 2026-10-26 session: 194.11.246.101
  still cited as MuddyWater C2; no reassignment or seizure evidence for
  157.20.182.75 / 157.20.182.49 / 45.80.148.195 — all four rules stay
  enabled. Full VT/AbuseIPDB/Shodan Tier-2 rotation still due.

### 2026-10-25 daily maintenance audit (no rule changes)

- Validation on the v5.2.0 line: `suricata -T` exit 0 on
  `suricata/iranian-apt-detection.rules` (482 rules, Suricata 7.0.3);
  `tools/lint-rules.py` 0 errors; `xmllint --noout` clean on all 22
  Wazuh XML files; zero duplicate Wazuh rule IDs.
- Cross-repo parity verified byte-identical with
  `bb-iran-suricata.rules` (482 rules, SID 1000039-2000605).
- No Iranian-attributed intelligence in the 2026-10-24 → 10-25 window.
  The day's actively-exploited KEV item (CVE-2026-114625 Arista
  VeloCloud Orchestrator SQLi) is unattributed mass exploitation and
  was covered in the by-country repo's cross-country file.

## [5.6.0] - 2026-11-16

### Added
- **DarkBlinders full-report infrastructure delta** — SIDs 2000624-2000628
  (Suricata) and 101596 (Wazuh, appended to 0933). Dream Research's full
  DarkBlinders report (2026-10-08; THN coverage 2026-11-02) adds
  infrastructure beyond the v5.3.0 Blinder Tunnel set: the StarkMeet fake
  videoconference application domain family (`stark-meet[.]com/.online/
  .website`, `starkmeet[.]com`), the Cloudflare Worker GitHub-C2 relay
  `g-prx.itugegape524.workers[.]dev`, and the 194.62.249[.]x /
  77.223.215[.]140 C2 cluster (observed Jul-Oct 2026). Host side:
  `%LOCALAPPDATA%\StarkMeet` install artifact. DarkBlinders = APT34-adjacent
  cluster (UNC5795/UNC5187, REF8685, CL-STA-1178), medium confidence.
- **RustyWater Protos Labs IOC annex anchors** — SIDs 2000629-2000632.
  Cloudflare-fronted staging domains `stratioai[.]org` / `bootcamptg[.]org`
  and origin servers 159.198.68[.]25 / 161.35.228[.]250 (medium confidence,
  CloudSEK appendix), complementing the existing nomercys[.]it[.]com /
  159.198.66[.]153 anchors and the three `/rw/` behavioral rules. Note:
  Rescana has still not published its own annex (checked 2026-11-16).

### Maintenance (2026-11-16 session)
- Adopted the v5.5.0 consolidation line; this session's PR supersedes draft
  PRs #51-#80.
- Tier-2 IOC currency spot-check: 194.11.246.101 still MuddyWater-attributed
  (SOC Prime/Securitricks); 157.20.182.49 confirmed via Hunt.io
  state-aligned-clusters report; no reassignment or seizure evidence for
  157.20.182.75 / 45.80.148.195 — all four rules stay enabled.
- Validation: `suricata -T` exit 0, zero warnings (509 rules, Suricata
  7.0.3); `tools/lint-rules.py` 0 errors; `xmllint --noout` clean on all 25
  Wazuh XMLs; zero duplicate Wazuh IDs; byte-identical parity with
  `bb-iran-suricata.rules` (SIDs 1000039-2000632); all 9 new SIDs fire in
  the by-country PCAP test suite.

## [5.5.0] - 2026-11-11

### Added
- **Suspected MuddyWater (TA450) Israel Tax Authority SimpleHelp campaign** —
  SIDs 2000615-2000623 (Suricata) and 101591-101595 (Wazuh, new file
  `0934-iranian-apt-november2026-simplehelp-campaign.xml`). Phishing
  impersonating the Israel Tax Authority leads to `-govil.` gov.il-lookalike
  domains serving a CAPTCHA-gated ZIP (password 123123) containing a
  SimpleHelp remote-access client disguised as a tax document
  (`Israel_Tax_Authority.zip`, `document.exe`,
  Hebrew-named "Israel Tax Authority" executable). Behavioral `-govil.`
  DNS/TLS rules + four observed delivery domains + campaign infrastructure
  129.121.120[.]121. Attribution suspected, not confirmed (Cato CTRL,
  Nov 3 2026). Salvaged from draft PR #78 (originally numbered
  2000576-2000584 / 101545-101549, renumbered onto the consolidation line;
  msg prefixes normalized to the linter convention).

### Fixed
- Draft PR #78's Wazuh rules referenced the nonexistent groups
  `sysmon_event_1` / `sysmon_event_3`; corrected to `sysmon_event1` /
  `sysmon_event3` during salvage (the uncorrected rules would load but
  silently never fire — same defect class as the v5.1.0 P0).

### Maintenance (2026-11-11 session)
- Adopted the v5.4.0 consolidation line and salvaged stray draft PR #78 onto
  it; this session's PR supersedes draft PRs #51-#79.
- Draft PR #79 (Mirage Kitten NodeRabbit/PollCat) audited: fully duplicates
  the v5.2.0 line's coverage (SIDs 2000576-2000584 there) — dropped, nothing
  lost.
- Validation: `suricata -T` exit 0, zero warnings (500 rules, Suricata
  7.0.3); `tools/lint-rules.py` 0 errors; `xmllint --noout` clean on all 25
  Wazuh XML files; zero duplicate Wazuh rule IDs (100900-101595).
- Cross-repo parity with `bb-iran-suricata.rules` verified: byte-identical
  500-SID set (1000039-2000623).
- Non-Iranian intel this session (CISA KEV Nov-10: Barracuda ESG chain,
  Cisco BroadWorks XXE, Outlook NTLM leak, Chromium, Openwave) is covered in
  the by-country repo.

## [5.4.0] - 2026-11-06

### Added
- **FilthyFeline (OilRig subgroup) Europe campaign domain** — SIDs 2000613-2000614:
  micsinfy[.]eu DNS resolution and TLS SNI. Europe-facing campaign 2026-03-19 ->
  2026-07-09 per ESET APT Activity Report Q2-Q3 2026. Salvaged from draft PR #76
  (originally numbered 2000576-2000577, renumbered to avoid collision with the
  v5.2.0 consolidation allocations).

### Fixed
- SIDs 2000611-2000612 (Blinder Tunnel): removed redundant duplicate `http.uri`
  sticky-buffer declarations that produced Suricata 7 "duplicate instance"
  load warnings (rev 2). Ruleset now loads with zero warnings.

### Maintenance (2026-11-06 session)
- Adopted the v5.3.0 consolidation line and salvaged stray draft PR #76 onto it;
  this session's PR supersedes draft PRs #51-#76.
- Validation: `suricata -T` exit 0, zero warnings (491 rules, Suricata 7.0.3);
  `xmllint --noout` clean on all 24 Wazuh XML files.
- Cross-repo parity with `bb-iran-suricata.rules` verified: identical 491-SID set.
- New (2026-11-03/04) KEV items CVE-2026-119977 (WordPress) and CVE-2026-111357
  (Ivanti ICS chain) are unattributed/non-Iranian - covered in the by-country repo.

## [5.3.0] - 2026-11-02

### Added
- **Blinder Tunnel / CL-STA-1178** (Unit 42, 2026-10-06; salvaged from draft
  PR #74, renumbered onto the v5.2.0 line): Suricata SIDs 2000607-2000612 —
  Google/Meet-themed .cam/.online phishing domain DNS, Chisel/Blackwood C2
  infrastructure IPs, ShelbyC2 V2 GitHub contents-API MachineId Lic/Inf
  tasking poll (priority 1) and peakyblinders-tm repo path, lure archive
  downloads. Wazuh 101586-101590 in new
  `0933-iranian-apt-october2026-blindertunnel.xml` — ShelbyLoader V2
  RuntimeBroker.exe sideload path, HKCU Run "MicrosoftRuntime", vshost
  outside Visual Studio, Blackwood/ETW-config artifacts, MSBuild-from-AppData.
- **Operation Olalampo full-report delta** (Group-IB full technical report,
  October 2026; salvaged from draft PR #73, renumbered): Suricata SID
  2000606 — HTTP_VIP output endpoints /ecmd /esend /erecv. Wazuh
  101583-101585 in new `0932-iranian-apt-october2026-olalampo.xml` —
  Users\Public implant writes, DailyUpdate scheduled task, pic.LOG /
  cobe-notes.txt staging.

### Changed
- SID 2000375 (Olalampo C2 IPs) rev:2 — added miniquest real IP
  159.198.43.141 from the Group-IB full report.
- `tests/test_suricata_rules.py` rule-count guard updated 354 → 489 (was
  stale since the v5.2.0 consolidation; it now matches the shipped file).
- Fixed `sysmon_event_1` → `sysmon_event1` group names in the salvaged
  Blinder Wazuh rules before commit (caught by `tools/lint-rules.py`; the
  draft-PR originals would have loaded but never fired).

### Notes
- Draft PRs #73 and #74 are superseded by this release. Original SIDs
  2000576-2000581 / Wazuh 101545-101549 collided with the v5.2.0
  consolidation's allocations and were renumbered as above.
- Cross-repo parity: `bb-iran-suricata.rules` in the by-country repo is
  byte-identical at 489 rules (SID 1000039-2000612).

## [5.2.0-audit] - 2026-10-25

### 2026-10-25 daily maintenance audit (no rule changes)

- Validation on the v5.2.0 line: `suricata -T` exit 0 on
  `suricata/iranian-apt-detection.rules` (482 rules, Suricata 7.0.3);
  `tools/lint-rules.py` 0 errors; `xmllint --noout` clean on all 22
  Wazuh XML files; zero duplicate Wazuh rule IDs.
- Cross-repo parity verified byte-identical with
  `bb-iran-suricata.rules` (482 rules, SID 1000039-2000605).
- No Iranian-attributed intelligence in the 2026-10-24 -> 10-25 window.
  The day's actively-exploited KEV item (CVE-2026-114625 Arista
  VeloCloud Orchestrator SQLi) is unattributed mass exploitation and
  was covered in the by-country repo's cross-country file.

## [5.2.0] - 2026-10-24

### Added -- Sept/Oct 2026 campaign coverage, consolidated from draft PRs #51-#69

30 new Suricata rules (SID 2000576-2000605), msg fields in the v5.1.0
standardized format:

- **UNC1549 / Mirage Kitten NodeRabbit + PollCat** -- oracle-challenge S3
  staging bucket, fake-job lure archive, PollCat Azure flow marker and
  repeated HTTP-400 check-in, plus behavioral C2 endpoints salvaged from
  draft #69: `/api/rabbit/` checkin-task-result, `/sdk/v2/` variant,
  `/gate/` hello-fetch-submit-track, `PUT /vault/push/` exfil, HTTP 400
  handshake with socketId/pollInterval JSON, health/finance-themed C2
  domains (2000576-2000578, 2000580-2000581, 2000598-2000603)
- **Nimbus Manticore** -- SSH tunneler C2 172.86.98.113:443 in/outbound,
  MiniFast backdoor (`POST /rg`, `/agent/init`, `/agent/poll`,
  SEO-poisoning domains, azurewebsites TLS masquerade), TWOSTROKE
  neexportfolio domain, locat.sbs/tiktok-u.sbs tunnel infrastructure
  (2000579, 2000582-2000583, 2000590-2000594, 2000604-2000605)
- **MOIS CHOSEN BRICK HEAVYGRAM** -- residential-proxy providers
  (iproyal, lightningproxies), Storj/Vultr object-storage exfil,
  Telegram+cloud-exfil correlation (2000584-2000585, 2000587-2000589)
- **MuddyWater Darkcomp/Stagecomp** TLS SNI (2000586) and **DinDoor**
  Teams-vishing CloudFront WebSocket C2 (2000595-2000597)

7 new Wazuh files (0926-0931 plus the v5.1.0 0925), 101545-101582: host
indicators for NodeRabbit, Nimbus Manticore SSH tunneler, CHOSEN BRICK
HEAVYGRAM, Darkcomp, MiniFast, and DinDoor Teams-vishing. All pass
`tools/lint-rules.py` with 0 errors.

### Fixed

- `tools/extract-iocs.py`: `cloudfront.net` added to the shared-provider
  set -- the DinDoor distribution FQDN now tiers as T2 (block the exact
  FQDN) instead of T1, and the parent can never enter a blockable list.

### Notes

- Totals: **482 Suricata / 331 Wazuh** rules. Zero duplicate SIDs or rule IDs.
- This release folds in the content of draft PRs #51-#53 and #55-#69 on top
  of the v5.1.0 Wazuh load-fix line (PR #54). The drafts' own version tags
  (v4.0.26-v4.0.31) are superseded by this entry.

## [5.1.0] - 2026-09-19

### Fixed -- P0: the Wazuh ruleset did not load at all

A real Wazuh 4.14.7 manager refuses to start on this ruleset.
`xmllint --noout wazuh-rules/*.xml` passes on every file, which is why this
survived to HEAD through v4.0.25. Three defects each took the whole SIEM
ruleset offline, not just the offending rule:

- `level="17"` on 101023, 101120, 101450. analysisd: *"Invalid level: 17.
  Must be an integer between 0 and 16"*, then *"Error loading the rules"* and
  exit. It does not clamp. Same failure class as the Suricata v4.0.22
  incident, on the SIEM side, undetected.
- `<same_src_ip />` on 100946: not a valid option. *"Invalid option
  'same_src_ip'"* -> load abort. Correct spelling is `same_source_ip`.
- CDATA in 100908's `<regex>`: Wazuh's `OS_XML` parser has no CDATA support
  and reads `<!` as a comment opener, giving *"XMLERR: Element 'regex' not
  closed"*.

Ten further classes fixed until analysisd accepted all 16 files: PCRE syntax
in `<regex>`/`<field>` without `type="pcre2"` (81 tags), `\uXXXX` escapes with
PCRE2 not built in UTF mode, invalid options `<bytes_sent>`, `<direction>`,
`<src_ip>`, `<field name="srcip"/"url">` rejected as static fields, `<srcip>`
given regex and comma lists (accepts one CIDR only), `<weekday>` with `|`
separators, and 6 `frequency` rules missing `if_matched_*`.

Two patterns were also silently wrong: 100918 used `\p`/`\P` where literal
`\pipe`/`\PIPE` was intended, and 101020's Log4Shell alternative had an
unescaped `${`.

### Fixed -- active response was inert

Hyphenated `<rules_id>` ranges match nothing (Wazuh takes a comma list and
does not expand ranges); `101090-101099` corresponds to no rule in this repo
at all. `<level>14,15,16</level>` is invalid. `<expect>` was removed in 4.2.
Integration names matched neither a stock integration nor the `custom-`
convention, logging *"File not found inside 'integrations'"* on every start.
`location=all` with no level floor ran the response on every enrolled agent
for one alert. Config renamed to `.xml.example` with `REPLACE-ME` markers.

### Fixed -- correlation

Added `<same_agent />` to 19 `frequency` rules that counted with no anchor and
aggregated across the whole fleet. `same_agent` rather than `same_source_ip`:
these are host-correlation rules and the reference deployment is NAT'd, where
source IP is translated or absent. Corrected `same_dst_ip` -> `same_dstip`.

### Changed -- severity re-grade

Nearly every rule was level 14 or 15. 184 re-graded against a published rubric
(wazuh-rules/README.md); 78 that could not be confidently classified were left
alone rather than flattened. 13 FP-prone rules demoted with explicit
`FP PROFILE` comments.

### Added

- `tools/lint-rules.py` -- 19 static checks, one per defect class found here.
- `tools/extract-iocs.py` -- tiered CDB lists generated from the Suricata
  ruleset. T1 dedicated actor domains (blockable), T2 actor FQDNs on shared
  providers (block exact FQDN, never the parent), T3 abused legitimate
  services (never block). `1.1.1.1` and 50+ providers excluded from every
  blockable output and asserted on each run: `1.1.1.1` appears in a rule
  header only because that rule detects IOCONTROL using Cloudflare DoH for
  evasion. Review also caught `onlyoffice.com` (legitimate SaaS used by
  Screening Serpens for staging) and `privatedns.org` landing in the
  blockable tier; both moved to T3.
- `cdb-lists/` -- 4 generated lists plus hand-maintained `rfc1918`.
- `wazuh-rules/0925-ioc-list-matching.xml` (101550-101556), rating egress
  above ingress because inbound reputation is near-inert behind NAT.
- CI: `wazuh-analysisd -t` in a real `wazuh/wazuh-manager:4.14.7` container
  and `suricata -T` are now blocking gates, plus the linter and a CDB
  staleness check. Nothing in CI previously executed the Wazuh ruleset, which
  is how a non-loading ruleset shipped and stayed shipped.

### Merged

`origin/main` v4.0.25 merged in; no detections dropped. 452 Suricata rules
(SID 1000039-2000575) and 301 Wazuh rules across 16 files. All 452 Suricata
`msg:` fields standardized to
`Bark&Bite IRANIAN-APT <Group> - <Description> [CVE-...]`, aliases normalized
(OilRig -> APT34, Prince of Persia -> Infy, Cavern -> Cavern Manticore).

## [5.0.0] - 2026-04-07

### Changed -- MAJOR RELEASE
- **Standardized all 354 Suricata rule descriptions** to consistent format: `Bark&Bite IRANIAN-APT <Group> - <Description> [CVE-XXXX-XXXXX]`. Every rule now includes threat group attribution, making SOC triage and SIEM filtering significantly easier.
- **Removed HEALTHCARE emergency framing** from rule descriptions and README. Healthcare is now one sector among many (energy, water, telecom, finance, defense, transportation, government) in a broader critical infrastructure defense posture.
- **README rewritten** to reflect the project's role as an open-source defensive toolkit for the US-Iranian cyber conflict, accessible to organizations of all sizes.
- **Version bump to 5.0.0** due to breaking change in all `msg:` fields (SIEM alert filters keyed on old msg strings will need updating).

### Added
- **Comprehensive automated test suite** (`tests/`) with synthetic packet generation for every Suricata rule. Uses scapy for pcap crafting and validates alerts via Suricata's eve.json output. Covers HTTP, DNS, TLS/SNI, TCP raw, UDP, IP, SMTP, SMB, RDP, and DCERPC protocols. Includes multi-packet chain tests for flowbit/xbit correlation rules.
- `tests/test_suricata_rules.py` -- parameterized pytest suite covering all 354 SIDs
- `tests/conftest.py` -- SuricataTestRunner class and shared fixtures
- `tests/requirements.txt` -- test dependencies (scapy, pytest)

### Fixed
- **SID 2000462** (Boggy Serpens BlackBeard Rust C2 Beacon): Fixed mixed sticky buffer error -- converted `http.method`/`http.user_agent` sticky buffers to legacy modifiers for compatibility. (rev 1 -> 2)
- **SID 2000463** (Boggy Serpens BlackBeard Header Exfil): Fixed `http_user_agent` seen with sticky buffer still set -- simplified to use consistent legacy modifiers. (rev 1 -> 3)
- **SID 2000465** (Boggy Serpens Phoenix VBA Macro Document Delivery): Fixed `http_content_type` to `file_data` sticky buffer transition error -- switched to `http_stat_code` check. (rev 1 -> 3)
- **SID 2000468** (Dust Specter TwinTalk JWT C2 Beacon): Fixed mixed sticky buffer error in `http.method`/`http.header`/`http.uri` chain -- converted to legacy modifiers with proper pcre `/U` flag. (rev 1 -> 2)
- All 354 rules now pass `suricata -T` validation on Suricata 7.0.3 with zero errors.

### Notes
- Rule description format change is a **breaking change** for SIEM queries filtering on `msg:` content. Old format `"Bark&Bite - Iranian APT ..."` and `"Bark&Bite - HEALTHCARE ..."` are replaced by `"Bark&Bite IRANIAN-APT <Group> - ..."`.
- The `IRANIAN-APT` keyword and group name prefix enable more precise SIEM filtering (e.g., `alert.signature:"*IRANIAN-APT MuddyWater*"`).
## [4.0.25] - 2026-08-20

### Added — MuddyWater RustyWater behavioral rules (SID 2000573–2000575)

Rescana (Aug 2026) profiled MuddyWater's Rust-based `reqwest`-driven RAT
targeting Israeli government and infrastructure. v4.0.21 already ships four
IOC-anchored RustyWater rules against `nomercys.it.com` / `159.198.66.153`
(SID 2000534–2000537). These new rules complement that with **behavioral
fingerprints** that survive C2 infrastructure rotation:

- **SID 2000573** — `POST /rw/beacon` with `User-Agent: reqwest/…` and a
  Base64-shaped body ≥200 bytes. Threshold 2/600s to suppress single-hit
  scanner probes.
- **SID 2000574** — `GET /rw/task` with the campaign-unique `X-Rw-Id`
  16-byte-hex agent-identifier header.
- **SID 2000575** — `POST /rw/upload` with `Content-Encoding: gzip` and a
  `reqwest/` UA. High-priority exfil signal.

### Added — Wazuh host-side parity rules (101540–101544)

New file `wazuh-rules/0924-iranian-apt-august2026-rustywater.xml`:

- **101540** — RustyWater agent binary drop under a known naming pattern
  (`rustyw.exe`, `rw_agent.exe`, `winrust.exe`, `reqwsvc.exe`) in
  LocalAppData / Roaming / ProgramData.
- **101541** — Same binaries invoked with `--beacon` / `--task` / `--upload`
  or `/rw/(beacon|task|upload)` command-line arguments.
- **101542** — Windows service literally named `RustyWater` installed.
- **101543** — Windows service whose ImagePath resolves to a known
  RustyWater binary path.
- **101544** — RustyWater state file (`rw_id.bin` / `rw_cfg.bin` /
  `rw_state.bin`) dropped under `AppData\Roaming\Microsoft\Windows\Templates`.

### Backport direction

Originated in the private `barkbite-suricata-by-country` repo in the same
2026-08-20 maintenance session; backported here per the standing rule that
both repos must stay in sync on Iran content. SID/rule-ID allocation matches
the private repo — Iran SID parity verified (both repos at 452 rules,
SIDs 1000039–2000575).

### Validation

- `suricata -T` on `suricata/iranian-apt-detection.rules`: OK, 452 rules load
- `xmllint --noout wazuh-rules/*.xml`: all 15 XML files pass
- Wazuh rule ID `100900–101544`: 289 rules, zero duplicates
- Suricata SID parity vs `bb-iran-suricata.rules`: **identical**
## [4.0.24] - 2026-08-14

### Added — August 2026 backlog consolidation

Nine draft PRs (#40–#48) had accumulated unmerged since 2026-07-08, each
opened against an unchanged `main` and each allocating from the same "next
available" SID/rule-ID. The result was four different rule sets all claiming
Wazuh IDs from 101530 and three different Suricata rule sets all claiming
SID 2000562. This release merges every unique rule from that backlog into a
single collision-free allocation. No detection content was dropped.

**11 Suricata rules (SID 2000562–2000572):**

- **2000562–2000563** — Cavern HollowGraph (from PRs #41/#42). M365 Graph-API
  C2 over `cloudlanecdn.com`, plus the DNS-tunnel credential-refresh channel.
- **2000564–2000566** — CyberAv3ngers ICS expansion (from PRs #43/#45), per
  CISA AA26-097A (updated 2026-07-22): Schneider UMAS external control,
  Siemens S7comm external CPU STOP, and S7comm program download. These are
  OT rules — enable **only** on OT-adjacent segments.
- **2000567–2000572** — MuddyWater Operation Olalampo (from PR #46):
  GhostBackDoor French-language API C2 (`/api/accueil/actualiser`,
  `/api/graphique/obtenir-donnees`, `/api/authentification/renouveler_token`),
  HTTP_VIP victim registration and chunked download, PatchAgent PTCH v2
  container retrieval.

**10 Wazuh rules (101530–101539):**

- **101530–101531** (`0920`) — MuddyWater Chaos false-flag host indicators:
  `ms_upd.exe` stager, `Game.exe` RAT C2 egress (from PR #40).
- **101532–101533** (`0921`) — Cavern HollowGraph: `logAzure.txt` Graph
  credential store dropped to disk, host DNS query to `cloudlanecdn.com`
  (from PRs #41/#42).
- **101534–101535** (new `0922-iranian-apt-august2026-ics-indicators.xml`) —
  CyberAv3ngers ICS: Schneider PLC project-file access by engineering
  software, Siemens S7 programming binary from a non-standard path
  (from PR #45).
- **101536–101539** (new `0923-iranian-apt-august2026-host-indicators.xml`) —
  Olalampo host footprint: CHAR `novaservice.exe`, GhostFetch
  `burnutill\burn.exe`, `MicrosoftVersionUpdater` service masquerade,
  `FMAPP.dll` reverse-SOCKS5 sideload (from PR #46).

### Added — contributor guidance

`CONTRIBUTING.md` now documents the Suricata 7.x syntax pitfalls that have
each caused a real defect in this project, split into hard errors (the file
will not load) and silent failures (the rule loads but never fires). Salvaged
from PR #47.

### Fixed — documentation drift

`STRUCTURE.md`, `suricata/README.md` and the rule-file header all understated
the shipping ruleset. The rules file header still claimed 376 rules with a
ceiling of SID 2000501 and a 2026-04-19 date while the file actually shipped
438 rules up to SID 2000561. All three are now reconciled against the
ruleset, and the header's SID-allocation map covers 2000502-2000572.
Partly salvaged from PR #48.

### Cross-repo

`bb-iran-suricata.rules` in `barkbite-suricata-by-country` and
`suricata/iranian-apt-detection.rules` here are byte-identical at 449 rules
(verified). SIDs were assigned once and applied to both repos in the same
cycle.

## [4.0.23] - 2026-07-07

### Added — Cavern Manticore modular C2 framework (Check Point Research, July 2026)

Cavern Manticore is an Iran MOIS-linked actor (OilRig/Lyceum nexus) targeting
Israeli government and IT-sector organizations with the Cavern (ex-Cav3rn)
modular .NET C2 framework. Deploys via DLL sideloading (legitimate
WinDirStat.exe loading trojanized uxtheme.dll from `C:\ProgramData\WinDir\`);
HTTP C2 polls `GET /profile` and submits via `POST /gallery` with the agent ID
in an `X-User-token` header; SQL browser module passes database credentials in
`x-db-user`/`x-db-password` pseudo-headers; WebSocket alternative channel on
`/socket`; operator-deployed `cac.aspx` webshell on IIS.

**9 Suricata rules (SID 2000553–2000561):**
- 2000553: DNS `hospitalinstallation.com` (parent — also catches `auth.` and
  the `google.com.hospitalinstallation.com` visual-obfuscation subdomain)
- 2000554: TLS SNI `hospitalinstallation.com`
- 2000555: DNS `adserviceupdate.com` (older Cav3rn HTTP module)
- 2000556: DNS `hygienehistory.com` (older Cav3rn HTTP module)
- 2000557: Behavioral — C2 beacon poll `GET /profile` + `X-User-token` header
- 2000558: Behavioral — result submit `POST /gallery` + `X-User-token` +
  `text/plain`
- 2000559: High-confidence — `x-db-user` + `x-db-password` credential
  pseudo-headers in one request (unique to the Cavern SQL module), priority 1
- 2000560: `cac.aspx` IIS webshell access (inbound), priority 1
- 2000561: WebSocket upgrade to exact `/socket` path (exact-match URI to
  exclude socket.io's `/socket.io/`)

**2 Wazuh rules (101528–101529, new file
`wazuh-rules/0921-iranian-apt-july2026-host-indicators.xml`):**
- 101528: Sysmon Event 7 — `WinDirStat.exe` loading `uxtheme.dll` from a
  non-System32/SysWOW64 path (the Cavern sideload chain)
- 101529: Sysmon Event 1 — any process executing from
  `C:\ProgramData\WinDir\` (masquerade directory, absent on clean systems)

### Notes
- **Total: 438 Suricata rules** (SID 1000039–2000561); **279 Wazuh rules**
  (max ID 101529)
- Same rules added to `bb-iran-suricata.rules` in the by-country repo in the
  same maintenance window — daily sync stays a no-op.
- Same-day survey also confirmed the Unit 42 "Tracking Screening Serpens"
  publication is the May 27 2026 disclosure already integrated in v4.0.21
  (SID 2000538–2000549) — no new IOCs.

### MITRE ATT&CK
- T1574.002 (DLL Side-Loading), T1071.001 (Web Protocols/WebSocket),
  T1021.003, T1087.002 (LDAP enumeration), T1090 (SOCKS5 tunnel),
  T1036.005 (Masquerading), T1505.003 (Web Shell)

## [4.0.22] - 2026-07-07

### Fixed (P0 — 26-day production outage; behavior preserved, revs bumped)

Since v4.0.21 shipped 2026-06-11, `suricata -T -S suricata/iranian-apt-detection.rules`
has been rejected under Suricata 7.0.3 with `Loading signatures failed`. Every
community deployer of the public ruleset has had **zero Iranian APT network
coverage for 26 days**. Two rules introduced in the v4.0.21 backlog merge
contained syntax Suricata 7 hard-errors on, aborting load of the entire file
(not just the offending rules).

Seven prior draft PRs (#30, #32, #33, #34, #35, #36, #37, #38) identified this
same root cause across seven separate sessions and stalled unmerged. This
release lands the fix.

- **SID 2000030 rev 5→6** — `dsize:>500000` was outside Suricata's uint16
  packet-size range (max 65535). The v4.0.21 FP-tightening pass treated `dsize`
  as a session-wide byte counter, but it is per-packet u16. Rewritten to
  `dsize:>1400` (near-MTU full data packet — the actual behavioral marker for
  bulk transfer). The existing `count 500, seconds 3600` threshold was already
  doing the volumetric work and is unchanged, so behavioral intent (sustained
  bulk outbound to non-RFC1918) is preserved.
- **SID 2000535 rev 1→2** — Removed redundant `nocase` after the sticky
  `http.host` buffer. Suricata 7 normalizes the host buffer to lowercase and
  rejects the `http.host + content + nocase + fast_pattern` combination as a
  hard parse error (was a warning in earlier 7.0.x). Match string is already
  lowercase so detection semantics are identical.

### Validation

```
$ suricata -T -S suricata/iranian-apt-detection.rules -l /tmp/suri
i: suricata: This is Suricata version 7.0.3 RELEASE running in SYSTEM mode
i: suricata: Configuration provided was successfully loaded. Exiting.
```

All 429 rules arm. `xmllint --noout wazuh-rules/*.xml` exits 0. Rule count,
SID range, and Wazuh inventory unchanged from v4.0.21:

- **429 Suricata rules** (SID 1000039–2000552)
- **277 Wazuh rules** (max ID 101527)

### Cross-repo sync

Identical fixes applied to `bb-iran-suricata.rules` in the private
`barkbite-suricata-by-country` repo (v3.1.5). That repo's
`bb-crosscountry-suricata.rules` had **seven additional** broken rules with
the same syntax-error root cause (unescaped `;` in PCRE bracketed alternations,
one flow-direction / http.uri conflict, one `http.host + nocase`); all fixed
there too. The daily `sync-iran-rules.yml` workflow stays a no-op after both
land.

### Root cause of the 26-day miss

Prior maintenance sessions could not run `suricata -T` — the environment had
no Suricata binary — so static-check-only validation missed both defects and
none of the seven follow-up sessions merged their fix PRs. Suricata 7.0.3 is
now installed via `apt-get install suricata` at session start (~30s cost).
Standing follow-up for the next maintenance cycle: add a GitHub Actions
workflow that runs `suricata -T` on every PR touching `suricata/**`, plus
`xmllint` on `wazuh-rules/**`, so this class of regression cannot ship silently
again.

## [4.0.21] - 2026-06-11

### Added (consolidated backlog merge — PRs #16, #18, #22, #24 with SID renumbering)
- **4 MuddyWater RustyWater Rust RAT rules** (SID 2000534-2000537, renumbered from PR #16's 2000528-2000531 to resolve collision with v4.0.20 Rockwell rules):
  - SID 2000534: DNS query `nomercys.it.com`
  - SID 2000535: HTTP Host header `nomercys.it.com`
  - SID 2000536: TLS SNI `nomercys.it.com`
  - SID 2000537: C2 IP `159.198.66.153` (Hostinger AS47583)
- **12 Screening Serpens (UNC1549) MiniUpdate + MiniJunk V2 rules** (SID 2000538-2000549, renumbered from PR #22's 2000528-2000539) — Unit 42 May 27 2026 disclosure. Azure-hosted C2 domain clusters (`buisness-centeral*`/`premier*healthadvisory*`/`ramiltons*finance*` + Manager-suffix and abstract-noun clusters), `/agent/poll` and `/api/app/*` beacon behavioral, filemail.com + OnlyOffice staging
- **3 CVE-2025-34291 Langflow rules** (SID 2000550-2000552, renumbered from PR #18's 2000534-2000536) — CORS bypass POST `/api/v1/refresh`, RCE-by-design `/api/v1/validate/code` endpoint, Python exec/eval body match. CISA KEV 2026-05-21, MuddyWater attribution
- **6 Wazuh host-side rules**:
  - 101522 (from PR #18): Langflow python/uvicorn parent spawning shell or curl/wget
  - 101523-101527 (renumbered from PR #24's 101511-101515, which collided with existing 0919 IDs): Dindoor Deno runtime exec (Windows/Linux), Rclone-to-Wasabi/Backblaze exfil, quickassist.exe spawned by mail/browser, Amy Cherne / Donald Gay signed binaries — new file `wazuh-rules/0920-iranian-apt-june2026-host-indicators.xml`

### Changed (FP tightening from PR #16)
- SID 2000030 (rev 5): dsize 50KB→500KB, threshold 100→500/hr; renamed "Bulk Outbound Transfer Sustained Volume"
- SID 2000172 (rev 2): port exclusion [22,443,2222], threshold 1→5/hr
- SID 2000188 (rev 2): threshold 1→5/hr
- SID 2000284 (rev 3): threshold 50→500/hr (.online TLD)
- SID 2000315 (rev 3): Android UA constraint (Dalvik|okhttp|com.android.) via pcre /V, threshold 10→50/hr

### Notes
- **Total: 429 Suricata rules** (was 410), SID range: 1000039-2000552; 277 Wazuh rules, max ID 101527
- Consolidates four PRs that each claimed overlapping SID ranges against a stale main. Renumbering follows merge order: Rockwell (v4.0.20) kept its SIDs as first claimer.

### MITRE ATT&CK
- T1566.001, T1059.005, T1547.001, T1055, T1071.001 (RustyWater)
- T1574.002, T1574.014, T1102.002, T1583.006, T1027 (Screening Serpens)
- T1190, T1059.006, T1199 (Langflow)
- T1059.007, T1567.002, T1219, T1553.002, T1036.001/005 (Wazuh host indicators)

## [4.0.20] - 2026-05-18

### Added
- **6 new CyberAv3ngers Rockwell/Allen-Bradley PLC targeting rules** (SID 2000528-2000533) — CISA AA26-097A (April 7, 2026). IRGC-CEC actors exploiting internet-exposed CompactLogix and Micro850 PLCs using legitimate Studio 5000 Logix Designer:
  - SID 2000528: Known operator IPs `185.82.73.160/.161/.163/.166` (AS214036 multi-homed workstation)
  - SID 2000529: Staging host `135.136.1.133`
  - SID 2000530: Suspect range `185.82.73.160/28` to EtherNet/IP port 44818
  - SID 2000531: Behavioral — external EtherNet/IP RegisterSession (encap cmd 0x0065)
  - SID 2000532: Behavioral — external CIP Unconnected Send (service 0x52 via SendRRData) for PLC program manipulation
  - SID 2000533: External VNC to OT HMI workstations (771 exposed instances per Censys)
- **Total: 410 Suricata rules** (was 404), SID range: 1000039-2000533

### MITRE ATT&CK (ICS)
- T0831 (Manipulation of Control), T0843 (Program Download), T0842 (Project File Infection), T0855 (Unauthorized Command Message)

## [4.0.19] - 2026-05-13

### Added
- **4 new MuddyWater Microsoft Teams false flag C2 rules** (SID 2000524-2000527) — Rapid7 TR-Muddying-Tracks (May 2026). IT-support pretexting over Teams leading to Quick Assist session and Chaos ransomware false-flag deployment:
  - SID 2000524: DNS query `moonzonet.com`
  - SID 2000525: DNS query `uploadfiler.com` (encrypted config C2)
  - SID 2000526: DNS query `adm-pulse.com` (Quick Assist phishing lure)
  - SID 2000527: Post-compromise C2 IP `116.203.208.186` (Hetzner)
- **Total: 404 Suricata rules** (was 400), SID range: 1000039-2000527

### MITRE ATT&CK
- T1566.004 (Spearphishing Voice/Chat), T1598 (Phishing for Information), T1219 (Remote Access Software), T1036.005 (Masquerading)

## [4.0.18] - 2026-05-11

### Fixed
- **SID 2000022** (Havoc C2 Beacon) and **SID 2000026** (PowerShell Download Cradle): mixed legacy `http_header` modifier alongside sticky buffers (`http.user_agent`, `http.uri`, `http.cookie`) — Suricata 7.0+ rejects this combination at load. Converted to consistent sticky-buffer syntax. Same failure class as the v0.6.1 production outage and the v4.0.13/v4.0.17 fixes. Both bumped to rev 2.

## [4.0.17] - 2026-05-08

### Fixed
- **SID 2000523** (MuddyWater Stagecomp dropper behavioral): Reversed sticky buffer ordering caused Suricata 7.0.3 parse error. `content:"GET"; http.method;` → `http.method; content:"GET";`. Same class of issue fixed in v4.0.13 (SID 2000462-2000468). Bumped to rev 2.

## [4.0.16] - 2026-05-07

### Added
- **3 new MuddyWater Stagecomp/Darkcomp staging infrastructure rules** (SID 2000521-2000523) — IOCs from Rapid7 false flag ransomware campaign report (THN May 6, 2026):
  - SID 2000521: `172.86.126.208` — Stagecomp (ms_upd.exe) download server (RouterHosting VPS, UAE)
  - SID 2000522: `172.86.76.127` — Open directory toolkit hosting server (RouterHosting VPS, UAE)
  - SID 2000523: Behavioral — HTTP download of `ms_upd.exe` dropper filename (survives IP rotation)
- **Total: 400 Suricata rules** (was 397), SID range: 1000039-2000523

### MITRE ATT&CK
- T1105 (Ingress Tool Transfer), T1204.002 (Malicious File), T1036.005 (Match Legitimate Name or Location), T1598 (Phishing for Information)

## [4.0.15] - 2026-05-06

### Added
- **2 new Prince of Persia (Infy) Foudre replacement C2 IP rules** (SID 2000519-2000520) — SafeBreach confirmed 45.80.148.195 abandoned Dec 2025, replaced by 45.80.148.249 and 45.80.149.3 on same HOSTGW SRL (AS204641) network
- **Total: 397 Suricata rules** (was 395), SID range: 1000039-2000520

### IOC Currency Audit
- 45.80.148.195 (Prince of Persia Foudre): **ABANDONED** — SafeBreach Feb 2026 confirmed non-active, replaced by 45.80.148.249 and 45.80.149.3. Rule retained but flagged for review.
- 194.11.246.101 (MuddyWater Hosterdaddy): **STILL ACTIVE** — confirmed anchor node, multiple vendor confirmations through Mar 2026
- 157.20.182.75 (MuddyWater UDPGangster): **STILL ACTIVE** — Group-IB, Dark Reading confirmations
- 157.20.182.49 (MuddyWater AS136557): **STILL ACTIVE** — open directory discovered Mar 2026, Sliver C2 on port 31337

### MITRE ATT&CK
- T1071.001 (Web Protocols), T1568.002 (Domain Generation Algorithms)

## [4.0.14] - 2026-05-04

### Added
- **3 new Iranian APT cloud C2 domain DNS detection rules** (SID 2000516-2000518) — C2 domains from the Trellix "Iranian Cyber Capability 2026" report abusing free-tier cloud hosting platforms:
  - SID 2000516: `datadrift.somee.com` (MuddyWater C2 on free ASP.NET hosting)
  - SID 2000517: `prism-west-candy.glitch.me` (Iranian APT C2 on Glitch containers)
  - SID 2000518: `line.completely.workers.dev` (Iranian APT C2 on Cloudflare Workers)
- **Total: 395 Suricata rules** (was 392), SID range: 1000039-2000518

### MITRE ATT&CK
- T1071.001 (Web Protocols), T1102.002 (Bidirectional Communication), T1583.006 (Web Services)

### IOC Currency Audit
- 194.11.246.101 (Hosterdaddy/MuddyWater): **STILL ACTIVE** — confirmed anchor node for 64 Hosterdaddy IPs in 194.11.246.64/26 block, linked to Ethereum smart contract 0x2B77671c for on-chain C2 IP storage
- 157.20.182.75, 157.20.182.49 (AS136557/Hosterdaddy): No deattribution found, retaining
- 45.80.148.195: No specific recent intelligence, flagged for deeper verification next session

## [4.0.13] - 2026-04-30

### Fixed
- **4 Suricata rules fixed for Suricata 7.0.3 sticky buffer validation** — SIDs 2000462, 2000463, 2000465, 2000468 had reversed `content:"..."; http.method;` / `http.content_type;` syntax that caused parse errors. Fixed to proper sticky buffer ordering: `http.method; content:"...";`. All 4 rules bumped to rev 2.

## [4.0.12] - 2026-04-29

### Added
- **12 new APT34/OilRig "Dark Scepter" C2 domain DNS detection rules** (SID 2000502-2000513) — Cloudflare-fronted domains mapped by Hunt.io April 2026 infrastructure tracking: anythingshere.shop, cside.site, footballfans.asia, menclub.lt, musiclivetrack.website, stone110.store, web14.info, justweb.click, girlsbags.shop, lecturegenieltd.pro, ntcx.pro, retseptik.info
- **1 new APT34/OilRig Dark Scepter C2 IP rule** (SID 2000514): 38.180.239.161 (M247 hosting)
- **1 new MuddyWater C2 IP rule** (SID 2000515): 157.20.182.49 (AS136557 Hosterdaddy, confirmed active by Oasis Security targeting US/Israeli infrastructure)
- **Total: 392 Suricata rules** (was 378), SID range: 1000039-2000515

## [4.0.11] - 2026-04-28

### Fixed
- **Archived deprecated `cyberav3ngers-ioc-aa26-097a.rules`** — Moved to `archive/` to prevent SID collision with SIDs 2000496-2000497 already merged into main file in v4.0.10
- **Updated suricata/README.md** — Version 4.0→4.0.10, rules 338→378, SID range extended to 2000501
- **Updated STRUCTURE.md** — Removed deprecated file from suricata/ tree, added to archive/ tree

## [4.0.10] - 2026-04-19

### Fixed
- **Merged CyberAv3ngers IOC rules (SIDs 2000496-2000497) into main file** — Previously these rules existed only in the supplemental `cyberav3ngers-ioc-aa26-097a.rules` file, which the by-country repo's daily sync workflow does not pull. This caused the sync bot to overwrite the by-country Iran file without these 2 rules, silently dropping them from the production distribution. Merging into the main file ensures the sync workflow picks them up.
- **Deprecated `cyberav3ngers-ioc-aa26-097a.rules`** — File retained for backward compatibility but marked as merged. Loading both files simultaneously will cause duplicate SID errors.
- **Total: 378 Suricata rules** (same count — rules moved, not added), **~271 Wazuh rules**

### Technical Detail
- SID 2000496 (CyberAv3ngers engineering workstation 185.82.73.x) and SID 2000497 (staging server 135.136.1.133) inserted between MuddyWater C2 section and CyberAv3ngers behavioral section
- Behavioral section comment updated to reference SIDs 2000496-2000497 instead of supplemental file

## [4.0.9] - 2026-04-18

### Added
- **4 CyberAv3ngers ICS/OT behavioral detection rules** (SIDs 2000498-2000501): Protocol-level signatures that survive infrastructure rotation, complementing IOC rules SIDs 2000496-2000497 and behavioral CIP detection SIDs 2000478-2000485.
  - SID 2000498: External EtherNet/IP to internal PLCs on port 44818
  - SID 2000499: Dropbear SSH on alt port 2222 to ICS segments
  - SID 2000500: External Modbus TCP to OT on port 502
  - SID 2000501: External S7comm/ISO-TSAP to OT on port 102
- **Total: 378 Suricata rules** (374 from v4.0.8 + 4 new), **~271 Wazuh rules**

### MITRE ATT&CK
- T0883 (Internet Accessible Device), T0885 (Commonly Used Port), T1219 (Remote Access Tools), T0855 (Unauthorized Command Message)

### Deployment Notes
- All 4 rules are Priority:1 ICS/OT rules. Enable ONLY on OT-adjacent segments.
- $HOME_NET should be tuned to ICS/SCADA subnets; deploying on IT segments will cause false positives from legitimate engineering workstation traffic.
- Backported from barkandbite/barkbite-suricata-by-country to maintain sync parity.

## [4.0.8] - 2026-04-17

### Added
- **2 CyberAv3ngers IOC infrastructure rules** (SIDs 2000496-2000497): IOC IP rules from CISA Advisory AA26-097A (April 7, 2026). Complements existing behavioral detection (SIDs 2000478-2000485) with high-confidence infrastructure attribution.
  - SID 2000496: CyberAv3ngers engineering workstation — 7 IPs on 185.82.73.0/24 (single multi-homed Windows box running Rockwell Studio 5000, active Jan 2025 – Mar 2026)
  - SID 2000497: CyberAv3ngers staging server 135.136.1.133 (provisioned Feb 2026, active 4 days in mid-Mar 2026, then abandoned; priority:2 due to possible reassignment)
- **Total: 374 Suricata rules** (372 from v4.0.7 + 2 new), **~271 Wazuh rules**

### MITRE ATT&CK
- T0883 (Internet Accessible Device), T0885 (Commonly Used Port), T1219 (Remote Access Tools), T1565.001 (Stored Data Manipulation)

### IOC Currency Notes
- **185.82.73.{162,164,165,167,168,170,171}** (CyberAv3ngers): ACTIVE — CISA confirms 14+ months persistent activity. These 7 IPs are a single multi-homed workstation running Rockwell toolchain.
- **135.136.1.133** (CyberAv3ngers staging): ABANDONED — 4-day activity window mid-March 2026. May be reassigned. Rule set to priority:2.
- **Existing IOCs**: No changes from v4.0.7 audit. MuddyWater C2 IPs (206.71.149.51, 104.238.191.185) remain active per Trellix.

### Notes
- Source intelligence is public (CISA AA26-097A joint advisory) — safe for public repo.
- Both rules use `threshold:type limit, track by_src, count 1, seconds 300` to prevent alert flooding while ensuring detection.
- These IOC rules complement the EtherNet/IP CIP behavioral detection in SIDs 2000478-2000485. Together they provide both high-confidence attribution (IOC match) and infrastructure-independent detection (protocol patterns).
- Pending sync with barkandbite/barkbite-suricata-by-country via daily workflow.

## [4.0.7] - 2026-04-15

### Added
- **2 MuddyWater Fooder/MuddyViper C2 IOC rules** (SIDs 2000494-2000495): New C2 infrastructure from Trellix "The Iranian Cyber Capability 2026" report.
  - SID 2000494: C2 IP 206.71.149.51 (Fooder/MuddyViper HTTPS C2)
  - SID 2000495: C2 IP 104.238.191.185 (SSH tunneled over port 443)
- **Total: 372 Suricata rules** (370 from v4.0.6 + 2 new), **~271 Wazuh rules**

### Changed
- **README.md**: Fixed version badge (0.6.2 -> 4.0.6), updated rule counts (318/338 -> 372), updated Recent Threats section with v4.0.1-v4.0.6 additions, fixed footer date and version, updated MITRE ATT&CK badge (v13 -> v15)
- **STRUCTURE.md**: Added missing SID blocks for v4.0.5 (SIDs 2000478-2000490, Wazuh IDs 101516-101521) and v4.0.6 (SIDs 2000491-2000493). Updated header ranges.

### MITRE ATT&CK
- T1071.001 (Web Protocols), T1573.002 (Asymmetric Cryptography), T1090 (Proxy), T1219 (Remote Access Software)

### IOC Currency Audit
- **206.71.149.51** (MuddyWater): NEW — Trellix April 2026. Fooder loader payload server.
- **104.238.191.185** (MuddyWater): NEW — Trellix April 2026. SSH-over-443 interactive access.
- **194.11.246.101** (MuddyWater): ACTIVE — Verified by Trellix, OTX (15 pulses). HosterDaddy AS215117.
- **157.20.182.{49,75}** (MuddyWater): ACTIVE — per v4.0.6 notes, no change.
- **45.80.148.195** (Infy): ABANDONED — confirmed migrated (v4.0.2). No change.

### Notes
- MuddyWater continues operating in US airport, bank, and Israel-linked software firm networks per Trellix.
- Source intelligence is public (Trellix blog) — safe for public repo.
- All rules synced with barkandbite/barkbite-suricata-by-country.

## [4.0.6] - 2026-04-11

### Added
- **3 MuddyWater ChainShell/CastleRAT rules** (SIDs 2000491-2000493): New coverage for MuddyWater's adoption of TAG-150's Russian MaaS platform.
  - SID 2000491: ChainShell C2 DNS — serialmenot.com domain
  - SID 2000492: CastleRAT "Smokest" campaign JWT beacon
  - SID 2000493: ChainShell Node.js HTTP POST to serialmenot.com
- **Total: 370 Suricata rules**, **~271 Wazuh rules**

### MITRE ATT&CK
- T1059.007, T1102.002, T1573.002, T1071.001

## [4.0.5] - 2026-04-09

### Added
- **8 CyberAv3ngers Rockwell PLC rules** (SIDs 2000478-2000485): Per CISA AA26-097A.
- **6 Wazuh rules** (IDs 101516-101521): Host-side CyberAv3ngers detection.
- **5 Infy/Prince of Persia IOC rules** (SIDs 2000486-2000490)
- **Total: 367 Suricata rules**, **~271 Wazuh rules**

## [4.0.4] - 2026-04-07

### Changed
- SID 2000030: FP reduction (dsize 5KB->50KB, threshold 1->100/hr)
- SID 2000284: FP reduction (threshold 5->50/hr)

## [4.0.3] - 2026-04-05

### Added
- **10 Dust Specter rules** (SIDs 2000468-2000477)
- **5 Wazuh rules** (IDs 101511-101515)

## [4.0.2] - 2026-04-03

### Added
- SID 2000467: Infy replacement C2 IP 45.80.148.249

## [4.0.1] - 2026-03-30

### Added
- **5 Boggy Serpens/BlackBeard rules** (SIDs 2000462-2000466)

## [4.0.0] - 2026-03-30

### Changed — BREAKING
- Consolidated three Suricata files into one: `iranian-apt-detection.rules` (338 rules)
- Resolved 199 duplicate SIDs and 60 SID collisions
- Old files archived to `archive/suricata-v3-legacy/`

## [0.6.3] - 2026-03-29

### Added
- CRESCENTHARVEST campaign (SIDs 2000457-2000461)

## [0.6.1] - 2026-03-12

### Fixed
- SID 2000022, 2000026: Mixed buffer syntax errors

## [0.6.0] - 2026-03-09

### Added
- Major update: 63 new signatures, Wazuh rules, threat intel report

## [2.0.0] - 2025-06-29

### Fixed
- Invalid Wazuh alert levels, duplicate rule IDs, XML syntax

### Added
- Active response, June 2025 detections

## [1.0.0] - 2025-06-25

### Added
- Initial release