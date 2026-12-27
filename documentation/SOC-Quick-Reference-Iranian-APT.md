# SOC Quick Reference - Iranian APT Detection

## Critical Indicators - Investigate Immediately

### CVE Exploitation Attempts
| Rule ID | CVE | Target | Indicator |
|---------|-----|---------|-----------|
| 100900-100901 | CVE-2024-24919 | Check Point | `/clients/MyCRL` requests |
| 100902-100903 | CVE-2024-3400 | Palo Alto | `/ssl-vpn/hipreport.esp` |
| 100904-100905 | CVE-2019-19781/2023-3519 | Citrix | Path traversal `/../vpns/` |
| 100906-100907 | CVE-2022-1388 | F5 BIG-IP | `X-F5-Auth-Token` headers |
| 100908-100909 | CVE-2024-21887 | Ivanti | `/api/v1/license/key-status/` |
| 100910-100911 | CVE-2020-1472 | Windows | Zerologon null computer account |
| 100915-100917 | CVE-2021-26855 | Exchange | ProxyLogon `/owa/auth/` SSRF |
| 100918-100919 | CVE-2023-23397 | Outlook | NTLM relay via reminder sound |

### Known Malicious Tools
- **Remote Access**: AnyDesk, Ngrok, Ligolo, MeshCentral, plink
- **Backdoors**: Havoc, HanifNet, HXLibrary, NeoExpressRAT, SystemBC, Tickler
- **C2 Frameworks**: Cobalt Strike beacons, Metasploit

### Suspicious Domains/IPs
```
apps.gist.githubapp[.]net
gupdate[.]net
*.ngrok.io
*.localhost.run
microsoft-update[.]net
windows-update[.]org

# Dust Specter C2 domains (April 2026)
lecturegenieltd[.]pro
meetingapp[.]site
afterworld[.]store
girlsbags[.]shop
onlinepettools[.]shop
web14[.]info
web27[.]info

# Suspected MuddyWater SimpleHelp campaign (Nov 2026) — gov.il lookalikes
doc-taxes-govil[.]org
document-govil[.]com
doc26-govil[.]org
document-govil[.]online
129.121.120[.]121
```

### Dust Specter (April 2026) — Key Indicators
- **TwinTalk C2**: HTTPS GET with `Authorization: Bearer eyJ...` to randomized hex URI paths
- **File artifacts**: `C:\ProgramData\PolGuid\in.txt` and `out.txt` (TwinTask polling)
- **DLL sideloading**: Unsigned `libvlc.dll` (TwinTask) and `hostfxr.dll` (TwinTalk)
- **Registry**: Run keys for `VLC` or `WingetUI` pointing to non-standard paths
- **Lure**: Fake Webex installer from `meetingapp[.]site/webexdownload`

### Blinder Tunnel / CL-STA-1178 (October 2026) — Key Indicators
- **Phishing domains**: `g-drive[.]cam`, `googeldrive[.]cam`, `drivegoogel[.]cam`, `meetonline[.]cam`, `googelmeet[.]online`, `asdfafadafg[.]online` (SIDs 2000607-2000608)
- **C2/tunnel IPs**: 91.107.156[.]29, 65.109.214[.]145, 87.248.129[.]239, 38.180.136[.]127 (Chisel/Blackwood, SID 2000609)
- **ShelbyC2 V2**: GitHub contents-API polling for `<16-hex MachineId>/Lic.txt|Inf.txt`, repo path `/peakyblinders-tm/` (SIDs 2000610-2000611, priority 1)
- **Lure archives**: `DubaiAirport_Carrers_IT_Test.zip`, `WarUnPublishedDocuments.zip` (SID 2000612)
- **Host artifacts**: `RuntimeBroker.exe` under `%LOCALAPPDATA%\Microsoft\RuntimeBrokers\`, `vshost.exe`/`vshost32.exe` outside Visual Studio paths, HKCU Run value `MicrosoftRuntime`, MSBuild spawning from AppData (Wazuh 101586-101590)

### FilthyFeline / OilRig subgroup Europe campaign (added November 2026) — Key Indicators
- **Campaign domain**: `micsinfy[.]eu` — phishing/C2 touchpoint, campaign window 2026-03-19 → 2026-07-09 (SIDs 2000613-2000614, DNS + TLS SNI; ESET APT Activity Report Q2–Q3 2026)

### Olalampo full-report delta (October 2026)
- **HTTP_VIP output endpoints**: URI exactly `/ecmd`, `/esend`, or `/erecv` (SID 2000606)
- **miniquest C2 real IP**: 159.198.43[.]141 added to SID 2000375 (rev 2)
- **Host artifacts**: implants written under `C:\Users\Public\` (MicrosoftExcelUser.exe / MicrosoftWordUser.exe / novaservice.exe), `DailyUpdate` scheduled task, `pic.LOG` / `cobe-notes.txt` staging (Wazuh 101583-101585)

### Suspected MuddyWater SimpleHelp Campaign (Nov 2026) — Key Indicators
- **Lure**: Israel Tax Authority phishing → `-govil.` lookalike domain → CAPTCHA page → ZIP (password `123123`)
- **Archives**: `Israel_Tax_Authority.zip`, `document.zip`
- **Executables**: `document.exe`, Hebrew-named "Israel Tax Authority" `.exe`
- **Payload**: legitimate SimpleHelp remote-access client configured for attacker infrastructure (no CVE involved)
- **Host artifacts**: `JWrapper-Remote Access` directory/service on hosts with no sanctioned SimpleHelp
- **Rules**: Suricata SID 2000615-2000623, Wazuh 101591-101595
- **Attribution**: suspected MuddyWater/TA450 (Cato CTRL, Nov 3 2026) — unconfirmed

### DarkBlinders full-report delta (Nov 2026, v5.6.0) — Key Indicators
- **StarkMeet fake videoconference app**: domains `stark-meet[.]com/.online/.website`, `starkmeet[.]com` (SIDs 2000624-2000625); install dir `%LOCALAPPDATA%\StarkMeet` (Wazuh 101596)
- **GitHub C2 relay proxy**: Cloudflare Worker `g-prx.itugegape524.workers[.]dev` (SIDs 2000626-2000627) — complements the existing PeakyBlinders GitHub contents-API rules
- **C2 cluster**: 194.62.249[.]19 / [.]114 (TCP 8001) / [.]53, 77.223.215[.]140 (SID 2000628; Dream Research, observed Jul–Oct 2026)
- **Attribution**: DarkBlinders = APT34-adjacent cluster (UNC5795/UNC5187, REF8685, CL-STA-1178) — medium confidence

### RustyWater Protos Labs IOC annex (added Nov 2026, v5.6.0)
- **Cloudflare-fronted staging**: `stratioai[.]org`, `bootcamptg[.]org` (SIDs 2000629-2000631)
- **Origin servers (medium confidence)**: 159.198.68[.]25, 161.35.228[.]250 (SID 2000632)
- Complements existing nomercys[.]it[.]com + 159.198.66[.]153 rules and the three `/rw/` behavioral rules

### Danfoss AK-SM 800A / CyberAv3ngers-Shahid Kaveh (Dec 2026, v5.8.0) — Key Indicators
_Europe-wide supermarket cold-chain sabotage Oct–Nov 2026. CERT-FR attributes the French wave (~700 stores) to IRGC-linked Shahid Kaveh / Cyber Av3ngers. CVE-2025-41450 / CVE-2023-25914 / CVE-2023-25915 in CISA KEV since 2026-11-25._
```
# Any external HTTP reaching an AK-SM 800A refrigeration controller is hostile.
# SIDs 2000636-2000642. The device must never be internet-exposed.
Response body:  "AK-SM 800A" served to a non-RFC1918 client -> device exposed, sets xbit (2000636)
POST body:      repeated ../ or ..%2f                       -> CVE-2023-25914 traversal (2000637)
POST body:      ; | ` $( or %3b %7c %60 %24%28              -> CVE-2023-25915 cmd injection (2000638)
GET uri:        report resources, unauthenticated           -> CVE-2025-41450 recon (2000639)
POST >=1KB to *.cgi                                         -> CVE-2026-129713 overflow (2000640)
POST body:      load_nginx_headers to /xml.cgi              -> persistence upload (2000641)
GET uri:        /SVB5.ver                                   -> version fingerprint recon (2000642)
```
Response: isolate the controller from the internet immediately, check refrigeration
setpoints/alarms/defrost schedules for tampering, change default credentials
(most incidents used default creds, not CVEs), firmware R4.3.1+.

### Volant Manticore (Dec 2026, v5.8.0) — Key Indicators
_Check Point Research 2026-11-24. Ex-MuddyWater/MOIS cluster; Cyprus telecom/airline/government, Saudi healthcare. SIDs 2000643-2000653, Wazuh 101597-101601 (0935)._
- **Homa C2 fingerprint**: `POST /X{5-char key}` or `GET /H{32 alnum}` (TCP/8000) with `User-Agent: WinHttp.WinHttpRequest.5.1` (server validates this exact UA); initial check-in body is literally `hi(){key}`; 10-sec beacon loop — SIDs 2000643-2000646
- **VBA backdoor**: base64 URI endpoints `/c2lnbnVw` `/dXBkYXRl` `/cmVzdWx0`; `/Claws?fragment=N` fragmented download — SIDs 2000647-2000648
- **KuboShell**: C2 over Pinata IPFS (`api/gateway.pinata.cloud`); per-victim `<MAC>.log`/`.txt` under `C:\Users\Public`; 60-sec poll — SID 2000649
- **Infra**: `nl-backend.*` RMM staging subdomains (2000650), 14 campaign domains DNS+SNI (2000651-2000652), 18 C2 IPs outbound (2000653)
- **Host**: `outputt2.txt` / `UiAutomation.txt` / MAC-named files, Word `AccessVBOM=1`, `Install-Remotely.ps1` (NetLock/N-able/MeshCentral) — Wazuh 101597-101601
- **Lures seen**: `Athena Marinou-CV.exe`, `AI_Healthcare_Seminar.zip/.exe`, `MilitaryHeritageProposal.doc` (catbox.moe / Dropbox delivery)

### HEAVYGRAM Telegram-C2 delta (Dec 2026, v5.8.0)
- **Telegram-bot C2 check-in**: `sendMessage?chat_id=-100<id>&text=<hostname> is online` (SID 2000654)
- **Vultr object-storage exfil**: HTTP `PUT` to `*.vultrobjects[.]com` (SID 2000655; complements existing DNS/SNI rules)
- **Screenshot stream**: `sendPhoto` ≥10/min rate (SID 2000656; ~3-sec cadence observed)

### Prince of Persia / Infy delta (Dec 2026, v5.8.0)
- **Foudre DGA, new TLD**: 8-char alpha `.space` domains, ≥3 lookups/10 min (SID 2000657; complements existing `.site` / `.ix.tc` DGA and `[ft]NN.ddnsking[.]com` rules)
- NOTE: `162.159.24[.]80` is Cloudflare-fronted — do not blocklist

## Investigation Checklist

### When Alert Triggers:
1. **Identify affected system**
   - Hostname, IP address, user account
   - Is it internet-facing?
   - What services are running?

2. **Check for persistence**
   - Registry Run keys
   - Scheduled tasks
   - New services
   - Startup folder items
   - Exchange OAB virtual directories

3. **Look for lateral movement**
   - RDP/SSH connections from the host
   - SMB/WMI activity
   - New local accounts
   - Privilege escalations
   - Outlook process making network connections

4. **Data exfiltration signs**
   - Large outbound transfers (>5MB)
   - Connections to cloud storage
   - DNS tunneling patterns
   - Archive file creation
   - Email archive exports (PST/OST files)

## Common Attack Flow

```
1. Initial Access (CVE Exploitation)
   |
   v
2. Web Shell Deployment
   |
   v
3. Tool Download (Ngrok/AnyDesk)
   |
   v
4. Persistence Establishment
   |
   v
5. Credential Harvesting
   |
   v
6. Lateral Movement
   |
   v
7. Data Collection/Exfiltration
   |
   v
8. Ransomware Deployment (sometimes)
```

## Immediate Response Actions

### Level 16 Alerts (Multiple Indicators):
1. **ISOLATE** the affected system immediately
2. **DISABLE** compromised accounts
3. **BLOCK** C2 domains/IPs at firewall
4. **CAPTURE** memory dump if possible
5. **NOTIFY** incident response team

### Level 15 Alerts (Critical Single Indicator):
1. **INVESTIGATE** within 15 minutes
2. **CHECK** for additional compromise indicators
3. **REVIEW** authentication logs plus/minus 4 hours
4. **SCAN** for web shells in web directories
5. **VERIFY** security tool status

### Level 14 Alerts (High Priority):
1. **REVIEW** within 1 hour
2. **CORRELATE** with other events
3. **CHECK** user legitimacy
4. **MONITOR** for escalation

## Key Log Sources to Check

### Windows:
- Sysmon Event IDs: 1, 3, 7, 8, 10, 11, 13, 22
- Security Event IDs: 4624, 4625, 4720, 4732, 4688
- PowerShell logs
- IIS/Apache access logs
- Exchange Management Shell logs
- MSExchange Management event logs

### Network:
- Firewall logs (especially ports 443, 3389, 22, 445, 139)
- DNS query logs
- Proxy logs
- VPN connection logs
- Suricata alerts in /var/log/suricata/

## Useful Queries

### Elasticsearch/Wazuh Dashboard:

Find all Iranian APT alerts:
```
rule.groups: "iranian_apt"
```

Check for multiple stages:
```
rule.id:[100900 TO 100999] AND agent.name:"HOSTNAME"
```

Web shell detection:
```
rule.id:(100922 OR 100923 OR 100960 OR 100961)
```

C2 communication:
```
rule.id:(100944 OR 100945 OR 100949 OR 100952)
```

Exchange compromise:
```
rule.id:(100915 OR 100916 OR 100917 OR 100936 OR 100937)
```

### Suricata Fast Pattern Matches:

Check Suricata alerts:
```bash
grep "Iranian APT" /var/log/suricata/fast.log | tail -20
```

Count alerts by signature:
```bash
grep "Iranian APT" /var/log/suricata/fast.log | cut -d'"' -f2 | sort | uniq -c
```

## Prince of Persia (Infy/Foudre/Tonnerre/Tornado) — Nov 2026 Rebuild

**Active C2 (since Sept 2026, Semperis):** 185.244.129[.]123, 185.244.129[.]70 (HOSTGW SRL AS204641), 68.65.122[.]203 (Namecheap)
**Counter domains:** f21.ddnsking[.]com (Tonnerre v17), t21.ddnsking[.]com (Foudre v34) — rules now match any f<N>/t<N>
**DGA families:** 8-13 char pseudo-random labels under hbmc[.]net / privatedns[.]org / .space / .site
**Protocol tells:** POST `fdir.php` (exfil listing), GET `tga.adr` (Telegram bot key), exfil filenames `L<YYMMDDHHMMSS><zeroed-IP>`
**Retired (retro-hunt only):** 45.80.148.0/24, 45.80.149.0/24, 45.80.151.0/24 (abandoned Feb 9 2026)
**SIDs:** 2000633-2000635, 2000487/2000488 rev:2, 2000490

## Quick Wins

1. **Patch these NOW**: Check Point, Palo Alto, Citrix, F5, Ivanti devices, Exchange servers
2. **Enable**: PowerShell script block logging
3. **Monitor**: External RDP/SSH access
4. **Block**: ngrok.io, localhost.run at perimeter
5. **Alert on**: New service creation, shadow copy deletion
6. **Review**: Exchange OWA/ECP logs daily
7. **Check**: Outlook rules for suspicious forwarding

## Escalation

**Escalate to IR team when:**
- Multiple related alerts from same host
- Confirmed web shell presence
- Ransomware indicators
- Data exfiltration confirmed
- Domain admin compromise suspected
- Exchange server compromise
- Mass credential theft suspected

### RandApp campaign (Dec 2026, v5.9.0) — Key Indicators
_Iru Research 2026-12-17. Suspected Iran-nexus (moderate confidence) espionage vs think-tank fellows, academics, former officials. Fake CBS News guest-invitation form (`cbsnews[.]date`, since Jul 2026) and fake Atlantic Council meeting portals (`meet.atlanticcouncil[.]co` / `.live`). The real institutions were NOT breached. SIDs 2000658-2000670, Wazuh 101602-101608 (0936)._
- **Lure flow**: Cloudflare-style check -> `:7443/isvfied/<os>` -> `:3443/calendar` -> ClickFix paste-and-run -> `:7443/setvfied/mac|win` install confirmation (SID 2000663 is port-agnostic)
- **macOS**: curl saves RandApp as `~/app`; DotNetAgent persists via LaunchAgent `com.updatechecker.myrandapp`, polls `/edr/path[GCDU]/<host-id>` every 60-120s with mismatched UA `rv:109.0` + `Firefox/120.0`
- **Windows**: Run-box command copies stager from Chrome File System storage to `t.ps1`; umpdc.dll in `C:\ProgramData` polls `/scf/api/relay/` via "Check System Updates" task (5 min), exits after one cycle; truncated UA `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36` (nothing after 537.36) + static `Cookie: xyt`
- **C2**: `politicsurvey[.]com` (89.117.0[.]134), `politicrand[.]org` / `cbsnews[.]date` (95.164.93[.]127), portals on 77.239.120[.]155. Fallback domains `a-d` + base name were UNREGISTERED at publication — any resolution of e.g. `bpoliticsurvey[.]com` is high-signal (SID 2000660)
- **Response**: image host; check Chrome File System storage for the `#target file` stager; hunt LaunchAgent/scheduled-task persistence fleet-wide; named-institution staff are the target demographic — notify security teams of exposed fellows/officials

## Additional Resources

- CISA Advisory: https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-241a
- Exchange Mitigation: https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-062a
- MITRE ATT&CK: https://attack.mitre.org/groups/
- Wazuh Rules: https://documentation.wazuh.com/current/user-manual/ruleset/
- Suricata Rules: https://suricata.readthedocs.io/en/latest/rules/