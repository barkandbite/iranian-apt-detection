# MITRE ATT&CK Mapping for Iranian APT Detection Rules

## Initial Access
- **T1190 - Exploit Public-Facing Application**
  - Rules: 100900-100919 (CVE exploitation)
  - CVEs: 2024-24919, 2024-3400, 2023-3519, 2022-1388, 2024-21887, 2021-26855
- **T1133 - External Remote Services**
  - Rules: 100947 (External access to sensitive services)
- **T1566.001 - Spearphishing Attachment**
  - Rules: 100974 (Outlook-related files)

## Execution
- **T1059 - Command and Scripting Interpreter**
  - Rules: 100902, 100907, 100908, 100922, 100925, 100937
- **T1059.001 - PowerShell**
  - Rules: 100932, 100980, 100981
- **T1059.004 - Unix Shell**
  - Rules: 100907
- **T1047 - Windows Management Instrumentation**
  - Rules: 100930, 100990
- **T1053.005 - Scheduled Task**
  - Rules: 100925, 100998
- **T1569.002 - Service Execution**
  - Rules: 100985

## Persistence
- **T1505.003 - Web Shell**
  - Rules: 100915, 100922, 100923, 100936, 100960, 100961, 100973
- **T1547.001 - Registry Run Keys**
  - Rules: 100926, 100965, 100992
- **T1543.003 - Windows Service**
  - Rules: 100965, 100984, 100985
- **T1098 - Account Manipulation**
  - Rules: 100987
- **T1136.001 - Local Account**
  - Rules: 100986

## Privilege Escalation
- **T1068 - Exploitation for Privilege Escalation**
  - Rules: 100910, 100911 (Zerologon)
- **T1078 - Valid Accounts**
  - Rules: 100911, 100929, 100986, 100988
- **T1078.002 - Domain Accounts**
  - Rules: 100987
- **T1548 - Abuse Elevation Control Mechanism**
  - Rules: 100906

## Defense Evasion
- **T1562.001 - Disable or Modify Tools**
  - Rules: 100931, 100994
- **T1562.002 - Disable Windows Event Logging**
  - Rules: 100983
- **T1562.004 - Disable or Modify System Firewall**
  - Rules: 100964
- **T1070 - Indicator Removal**
  - Rules: 100967, 100982, 100983
- **T1070.001 - Clear Windows Event Logs**
  - Rules: 100967, 100982, 100983
- **T1027 - Obfuscated Files or Information**
  - Rules: 100923, 100932, 100960, 100981
- **T1036.007 - Double File Extension**
  - Rules: 100961
- **T1055 - Process Injection**
  - Rules: 100924, 100972, 100993, 100995
- **T1140 - Deobfuscate/Decode Files or Information**
  - Rules: 100981
- **T1112 - Modify Registry**
  - Rules: 100926, 100992
- **T1222 - File and Directory Permissions Modification**
  - Rules: 100964

## Credential Access
- **T1003 - OS Credential Dumping**
  - Rules: 100927, 100966, 100975, 100991
- **T1003.001 - LSASS Memory**
  - Rules: 100975, 100991
- **T1003.002 - Security Account Manager**
  - Rules: 100928
- **T1187 - Forced Authentication**
  - Rules: 100918, 100919, 100938
- **T1557 - Adversary-in-the-Middle**
  - Rules: 100918, 100956
- **T1557.001 - LLMNR/NBT-NS Poisoning and SMB Relay**
  - Rules: 100918, 100938
- **T1552 - Unsecured Credentials**
  - Rules: 100966
- **T1552.002 - Credentials in Registry**
  - Rules: 100928
- **T1555 - Credentials from Password Stores**
  - Rules: 100927, 100991

## Discovery
- **T1046 - Network Service Discovery**
  - Rules: 100933, 100946
- **T1018 - Remote System Discovery**
  - Rules: 100933
- **T1083 - File and Directory Discovery**
  - Rules: 100904
- **T1595 - Active Scanning**
  - Rules: 100900, 100909, 100913, 100941
- **T1595.001 - Scanning IP Blocks**
  - Rules: 100946
- **T1595.002 - Vulnerability Scanning**
  - Rules: 100900, 100913

## Lateral Movement
- **T1021 - Remote Services**
  - Rules: 100929, 100984, 100988
- **T1021.001 - Remote Desktop Protocol**
  - Rules: 100988
- **T1021.006 - Windows Remote Management**
  - Rules: 100930, 100990
- **T1210 - Exploitation of Remote Services**
  - Rules: 100901, 100903, 100905, 100910, 100914

## Collection
- **T1074 - Data Staged**
  - Rules: 100970, 100971
- **T1074.001 - Local Data Staging**
  - Rules: 100970
- **T1005 - Data from Local System**
  - Rules: 100975
- **T1114.001 - Local Email Collection**
  - Rules: 100971
- **T1114.002 - Remote Email Collection**
  - Rules: 100917
- **T1560 - Archive Collected Data**
  - Rules: 100970

## Command and Control
- **T1071.001 - Web Protocols**
  - Rules: 100934, 100941, 100945, 100949
- **T1071.004 - DNS**
  - Rules: 100948
- **T1090 - Proxy**
  - Rules: 100921
- **T1090.001 - Internal Proxy**
  - Rules: 100952
- **T1095 - Non-Application Layer Protocol**
  - Rules: 100940, 100944, 100954
- **T1102 - Web Service**
  - Rules: 100934, 100954
- **T1102.002 - Bidirectional Communication**
  - Rules: 100949
- **T1132 - Data Encoding**
  - Rules: 100945
- **T1219 - Remote Access Software**
  - Rules: 100920
- **T1571 - Non-Standard Port**
  - Rules: 100940, 100950
- **T1572 - Protocol Tunneling**
  - Rules: 100921, 100952
- **T1573 - Encrypted Channel**
  - Rules: 100950
- **T1001 - Data Obfuscation**
  - Rules: 100944
- **T1072 - Software Deployment Tools**
  - Rules: 100920
- **T1106 - Native API**
  - Rules: 100924
- **T1204.002 - Malicious File**
  - Rules: 100974
- **T1608.001 - Upload Malware**
  - Rules: 100962

## Exfiltration
- **T1041 - Exfiltration Over C2 Channel**
  - Rules: 100942, 100943
- **T1048 - Exfiltration Over Alternative Protocol**
  - Rules: 100942, 100948, 100953
- **T1048.003 - Exfiltration Over Unencrypted Protocol**
  - Rules: 100948
- **T1029 - Scheduled Transfer**
  - Rules: 100953
- **T1567 - Exfiltration Over Web Service**
  - Rules: 100943

## Impact
- **T1486 - Data Encrypted for Impact**
  - Rules: 100935, 100951, 100968, 100995
- **T1490 - Inhibit System Recovery**
  - Rules: 100935, 100968, 100969, 100989
- **T1485 - Data Destruction**
  - Rules: 100989
- **T1089 - Disabling Security Tools**
  - Rules: 100931, 100994
- **T1203 - Exploitation for Client Execution**
  - Rules: 100916, 100957
- **T1657 - Financial Theft**
  - Rules: 100951

---

## April 2026 Additions — Dust Specter (TwinTalk/SPLITDROP)

### Command and Control
- **T1071.001 - Web Protocols**: SIDs 2000468-2000477, Wazuh 101511, 101515
- **T1132.001 - Standard Encoding**: SID 2000468 (JWT/Base64 encoded C2)
- **T1001.003 - Protocol Impersonation**: SID 2000468 (HTTPS mimicry with randomized URIs)

### Persistence
- **T1547.001 - Registry Run Keys**: Wazuh 101514 (VLC/WingetUI Run key persistence)

### Defense Evasion
- **T1574.002 - DLL Side-Loading**: Wazuh 101512, 101513 (libvlc.dll/hostfxr.dll sideloading)

---

## April 2026 Additions — CyberAv3ngers Rockwell PLC Targeting (CISA AA26-097A)

### Initial Access (ICS)
- **T0883 - Internet Accessible Device**: SIDs 2000478-2000481, 2000484, Wazuh 101517, 101519 (EtherNet/IP CIP commands to internet-exposed PLCs)

### Command and Control
- **T0885/T1219 - Remote Access Software**: SIDs 2000482, 2000485, Wazuh 101516, 101520, 101521 (Dropbear SSH persistence on OT ports)

### Impact (ICS)
- **T1565 - Stored Data Manipulation**: SID 2000483, Wazuh 101518 (Rockwell ACD project file theft for HMI/SCADA display manipulation)
---

## July 2026 Additions — Cavern Manticore Modular C2 Framework (Check Point Research)

### Command and Control
- **T1071.001 - Web Protocols**: SIDs 2000553-2000558 (C2 domains hospitalinstallation.com / adserviceupdate.com / hygienehistory.com; X-User-token beacon poll GET /profile and result submit POST /gallery)
- **T1071.001 - Web Protocols (WebSocket)**: SID 2000561 (wss:///socket alternative channel)
- **T1090 - Proxy (SOCKS5)**: covered behaviorally by SID 2000561 (tunnel module rides the /socket WebSocket relay)

### Credential Access / Collection
- **T1213 / T1005 - Data from Information Repositories**: SID 2000559 (SQL browser module passing x-db-user/x-db-password credential pseudo-headers)

### Persistence / Privilege Escalation
- **T1505.003 - Web Shell**: SID 2000560 (cac.aspx operator-deployed IIS handler)

### Defense Evasion
- **T1574.002 - DLL Side-Loading**: Wazuh 101528 (WinDirStat.exe loading trojanized uxtheme.dll from non-system path)
- **T1036.005 - Match Legitimate Name or Location**: Wazuh 101529 (execution from C:\ProgramData\WinDir\ masquerade directory), SID 2000553 (google.com.hospitalinstallation.com visual-obfuscation subdomain)

---

## November 2026 Additions (v5.3.0) — Olalampo Delta + Blinder Tunnel (CL-STA-1178)

### Initial Access
- **T1566.001 - Spearphishing Attachment**: SID 2000612 (Blinder Tunnel lure archives DubaiAirport_Carrers_IT_Test.zip / WarUnPublishedDocuments.zip)
- **T1566.002 - Spearphishing Link**: SIDs 2000607-2000608 (Google Drive/Meet-themed .cam and .online phishing domains)
- **T1127.001 - Trusted Developer Utilities: MSBuild**: Wazuh 101590 (weaponised .csproj GetFrameworkPaths override - MSBuild spawning from AppData)

### Persistence / Defense Evasion
- **T1547.001 - Registry Run Keys**: Wazuh 101587 (HKCU Run value "MicrosoftRuntime")
- **T1574.001 - DLL Search Order Hijacking**: Wazuh 101586, 101588 (RuntimeBroker.exe from %LOCALAPPDATA%\Microsoft\RuntimeBrokers\; vshost.exe/vshost32.exe outside Visual Studio paths)
- **T1562.006 - Indicator Blocking (ETW)**: Wazuh 101589 (RuntimeBroker.exe.config ETW-disabling artifact)
- **T1053.005 - Scheduled Task**: Wazuh 101584 (Olalampo "DailyUpdate" task pointing at novaservice.exe)
- **T1036.005 - Match Legitimate Name or Location**: Wazuh 101583 (Olalampo implants written under C:\Users\Public)

### Command and Control
- **T1102 - Web Service (GitHub)**: SIDs 2000610-2000611 (ShelbyC2 V2 GitHub contents-API MachineId Lic/Inf tasking poll; peakyblinders-tm repo path)
- **T1090 - Proxy**: SID 2000609 (Chisel/Blackwood tunnel infrastructure IPs)
- **T1071.001 - Web Protocols**: SID 2000606 (Olalampo HTTP_VIP output endpoints /ecmd /esend /erecv); SID 2000375 rev:2 (miniquest C2 IP 159.198.43.141)

### Collection / Exfiltration
- **T1074.001 / T1056.001 - Local Data Staging / Keylogging**: Wazuh 101585 (pic.LOG keylog container, cobe-notes.txt staging)

---

## November 2026 Additions (v5.4.0) — FilthyFeline Campaign Domain (ESET APT Activity Report Q2–Q3 2026)

### Command and Control
- **T1071.001 - Web Protocols**: SID 2000614 (micsinfy.eu TLS SNI — OilRig subgroup FilthyFeline, Europe-facing campaign 2026-03-19 → 2026-07-09)
- **T1071.004 - DNS**: SID 2000613 (micsinfy.eu resolution)

### Initial Access
- **T1566.002 - Spearphishing Link**: covered by SIDs 2000613-2000614 (micsinfy.eu served as the campaign's phishing/C2 touchpoint; ESET reports spearphishing links as the dominant Iran-aligned initial-access technique this period at 75%)

## November 2026 Additions — Suspected MuddyWater Israel Tax Authority SimpleHelp Campaign (Cato CTRL)

### Initial Access
- **T1566.002 - Phishing: Spearphishing Link**: SIDs 2000615-2000616 (`-govil.` gov.il-lookalike DNS/TLS behavioral), 2000617-2000620 (observed delivery domains), Wazuh 101592 (lure archive drop)

### Execution
- **T1204.002 - User Execution: Malicious File**: SID 2000621 (ZIP fetch from lookalike host), Wazuh 101591 (tax-lure executable launched from download/temp path)

### Defense Evasion
- **T1036.008 - Masquerade File Type**: SID 2000622 (`Israel_Tax_Authority.zip` transfer), Wazuh 101591 (SimpleHelp client named as tax document)

### Command and Control / Persistence
- **T1219 - Remote Access Software**: Wazuh 101593 (JWrapper-Remote Access execution), 101594 (SimpleHelp service install); generic SimpleHelp SNI coverage remains SID 2000257/2000350
- **T1071.001 - Web Protocols**: SID 2000623, Wazuh 101595 (campaign infrastructure 129.121.120[.]121)

## November 2026 Additions (v5.6.0) — DarkBlinders Full-Report Delta + RustyWater IOC Annex

### Initial Access
- **T1566.002 - Spearphishing Link**: SIDs 2000624-2000625 (StarkMeet fake videoconference domain family stark-meet.com/.online/.website, starkmeet.com); Wazuh 101596 (%LOCALAPPDATA%\StarkMeet install artifact)

### Command and Control
- **T1102.002 - Web Service: Bidirectional Communication**: SIDs 2000626-2000627 (DarkBlinders GitHub-API C2 relay via Cloudflare Worker g-prx.itugegape524.workers.dev)
- **T1071.001 - Application Layer Protocol: Web**: SIDs 2000629-2000631 (RustyWater Cloudflare-fronted staging domains stratioai.org / bootcamptg.org, Protos Labs annex)
- **T1071 - Application Layer Protocol**: SID 2000628 (DarkBlinders C2 cluster 194.62.249.19/.114/.53, 77.223.215.140); SID 2000632 (RustyWater annex origin servers 159.198.68.25, 161.35.228.250 — medium confidence)


## November 2026 Additions (v5.7.0) — Prince of Persia Infrastructure Rebuild

### Command and Control
- **T1071 - Application Layer Protocol**: SID 2000633 (rebuilt C2 IPs 185.244.129[.]123/.70, 68.65.122[.]203 — HOSTGW SRL / Namecheap, active from Sept 2026)
- **T1568.002 - Dynamic Resolution: DGA**: SIDs 2000487-2000488 rev:2 (f<N>/t<N>.ddnsking.com counter domains, f21/t21 current)
- **T1102.002 - Web Service: Bidirectional Communication**: SID 2000635 (tga.adr Telegram bot API key fetch)

### Exfiltration
- **T1041 - Exfiltration Over C2 Channel**: SID 2000634 (fdir.php exfil file-listing POST)

## December 2026 Additions (v5.8.0) — Danfoss AK-SM 800A ICS Campaign + Volant Manticore + HEAVYGRAM/Infy Deltas

### Danfoss AK-SM 800A Refrigeration Sabotage (CyberAv3ngers / Shahid Kaveh, CERTFR-2026-CTI-009)
- **T1190 - Exploit Public-Facing Application**: SID 2000636 (device web UI served to external client — exposure fingerprint, xbits setter), SID 2000637 (XML interface path traversal CVE-2023-25914), SID 2000638 (command injection CVE-2023-25915), SID 2000640 (oversized CGI POST buffer overflow CVE-2026-129713)
- **T1592 - Gather Victim Host Information**: SID 2000639 (unauthenticated report recon CVE-2025-41450)
- **T0846 - Remote System Discovery (ICS)**: SID 2000642 (SVB5.ver controller version fingerprinting)
- **T0889 - Modify Program (ICS)**: SID 2000641 (load_nginx_headers attacker-supplied headers.conf persistence upload)
- **T0831 - Manipulation of Control (context)**: defrost-schedule/setpoint manipulation after access uses legitimate controller functions; detection rests on the access-path rules above.

### Volant Manticore (Check Point Research, Nov 2026)
- **T1071.001 - Application Layer Protocol: Web**: SIDs 2000643-2000646 (Homa framework /X key beacon, hi() check-in, WinHttpRequest beacon body format, /H payload fetch), SIDs 2000647-2000648 (VBA backdoor base64 URI verbs, /Claws fragmented download)
- **T1102 - Web Service**: SID 2000649 (KuboShell Pinata IPFS C2 channel)
- **T1219 - Remote Access Software**: SID 2000650 (NetLock RMM nl-backend staging subdomains); Wazuh 101601 (Install-Remotely.ps1)
- **T1583.001 / T1566.002 - Acquired Infrastructure / Spearphishing Link**: SIDs 2000651-2000652 (campaign domain DNS + TLS SNI), SID 2000653 (C2 IP set)
- **T1005 / T1074.001 - Local Data Staging**: Wazuh 101597-101599 (KuboShell MAC-named output, outputt2.txt, UiAutomation.txt)
- **T1112 / T1204.002 - Registry Modification / Malicious File**: Wazuh 101600 (Word AccessVBOM enabled)

### HEAVYGRAM Telegram-C2 Delta (Group-IB / FBI FLASH 260915)
- **T1102.002 - Web Service: Bidirectional Communication**: SID 2000654 (Telegram bot victim online check-in)
- **T1567.002 - Exfiltration to Cloud Storage**: SID 2000655 (Vultr object storage HTTP PUT)
- **T1113 - Screen Capture**: SID 2000656 (sendPhoto screenshot-stream rate)

### Infy / Prince of Persia Delta (Semperis)
- **T1568.002 - Dynamic Resolution: DGA**: SID 2000657 (Foudre 8-char .space TLD)

### RandApp Campaign (Iru Research, Dec 2026, v5.9.0)
- **T1583.001 - Acquire Infrastructure: Domains**: SIDs 2000658-2000661 (atlanticcouncil.co/.live, cbsnews.date lookalikes; politicsurvey.com/politicrand.org C2 + fallback prefixes)
- **T1566.002 - Phishing: Spearphishing Link**: SIDs 2000658-2000659 (fake guest-invitation form / meeting portal lures)
- **T1204.004 - User Execution: Malicious Copy and Paste**: SID 2000663 (isvfied/setvfied ClickFix verification callbacks); Wazuh 101607 (t.ps1 Run-box stager)
- **T1105 - Ingress Tool Transfer**: SIDs 2000664-2000665 (/RandApp fetch, tgv/vfffv .t/.b staging); Wazuh 101603, 101608
- **T1071.001 - Application Layer Protocol: Web**: SIDs 2000666-2000670 (DotNetAgent /edr/path verbs, umpdc /scf/api verbs, mismatched rv:109+Firefox/120 UA, truncated AppleWebKit UA, static xyt cookie)
- **T1008 - Fallback Channels**: SID 2000660-2000661 ([a-z]-prefixed fallback C2 domains)
- **T1543.001 - Create or Modify System Process: Launch Agent**: Wazuh 101602 (com.updatechecker.myrandapp)
- **T1546.015 - Event Triggered Execution: Component Object Model Hijacking**: Wazuh 101605 (CLSID {58FB76B9-AC85-4E55-AC04-427593B1D060})
- **T1053.005 - Scheduled Task**: Wazuh 101606 ("Check System Updates" -> DataExchangeHost.exe)
