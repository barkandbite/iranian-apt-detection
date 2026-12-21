# Suricata Rules for Iranian APT Network Detection

## Overview
This directory contains Suricata IDS signatures for detecting Iranian APT network activities, including C2 communication, exploitation attempts, and data exfiltration.

## Current Ruleset

### Canonical File: `iranian-apt-detection.rules`
- **Version**: 5.8.0 (consolidated from v3.1, v3.2, v3.3 + ongoing updates)
- **Last Updated**: 2026-12-06
- **SID Range**: 1000039–2000670
- **Total Rules**: 547 signatures
- **Zero duplicate SIDs**
- **Requires**: Suricata 7.0+

### SID Allocation

| Range | Count | Description |
|-------|-------|-------------|
| 1000039–2000014 | 14 | CVE exploitation detection (Check Point, PAN-OS, Fortinet, Cisco, Ivanti) |
| 2000015–2000030 | 16 | C2 infrastructure, post-exploitation, data exfiltration |
| 2000031–2000050 | 20 | Reconnaissance, web shells, destructive, ICS/SCADA, correlation |
| 2000090–2000130 | 41 | Cloud targeting, tool-specific, June 2025 updates |
| 2000131–2000193 | 63 | March 2026 v3.0: MuddyWater malware, CyberAv3ngers OT |
| 2000194–2000230 | 37 | MuddyViper, WezRat, UNC1549, Handala, Sicarii, IOCONTROL (from v3.3) |
| 2000231–2000359 | 129 | March 2026 expansion: Cisco SD-WAN, MDM wiper, Olalampo, healthcare, correlation |
| 2000360–2000456 | 97 | ICS/PCOM, TAMECAT, Infy blockchain DGA, FortiOS/Ivanti chains (renumbered from v3.3) |
| 2000457–2000461 | 5 | CRESCENTHARVEST RAT (APT35/Charming Kitten, Feb 2026) |
| 2000462–2000477 | 16 | Boggy Serpens/BlackBeard, Nuso, Infy Tonnerre, Dust Specter TwinTalk/SPLITDROP |
| 2000478–2000501 | 24 | CyberAv3ngers ICS/PLC (AA26-097A), Infy IOC update, MuddyWater ChainShell/CastleRAT/Fooder C2 |
| 2000502–2000515 | 14 | APT34/OilRig Dark Scepter C2 domains (Hunt.io Apr 2026), MuddyWater AS136557 IP |
| 2000516–2000518 | 3 | Cloud C2 domains: datadrift.somee.com, prism-west-candy.glitch.me, line.completely.workers.dev |
| 2000519–2000520 | 2 | Prince of Persia (Infy) Foudre replacement C2 IPs (SafeBreach) |
| 2000521–2000523 | 3 | MuddyWater Stagecomp/Darkcomp staging IPs + ms_upd.exe behavioral (Rapid7) |
| 2000524–2000527 | 4 | MuddyWater Teams false flag C2: moonzonet.com, uploadfiler.com, adm-pulse.com, 116.203.208.186 |
| 2000528–2000533 | 6 | CyberAv3ngers Rockwell/Allen-Bradley PLC targeting (CISA AA26-097A) |
| 2000534–2000537 | 4 | MuddyWater RustyWater Rust RAT: nomercys.it.com C2 + 159.198.66.153 (THN/ProtosLabs) |
| 2000538–2000549 | 12 | Screening Serpens (UNC1549) MiniUpdate + MiniJunk V2 Azure C2 (Unit 42 May 2026) |
| 2000550–2000552 | 3 | CVE-2025-34291 Langflow CORS bypass + RCE, MuddyWater initial access (CISA KEV) |
| 2000553–2000561 | 9 | Cavern Manticore modular C2 framework (MOIS/OilRig-Lyceum nexus, Check Point July 2026) |
| 2000562–2000563 | 2 | Cavern HollowGraph M365 Graph-API C2 + DNS-tunnel credential refresh (cloudlanecdn.com) |
| 2000564–2000566 | 3 | CyberAv3ngers Schneider UMAS + Siemens S7comm ICS tampering (CISA AA26-097A) |
| 2000567–2000572 | 6 | MuddyWater Operation Olalampo: GhostBackDoor French-language API C2, HTTP_VIP, PatchAgent |
| 2000573–2000635 | 63 | Sept–Nov 2026 chain: RustyWater behavioral, Mirage Kitten NodeRabbit/PollCat, Nimbus Manticore MiniFast, CHOSEN BRICK/HEAVYGRAM, Darkcomp TLS, DinDoor Teams-vishing, Olalampo delta, Blinder Tunnel CL-STA-1178, FilthyFeline, SimpleHelp tax-lure campaign, DarkBlinders, RustyWater Protos annex, Prince of Persia rebuild (see CHANGELOG v4.0.25–v5.7.0) |
| 2000636–2000642 | 7 | CyberAv3ngers/Shahid Kaveh Danfoss AK-SM 800A refrigeration ICS campaign (CISA KEV 2026-11-25, Claroty Team82, DomainTools DTI) |
| 2000643–2000653 | 11 | Volant Manticore: Homa framework, VBA backdoor, KuboShell IPFS C2, NetLock RMM staging, campaign infra (Check Point Nov 2026) |
| 2000654–2000656 | 3 | HEAVYGRAM Telegram-C2 delta: bot check-in, Vultr PUT exfil, sendPhoto screenshot-stream rate |
| 2000657 | 1 | Infy Foudre DGA .space TLD delta (Semperis) |
| 2000658–2000670 | 13 | RandApp campaign (Iru Dec-17): fake CBS News/Atlantic Council ClickFix lures, DotNetAgent macOS + umpdc.dll Windows backdoors — lure/C2 DNS+SNI incl. fallback prefixes, infra IPs, isvfied/setvfied callback, /RandApp + tgv/vfffv staging, /edr/path + /scf/api C2 verbs, mismatched/truncated UA, xyt cookie |

### Threat Group Coverage

| Group | Malware/Tools | SIDs |
|-------|---------------|------|
| MuddyWater | Dindoor, RustyWater, MuddyViper/Fooder, TWINTASK, PowGoop, CHAR, ChainShell/CastleRAT | ~45 |
| CyberAv3ngers | IOCONTROL, PCOM PLC, RabbitMQ, DoH, Rockwell CIP/EtherNet-IP, Modbus, S7comm | ~33 |
| APT34 (OilRig) | Spearal DNS, Veaty, STEALHOOK, Dark Scepter | ~10 |
| APT35 (Charming Kitten) | BellaCPP, PowerLess v3, CRESCENTHARVEST RAT | ~12 |
| APT42 (RedKitten) | TAMECAT, WezRat, SloppyMIO, GitHub dead-drop | ~10 |
| Handala/Void Manticore | Stryker MDM wiper, Telegram C2, Intune mass wipe | ~15 |
| UNC1549 (Nimbus Manticore) | LIGHTRAIL, POLLBLEND, TWOSTROKE, DEEPROOT, MINIBIKE | ~10 |
| Pioneer Kitten | CVE-2024-24919, CVE-2024-3400, Backblaze exfil | ~8 |
| Dust Specter | TwinTalk, SPLITDROP C2, domain IOCs | ~10 |
| Boggy Serpens/BlackBeard | Nuso backdoor | ~5 |
| Infy (Prince of Persia) | Tornado, Tonnerre, blockchain DGA, Telegram bot, IOC update | ~11 |
| CottonSandstorm | WezRat, credential theft | ~5 |
| Sicarii RaaS | Connectivity burst, file.io exfil | ~4 |
| Crafty Camel (Sosano) | PDF+HTA polyglot, C2 domains | ~4 |
| WINTAPIX/UNC1860 | IIS passive C2, heartbeat | ~3 |

### Key Detection Features
- **xbits cross-flow correlation**: FortiOS→Wasabi, Ivanti→Telegram, Havoc+Telegram multi-stage chains
- **ICS/OT protocols**: PCOM (Unitronics), Modbus, BACnet, S7comm
- **Healthcare emergency**: CVE-2025-59287 WSUS, Pay2Key v3, Intune MDM mass wipe
- **Blockchain C2**: Ethereum DGA resolution (eth_getStorageAt)

## Migration from v3.x

If you were loading multiple v3.x files, replace them with the single consolidated file:

```yaml
# Old (REMOVE):
rule-files:
  - iranian_apt_v3.1.rules       # archived
  - iranian_apt_v3_2.rules       # archived
  - iranian_apt_v3_3_expansion.rules  # archived

# New:
rule-files:
  - iranian-apt-detection.rules
```

The v3.x files are preserved in `archive/suricata-v3-legacy/` for reference.

## Deployment

### 1. Copy Rules File
```bash
sudo cp iranian-apt-detection.rules /etc/suricata/rules/
```

### 2. Update suricata.yaml
```yaml
rule-files:
  - iranian-apt-detection.rules
```

### 3. Test Configuration
```bash
sudo suricata -T -c /etc/suricata/suricata.yaml
```

### 4. Reload Rules
```bash
sudo kill -USR2 $(pidof suricata)
# or
sudo systemctl reload suricata
```

## Performance Tuning

### High-Volume Networks
Consider disabling these resource-intensive rules:
- SID 2000031: DNS tunneling detection (high CPU)
- SID 2000036: Internal reconnaissance (noisy)
- SID 2000112: Fast flux detection (memory intensive)

### Threshold Adjustments
Many rules use thresholds to reduce false positives:
```
threshold:type both, track by_src, count X, seconds Y
```

Adjust based on your network baseline.

## Integration with Wazuh

To forward Suricata alerts to Wazuh:

1. Configure Suricata EVE JSON output:
```yaml
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
```

2. Configure Wazuh agent to read EVE log:
```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/suricata/eve.json</location>
</localfile>
```

## False Positive Tuning

Common false positives and fixes:

| Rule | False Positive | Fix |
|------|----------------|-----|
| 2000018 | Legitimate ngrok usage | Whitelist specific IPs |
| 2000026 | PowerShell automation | Tune User-Agent string |
| 2000030 | International data transfers | Increase threshold dramatically |
| 2000031 | Large DNS responses | Increase threshold |
| 2000172/2000188 | Legitimate non-22 SSH | Whitelist known SSH ports |
| 2000182-2000183 | Authorized AnyDesk/MeshCentral | Suppress for approved RMM |
| 2000284 | .online TLD legitimate traffic | Consider disabling |
| 2000315 | bit.ly legitimate usage | Increase threshold |

## Updates

Check repository regularly for new signatures as Iranian APT tactics evolve.

## Support

Report false positives or rule issues via GitHub Issues.
