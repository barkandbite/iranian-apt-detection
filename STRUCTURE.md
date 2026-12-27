# Repository Structure

```
iranian-apt-detection/
│
├── wazuh-rules/
│   ├── 0910-iranian-apt-cve-detection-rules.xml     # CVE exploitation detection
│   ├── 0911-iranian-apt-behavior-rules.xml          # Behavioral patterns
│   ├── 0912-iranian-apt-network-rules.xml           # Network-based detection
│   ├── 0913-iranian-apt-fim-rules.xml               # File integrity monitoring
│   ├── 0914-iranian-apt-windows-rules.xml           # Windows-specific rules
│   ├── 0915-iranian-apt-unique-behaviors.xml        # Unique Iranian signatures
│   ├── 0916-iranian-apt-cloud-container.xml         # Cloud and container security
│   ├── 0917-iranian-apt-june2025-updates.xml        # June 2025 threat updates
│   ├── 0918-iranian-apt-march2026-updates.xml       # March 2026 threat updates
│   ├── 0919-iranian-apt-march2026-expansion.xml     # March 2026 expansion
│   ├── 0920-iranian-apt-june2026-host-indicators.xml # June 2026 host indicators
│   ├── 0921-iranian-apt-july2026-host-indicators.xml # July 2026 host indicators (Cavern Manticore)
│   ├── 0922-iranian-apt-august2026-ics-indicators.xml # August 2026 ICS host indicators (CyberAv3ngers)
│   ├── 0923-iranian-apt-august2026-host-indicators.xml # August 2026 host indicators (Olalampo)
│   ├── 0924-iranian-apt-august2026-rustywater.xml    # August 2026 RustyWater host indicators
│   ├── 0925-ioc-list-matching.xml                    # CDB IOC list matching (generated lists in cdb-lists/)
│   ├── 0926-iranian-apt-september2026-noderabbit.xml # Sept 2026 UNC1549 NodeRabbit host indicators
│   ├── 0927-iranian-apt-september2026-unc1549.xml    # Sept 2026 Nimbus Manticore SSH-tunneler host indicators
│   ├── 0928-iranian-apt-september2026-chosenbrick.xml # Sept 2026 MOIS CHOSEN BRICK HEAVYGRAM host indicators
│   ├── 0929-iranian-apt-september2026-darkcomp.xml   # Sept 2026 MuddyWater Darkcomp host indicators
│   ├── 0930-iranian-apt-october2026-minifast.xml     # Oct 2026 Nimbus Manticore MiniFast host indicators
│   ├── 0931-iranian-apt-october2026-dindoor-teams.xml # Oct 2026 MuddyWater DinDoor Teams-vishing host indicators
│   ├── 0932-iranian-apt-october2026-olalampo.xml    # Oct 2026 Olalampo full-report delta host indicators
│   ├── 0933-iranian-apt-october2026-blindertunnel.xml # Oct 2026 Blinder Tunnel (CL-STA-1178) host indicators
│   ├── 0934-iranian-apt-november2026-simplehelp-campaign.xml # Nov 2026 SimpleHelp tax-lure campaign
│   ├── 0935-iranian-apt-december2026-volantmanticore.xml # Dec 2026 Volant Manticore host indicators
│   ├── 0936-iranian-apt-december2026-randapp.xml # Dec 2026 RandApp/DotNetAgent/umpdc host indicators
│   ├── 0937-iranian-apt-december2026-atera.xml   # Dec 2026 MuddyWater Atera RMM-abuse host indicators
│   └── README.md                                     # Wazuh rules documentation
│
├── configurations/
│   ├── sysmon-config-iranian-apt.xml                # Sysmon configuration
│   ├── ossec-agent-iranian-apt.conf                 # Wazuh agent config
│   ├── iranian-apt-active-response.xml.example      # Active response config (template)
│   └── README.md                                     # Configuration guide
│
├── suricata/
│   ├── iranian-apt-detection.rules                  # Consolidated Suricata IDS signatures (v5.8.0, 534 rules)
│   └── README.md                                     # Suricata deployment guide
│
├── documentation/
│   ├── README.md                                     # Documentation overview
│   ├── MARCH-2026-DEPLOYMENT.md                     # March 2026 deployment guide
│   ├── THREAT_INTEL_MARCH_2026.md                   # March 2026 threat intelligence
│   ├── SOC-Quick-Reference-Iranian-APT.md           # SOC quick reference
│   ├── MITRE-ATT&CK-Mapping.md                      # MITRE framework mapping
│   └── Sector-Vulnerability-Analysis.md             # Sector-specific analysis
│
├── tools/
│   ├── test.sh                                      # Rule validation script
│   ├── deploy-iranian-apt-rules.sh                  # Main deployment script
│   ├── iranian-apt-active-response.sh               # Active response script
│   ├── deploy-active-response.sh                    # Active response deployment
│   └── README.md                                     # Tools documentation
│
├── archive/
│   ├── suricata-v3-legacy/                          # Archived v3.x Suricata files
│   │   ├── iranian_apt_v3.1.rules                   # v3.1 (199 rules, superseded)
│   │   ├── iranian_apt_v3_2.rules                   # v3.2 (241 rules, superseded)
│   │   ├── iranian_apt_v3_3_expansion.rules         # v3.3 expansion (97 rules, superseded)
│   │   └── README.md                                # Migration notes
│   ├── 0900-iranian-apt-detection-master.xml        # Consolidated Wazuh rules (optional)
│   ├── iranian-apt.rules                            # Original Suricata rules v1.0
│   ├── iranian-apt-cloud-ai.rules                   # Cloud rules (merged)
│   ├── cyberav3ngers-ioc-aa26-097a.rules            # IOC rules merged into main file (v4.0.10)
│   ├── iranian-apt-2025-06-29                       # June updates archive
│   └── README.md                                     # Archive documentation
│
├── CHANGELOG.md                                      # Version history
├── CONTRIBUTING.md                                   # Contribution guidelines
├── LICENSE                                           # MIT License
├── README.md                                         # Main documentation
├── STRUCTURE.md                                      # This file
└── UPDATE_TEMPLATE.md                                # Update documentation template
```

## Quick Start

1. **Wazuh Rules**: Deploy all files from `wazuh-rules/09*.xml`
2. **Sysmon**: Deploy `configurations/sysmon-config-iranian-apt.xml` to Windows endpoints
3. **Agent Config**: Add content from `configurations/ossec-agent-iranian-apt.conf` to agents
4. **Suricata**: Copy all `.rules` files from `suricata/` to your rules directory
5. **Active Response**: Run `tools/deploy-active-response.sh` for automated response

## Rule ID Allocation

### Wazuh Rules (100900-101544)
- **100900-100924**: CVE exploitation detection (0910)
- **100925-100959**: Behavioral detection (0911)
- **100940-100959**: Network detection (0912)
- **100960-100979**: File integrity monitoring (0913)
- **100980-100999**: Windows-specific detection (0914)
- **101000-101023**: Unique Iranian behaviors (0915)
- **101100-101121**: Cloud and container security (0916)
- **101122-101199**: June 2025 updates (0917)
- **101200-101299**: March 2026 updates (0918)
- **101300-101477**: March 2026 expansion (0919)
- **101480-101510**: Healthcare emergency (0919)
- **101511-101515**: Dust Specter TwinTalk/SPLITDROP host indicators (0919)
- **101516-101521**: CyberAv3ngers Rockwell PLC host-side detection (0919)
- **101522**: CVE-2025-34291 Langflow post-RCE process spawn (0919)
- **101523-101527**: Dindoor/Fakeset June 2026 host indicators — Deno exec, Rclone exfil, Quick Assist, signer subjects (0920)
- **101528-101529**: Cavern Manticore host indicators — WinDirStat/uxtheme.dll sideload, ProgramData\WinDir masquerade (0921)
- **101530-101531**: MuddyWater Chaos false-flag host indicators — ms_upd.exe stager, Game.exe RAT C2 (0920)
- **101532-101533**: Cavern HollowGraph host indicators — logAzure.txt credential store, cloudlanecdn.com DNS (0921)
- **101534-101535**: CyberAv3ngers ICS host indicators — Schneider project-file access, Siemens S7 binary path (0922)
- **101536-101539**: MuddyWater Olalampo host indicators — CHAR, GhostFetch, service masquerade, FMAPP.dll SOCKS5 (0923)
- **101540-101544**: MuddyWater RustyWater host indicators — Rust agent binary drop, service persistence, Templates state artifacts (0924)
- **101545-101549**: UNC1549/Mirage Kitten NodeRabbit host indicators (0926)
- **101550-101556**: CDB IOC list matching — egress-weighted T1/T2 block + T3 detect-only tiers (0925)
- **101557-101560**: UNC1549 Nimbus Manticore SSH-tunneler host indicators (0927)
- **101561-101568**: MOIS CHOSEN BRICK HEAVYGRAM host indicators (0928)
- **101569-101573**: MuddyWater Darkcomp/Stagecomp host indicators (0929)
- **101574-101578**: Nimbus Manticore MiniFast host indicators (0930)
- **101579-101582**: MuddyWater DinDoor Teams-vishing host indicators (0931)
- **101583-101585**: MuddyWater Olalampo full-report delta host indicators (0932)
- **101586-101590**: Blinder Tunnel CL-STA-1178 ShelbyLoader/Blackwood host indicators (0933)
- **101591-101595**: Suspected MuddyWater Israel Tax Authority SimpleHelp campaign — tax-lure executables, SimpleHelp/JWrapper artifacts, campaign infrastructure (0934)
- **101596**: DarkBlinders StarkMeet install directory (0933 annex)
- **101597-101601**: Volant Manticore host indicators — KuboShell MAC-named output, Homa/VBA output artifacts, AccessVBOM tamper, Install-Remotely.ps1 RMM staging (0935)
- **101602-101608**: RandApp campaign host indicators — DotNetAgent LaunchAgent/binary on macOS, umpdc.dll/comdll.dll ProgramData drops, COM-hijack CLSID, "Check System Updates" task, ClickFix t.ps1 stager (0936)
- **101609-101611**: MuddyWater Atera RMM-abuse host indicators — msiexec Atera install, AteraAgent service, Atera-spawned shells (0937)

### Suricata SID Ranges (1000039-2000670)
- **1000039-2000014**: CVE exploitation signatures
- **2000015-2000030**: C2 infrastructure, post-exploitation, exfiltration
- **2000031-2000050**: Reconnaissance, web shells, ICS/SCADA, correlation
- **2000090-2000130**: Cloud targeting, tool-specific, June 2025 updates
- **2000131-2000193**: March 2026 v3.0 (MuddyWater, CyberAv3ngers OT)
- **2000194-2000230**: MuddyViper, WezRat, UNC1549, Handala, Sicarii, IOCONTROL
- **2000231-2000359**: March 2026 expansion (healthcare, correlation, IOCs)
- **2000360-2000456**: ICS/PCOM, TAMECAT, Infy blockchain, FortiOS/Ivanti chains
- **2000457-2000461**: CRESCENTHARVEST RAT (APT35/Charming Kitten)
- **2000462-2000466**: Boggy Serpens/BlackBeard + Nuso backdoor
- **2000467**: Infy Tonnerre replacement C2
- **2000468-2000477**: Dust Specter TwinTalk/SPLITDROP C2 + domain IOCs
- **2000478-2000485**: CyberAv3ngers Rockwell CompactLogix/Micro850 PLC targeting (CISA AA26-097A)
- **2000486-2000490**: Infy/Prince of Persia IOC update (45.80.149.3, ddnsking.com, conningstone.net, hbmc.net)
- **2000491-2000493**: MuddyWater ChainShell/CastleRAT Russian MaaS (TAG-150)
- **2000494-2000495**: MuddyWater Fooder/MuddyViper C2 IOC update (Trellix Apr 2026)
- **2000496-2000497**: CyberAv3ngers IOC infrastructure IPs (CISA AA26-097A) — merged into main file (v4.0.10)
- **2000498-2000501**: CyberAv3ngers ICS/OT behavioral (EtherNet/IP, Dropbear SSH, Modbus, S7comm)
- **2000502-2000515**: APT34/OilRig Dark Scepter C2 domains (Hunt.io Apr 2026), MuddyWater AS136557 IP
- **2000516-2000518**: Iranian APT cloud C2 domains (Trellix May 2026: somee.com, glitch.me, workers.dev)
- **2000519-2000520**: Prince of Persia (Infy) Foudre replacement C2 IPs (SafeBreach Feb 2026)
- **2000521-2000523**: MuddyWater Stagecomp/Darkcomp staging IPs + dropper behavioral (Rapid7 May 2026)
- **2000524-2000527**: MuddyWater Teams false flag C2 (moonzonet.com, uploadfiler.com, adm-pulse.com, 116.203.208.186)
- **2000528-2000533**: CyberAv3ngers Rockwell/Allen-Bradley PLC targeting (CISA AA26-097A)
- **2000534-2000537**: MuddyWater RustyWater Rust RAT (nomercys.it.com, 159.198.66.153)
- **2000538-2000549**: Screening Serpens (UNC1549) MiniUpdate + MiniJunk V2 Azure C2 (Unit 42)
- **2000550-2000552**: CVE-2025-34291 Langflow CORS bypass + RCE (CISA KEV, MuddyWater)
- **2000553-2000561**: Cavern Manticore modular C2 framework — domains, X-User-token beacon, x-db-* SQL module headers, cac.aspx webshell, /socket WebSocket (Check Point July 2026)
- **2000562-2000657**: v4.0.23–v5.8.0 additions — see CHANGELOG (Volant Manticore, HEAVYGRAM, Danfoss AK-SM 800A ICS, SimpleHelp tax-lure, DarkBlinders, Olalampo, Blinder Tunnel, Prince of Persia rebuild, Infy Foudre DGA delta)
- **2000658-2000670**: RandApp campaign — fake CBS News/Atlantic Council ClickFix lures, DotNetAgent macOS + umpdc.dll Windows backdoors (Iru Dec 2026, v5.9.0)
- **2000671-2000672**: MuddyWater Atera RMM-abuse campaign — freeupload.store payload host, Atera MSI fetch from campaign file-hosting services (ThreatLinqs TL-2026-7036, v5.9.1)

## File Naming Conventions

### Wazuh Rules
- Format: `09XX-iranian-apt-[category].xml`
- Start with 09 to ensure loading after default rules
- Category describes the detection focus

### Documentation
- Use descriptive names with hyphens
- Markdown format for all documentation
- Include table of contents for long documents

### Scripts
- Executable bash scripts for Linux/Unix
- Descriptive names indicating function
- Include version and date in header comments
