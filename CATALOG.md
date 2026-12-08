# Detection Rule Catalog

> **545 base detection queries** + **335 agentic attack detections** + **590 Microsoft Sentinel conversions** + **62 app/APM queries** + **171 hunting queries**

## Summary

| Content Surface | Count | Notes |
|-----------------|-------|-------|
| Base detection queries | 545 | Sigma-derived detections in `queries/` |
| Agentic attack detections | 335 | Sigma-derived detections in `queries/agentic/` |
| Microsoft Sentinel conversions | 590 | Source-derived converted detections in `queries/sentinel/` |
| App/APM queries | 62 | 8 Sigma-derived browser detections + 54 curated analytics in `queries/apps/` |
| Hunting queries | 171 | Curated analytics and correlation content in `queries/hunting/` |

**Source YAML rules:** 857 total (agentic: 335, cloud: 102, linux: 80, web: 38, windows: 302)

| Platform | Rules |
|----------|-------|
| OCI Cloud | 148 |
| Linux | 81 |
| Windows | 316 |

| Severity | Count |
|----------|-------|
| 🔴 Critical | 110 |
| 🟠 High | 229 |
| 🟡 Medium | 147 |
| 🔵 Low | 29 |
| ⚪ Informational | 30 |

**Atomic Red Team Coverage:** 280/397 testable rules have ART tests (70.5%) | 3208 total test mappings

**STIG Coverage:** 24 rules covering 12 controls (AC-17, AC-3, AC-6, AU-11, AU-12, CP-9, IA-2, IA-5, IA-8, SC-12, SC-28, SC-7)

## MITRE ATT&CK Coverage

**301 techniques** across **14 tactics**

### Reconnaissance (51 techniques)

| Technique | Rules |
|-----------|-------|
| T1005 | CybleVision Alerts Darkweb Marketplace Alerts, CybleVision Alerts Stealer Logs |
| T1041 | Cyble Vision Alerts Postman API Exposure Detection, CybleVision Alerts Darkweb Marketplace Alerts, CybleVision Alerts Stealer Logs |
| T1046 | Scanners Started With Cybermes MCP Argument Order, numasec Probe Markers in Web Server Logs, +4 more |
| T1048 | Cyble Vision Alerts Darkweb Data Breaches |
| T1059.004 | Pensar Apex Agent Command Markers, Tools Started by the Blitz Strike MCP Server, +3 more |
| T1059.006 | AutoPT Agent Started or Running Its Scan Steps, Cain AI Pentest Agent Run, +8 more |
| T1071 | Cyble Vision Alerts IOC'S, AC-Hunter 05: Strobe High-Frequency C2 & VCN Flow Port Scan Sweeps |
| T1071.001 | ARIA-X Agent User Agent or Console API Use in Proxy Logs, AutoPT Console API or Vulhub PoC Fetch in Proxy Logs, +3 more |
| T1078 | Cyble Vision Alerts Darkweb Data Breaches |
| T1082 | Cyble Vision Alerts Leaked Credentials |
| T1083 | Web Directory Enumeration Detected |
| T1102 | CybleVision Alerts Telegram Mentions |
| T1110.001 | cyber-harness User Agent in Web Logs |
| T1110.003 | Agentic Bug Hunter User Agents in Proxy Logs |
| T1133 | Cyble Vision Alerts IOC'S |
| T1189 | CybleVision Alerts Stealer Logs |
| T1190 | Agentic Bug Hunter Scanner Markers in Web Logs, ARIA-X Agent User Agent in Web Logs, +24 more |
| T1195 | CybleVision Alerts Mobile Apps |
| T1203 | Cyble Vision Alerts Vulnerability |
| T1219 | AC-Hunter 04: Client Signature, User-Agent & TLS JA3/JA4 Fingerprint Anomalies |
| T1486 | Cyble Vision Alerts Darkweb Ransomware Leak, Cyble Vision Alerts IOC'S |
| T1491 | Cyble Vision Alerts Hacktivism, Cyble Vision Alerts Website Defacement Keyword |
| T1498 | Cyble Vision Alerts Hacktivism |
| T1530 | Cyble Vision Alerts Darkweb Data Breaches |
| T1552 | Cyble Vision Alerts Leaked Credentials, Cyble Vision Alerts Postman API Exposure Detection |
| T1555 | CybleVision Alerts Darkweb Marketplace Alerts, CybleVision Alerts Stealer Logs |
| T1580 | Guardian Tool Wrapper Markers in a Command Line |
| T1583 | Cyble Vision Alerts TOR Links |
| T1585 | Cyble Vision Alerts Hacktivism, Cyble Vision Alerts Social Media Monitoring, +2 more |
| T1587 | Cyble Advisory Alerts Advisory |
| T1588.002 | ARIA-X Database, Run Evidence or Working Folders, cyber-harness Agent, Node or Web Hub Started, +9 more |
| T1589 | Cyble Vision Alerts Darkweb Data Breaches, Cyble Vision Alerts Flash Report, +5 more |
| T1590 | Cyble Vision Alerts TOR Links |
| T1590.002 | RedAmon Ownership Check Lookup |
| T1591 | Cyble Vision Alerts Pastebin |
| T1592 | Cyble Vision Alerts Assets, Cyble Vision Alerts Cyble Web Applications, Cyble Vision Alerts OSINT Mention Detected |
| T1592.004 | APM: Browser Fingerprinting via Canvas/WebGL/AudioContext |
| T1593.002 | Mitsu Local SearXNG Container, Mitsu User Agent in Proxy Logs |
| T1594 | AI Agent Page Reader User Agent in Web Server Logs, CAI fetch_url User Agent in Web Logs, +9 more |
| T1595 | Suspicious or Empty User Agent Detected, Pentest Harness User Agent in Web Server Logs, +12 more |
| T1595.001 | AC-Hunter 05: Strobe High-Frequency C2 & VCN Flow Port Scan Sweeps, Storyline Day 1: External Port Scan, WAF/API Gateway 401/403 Bursts & VCN Flow Sweeps |
| T1595.002 | Web Directory Enumeration Detected, Web Vulnerability Scanner Detected, +86 more |
| T1595.003 | Cyber-AutoAgent General Module Tool Command Lines, Scanners Started With Cybermes MCP Argument Order, +8 more |
| T1596 | Cyble Advisory Alerts Advisory |
| T1596.003 | Cybermes User Agents in Proxy Logs, Decepticon Telemetry, Discovery, Sandbox or Model Gateway Requests in Proxy Logs |
| T1598 | Cyble Vision Alerts Discord Keyword, Cyble Vision Alerts Flash Report, +4 more |
| T1598.003 | Cyble Vision Alerts Phishing Domain Detected |
| T1608 | CybleVision Alerts Mobile Apps |
| T1646 | CybleVision Alerts Cyber Crime Forum Alerts, CybleVision Alerts Darkweb Marketplace Alerts |
| T1657 | Cyble Vision Alerts Darkweb Ransomware Leak |
| T1664 | Cyble Vision Alerts Discord Keyword |

### Resource Development (21 techniques)

| Technique | Rules |
|-----------|-------|
| T1102 | CybleVision Alerts Telegram Mentions |
| T1190 | Cyble Vision Alerts Product Vulnerability Detected |
| T1195 | CybleVision Alerts Mobile Apps |
| T1491 | Cyble Vision Alerts Hacktivism |
| T1498 | Cyble Vision Alerts Hacktivism |
| T1566 | ZeroFox Alerts - High Severity Alerts, ZeroFox Alerts - Informational Severity Alerts, +2 more |
| T1583 | OCI Action: CreateSubnet, OCI Action: CreateVcn, +5 more |
| T1583.003 | OCI Action: CreateInstance |
| T1584 | Cyble Vision Alerts Domain Watchlist |
| T1585 | Cyble Vision Alerts Hacktivism, Cyble Vision Alerts I2P Monitoring, +3 more |
| T1586 | ZeroFox Alerts - High Severity Alerts, ZeroFox Alerts - Informational Severity Alerts, +2 more |
| T1587 | Cyble Advisory Alerts Advisory |
| T1588 | Cyble Vision Alerts Product Vulnerability Detected |
| T1589 | Cyble Vision Alerts OSINT Mention Detected, Cyble Vision Alerts Social Media Monitoring, CybleVision Alerts Cyber Crime Forum Alerts |
| T1590 | Cyble Vision Alerts TOR Links |
| T1592 | Cyble Vision Alerts OSINT Mention Detected |
| T1595 | Cyble Advisory Alerts Advisory, Cyble Vision Alerts Hacktivism, +3 more |
| T1596 | Cyble Advisory Alerts Advisory |
| T1598 | CybleVision Alerts Cyber Crime Forum Alerts, CybleVision Alerts Telegram Mentions |
| T1608 | CybleVision Alerts Mobile Apps |
| T1646 | CybleVision Alerts Cyber Crime Forum Alerts |

### Initial Access (82 techniques)

| Technique | Rules |
|-----------|-------|
| T1005 | CybleVision Alerts Stealer Logs |
| T1008 | Contrast ADR - Security Incident Alert |
| T1012 | BLUELIGHT APT37 Kill Chain Correlation |
| T1018 | Contrast ADR - Security Incident Alert |
| T1027 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), ClickFix: Clipboard PowerShell Execution |
| T1041 | CybleVision Alerts Stealer Logs, 2025-2026: Compromised Machines and Data, +7 more |
| T1046 | Cyble Vision Alerts IOC'S |
| T1048 | Cisco WSA - Rare URL with error, Cisco WSA - User errors, Cyble Vision Alerts Darkweb Data Breaches |
| T1053 | Critical Risks, Vulerabilities |
| T1055 | ApexOne - Top sources with alerts, Contrast ADR - Security Incident Alert, McAfee ePO - Multiple threats on same host |
| T1056.001 | BLUELIGHT: Attack Path (per Host) |
| T1059 | WAF Log4Shell (CVE-2021-44228) Attack Blocked, Web Server Process Spawning Command Shell, +15 more |
| T1059.001 | ClickFix Fake CAPTCHA PowerShell Execution, Web Server Process Spawning Command Shell, +2 more |
| T1059.004 | Linux Multi-Stage Attack Indicators (Combined Methods) |
| T1059.007 | WAF SQL Injection Attack Allowed Through, WAF SQL Injection Attack Blocked, +4 more |
| T1068 | ApexOne - Top sources with alerts, McAfee ePO - Threat was not blocked |
| T1070 | McAfee ePO - Multiple threats on same host, McAfee ePO - Threat was not blocked |
| T1071 | ApexOne - Top sources with alerts, Cyble Vision Alerts IOC'S, MELTS: 2025-2026 Attack Timeline |
| T1071.001 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), +10 more |
| T1078 | API Endpoint Unauthorized Access Attempts, OCI Console Login Failure, +46 more |
| T1082 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1083 | WAF Path Traversal Attack Blocked, BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1087 | OCI Unusual API Caller - First Seen User-Agent |
| T1095 | ApexOne - Top sources with alerts |
| T1098 | Ping Federate - Abnormal password resets for user, Ping Federate - Password reset requests, +3 more |
| T1102 | Cisco WSA - Multiple errors to resource from risky category, CybleVision Alerts Telegram Mentions |
| T1105 | BLUELIGHT APT37 Kill Chain Correlation |
| T1110 | OWASP Attack Detection (CRM + Drone Shop), Security Attack Source IP Analysis, +5 more |
| T1110.001 | Linux SSH Failed Login, SSH Brute Force Detection (Frequency Analysis) |
| T1110.003 | OCI Password Spraying Attack |
| T1110.004 | FLF: Credential Stuffing Pattern, OCI Multiple Users from Same IP (Grouping) |
| T1112 | ApexOne - Top sources with alerts |
| T1113 | BLUELIGHT APT37 Kill Chain Correlation |
| T1133 | Cloud Guard Problem: VCN Security List Port RDP, Cloud Guard Problem: VCN Security List Port SSH, +45 more |
| T1134 | Ping Federate - Abnormal password resets for user |
| T1185 | APM: Clickjacking - Missing Frame Protection Headers, APM: CSRF Token Missing or Invalid on State-Changing Request |
| T1187 | Google DNS - Exchange online autodiscover abuse |
| T1189 | BLUELIGHT RAT: Internet Explorer Drive-by Compromise, WAF CORS Bypass Attempt Blocked, +27 more |
| T1190 | API Endpoint Unauthorized Access Attempts, APM: SQL Injection Attack in Request, +91 more |
| T1195 | CybleVision Alerts Mobile Apps, Google DNS - Malicous Python packages, +6 more |
| T1202 | ApexOne - Top sources with alerts |
| T1203 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), +2 more |
| T1204 | ClickFix Fake CAPTCHA PowerShell Execution, ApexOne - Top sources with alerts, ClickFix: Clipboard PowerShell Execution |
| T1204.002 | Windows Spearphishing Attachment Execution |
| T1210 | Apache - Apache 2.4.49 flaw CVE-2021-41773 |
| T1218 | MELTS: Attack Path Link Drilldown, MELTS: 2025-2026 Attack Signal Overview, MELTS: Last-Week Risk Exposure |
| T1219 | MELTS: 2025-2026 Attack Signal Overview, MELTS: Last-Week Risk Exposure |
| T1486 | Cyble Vision Alerts IOC'S |
| T1496 | Browser Attack Frequency Analysis (SOC Application Logs) |
| T1498 | Apache - Multiple server errors from single IP, Cloudflare - Client errors, +8 more |
| T1499 | Cyble Vision Alerts SSL Certificate Expiry, MELTS: APM Log Trace Correlation |
| T1505.003 | SharePoint ToolShell: Exploitation Attempts |
| T1526 | Cloud Identity to Control-Plane Takeover |
| T1528 | 2025-2026: Compromised Machines and Data, MELTS: Last-Week Risk Exposure |
| T1530 | Cyble Vision Alerts Darkweb Data Breaches, Cloud Identity to Control-Plane Takeover, +2 more |
| T1537 | ApexOne - Top sources with alerts |
| T1543 | McAfee ePO - Multiple threats on same host |
| T1546 | SUNBURST and SUPERNOVA backdoor hashes, SUNBURST and SUPERNOVA backdoor hashes (Normalized File Events), SUNBURST network beacons |
| T1548 | Critical Risks, Vulerabilities |
| T1550 | Web Application Authentication Bypass |
| T1552.005 | SSRF to Cloud Instance Metadata Service (Linux), SSRF to Cloud Metadata Endpoint (192.0.2.40), +4 more |
| T1555 | CybleVision Alerts Stealer Logs |
| T1555.003 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), +4 more |
| T1562 | McAfee ePO - Multiple threats on same host, McAfee ePO - Threat was not blocked, WAF Signal Correlation with Application Traces |
| T1566 | Cisco WSA - Access to unwanted site, Cyble Vision Alerts Malicious Ads Detected, +60 more |
| T1566.001 | Windows Spearphishing Attachment Execution, Acronis - Multiple Inboxes with Malicious Content Detected |
| T1566.002 | Acronis - Multiple Inboxes with Malicious Content Detected, Office ASR rule triggered from browser spawned office process., Suspicious parentprocess relationship - Office child processes. |
| T1567 | ApexOne - Top sources with alerts |
| T1567.002 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), BLUELIGHT: Total Detections (24h) |
| T1583 | ZeroFox Alerts - High Severity Alerts, ZeroFox Alerts - Informational Severity Alerts, +2 more |
| T1585 | CybleVision Alerts Telegram Mentions |
| T1586 | ZeroFox Alerts - High Severity Alerts, ZeroFox Alerts - Informational Severity Alerts, +2 more |
| T1588 | Cyble Vision Alerts Product Vulnerability Detected |
| T1589 | Cyble Vision Alerts Darkweb Data Breaches, CybleVision Alerts Stealer Logs |
| T1595 | Cyble Vision Alerts IOC'S, CybleVision Alerts Mobile Apps |
| T1595.001 | Storyline Day 1: External Port Scan, WAF/API Gateway 401/403 Bursts & VCN Flow Sweeps |
| T1595.002 | Storyline Day 1: External Port Scan, WAF/API Gateway 401/403 Bursts & VCN Flow Sweeps |
| T1598 | Cyble Vision Alerts Discord Keyword, CybleVision Alerts Telegram Mentions |
| T1606 | OCI Federated Identity Provider Modified |
| T1608 | CybleVision Alerts Mobile Apps |
| T1621 | OCI MFA Fatigue Attack Indicators |
| T1664 | Cyble Vision Alerts Discord Keyword |

### Execution (94 techniques)

| Technique | Rules |
|-----------|-------|
| T1003.001 | Hunting: Credential Attack Correlation (PowerShell + Mimikatz + Kerberoast) |
| T1003.002 | Ares SQL Server Hive Dump Through xp_cmdshell |
| T1005 | Hermes Agent Jailbreak, Loot or Carbonato Files Written, Deimos Component Execution |
| T1012 | BLUELIGHT APT37 Kill Chain Correlation |
| T1014 | Linux Boopkit eBPF Rootkit Activity |
| T1020 | Deimos Component Execution |
| T1021.002 | PsExec-style Remote Service Installation (Event 7045), Sysmon PsExec Named Pipe, Sage (Mythic) Remote Execution Through a SageExec Scheduled Task |
| T1021.006 | Sysmon Lateral Movement via WinRM |
| T1027 | Windows Encoded PowerShell Execution, Windows PowerShell Suspicious Script Block, +7 more |
| T1036 | CyberArkEPM - Unexpected executable extension, Hunting: GOAD/Apex Caldera Sandcat Agent Activity, +2 more |
| T1036.005 | Linux Process Execution from Unusual Paths |
| T1041 | 2025-2026: Compromised Machines and Data, MELTS: Attack Path Link Drilldown, +3 more |
| T1046 | AI Agent CLI Starts an Attack Tool, Incalmo Per-Command Script or Tool Command Line, +2 more |
| T1047 | Impacket wmiexec Remote Command Execution, Windows Management Instrumentation Event Subscription, +4 more |
| T1053 | Critical Risks, Vulerabilities |
| T1053.005 | Impacket atexec Remote Scheduled Task Execution, Suspicious Scheduled Task Creation, +3 more |
| T1055 | ApexOne - Top sources with alerts, Windows Rare Parent-Child Process Relationships |
| T1056.001 | APM: Suspicious JavaScript Execution Patterns, BLUELIGHT: Attack Path (per Host) |
| T1059 | Insecure Deserialization Attack Detected, Linux Process Execution from /dev/shm, +52 more |
| T1059.001 | ClickFix Fake CAPTCHA PowerShell Execution, PowerShell Execution via Alternate Shell, +18 more |
| T1059.003 | CMD: Suspicious Command Execution (Real Windows Security Events), SQL Server Spawns a Shell Through xp_cmdshell, +2 more |
| T1059.004 | Linux Bind Shell Listener, Linux Boopkit eBPF Rootkit Activity, +44 more |
| T1059.005 | Scripting Engine Spawning Network Utility, Visual Basic Script Compilation via vbc.exe, +2 more |
| T1059.006 | Python Execution as Child of System Process, Agentic Bug Hunter Toolkit on a Host, +31 more |
| T1059.007 | JavaScript Execution via Node.js, Cain Pi Backend Bridge and Its Shell Commands, +7 more |
| T1068 | ApexOne - Top sources with alerts |
| T1070 | RedMenshen-BPFDoor-backdoor |
| T1071 | Sysmon Suspicious Named Pipe Pattern, ApexOne - Top sources with alerts, MELTS: 2025-2026 Attack Timeline |
| T1071.001 | LazyOwn C2 Server, MCP Server or Launcher Started, BLUELIGHT APT37 Kill Chain Correlation, +12 more |
| T1072 | SolarWinds Inventory |
| T1078 | CyberArkEPM - Elevation requests |
| T1082 | Detect Suspicious Commands Initiated by Webserver Processes, BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1083 | Cyble Vision Alerts Docker, BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1086 | PowerShell: Suspicious Command Execution (Real Windows Security Events) |
| T1087 | Detect Suspicious Commands Initiated by Webserver Processes |
| T1087.002 | Storyline Day 3: Caldera Agent Deployment & GOAD Active Directory Discovery |
| T1095 | Linux Boopkit eBPF Rootkit Activity, ApexOne - Top sources with alerts, RedMenshen-BPFDoor-backdoor |
| T1098 | Azure DevOps Pull Request Policy Bypassing |
| T1102 | Discord download invoked from cmd line, Discord download invoked from cmd line (ASIM Version) |
| T1105 | Finger.exe Abuse for File Download, Windows PowerShell Download Cradle, +5 more |
| T1110 | OWASP Attack Detection (CRM + Drone Shop), Linux Multi-Stage Attack Indicators (Combined Methods), OWASP Multi-Stage Web Attack Chain (Combined Methods) |
| T1112 | ApexOne - Top sources with alerts |
| T1113 | BLUELIGHT APT37 Kill Chain Correlation |
| T1127.001 | MSBuild Execution from Non-Standard Location, Windows MSBuild Execution for Code Bypass |
| T1132 | Cisco Cloud Security - Windows PowerShell User-Agent Detected |
| T1136 | ARTEX Artifact Names in Command Lines |
| T1140 | NRT Base64 Encoded Windows Process Command-lines |
| T1189 | ApexOne - Top sources with alerts, Critical Risks, +10 more |
| T1190 | Insecure Deserialization Attack Detected, WAF Command Injection Attack Blocked, +13 more |
| T1195 | SUNBURST and SUPERNOVA backdoor hashes, SUNBURST and SUPERNOVA backdoor hashes (Normalized File Events), SUNBURST network beacons |
| T1202 | ApexOne - Top sources with alerts |
| T1203 | BLUELIGHT RAT: Browser Spawning Suspicious Child Process, Cyble Vision Alerts Vulnerability, +8 more |
| T1204 | ClickFix Fake CAPTCHA PowerShell Execution, OCI Action: StartInstance, +43 more |
| T1204.001 | Acronis - Multiple Endpoints Accessing Malicious URLs |
| T1204.002 | BLUELIGHT RAT: YARA PDB Path Indicators (APT_MAL_Win_BlueLight), VBA Macro Spawning Suspicious Child Process, +11 more |
| T1218 | Control Panel Item Execution, SyncAppvPublishingServer Abuse, +6 more |
| T1218.005 | MSHTA JavaScript Execution, ClickFix: LOLBin Payload Execution |
| T1218.011 | DLL Execution via Rundll32 from User Path, ClickFix: LOLBin Payload Execution |
| T1219 | Decepticon Sandbox, Agent Server or C2 Container Process, MELTS: 2025-2026 Attack Signal Overview, +2 more |
| T1482 | Storyline Day 3: Caldera Agent Deployment & GOAD Active Directory Discovery |
| T1496 | APM: Suspicious JavaScript Execution Patterns, Browser Attack Frequency Analysis (SOC Application Logs) |
| T1499 | MELTS: APM Log Trace Correlation |
| T1505.001 | Ares SQL Server Hive Dump Through xp_cmdshell, SQL Server Spawns a Shell Through xp_cmdshell |
| T1505.003 | Web or Database Service Spawns a Shell or Download Tool on Linux, Web or Database Service Spawns a Shell or Download Tool on Windows, +2 more |
| T1528 | 2025-2026: Compromised Machines and Data, MELTS: Last-Week Risk Exposure |
| T1530 | MELTS: 2025-2026 Attack Signal Overview, MELTS: Last-Week Risk Exposure |
| T1537 | ApexOne - Top sources with alerts, Cyble Vision Alerts Docker |
| T1543 | SUNBURST suspicious SolarWinds child processes (Normalized Process Events), TEARDROP memory-only dropper |
| T1543.002 | Xalgorix Configuration, Service or Scan Data Written |
| T1546 | SUNBURST and SUPERNOVA backdoor hashes, SUNBURST and SUPERNOVA backdoor hashes (Normalized File Events), SUNBURST network beacons |
| T1548 | Critical Risks, VMWare-LPE-2022-22960, Vulerabilities |
| T1552.001 | Guardian Session, Log or Configuration Files Written, Mitsu Session, Configuration or Report Files Written |
| T1555.003 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), +4 more |
| T1558.003 | Hunting: Credential Attack Correlation (PowerShell + Mimikatz + Kerberoast), Storyline Day 4: Living-off-the-Land RMM Tunnel, AMSI Bypass & Kerberoasting |
| T1562 | Doppelpaymer Stop Services |
| T1562.001 | Hunting: GOAD/Apex Caldera Sandcat Agent Activity, Storyline Day 4: Living-off-the-Land RMM Tunnel, AMSI Bypass & Kerberoasting |
| T1566 | Cyble Vision Alerts Malicious Ads Detected, ClickFix: Clipboard PowerShell Execution, +5 more |
| T1566.001 | Windows Spearphishing Attachment Execution |
| T1567 | ApexOne - Top sources with alerts, Discord download invoked from cmd line, Discord download invoked from cmd line (ASIM Version) |
| T1567.002 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), BLUELIGHT: Total Detections (24h) |
| T1569.002 | PsExec-style Remote Service Installation (Event 7045), Service Execution via sc.exe Create, Sysmon PsExec Named Pipe |
| T1572 | BreachWeave Playbook NPS Client Staged on a Host, RedAmon Stack or Reverse Shell Tunnel on a Host |
| T1574 | Detect Suspicious Commands Initiated by Webserver Processes |
| T1588.002 | ARIA-X Engine, Console or Sandbox Command, BreachWeave (tch-agent) Web Console, Solver Container or Image Build Started, +17 more |
| T1588.007 | CTF Agent Launcher or Its Model CLIs, Codex or Claude Code CLI Started by Mitsu |
| T1595 | Cyble Vision Alerts Vulnerability |
| T1595.002 | Pensar Apex Agent Command Markers, AutoPT Agent Started or Running Its Scan Steps, +12 more |
| T1595.003 | H-Pentest Scanner Command Line or Sandbox Script, hackingBuddyGPT Web API Report, Generated Spec or Benchmark Trace Written |
| T1609 | CTF Agent Claude Solver Command Redirected Into Its Sandbox |
| T1610 | ARIA-X Engine, Console or Sandbox Command, BreachWeave (tch-agent) Web Console, Solver Container or Image Build Started, +4 more |
| T1648 | OCI Function Invoked |
| T1649 | Sage (Mythic) Proof or Certificate File Written on a Windows Host, Sage (Mythic) Proof Marker or Proof File in a Command Line |
| T1685 | Sage (Mythic) Encoded Marker Script Such as Its Defender Change |
| T1699 | Hermes Agent Jailbreak, Loot or Carbonato Files Written |

### Persistence (79 techniques)

| Technique | Rules |
|-----------|-------|
| T1003.002 | Ares SQL Server Hive Dump Through xp_cmdshell |
| T1003.006 | DCSync Enablement: Replication Rights Granted via Directory Change (5136), Storyline Day 5: DCSync Replication & Service Persistence on GOAD KingsLanding |
| T1018 | PentestCode os_hook Persistence and Discovery Command Templates on Windows |
| T1027 | TEARDROP memory-only dropper |
| T1053 | Linux Persistence Indicator Score (Combined Methods) |
| T1053.002 | Linux At Job Scheduled |
| T1053.003 | Linux Crontab Modification, Linux Suspicious Cron Job Content, +2 more |
| T1053.005 | GPO Scheduled Task Written to SYSVOL, Scheduled Task XML Import, +7 more |
| T1055 | McAfee ePO - Multiple threats on same host |
| T1059 | ARTEX Artifact Names in Command Lines, SUNBURST and SUPERNOVA backdoor hashes, +5 more |
| T1059.001 | Ares SQL Server Hive Dump Through xp_cmdshell, Web or Database Service Spawns a Shell or Download Tool on Windows |
| T1059.003 | SQL Server Spawns a Shell Through xp_cmdshell, Web or Database Service Spawns a Shell or Download Tool on Windows |
| T1059.004 | Web or Database Service Spawns a Shell or Download Tool on Linux, Linux Multi-Stage Attack Indicators (Combined Methods) |
| T1070 | McAfee ePO - Multiple threats on same host |
| T1071 | Apache - Unexpected Post Requests |
| T1071.001 | CyberStrikeAI Implant Linux Persistence or curl Beacon, NeuroSploit Beacon or Persistence on Linux |
| T1078 | Cisco Duo - Admin password reset, Cisco Duo - Admin user created, +13 more |
| T1078.004 | AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation |
| T1082 | CyberStrikeAI Webshell OS Probe Command |
| T1098 | AdminSDHolder ACL Modification for Persistence, Computer Account Creation for Delegation Abuse (MachineAccountQuota), +21 more |
| T1098.001 | OCI Action: AddUserToGroup, OCI API Key Uploaded, +4 more |
| T1098.004 | Linux SSH Authorized Keys Modified, Linux Persistence Indicator Score (Combined Methods) |
| T1100 | Apache - Unexpected Post Requests |
| T1105 | Sysmon Executable File Created or Detected |
| T1110 | Linux Multi-Stage Attack Indicators (Combined Methods) |
| T1112 | Cyber-AutoAgent Threat Emulation Marker Registry Key |
| T1134 | Ping Federate - Abnormal password resets for user |
| T1136 | ARTEX Artifact Names in Command Lines, SlackAudit - New User created, Unusual identity creation using exchange powershell |
| T1136.001 | Linux Password File Direct Modification, New Local Account Created via Net.exe, +2 more |
| T1136.002 | Computer Account Creation for Delegation Abuse (MachineAccountQuota), Ares Minted Machine Account Created With impacket-addcomputer, FLF: New User Persistence |
| T1136.003 | OCI Action: CreateGroup, OCI Action: CreateUser |
| T1137 | Office Application Startup Persistence |
| T1189 | McAfee ePO - Multiple threats on same host |
| T1190 | WAF Web Shell Upload Attempt Blocked, Attack Agent Write Test on a Container Registry, BreachWeave Redis Web Root Pages Requested |
| T1195 | McAfee ePO - Multiple threats on same host, SUNBURST and SUPERNOVA backdoor hashes, +2 more |
| T1197 | BITS Job Persistence, Windows BITS Job Abuse for Persistence |
| T1219 | Windows Remote Access Tool Detected |
| T1484.001 | GPO Scheduled Task Written to SYSVOL |
| T1505 | Apache - Unexpected Post Requests, GitHub OAuth App Restrictions Disabled, GitHub OAuth App Restrictions Disabled |
| T1505.001 | Ares SQL Server Hive Dump Through xp_cmdshell, SQL Server Spawns a Shell Through xp_cmdshell |
| T1505.003 | Linux Web Shell File Creation, WAF Web Shell Upload Attempt Blocked, +7 more |
| T1525 | Attack Agent Write Test on a Container Registry |
| T1526 | Cloud Identity to Control-Plane Takeover |
| T1530 | AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation, Cloud Identity to Control-Plane Takeover |
| T1542 | Boot Configuration Change for Persistence |
| T1543 | McAfee ePO - Multiple threats on same host, SUNBURST suspicious SolarWinds child processes (Normalized Process Events), TEARDROP memory-only dropper |
| T1543.002 | Linux Systemd Service Persistence, CAI Continuous Ops Systemd User Unit Written, +3 more |
| T1543.003 | Windows Service Created with Suspicious Binary Path, Windows Service Creation via SC, +2 more |
| T1546 | SUNBURST and SUPERNOVA backdoor hashes, SUNBURST and SUPERNOVA backdoor hashes (Normalized File Events), SUNBURST network beacons |
| T1546.001 | Default File Association Hijack |
| T1546.002 | ScreenSaver Hijacking Persistence |
| T1546.003 | Windows WMI Event Subscription Persistence, WMI Event Subscription Persistence |
| T1546.004 | Linux Shell Profile Persistence, NeuroSploit Beacon or Persistence on Linux |
| T1546.007 | Netsh Helper DLL Persistence |
| T1546.008 | Accessibility Features Backdoor |
| T1546.010 | AppInit DLLs Persistence |
| T1546.011 | Application Shimming for Persistence |
| T1546.012 | Image File Execution Options Debugger, Known Nylon Typhoon Registry modifications patterns, Persisting via IFEO Registry Key |
| T1546.015 | COM Object Hijacking via Registry |
| T1547 | Midnight Blizzard - suspicious rundll32.exe execution of vbscript |
| T1547.001 | Registry Run Key Modification via Reg.exe, Startup Folder Modification, +7 more |
| T1547.003 | Time Provider DLL Persistence |
| T1547.004 | Winlogon Helper DLL Modification |
| T1547.005 | Security Support Provider DLL Persistence |
| T1547.006 | Linux Kernel Module Loaded from Temp Directory |
| T1547.009 | Shortcut Modification for Persistence |
| T1547.010 | Port Monitor DLL Persistence |
| T1547.012 | Print Processor Persistence |
| T1547.014 | Active Setup Persistence |
| T1548.001 | Linux Setuid Binary Creation |
| T1556 | DSRM Admin Logon Behavior Enabled for Persistence, Shadow Credentials: msDS-KeyCredentialLink Modified (Event 5136) |
| T1556.007 | OCI Identity Provider Created |
| T1558.001 | Golden Ticket: RC4 Encrypted TGT Request |
| T1562 | GitHub OAuth App Restrictions Disabled, GitHub OAuth App Restrictions Disabled, McAfee ePO - Multiple threats on same host |
| T1562.007 | OCI Route Table Update, AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation |
| T1574.001 | BLOODALCHEMY Loader Files Written |
| T1574.006 | Linux LD_PRELOAD Library Hijacking |
| T1583 | OCI Action: AttachInternetGateway, OCI Action: CreateInternetGateway, OCI Action: CreateRouteTable |
| T1611 | Carbonato Docker Worm Host Escape or Persistence |

### Privilege Escalation (51 techniques)

| Technique | Rules |
|-----------|-------|
| T1003 | Linux User Privilege Change Correlation |
| T1003.006 | Hunting: AD Attack Timeline - Multi-Stage Credential Attack Chain, Hunting: GOAD/Apex Caldera Attack Chain (Multi-Stage), Storyline Day 5: DCSync Replication & Service Persistence on GOAD KingsLanding |
| T1021 | Hunting: Logon Anomaly - Account Activity Profiling |
| T1053 | Critical Risks, Vulerabilities |
| T1053.005 | Windows Scheduled Task Created or Updated, Storyline Day 5: DCSync Replication & Service Persistence on GOAD KingsLanding |
| T1055 | ApexOne - Top sources with alerts, McAfee ePO - Multiple threats on same host |
| T1059 | Critical Risks, Vulerabilities |
| T1068 | PrintNightmare Exploitation Attempt, Zerologon (CVE-2020-1472) Netlogon Exploitation, +4 more |
| T1070 | McAfee ePO - Multiple threats on same host, McAfee ePO - Threat was not blocked |
| T1071 | ApexOne - Top sources with alerts |
| T1078 | Mass Assignment Attack Detected, Web Application Privilege Escalation, +12 more |
| T1078.004 | AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation |
| T1095 | ApexOne - Top sources with alerts |
| T1098 | Certifried (CVE-2022-26923): Machine Account dNSHostName Abuse, Cloud Guard Problem: Group Has Too Many Admins, +20 more |
| T1098.001 | Cloud Guard Problem: Instance Principals Enabled, AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation |
| T1110.001 | Hunting: AD Attack Timeline - Multi-Stage Credential Attack Chain, Hunting: GOAD/Apex Caldera Attack Chain (Multi-Stage) |
| T1112 | ApexOne - Top sources with alerts |
| T1134 | Privilege Escalation: Sensitive Privileges Assigned to Non-Admin, SeDebugPrivilege Abuse, +5 more |
| T1134.001 | Named Pipe Impersonation via PowerShell, Potato Privilege Escalation Tool, Privilege Escalation: Sensitive Privileges Assigned to Non-Admin |
| T1134.002 | Token Manipulation via RunAs |
| T1134.004 | Parent PID Spoofing |
| T1134.005 | SID History Added or Failed (Events 4765/4766), SID History Injection via mimikatz |
| T1136.002 | Computer Account Creation for Delegation Abuse (MachineAccountQuota) |
| T1189 | ApexOne - Top sources with alerts, Critical Risks, +3 more |
| T1195 | McAfee ePO - Multiple threats on same host, McAfee ePO - Threat was not blocked |
| T1202 | ApexOne - Top sources with alerts |
| T1203 | Suspicious Tomcat Confluence Process Launch, Suspicious Tomcat Confluence Process Launch |
| T1204 | ApexOne - Top sources with alerts, CyberArkEPM - Elevation requests, VMWare-LPE-2022-22960 |
| T1210 | Zerologon (CVE-2020-1472) Netlogon Exploitation, Oracle suspicious command execution |
| T1484.001 | GPO Abuse via SharpGPOAbuse |
| T1530 | AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation |
| T1537 | ApexOne - Top sources with alerts |
| T1543 | McAfee ePO - Multiple threats on same host |
| T1543.003 | Windows Service Installed from Event Logs, Storyline Day 5: DCSync Replication & Service Persistence on GOAD KingsLanding |
| T1548 | Critical Risks, VMWare-LPE-2022-22960, Vulerabilities |
| T1548.001 | Linux Setuid Binary Creation |
| T1548.002 | AlwaysInstallElevated Exploitation, UAC Bypass via ComputerDefaults, +4 more |
| T1548.003 | Linux Sudo Usage, Linux Sudoers File Modification, Linux User Privilege Change Correlation |
| T1550.003 | Hunting: AD Attack Timeline - Multi-Stage Credential Attack Chain, Hunting: GOAD/Apex Caldera Attack Chain (Multi-Stage) |
| T1552.005 | Storyline Day 2: OKE Pod Breakout & IMDSv2 Credential Harvesting |
| T1552.007 | Storyline Day 2: OKE Pod Breakout & IMDSv2 Credential Harvesting |
| T1558.003 | Hunting: AD Attack Timeline - Multi-Stage Credential Attack Chain, Hunting: GOAD/Apex Caldera Attack Chain (Multi-Stage) |
| T1562 | McAfee ePO - Multiple threats on same host, McAfee ePO - Threat was not blocked |
| T1562.007 | AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation |
| T1567 | ApexOne - Top sources with alerts |
| T1574 | Windows Print Spooler Service Suspicious File Creation |
| T1574.009 | Unquoted Service Path Exploitation |
| T1574.011 | DLL Hijacking via Service Registry Permission, Service Permissions Weakness Discovery |
| T1611 | Linux Container Escape Attempt, Oracle suspicious command execution, Storyline Day 2: OKE Pod Breakout & IMDSv2 Credential Harvesting |
| T1649 | Certifried (CVE-2022-26923): Machine Account dNSHostName Abuse |
| t1574 | Windows Anitivirus and EDR Elevation of Privilege Vulnerability, Windows Spooler Service Suspicious File Creation |

### Defense Evasion (95 techniques)

| Technique | Rules |
|-----------|-------|
| T1003.001 | Windows WDigest Authentication Enabled for Credential Harvesting |
| T1008 | Contrast ADR - Security Incident Alert |
| T1012 | BLUELIGHT APT37 Kill Chain Correlation |
| T1014 | Linux Boopkit eBPF Rootkit Activity |
| T1018 | Contrast ADR - Security Incident Alert |
| T1027 | BLUELIGHT RAT: Obfuscated Script Execution, Windows Encoded PowerShell Execution, +8 more |
| T1036 | CyberArkEPM - Unexpected executable extension, Potential re-named sdelete usage, +4 more |
| T1036.003 | Renamed System Binary Execution |
| T1036.005 | Masquerading System Binary in Non-Standard Path, Linux Process Execution from Unusual Paths |
| T1048.003 | FLF: BITS Exfiltration Hunt |
| T1053.005 | Hunting: GOAD/Apex Caldera Sandcat Agent Activity |
| T1055 | Process Ghosting or Herpaderping, Sysmon Cobalt Strike Named Pipe, +4 more |
| T1055.001 | Process Injection via CreateRemoteThread |
| T1055.008 | Linux Process Injection via Ptrace |
| T1055.012 | Windows Process Hollowing Indicators |
| T1055.013 | Process Doppelganging via TxF |
| T1056.001 | BLUELIGHT: Attack Path (per Host) |
| T1059 | Detect Suspicious Commands Initiated by Webserver Processes, Doppelpaymer Stop Services, +6 more |
| T1059.001 | Windows Encoded PowerShell Execution, Windows PowerShell Suspicious Script Block, +4 more |
| T1059.004 | Linux Boopkit eBPF Rootkit Activity, Linux Rare Process Detection (Stacking) |
| T1059.007 | ClickFix: LOLBin Payload Execution |
| T1068 | ApexOne - Top sources with alerts, McAfee ePO - Threat was not blocked |
| T1070 | Bitglass - The SmartEdge endpoint agent was uninstalled, CiscoISE - Attempt to delete local store logs, +11 more |
| T1070.001 | Windows Event Log Cleared via Wevtutil, Windows Event Log Clearing, Windows Security or System Event Log Cleared |
| T1070.002 | Linux Log File Tampering |
| T1070.003 | Linux History File Cleared |
| T1070.004 | File Deletion of Security Tools, SDelete Secure File Deletion, CiscoISE - Log files deleted |
| T1070.006 | Timestomping via PowerShell |
| T1071 | Sysmon Cobalt Strike Named Pipe, ApexOne - Top sources with alerts, McAfee ePO - Firewall disabled |
| T1071.001 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), +2 more |
| T1078 | OracleDBAudit - Active Users, OCI Off-Hours Administrative Activity, Windows Administrator Logon |
| T1082 | Detect Suspicious Commands Initiated by Webserver Processes, BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1083 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1087 | Detect Suspicious Commands Initiated by Webserver Processes |
| T1090.004 | FLF: Domain Fronting CDN C2 Hunt |
| T1095 | Linux Boopkit eBPF Rootkit Activity, ApexOne - Top sources with alerts |
| T1098 | OCI After-Hours IAM Activity (Time-Based Anomaly), OCI Off-Hours Administrative Activity |
| T1105 | Sysmon Suspicious Outbound Connection from LOLBin, Windows Certutil Download or Decode, BLUELIGHT APT37 Kill Chain Correlation |
| T1112 | ApexOne - Top sources with alerts, shimcache-flushed |
| T1113 | BLUELIGHT APT37 Kill Chain Correlation |
| T1127 | CyberArkEPM - MSBuild usage as LOLBin |
| T1127.001 | Windows MSBuild Execution for Code Bypass |
| T1132 | Cisco Cloud Security - Windows PowerShell User-Agent Detected |
| T1134 | Windows Access Token Manipulation |
| T1140 | Windows Certutil Download or Decode, NRT Base64 Encoded Windows Process Command-lines |
| T1189 | ApexOne - Top sources with alerts, McAfee ePO - Multiple threats on same host, +3 more |
| T1190 | Contrast ADR - Security Incident Alert, WAF Signal Correlation with Application Traces |
| T1195 | McAfee ePO - Multiple threats on same host, McAfee ePO - Threat was not blocked |
| T1197 | Windows BITS Job Abuse for Persistence, FLF: BITS Exfiltration Hunt |
| T1202 | Indirect Command Execution via Forfiles, ApexOne - Top sources with alerts |
| T1203 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1204 | ApexOne - Top sources with alerts, CyberArkEPM - Unexpected executable extension, +2 more |
| T1207 | DCShadow Rogue Domain Controller Registration |
| T1218 | Sysmon Suspicious Outbound Connection from LOLBin, Windows LOLBin Usage: at, +22 more |
| T1218.001 | Compiled HTML File Execution |
| T1218.003 | CMSTP UAC Bypass |
| T1218.004 | InstallUtil Application Whitelisting Bypass |
| T1218.005 | AppLocker Policy Bypass via MSHTML, ClickFix: LOLBin Payload Execution |
| T1218.009 | Regsvcs or Regasm Execution for Code Bypass |
| T1218.011 | Rundll32 (LOLBins and LOLScripts, Normalized Process Events), ClickFix: LOLBin Payload Execution |
| T1219 | Storyline Day 4: Living-off-the-Land RMM Tunnel, AMSI Bypass & Kerberoasting |
| T1220 | XSL Script Processing via WMIC or Msxsl |
| T1221 | Template Injection via Microsoft Office, detect-office-applications-spawning-msdt-CVE-2022-30190 |
| T1485 | Potential re-named sdelete usage, Potential re-named sdelete usage (ASIM Version) |
| T1497 | Virtualization Sandbox Evasion Check |
| T1505 | GitHub OAuth App Restrictions Disabled, GitHub OAuth App Restrictions Disabled |
| T1537 | ApexOne - Top sources with alerts |
| T1539 | Cyble Vision Alerts Compromised Endpoint Cookies |
| T1543 | McAfee ePO - Multiple threats on same host, TEARDROP memory-only dropper |
| T1548.002 | Windows UAC Bypass Attempt, Windows Defense Evasion Score (Combined Methods) |
| T1550 | Cyble Vision Alerts Compromised Endpoint Cookies, GCP IAM - Empty user agent, GWorkspace - API Access Granted |
| T1553 | OCI Action: CreateKey |
| T1553.004 | Root Certificate Installation via Certutil |
| T1555.003 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1556.001 | Skeleton Key Domain Backdoor via mimikatz |
| T1558.003 | Storyline Day 4: Living-off-the-Land RMM Tunnel, AMSI Bypass & Kerberoasting |
| T1562 | Cisco SE - Modified agents on hosts, Cisco SE - Policy update failure, +18 more |
| T1562.001 | AMSI Bypass via PowerShell Reflection, OCI Log Group Deleted, +9 more |
| T1562.002 | ETW Provider Disabled, Windows Audit Policy Changed, CiscoISE - Log collector was suspended |
| T1562.004 | Disable Windows Firewall via Netsh, OCI Network Firewall Policy Modified, +2 more |
| T1562.007 | OCI Action: CreateSecurityList, OCI Action: UpdateBucket, +7 more |
| T1562.008 | Cloud Guard Problem: Audit Log Retention, Cloud Guard Problem: VCN Flow Log Disabled, +4 more |
| T1564.001 | Linux Hidden File or Directory Creation in Suspicious Location |
| T1564.003 | Hidden PowerShell Window Execution |
| T1564.004 | Alternate Data Stream Execution |
| T1565.001 | Linux Hosts File Modification |
| T1566 | ClickFix: Clipboard PowerShell Execution |
| T1567 | ApexOne - Top sources with alerts |
| T1567.002 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1574 | Detect Suspicious Commands Initiated by Webserver Processes |
| T1574.002 | DLL Side-Loading from Suspicious Directory, Windows DLL Side-Loading via Suspicious Path |
| T1578 | OCI - Updated instances |
| T1600 | OCI Vault Key Rotation Overdue |
| T1620 | Reflective DLL Loading Indicators |
| T1649 | ADCS ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2 Flag Enabled via Certutil |

### Credential Access (75 techniques)

| Technique | Rules |
|-----------|-------|
| T1003 | Caldera - LSASS Memory Dump via ProcDump or Task Manager (Caldera Emulation), Internal Monologue NTLM Hash Theft, +7 more |
| T1003.001 | Caldera - LSASS Memory Dump via ProcDump or Task Manager (Caldera Emulation), Credential Dumping via Comsvcs with Rundll32, +12 more |
| T1003.002 | SAM Database Extraction via Reg Save |
| T1003.003 | NTDS.dit Database Copy Attempt, Windows NTDS.dit Database Extraction |
| T1003.004 | LSA Secrets Registry Extraction |
| T1003.006 | DCSync Attack via Replication Request, DCSync: Directory Replication from Non-Domain Controller, +6 more |
| T1003.007 | Linux Process Memory Access via /proc |
| T1005 | Linux Sensitive Data Collection from Local System, CybleVision Alerts Darkweb Marketplace Alerts, CybleVision Alerts Stealer Logs |
| T1012 | BLUELIGHT APT37 Kill Chain Correlation |
| T1021 | Hunting: Logon Anomaly - Account Activity Profiling |
| T1027 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1041 | Cyble Vision Alerts Compromised Files, Cyble Vision Alerts Postman API Exposure Detection, +8 more |
| T1053.005 | Storyline Day 5: DCSync Replication & Service Persistence on GOAD KingsLanding |
| T1056.001 | Windows Keylogger Indicators, BLUELIGHT: Attack Path (per Host) |
| T1059 | OWASP Attack Detection (CRM + Drone Shop), 2025-2026: Compromised Machines and Data, +2 more |
| T1059.001 | Hunting: Credential Attack Correlation (PowerShell + Mimikatz + Kerberoast), MELTS: 2025-2026 Attack Signal Overview, Storyline Day 4: Living-off-the-Land RMM Tunnel, AMSI Bypass & Kerberoasting |
| T1071.001 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), +9 more |
| T1078 | FLF: Credential Stuffing Pattern, Hunting: Logon Anomaly - Account Activity Profiling, +3 more |
| T1082 | Cyble Vision Alerts Leaked Credentials, BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1083 | Cyble Vision Alerts Bitbucket, BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1098 | Certifried (CVE-2022-26923): Machine Account dNSHostName Abuse, DCSync Enablement: Replication Rights Granted via Directory Change (5136), Shadow Credentials: msDS-KeyCredentialLink Modified (Event 5136) |
| T1098.001 | OCI Customer Secret Key Created, OCI Programmatic Credential Creation Burst |
| T1105 | BLUELIGHT APT37 Kill Chain Correlation |
| T1110 | Cloud Guard Problem: IAM User Console Password Old, WAF Rate Limiting Triggered, +12 more |
| T1110.001 | Brute Force: Failed Logon Spike per Account, Linux SSH Failed Login, +5 more |
| T1110.003 | Brute Force: Failed Logon Spike per Account, OCI Password Spraying Attack, +3 more |
| T1110.004 | FLF: Credential Stuffing Pattern |
| T1111 | GWorkspace - Two-step authentification disabled for a user |
| T1113 | BLUELIGHT APT37 Kill Chain Correlation |
| T1114 | BLUELIGHT RAT: YARA Chrome/Edge Cookie Theft (APT_MAL_Win_BlueLight_B) |
| T1134 | Sysmon Mimikatz Named Pipe, Token Impersonation via Incognito, +3 more |
| T1187 | Coercer Multi-Protocol Authentication Coercion, DFSCoerce MS-DFSNM Authentication Coercion, +3 more |
| T1189 | CybleVision Alerts Stealer Logs, BLUELIGHT APT37 Kill Chain Correlation, +5 more |
| T1190 | SSRF to Cloud Instance Metadata Service (Linux), SSRF to Cloud Metadata Endpoint (192.0.2.40), +6 more |
| T1203 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), +2 more |
| T1213 | Cyble Vision Alerts Github |
| T1218 | MELTS: 2025-2026 Attack Signal Overview, MELTS: Last-Week Risk Exposure |
| T1219 | MELTS: 2025-2026 Attack Signal Overview, MELTS: Last-Week Risk Exposure, Storyline Day 4: Living-off-the-Land RMM Tunnel, AMSI Bypass & Kerberoasting |
| T1528 | OCI Auth Token Created, Trust Monitor Event, +3 more |
| T1530 | Cyble Vision Alerts Github, Cloud Identity: AiTM Token Abuse, +4 more |
| T1537 | Cyble Vision Alerts Bitbucket |
| T1538 | Cloud Identity: AiTM Token Abuse |
| T1539 | BLUELIGHT RAT: YARA Chrome/Edge Cookie Theft (APT_MAL_Win_BlueLight_B), Web Application Session Hijacking Indicators, +2 more |
| T1543.003 | Storyline Day 5: DCSync Replication & Service Persistence on GOAD KingsLanding |
| T1548.003 | Linux User Privilege Change Correlation |
| T1550 | Cyble Vision Alerts Compromised Endpoint Cookies |
| T1550.002 | Overpass-the-Hash via Rubeus asktgt |
| T1550.003 | Pass-the-Cert / UnPAC-the-Hash via Certipy auth, Pass-the-Ticket: Excessive Explicit Credential Logons, +2 more |
| T1550.004 | Web Application Session Hijacking Indicators, APM: Session Hijacking - Rapid Session Changes |
| T1552 | Caldera - Credential Search in Config and Environment Files (Windows), Caldera - Credential Search in Files via grep (Linux), +6 more |
| T1552.001 | Caldera - Credential Search in Config and Environment Files (Windows), Caldera - Credential Search in Files via grep (Linux), +2 more |
| T1552.004 | Cloud Guard Problem: IAM User API Key Old |
| T1552.005 | OCI Instance Metadata Service Accessed, SSRF to Cloud Instance Metadata Service (Linux), +6 more |
| T1552.006 | Group Policy Preferences Password Extraction |
| T1552.007 | Storyline Day 2: OKE Pod Breakout & IMDSv2 Credential Harvesting |
| T1555 | DPAPI Master Key Extraction, gMSA Managed Password Read Attempt, +8 more |
| T1555.003 | BLUELIGHT RAT: Browser Credential Memory Access, BLUELIGHT RAT: YARA Chrome/Edge Cookie Theft (APT_MAL_Win_BlueLight_B), +7 more |
| T1555.004 | Credential Manager: High-Frequency Credential Read |
| T1556 | NPPSpy Credential Interception, OCI User MFA Not Enabled, +2 more |
| T1556.001 | Skeleton Key Domain Backdoor via mimikatz |
| T1557.001 | ADCS ESC8: NTLM Relay to Certificate Web Enrollment, ntlmrelayx NTLM Relay Execution Indicators |
| T1558 | Kerberos Ticket Export via Mimikatz, Timeroasting: Computer Account Hash Harvest via NTP, Unconstrained Delegation TGT Capture via Rubeus monitor |
| T1558.001 | Golden Ticket: RC4 Encrypted TGT Request |
| T1558.002 | Silver Ticket: Forged Kerberos Service Ticket |
| T1558.003 | Constrained Delegation S4U2Proxy Abuse via Rubeus, Kerberoasting: RC4 Encrypted Service Ticket Request, +13 more |
| T1558.004 | AS-REP Roasting via Rubeus, Targeted AS-REP Roasting: DoNotRequirePreAuth Set |
| T1562.001 | Storyline Day 4: Living-off-the-Land RMM Tunnel, AMSI Bypass & Kerberoasting |
| T1566 | Google DNS - Exchange online autodiscover abuse, 2025-2026: Compromised Machines and Data, +2 more |
| T1567.002 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), BLUELIGHT: Total Detections (24h) |
| T1580 | Web-to-Cloud: Compromised Cloud Identity |
| T1589 | CybleVision Alerts Darkweb Marketplace Alerts, CybleVision Alerts Stealer Logs |
| T1595 | Cyble Vision Alerts Postman API Exposure Detection |
| T1611 | Storyline Day 2: OKE Pod Breakout & IMDSv2 Credential Harvesting |
| T1646 | CybleVision Alerts Darkweb Marketplace Alerts |
| T1649 | ADCS ESC1: Subject Alternative Name Abuse via Certipy/Certify, ADCS ESC4: Certificate Template ACL Modification via Certipy, +5 more |

### Discovery (66 techniques)

| Technique | Rules |
|-----------|-------|
| T0830 | Cyble Vision Alerts OT/ICS Threat Activity Detected |
| T0842 | Cyble Vision Alerts OT/ICS Threat Activity Detected |
| T1005 | Storyline Day 6: Oracle Data Safe & Autonomous Database Sensitive SQL Extraction |
| T1008 | Contrast ADR - Security Incident Alert |
| T1012 | BLUELIGHT RAT: Registry Enumeration of Security Products, Microsoft Entra ID Local Device Join Information and Transport Key Registry Keys Access, BLUELIGHT APT37 Kill Chain Correlation |
| T1016 | BLUELIGHT RAT: YARA System Reconnaissance JSON (APT_MAL_Win_BlueLight), Caldera - Network Configuration Recon via ipconfig and route (Windows), +2 more |
| T1018 | Windows Remote System Discovery, PentestCode os_hook Persistence and Discovery Command Templates on Windows, Contrast ADR - Security Incident Alert |
| T1027 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1033 | Caldera - System Owner and Identity Discovery via id/whoami (Linux), Caldera - System Owner and User Discovery (Windows), +2 more |
| T1041 | MELTS: Last-Week Risk Exposure |
| T1046 | Linux Network Service Scanning, AI Agent CLI Starts an Attack Tool, +9 more |
| T1049 | Caldera - System Network Connections Discovery (Linux), Caldera - System Network Connections Discovery (Windows) |
| T1053.005 | PentestCode os_hook Persistence and Discovery Command Templates on Windows, Storyline Day 3: Caldera Agent Deployment & GOAD Active Directory Discovery |
| T1055 | Contrast ADR - Security Incident Alert |
| T1056.001 | BLUELIGHT: Attack Path (per Host) |
| T1057 | BLUELIGHT RAT: YARA System Reconnaissance JSON (APT_MAL_Win_BlueLight), Process Discovery via Tasklist, Remote Process Listing With tasklist |
| T1059 | AI Agent CLI Starts an Attack Tool, MCP Kali Server Health Check or Tool Run Under Its API Server, +2 more |
| T1059.004 | Incalmo Per-Command Script or Tool Command Line |
| T1069 | Windows Account or Group Enumeration Spike, OCI - Insecure metadata endpoint |
| T1069.001 | Local Group Membership Discovery |
| T1069.002 | Domain Admins Group Enumeration via net group, Security Group Enumeration: Rapid Membership Queries, Sysmon LDAP Reconnaissance |
| T1071 | Cyble Vision Alerts IOC'S, AC-Hunter 05: Strobe High-Frequency C2 & VCN Flow Port Scan Sweeps |
| T1071.001 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), +3 more |
| T1078 | Cloud Identity to Control-Plane Takeover, OCI Unusual API Caller - First Seen User-Agent |
| T1082 | BLUELIGHT RAT: WMI System Enumeration from Browser Child, BLUELIGHT RAT: YARA System Reconnaissance JSON (APT_MAL_Win_BlueLight), +10 more |
| T1083 | BLUELIGHT RAT: File Discovery from Browser Process, File and Directory Discovery via dir, +5 more |
| T1087 | Windows Account or Group Enumeration Spike, Detect Suspicious Commands Initiated by Webserver Processes, OCI Unusual API Caller - First Seen User-Agent |
| T1087.001 | Windows Account Discovery Commands |
| T1087.002 | AD Enumeration via ADFind, BloodHound AD Enumeration, +5 more |
| T1087.004 | OCI Cross-Compartment Activity Anomaly |
| T1098 | Cloud Identity to Control-Plane Takeover |
| T1105 | hackingBuddyGPT lse.sh Enumeration on a Linux Target, BLUELIGHT APT37 Kill Chain Correlation |
| T1113 | BLUELIGHT APT37 Kill Chain Correlation |
| T1133 | Cyble Vision Alerts IOC'S |
| T1135 | Network Share Enumeration via Net View, Windows Network Share Discovery |
| T1189 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), BLUELIGHT: Total Detections (24h) |
| T1190 | Contrast ADR - Security Incident Alert |
| T1201 | Password Policy Discovery |
| T1203 | Cyble Vision Alerts Vulnerability, BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1213 | Storyline Day 6: Oracle Data Safe & Autonomous Database Sensitive SQL Extraction |
| T1218 | MELTS: Last-Week Risk Exposure |
| T1219 | MELTS: Last-Week Risk Exposure |
| T1482 | Domain Trust Discovery via Nltest, PowerView / PowerSploit Domain Reconnaissance, +2 more |
| T1486 | Cyble Vision Alerts IOC'S |
| T1505.003 | CyberStrikeAI Webshell OS Probe Command |
| T1518 | Software Discovery via WMIC |
| T1518.001 | Query Registry for Security Products, Remote Process Listing With tasklist |
| T1526 | SOCRadar Audit Analysis, Cloud Control-Plane Discovery Burst, Cloud Identity to Control-Plane Takeover |
| T1528 | Cloud Identity: AiTM Token Abuse, MELTS: Last-Week Risk Exposure |
| T1530 | Cloud Identity: AiTM Token Abuse, Cloud Identity to Control-Plane Takeover, +4 more |
| T1537 | Cyble Vision Alerts Bitbucket, Cyble Vision Alerts Cloud Storage, Cyble Vision Alerts Docker |
| T1538 | Cloud Identity: AiTM Token Abuse |
| T1547.001 | PentestCode os_hook Persistence and Discovery Command Templates on Windows |
| T1552 | Cyble Vision Alerts Bitbucket, Cyble Vision Alerts Leaked Credentials |
| T1552.005 | Web-to-Cloud: Compromised Cloud Identity |
| T1555.003 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), BLUELIGHT: Total Detections (24h) |
| T1566 | MELTS: Last-Week Risk Exposure |
| T1567 | Web-to-Cloud: OCI Audit Cloud Abuse |
| T1567.002 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), BLUELIGHT: Total Detections (24h) |
| T1574 | Detect Suspicious Commands Initiated by Webserver Processes |
| T1580 | OCI Cloud Infrastructure Discovery, ARTEX User Agent in AWS CloudTrail, +7 more |
| T1595 | Cyble Vision Alerts IOC'S, Cyble Vision Alerts Vulnerability |
| T1595.001 | AC-Hunter 05: Strobe High-Frequency C2 & VCN Flow Port Scan Sweeps |
| T1595.002 | Scanners Started With Cybermes MCP Argument Order, numasec Probe Markers in Web Server Logs, Network Scanners Started by the OpenHack v0.x Agent |
| T1595.003 | Scanners Started With Cybermes MCP Argument Order, Guardian Tool Wrapper Markers in a Command Line, numasec Probe Markers in Web Server Logs |
| T1610 | Cyble Vision Alerts Docker |

### Lateral Movement (36 techniques)

| Technique | Rules |
|-----------|-------|
| T1003.006 | Hunting: AD Attack Timeline - Multi-Stage Credential Attack Chain, Hunting: GOAD/Apex Caldera Attack Chain (Multi-Stage) |
| T1021 | OCI Bastion Session Created, OCI Instance Console Connection Created, +3 more |
| T1021.001 | RDP Session Hijacking via tscon, SharpRDP Lateral Movement, +5 more |
| T1021.002 | Caldera - SMB Lateral Movement via Impacket from Linux, Executable Written to Remote Admin Share (Lateral Tool Transfer), +10 more |
| T1021.003 | DCOM Lateral Movement via MMC20 |
| T1021.004 | FLF: Port Knocking Sequence Drilldown |
| T1021.006 | Caldera - WinRM Lateral Movement via Evil-WinRM from Linux, Lateral Movement: Account Authenticating from Multiple Sources, +4 more |
| T1039 | Windows Administrative Share Access Spike |
| T1047 | Impacket wmiexec Remote Command Execution |
| T1053.005 | Impacket atexec Remote Scheduled Task Execution |
| T1059.001 | Sysmon Lateral Movement via WinRM |
| T1068 | Zerologon (CVE-2020-1472) Netlogon Exploitation |
| T1071.001 | RMM: Post-Compromise Remote Access Activity |
| T1078 | Hunting: Logon Anomaly - Account Activity Profiling |
| T1087.004 | OCI Cross-Compartment Activity Anomaly |
| T1095 | FLF: Port Knocking Sequence Drilldown |
| T1110.001 | Hunting: AD Attack Timeline - Multi-Stage Credential Attack Chain, Hunting: GOAD/Apex Caldera Attack Chain (Multi-Stage) |
| T1133 | Apache - Apache 2.4.49 flaw CVE-2021-41773 |
| T1134 | Hunting: AD Attack Timeline - Multi-Stage Credential Attack Chain, Hunting: GOAD/Apex Caldera Attack Chain (Multi-Stage), Hunting: Logon Anomaly - Account Activity Profiling |
| T1190 | Apache - Apache 2.4.49 flaw CVE-2021-41773 |
| T1210 | Zerologon (CVE-2020-1472) Netlogon Exploitation, Apache - Apache 2.4.49 flaw CVE-2021-41773, Oracle suspicious command execution |
| T1219 | AC-Hunter 02: Long Connections & Persistent RMM/Backdoor Sessions, RMM: Post-Compromise Remote Access Activity |
| T1539 | APM: Session Hijacking - Rapid Session Changes |
| T1550 | GWorkspace - API Access Granted |
| T1550.002 | Overpass-the-Hash via Rubeus asktgt, Windows Pass-the-Hash Attack Indicators |
| T1550.003 | Pass-the-Ticket via Rubeus, Pass-the-Ticket: Excessive Explicit Credential Logons, +2 more |
| T1550.004 | APM: Session Hijacking - Rapid Session Changes |
| T1558.003 | Hunting: AD Attack Timeline - Multi-Stage Credential Attack Chain, Hunting: GOAD/Apex Caldera Attack Chain (Multi-Stage) |
| T1569.002 | PsExec-style Remote Service Installation (Event 7045), Sysmon PsExec Named Pipe, Windows PsExec Remote Execution |
| T1570 | Caldera - Lateral Tool Transfer via scp/rsync (Linux), Executable Written to Remote Admin Share (Lateral Tool Transfer), +4 more |
| T1572 | AC-Hunter 02: Long Connections & Persistent RMM/Backdoor Sessions |
| T1574 | Windows Print Spooler Service Suspicious File Creation |
| T1580 | OCI Cross-Compartment Activity Anomaly |
| T1599 | OCI DRG Attachment Created, OCI Local Peering Gateway Created, OCI Service Gateway Created |
| T1611 | Oracle suspicious command execution |
| t1574 | Windows Anitivirus and EDR Elevation of Privilege Vulnerability, Windows Spooler Service Suspicious File Creation |

### Collection (57 techniques)

| Technique | Rules |
|-----------|-------|
| T0830 | Cyble Vision Alerts OT/ICS Threat Activity Detected |
| T0842 | Cyble Vision Alerts OT/ICS Threat Activity Detected |
| T1005 | Caldera - Data Collection from Local System via findstr and PowerShell (Windows), Caldera - Document and Data File Collection from Linux Host, +8 more |
| T1012 | BLUELIGHT APT37 Kill Chain Correlation |
| T1020 | Deimos Component Execution |
| T1021.002 | Windows Administrative Share Access Spike |
| T1027 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1039 | Caldera - Data Collection from Network Shared Drive (Linux), Caldera - Data Collection from Network Shared Drive (Windows), Windows Administrative Share Access Spike |
| T1041 | CybleVision Alerts Darkweb Marketplace Alerts, CybleVision Alerts Stealer Logs, +3 more |
| T1048 | Cyble Vision Alerts Darkweb Data Breaches |
| T1056 | DNS Query for Skimmer or C2 Hosts of the Hermes, Strix and Cairn Card-Theft Campaign |
| T1056.001 | BLUELIGHT RAT: YARA Keylogger Component (APT_MAL_Win_BlueLight_B), Keylogging via PowerShell Get-Keystrokes, +3 more |
| T1059 | Deimos Component Execution, Office Apps Launching Wscipt, MELTS: Last-Week Risk Exposure |
| T1059.007 | APM: Suspicious JavaScript Execution Patterns |
| T1071.001 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), +2 more |
| T1071.004 | DNS Query for Skimmer or C2 Hosts of the Hermes, Strix and Cairn Card-Theft Campaign |
| T1074 | Caldera - Local Data Staging in Writable Directories (Linux), Caldera - Remote Data Staging via SMB Share Write |
| T1074.001 | Caldera - Local Data Staging in Writable Directories (Linux), Windows Data Staging for Exfiltration, +2 more |
| T1074.002 | Caldera - Remote Data Staging via SMB Share Write |
| T1078 | Cyble Vision Alerts Darkweb Data Breaches, Cloud Identity to Control-Plane Takeover |
| T1082 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1083 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1098 | Cloud Identity to Control-Plane Takeover |
| T1105 | Office Apps Launching Wscipt, BLUELIGHT APT37 Kill Chain Correlation |
| T1113 | BLUELIGHT RAT: Periodic Screen Capture, Screen Capture via PowerShell, +2 more |
| T1114 | BLUELIGHT RAT: YARA Chrome/Edge Cookie Theft (APT_MAL_Win_BlueLight_B), Email Collection via PowerShell, +2 more |
| T1115 | Clipboard Data Collection |
| T1119 | CTF Agent CTFd Client User Agent in Proxy Logs, CTF Agent CTFd Client User Agent in Web Server Logs, OCI API Call Burst by User |
| T1125 | LazyOwn C2 Key, Launcher, Credential or Capture Files Written |
| T1189 | CybleVision Alerts Stealer Logs, BLUELIGHT APT37 Kill Chain Correlation, +2 more |
| T1203 | Office Apps Launching Wscipt, BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1213 | Cyble Vision Alerts Github, Storyline Day 6: Oracle Data Safe & Autonomous Database Sensitive SQL Extraction |
| T1218 | MELTS: Last-Week Risk Exposure |
| T1219 | MELTS: Last-Week Risk Exposure |
| T1496 | APM: Suspicious JavaScript Execution Patterns |
| T1526 | Cloud Identity to Control-Plane Takeover |
| T1528 | Cloud Identity: AiTM Token Abuse, MELTS: Last-Week Risk Exposure |
| T1530 | OCI Action: CreateBucket, Cyble Vision Alerts Darkweb Data Breaches, +12 more |
| T1538 | Cloud Identity: AiTM Token Abuse |
| T1539 | BLUELIGHT RAT: YARA Chrome/Edge Cookie Theft (APT_MAL_Win_BlueLight_B) |
| T1552 | Cyble Vision Alerts Github |
| T1552.001 | Sensitive Data Endpoint Access |
| T1552.005 | Web-to-Cloud: Compromised Cloud Identity |
| T1555 | CybleVision Alerts Darkweb Marketplace Alerts, CybleVision Alerts Stealer Logs, Cloud Secret and Object Collection |
| T1555.003 | BLUELIGHT RAT: YARA Chrome/Edge Cookie Theft (APT_MAL_Win_BlueLight_B), BLUELIGHT APT37 Kill Chain Correlation, +2 more |
| T1557 | Linux Suspicious Network Traffic Redirect |
| T1560 | Judgement Panda Exfil Activity |
| T1560.001 | Data Compression for Exfiltration via 7zip, Linux Archive Data Collected for Exfiltration, Linux Data Staging and Exfiltration Indicators |
| T1566 | MELTS: Last-Week Risk Exposure |
| T1567 | 2025-2026: Exfiltration After Initial Access, Web-to-Cloud: OCI Audit Cloud Abuse, Web-to-Cloud: Exfiltrated Data Evidence |
| T1567.002 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), BLUELIGHT: Total Detections (24h) |
| T1573.001 | LazyOwn C2 Key, Launcher, Credential or Capture Files Written |
| T1580 | Web-to-Cloud: OCI Audit Cloud Abuse, Web-to-Cloud: Compromised Cloud Identity |
| T1588.002 | Cybermes Files Written |
| T1589 | Cyble Vision Alerts Darkweb Data Breaches, CybleVision Alerts Darkweb Marketplace Alerts, CybleVision Alerts Stealer Logs |
| T1646 | CybleVision Alerts Darkweb Marketplace Alerts |
| T1699 | Hermes Agent Jailbreak, Loot or Carbonato Files Written |

### Command & Control (76 techniques)

| Technique | Rules |
|-----------|-------|
| T1001.003 | Cisco Cloud Security - Empty User Agent Detected |
| T1008 | Contrast ADR - Security Incident Alert |
| T1012 | BLUELIGHT APT37 Kill Chain Correlation |
| T1014 | Linux Boopkit eBPF Rootkit Activity |
| T1018 | Contrast ADR - Security Incident Alert |
| T1021.001 | AC-Hunter 02: Long Connections & Persistent RMM/Backdoor Sessions |
| T1021.004 | FLF: Port Knocking Sequence Drilldown |
| T1027 | Cisco Cloud Security - Windows PowerShell User-Agent Detected, BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1036 | Hunting: GOAD/Apex Caldera Sandcat Agent Activity |
| T1041 | Cisco Cloud Security - Crypto Miner User-Agent Detected, Ubiquiti - connection to non-corporate DNS server, +16 more |
| T1046 | Cyble Vision Alerts IOC'S, AC-Hunter 05: Strobe High-Frequency C2 & VCN Flow Port Scan Sweeps |
| T1048 | Cisco WSA - Rare URL with error, Cisco WSA - User errors, DNS Exfiltration Detection (Entropy Analysis) |
| T1048.003 | Sysmon DNS Data Exfiltration, Sysmon DNS Tunneling via Network Connection, +5 more |
| T1053.005 | Hunting: GOAD/Apex Caldera Sandcat Agent Activity, Storyline Day 3: Caldera Agent Deployment & GOAD Active Directory Discovery |
| T1055 | Sysmon Cobalt Strike Named Pipe, ApexOne - Top sources with alerts, Contrast ADR - Security Incident Alert |
| T1056.001 | BLUELIGHT: Attack Path (per Host) |
| T1059 | Sysmon Suspicious Named Pipe Pattern, Office Apps Launching Wscipt, +4 more |
| T1059.001 | Windows PowerShell Download Cradle, Cisco Cloud Security - Windows PowerShell User-Agent Detected, +2 more |
| T1059.004 | Linux Boopkit eBPF Rootkit Activity |
| T1059.006 | CrashFix: Python RAT Activity |
| T1068 | ApexOne - Top sources with alerts |
| T1071 | Sysmon Cobalt Strike Named Pipe, Sysmon Suspicious Named Pipe Pattern, +16 more |
| T1071.001 | BLUELIGHT RAT: C2 via Microsoft Graph API, BLUELIGHT RAT: YARA Google App C2 Communication (APT_MAL_Win_BlueLight_B), +31 more |
| T1071.004 | Linux DNS Tunneling Detected, Sysmon DNS Data Exfiltration, +13 more |
| T1078.004 | AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation |
| T1082 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1083 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1087.002 | Storyline Day 3: Caldera Agent Deployment & GOAD Active Directory Discovery |
| T1090 | Linux Proxy and Tunneling Tool Detected, AC-Hunter 06: Multi-Protocol & Non-Standard Port Abuse (8443, 7844, 4444, 5985) |
| T1090.001 | Linux Proxy and Tunneling Tool Detected |
| T1090.004 | FLF: Domain Fronting CDN C2 Hunt |
| T1095 | Linux Boopkit eBPF Rootkit Activity, Sysmon Cobalt Strike C2 Network Indicators, +17 more |
| T1098.001 | AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation |
| T1100 | Apache - Unexpected Post Requests |
| T1102 | BLUELIGHT RAT: YARA Google App C2 Communication (APT_MAL_Win_BlueLight_B), Cisco SE - Possible webshell, +5 more |
| T1105 | BLUELIGHT RAT: Executable Download via Graph API, Linux Suspicious Download to /tmp, +9 more |
| T1112 | ApexOne - Top sources with alerts |
| T1113 | BLUELIGHT APT37 Kill Chain Correlation |
| T1132 | Cisco Cloud Security - Windows PowerShell User-Agent Detected |
| T1133 | Cyble Vision Alerts IOC'S |
| T1140 | Windows Certutil Download or Decode |
| T1189 | ApexOne - Top sources with alerts, Cisco WSA - Multiple errors to resource from risky category, +8 more |
| T1190 | Contrast ADR - Security Incident Alert, Web-to-Cloud: Attack Path Link Analysis, +2 more |
| T1202 | ApexOne - Top sources with alerts |
| T1203 | Office Apps Launching Wscipt, BLUELIGHT APT37 Kill Chain Correlation, +3 more |
| T1204 | ApexOne - Top sources with alerts, Discord download invoked from cmd line, Discord download invoked from cmd line (ASIM Version) |
| T1218 | Sysmon Suspicious Outbound Connection from LOLBin, MELTS: Attack Path Link Drilldown, +2 more |
| T1219 | Windows Remote Access Tool Detected, AC-Hunter 02: Long Connections & Persistent RMM/Backdoor Sessions, +5 more |
| T1482 | Storyline Day 3: Caldera Agent Deployment & GOAD Active Directory Discovery |
| T1486 | Cyble Vision Alerts IOC'S |
| T1496 | Cisco Cloud Security - Crypto Miner User-Agent Detected |
| T1505 | Apache - Unexpected Post Requests |
| T1528 | MELTS: Last-Week Risk Exposure |
| T1530 | AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation, MELTS: 2025-2026 Attack Signal Overview, MELTS: Last-Week Risk Exposure |
| T1537 | ApexOne - Top sources with alerts |
| T1547.001 | Sysmon Executable File Created or Detected |
| T1552.005 | Web-to-Cloud: Attack Path Link Analysis, Web-to-Cloud: Correlated Attack Timeline, Web-to-Cloud: MITRE Stage Breakdown |
| T1555.003 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), +4 more |
| T1558.003 | Storyline Day 4: Living-off-the-Land RMM Tunnel, AMSI Bypass & Kerberoasting |
| T1562 | McAfee ePO - Firewall disabled |
| T1562.001 | Hunting: GOAD/Apex Caldera Sandcat Agent Activity, Storyline Day 4: Living-off-the-Land RMM Tunnel, AMSI Bypass & Kerberoasting |
| T1562.007 | AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation |
| T1566 | MELTS: Attack Path Link Drilldown, MELTS: 2025-2026 Attack Signal Overview, +2 more |
| T1567 | ApexOne - Top sources with alerts, Discord download invoked from cmd line, +2 more |
| T1567.002 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), +2 more |
| T1568.002 | Sysmon DNS Query to Known C2 Framework Domains, AC-Hunter 03: DNS Beaconing, Tunneling & FQDN Subdomain Entropy, C2: Unique DNS Domains KPI |
| T1571 | AC-Hunter 06: Multi-Protocol & Non-Standard Port Abuse (8443, 7844, 4444, 5985) |
| T1572 | Linux SSH Tunneling Detected, Ubiquiti - connection to non-corporate DNS server, +2 more |
| T1573 | Linux Encrypted Channel C2 Communication, Sysmon C2 Beacon - Periodic Outbound HTTPS, +2 more |
| T1573.002 | Linux Encrypted Channel C2 Communication |
| T1583.001 | AC-Hunter 07: Threat Intelligence IOC Hit & Safelist Filtering |
| T1585 | CybleVision Alerts Telegram Mentions |
| T1595 | Cyble Vision Alerts IOC'S |
| T1595.001 | AC-Hunter 05: Strobe High-Frequency C2 & VCN Flow Port Scan Sweeps |
| T1595.002 | AC-Hunter 04: Client Signature, User-Agent & TLS JA3/JA4 Fingerprint Anomalies |
| T1598 | CybleVision Alerts Telegram Mentions |

### Exfiltration (60 techniques)

| Technique | Rules |
|-----------|-------|
| T1005 | CybleVision Alerts Darkweb Marketplace Alerts, CybleVision Alerts Stealer Logs, Deimos Component Execution |
| T1012 | BLUELIGHT APT37 Kill Chain Correlation |
| T1020 | Cisco Cloud Security - 'Blocked' User-Agents., Deimos Component Execution |
| T1027 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1041 | Caldera - Exfiltration of Staged Data over C2 Channel (Linux), Caldera - Exfiltration over C2 Channel via PowerShell (Windows), +26 more |
| T1048 | Linux Exfiltration Over Alternative Protocol, Unusually Large HTTP Response (Data Exfiltration), +7 more |
| T1048.003 | Sysmon DNS Data Exfiltration, Sysmon DNS Tunneling via Network Connection, +6 more |
| T1055 | ApexOne - Top sources with alerts |
| T1056.001 | BLUELIGHT: Attack Path (per Host) |
| T1059 | Deimos Component Execution, 2025-2026: Compromised Machines and Data, +3 more |
| T1059.001 | MELTS: 2025-2026 Attack Signal Overview |
| T1068 | ApexOne - Top sources with alerts |
| T1071 | ApexOne - Top sources with alerts, AC-Hunter 07: Threat Intelligence IOC Hit & Safelist Filtering, +3 more |
| T1071.001 | Cisco Cloud Security - Crypto Miner User-Agent Detected, BLUELIGHT APT37 Kill Chain Correlation, +15 more |
| T1071.004 | Sysmon DNS Data Exfiltration, Sysmon DNS Tunneling via Network Connection, +6 more |
| T1074.001 | Windows Data Staging for Exfiltration, Linux Data Staging and Exfiltration Indicators |
| T1078 | Bitglass - Applications used, Cyble Vision Alerts Darkweb Data Breaches |
| T1078.004 | AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation |
| T1082 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host) |
| T1083 | Cyble Vision Alerts Bitbucket, Cyble Vision Alerts Cloud Storage, +3 more |
| T1095 | ApexOne - Top sources with alerts |
| T1098.001 | AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation |
| T1102 | DNS Query to Request Collection or DNS Callback Services, Discord download invoked from cmd line, Discord download invoked from cmd line (ASIM Version) |
| T1105 | BLUELIGHT APT37 Kill Chain Correlation |
| T1112 | ApexOne - Top sources with alerts |
| T1113 | BLUELIGHT APT37 Kill Chain Correlation |
| T1119 | OCI API Call Burst by User |
| T1189 | ApexOne - Top sources with alerts, CybleVision Alerts Stealer Logs, +4 more |
| T1190 | Web-to-Cloud: Attack Path Link Analysis, Web-to-Cloud: Correlated Attack Timeline, Web-to-Cloud: MITRE Stage Breakdown |
| T1197 | FLF: BITS Exfiltration Hunt |
| T1202 | ApexOne - Top sources with alerts |
| T1203 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), BLUELIGHT: Kill Chain Timeline |
| T1204 | ApexOne - Top sources with alerts, Discord download invoked from cmd line, Discord download invoked from cmd line (ASIM Version) |
| T1218 | MELTS: Attack Path Link Drilldown, MELTS: 2025-2026 Attack Signal Overview, MELTS: Last-Week Risk Exposure |
| T1219 | MELTS: 2025-2026 Attack Signal Overview, MELTS: Last-Week Risk Exposure |
| T1486 | Cyble Vision Alerts Darkweb Ransomware Leak |
| T1496 | Cisco Cloud Security - Crypto Miner User-Agent Detected |
| T1528 | 2025-2026: Compromised Machines and Data, MELTS: Last-Week Risk Exposure |
| T1530 | Cyble Vision Alerts Darkweb Data Breaches, AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation, +6 more |
| T1537 | Caldera/OpenAEV - Transfer Data to Cloud Account via OCI Object Storage, Cloud Guard Problem: Bucket Public Read, +9 more |
| T1552 | Cyble Vision Alerts Bitbucket, Cyble Vision Alerts Compromised Files, Cyble Vision Alerts Postman API Exposure Detection |
| T1552.005 | Web-to-Cloud: Attack Path Link Analysis, Web-to-Cloud: Correlated Attack Timeline, Web-to-Cloud: MITRE Stage Breakdown |
| T1555 | CybleVision Alerts Darkweb Marketplace Alerts, CybleVision Alerts Stealer Logs |
| T1555.003 | BLUELIGHT APT37 Kill Chain Correlation, BLUELIGHT: Attack Path (per Host), +2 more |
| T1560.001 | Linux Archive Data Collected for Exfiltration, Linux Data Staging and Exfiltration Indicators |
| T1562.007 | AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation |
| T1566 | 2025-2026: Compromised Machines and Data, MELTS: Attack Path Link Drilldown, +3 more |
| T1567 | Caldera - Exfiltration to Web Service from Windows Endpoint, Caldera - Exfiltration to Web Service via curl (Linux), +15 more |
| T1567.002 | BLUELIGHT RAT: Data Exfiltration via OneDrive/Graph API, BLUELIGHT APT37 Kill Chain Correlation, +3 more |
| T1568.002 | AC-Hunter 03: DNS Beaconing, Tunneling & FQDN Subdomain Entropy |
| T1572 | Ubiquiti - connection to non-corporate DNS server |
| T1580 | Web-to-Cloud: OCI Audit Cloud Abuse |
| T1583.001 | AC-Hunter 07: Threat Intelligence IOC Hit & Safelist Filtering |
| T1585 | CybleVision Alerts Cyber Crime Forum Alerts |
| T1589 | Cyble Vision Alerts Darkweb Data Breaches, CybleVision Alerts Cyber Crime Forum Alerts, +2 more |
| T1595 | Cyble Vision Alerts Postman API Exposure Detection |
| T1598 | CybleVision Alerts Cyber Crime Forum Alerts |
| T1610 | Cyble Vision Alerts Docker |
| T1646 | CybleVision Alerts Cyber Crime Forum Alerts, CybleVision Alerts Darkweb Marketplace Alerts |
| T1657 | Cyble Vision Alerts Darkweb Ransomware Leak |

### Impact (30 techniques)

| Technique | Rules |
|-----------|-------|
| T1036 | Potential re-named sdelete usage, Potential re-named sdelete usage (ASIM Version) |
| T1041 | Cisco Cloud Security - Crypto Miner User-Agent Detected |
| T1046 | Cyble Vision Alerts IOC'S |
| T1056.001 | APM: Suspicious JavaScript Execution Patterns |
| T1059 | MELTS: APM Log Trace Correlation |
| T1059.007 | APM: Suspicious JavaScript Execution Patterns, Browser Attack Frequency Analysis (SOC Application Logs) |
| T1071 | Cyble Vision Alerts IOC'S |
| T1071.001 | Cisco Cloud Security - Crypto Miner User-Agent Detected |
| T1133 | Apache - Multiple server errors from single IP, Cloudflare - Client errors, +9 more |
| T1189 | Browser Attack Frequency Analysis (SOC Application Logs) |
| T1190 | Apache - Multiple server errors from single IP, Cloudflare - Client errors, +11 more |
| T1485 | OCI Action: DeleteBucket, OCI Action: DeleteKey, +12 more |
| T1486 | Ransomware File Extension Indicators, Acronis - Multiple Endpoints Infected by Ransomware, +8 more |
| T1489 | OCI Action: DeleteInternetGateway, OCI Action: DeleteSubnet, +8 more |
| T1490 | OCI KMS Key Scheduled for Deletion, System Recovery Disabled via BCDEdit, +5 more |
| T1491 | Cyble Vision Alerts Hacktivism, Cyble Vision Alerts Website Defacement Content, +2 more |
| T1491.001 | Defacement via Desktop Wallpaper Change |
| T1496 | Cryptominer Deployment Indicators, Linux Cryptominer Activity Detected, +5 more |
| T1498 | Apache - Multiple server errors from single IP, Cloudflare - Client errors, +9 more |
| T1499 | GenAI Gateway: Denial of ML Service / Inference Flood (AML.T0029 / AML.T0046), Web Application Server Error Spike, +9 more |
| T1499.004 | Shannon Experimental php2shell Crash Probe Started |
| T1529 | System Shutdown or Reboot via shutdown.exe, OCI - Multiple instances terminated, +3 more |
| T1531 | Account Access Removal, OCI Action: DeleteGroup, +10 more |
| T1561 | Disk Wipe via Format Command |
| T1565 | Jira - Updated workflow schemes |
| T1585 | Cyble Vision Alerts Hacktivism |
| T1595 | Cyble Vision Alerts Hacktivism, Cyble Vision Alerts IOC'S |
| T1598 | Cyble Vision Alerts Website Defacement Keyword |
| T1600 | OCI KMS Key Version Disabled, OCI Vault Secret Version Deprecated |
| T1657 | Cyble Vision Alerts Darkweb Ransomware Leak |

## MITRE ATLAS Coverage (AI / ML Systems)

Adversarial threats against AI/LLM systems, mapped to **MITRE ATLAS** (AML.T* techniques). **10 ATLAS techniques** across **10 tactics**, detected on `SOC Application Logs` and the `SOC GenAI Gateway Logs` source.

| ATLAS Technique | Detections |
|-----------------|------------|
| AML.T0010 | GenAI Gateway: ML Supply-Chain / Model Provenance Failure (AML.T0010) |
| AML.T0024 | GenAI Gateway: Bulk Inference Exfiltration / Model Extraction (AML.T0024), ATLAS: Bulk Extraction via ML Inference API (AML.T0024 / AML.T0040) |
| AML.T0029 | GenAI Gateway: Denial of ML Service / Inference Flood (AML.T0029 / AML.T0046), ATLAS: Denial of ML Service / Inference Flood (AML.T0029 / AML.T0046) |
| AML.T0040 | GenAI Gateway: Unauthorized / Rejected Inference Access (AML.T0040), ATLAS: Bulk Extraction via ML Inference API (AML.T0024 / AML.T0040), ATLAS: Unauthorized ML Inference API Access (AML.T0040) |
| AML.T0043 | GenAI Gateway: Adversarial / Obfuscated Guardrail Evasion (AML.T0043), ATLAS: Adversarial / Obfuscated Input to ML Endpoint (AML.T0043) |
| AML.T0044 | GenAI Gateway: Full Model Access / Weight Export (AML.T0044) |
| AML.T0046 | GenAI Gateway: Denial of ML Service / Inference Flood (AML.T0029 / AML.T0046), ATLAS: Denial of ML Service / Inference Flood (AML.T0029 / AML.T0046) |
| AML.T0051 | GenAI Gateway: LLM Prompt Injection Detected (AML.T0051), ATLAS: LLM Prompt Injection in Application Request (AML.T0051) |
| AML.T0054 | GenAI Gateway: LLM Jailbreak Detected (AML.T0054), ATLAS: LLM Jailbreak Attempt Against Application (AML.T0054) |
| AML.T0057 | GenAI Gateway: LLM Sensitive-Information Disclosure (AML.T0057), ATLAS: LLM Sensitive-Information Disclosure Attempt (AML.T0057) |

## All Detection Rules

### OCI Cloud (148 rules)

| # | Title | Severity | MITRE | STIG |
|---|-------|----------|-------|------|
| 1 | APM: SQL Injection Attack in Request | 🔴 critical | T1190 | - |
| 2 | Cloud Guard Instance Security: High Severity Pivots | 🔴 critical | - | - |
| 3 | GenAI Gateway: Full Model Access / Weight Export (AML.T0044) | 🔴 critical | T1567 | - |
| 4 | GenAI Gateway: LLM Sensitive-Information Disclosure (AML.T0057) | 🔴 critical | - | - |
| 5 | GenAI Gateway: ML Supply-Chain / Model Provenance Failure (AML.T0010) | 🔴 critical | - | - |
| 6 | Insecure Deserialization Attack Detected | 🔴 critical | T1059, T1190 | - |
| 7 | OCI Audit Configuration Retention Reduced | 🔴 critical | T1562.008 | - |
| 8 | OCI Compartment Deleted | 🔴 critical | T1485 | AC-6 |
| 9 | OCI Database System Terminated | 🔴 critical | T1485 | CP-9 |
| 10 | OCI Federated Identity Provider Modified | 🔴 critical | T1606 | - |
| 11 | OCI KMS Key Scheduled for Deletion | 🔴 critical | T1490 | - |
| 12 | OCI Log Group Deleted | 🔴 critical | T1562.001 | AU-11 |
| 13 | OCI Policy Allows Manage All Resources | 🔴 critical | T1098 | - |
| 14 | WAF Command Injection Attack Blocked | 🔴 critical | T1059, T1190 | - |
| 15 | WAF Log4Shell (CVE-2021-44228) Attack Blocked | 🔴 critical | T1190, T1059 | - |
| 16 | WAF SQL Injection Attack Allowed Through | 🔴 critical | T1190, T1059.007 | - |
| 17 | WAF Server-Side Request Forgery Blocked | 🔴 critical | T1190, T1552.005 | - |
| 18 | WAF Server-Side Template Injection Blocked | 🔴 critical | T1059, T1190 | - |
| 19 | WAF Web Shell Upload Attempt Blocked | 🔴 critical | T1505.003, T1190 | - |
| 20 | Web Application Authentication Bypass | 🔴 critical | T1078, T1550 | - |
| 21 | Web Application Privilege Escalation | 🔴 critical | T1078 | - |
| 22 | Web Application Session Hijacking Indicators | 🔴 critical | T1539, T1550.004 | - |
| 23 | Cloud Guard Instance Security: Findings by Host | 🟠 high | - | - |
| 24 | Cloud Guard Instance Security: Findings by Pack Query | 🟠 high | - | - |
| 25 | Cloud Guard Problem: Audit Log Retention | 🟠 high | T1562.008 | - |
| 26 | Cloud Guard Problem: Bucket Public Read | 🟠 high | T1537 | - |
| 27 | Cloud Guard Problem: Bucket Public Write | 🟠 high | T1190 | - |
| 28 | Cloud Guard Problem: Group Has Too Many Admins | 🟠 high | T1098 | - |
| 29 | Cloud Guard Problem: IAM User API Key Old | 🟠 high | T1552.004 | - |
| 30 | Cloud Guard Problem: IAM User Console Password Old | 🟠 high | T1110 | - |
| 31 | Cloud Guard Problem: INSTANCE PUBLIC IP | 🟠 high | T1190 | - |
| 32 | Cloud Guard Problem: Instance Principals Enabled | 🟠 high | T1098.001 | - |
| 33 | Cloud Guard Problem: Policy Too Permissive | 🟠 high | T1098 | - |
| 34 | Cloud Guard Problem: VCN Flow Log Disabled | 🟠 high | T1562.008 | - |
| 35 | Cloud Guard Problem: VCN Security List Port RDP | 🟠 high | T1133 | - |
| 36 | Cloud Guard Problem: VCN Security List Port SSH | 🟠 high | T1133 | - |
| 37 | GenAI Gateway: Adversarial / Obfuscated Guardrail Evasion (AML.T0043) | 🟠 high | - | - |
| 38 | GenAI Gateway: LLM Jailbreak Detected (AML.T0054) | 🟠 high | - | - |
| 39 | GenAI Gateway: LLM Prompt Injection Detected (AML.T0051) | 🟠 high | - | - |
| 40 | Insecure Direct Object Reference Detected | 🟠 high | T1190 | - |
| 41 | Mass Assignment Attack Detected | 🟠 high | T1078 | - |
| 42 | OCI Audit Configuration Changed | 🟠 high | T1562.008 | AU-11 |
| 43 | OCI Autonomous Database Terminated | 🟠 high | T1485 | - |
| 44 | OCI Cross-Region Data Copy | 🟠 high | T1537 | SC-28 |
| 45 | OCI Customer Secret Key Created | 🟠 high | T1098.001 | IA-5 |
| 46 | OCI Dynamic Group Created with Broad Matching | 🟠 high | T1098 | - |
| 47 | OCI IAM Admin Policy Created with Manage All | 🟠 high | T1098 | - |
| 48 | OCI Identity Provider Created | 🟠 high | T1556.007 | IA-8 |
| 49 | OCI Instance Console Connection Created | 🟠 high | T1021 | AC-17 |
| 50 | OCI KMS Key Version Disabled | 🟠 high | T1600 | - |
| 51 | OCI Log Archival Policy Disabled | 🟠 high | T1562.008 | - |
| 52 | OCI MFA Fatigue Attack Indicators | 🟠 high | T1621 | - |
| 53 | OCI Network Firewall Policy Modified | 🟠 high | T1562.004 | SC-7 |
| 54 | OCI Network Load Balancer Deleted | 🟠 high | T1489 | - |
| 55 | OCI Object Storage Bucket Made Public | 🟠 high | T1537 | - |
| 56 | OCI Object Storage Pre-Authenticated Request Created | 🟠 high | T1567 | AC-3 |
| 57 | OCI Object Storage Replication Policy Created | 🟠 high | T1537 | - |
| 58 | OCI Password Spraying Attack | 🟠 high | T1110.003 | IA-2 |
| 59 | OCI Security List Allows All Protocols | 🟠 high | T1562.007 | SC-7 |
| 60 | OCI User Capabilities Escalation | 🟠 high | T1098 | - |
| 61 | OCI User MFA Not Enabled | 🟠 high | T1556 | IA-2 |
| 62 | OCI User Password Reset by Admin | 🟠 high | T1098 | IA-5 |
| 63 | OCI VCN Flow Log Disabled | 🟠 high | T1562.008 | - |
| 64 | OCI VCN Security List Open to World | 🟠 high | T1562.007 | - |
| 65 | OCI Vault Secret Deleted | 🟠 high | T1485 | SC-28 |
| 66 | OCI WAF Policy Deleted | 🟠 high | T1562.001 | - |
| 67 | Sensitive Data Endpoint Access | 🟠 high | T1005, T1552.001 | - |
| 68 | WAF Cross-Site Scripting Attack Blocked | 🟠 high | T1189 | - |
| 69 | WAF LDAP Injection Attack Blocked | 🟠 high | T1190 | - |
| 70 | WAF NoSQL Injection Attack Blocked | 🟠 high | T1190 | - |
| 71 | WAF Path Traversal Attack Blocked | 🟠 high | T1083, T1190 | - |
| 72 | WAF Protocol Attack Blocked | 🟠 high | T1190 | - |
| 73 | WAF SQL Injection Attack Blocked | 🟠 high | T1190, T1059.007 | - |
| 74 | WAF XML External Entity Attack Blocked | 🟠 high | T1190 | - |
| 75 | API Endpoint Unauthorized Access Attempts | 🟡 medium | T1190, T1078 | - |
| 76 | Caldera/OpenAEV - Exfiltration via OCI Object Storage Bulk Upload with New Bucket | 🟡 medium | T1567 | - |
| 77 | Caldera/OpenAEV - Transfer Data to Cloud Account via OCI Object Storage | 🟡 medium | T1537 | - |
| 78 | Cloud Guard Instance Security: Instance to Query Link View | 🟡 medium | - | - |
| 79 | Cloud Guard Instance Security: Pack Coverage | 🟡 medium | - | - |
| 80 | Cloud Guard Instance Security: Raw Result Detail | 🟡 medium | - | - |
| 81 | GenAI Gateway: Bulk Inference Exfiltration / Model Extraction (AML.T0024) | 🟡 medium | T1567 | - |
| 82 | GenAI Gateway: Denial of ML Service / Inference Flood (AML.T0029 / AML.T0046) | 🟡 medium | T1499 | - |
| 83 | GenAI Gateway: Unauthorized / Rejected Inference Access (AML.T0040) | 🟡 medium | - | - |
| 84 | OCI API Key Uploaded | 🟡 medium | T1098.001 | - |
| 85 | OCI Auth Token Created | 🟡 medium | T1528 | IA-5 |
| 86 | OCI Bastion Session Created | 🟡 medium | T1021 | AC-17 |
| 87 | OCI Boot Volume Backup Created by Non-Admin | 🟡 medium | T1537 | - |
| 88 | OCI Compute Instance Terminated | 🟡 medium | T1485 | - |
| 89 | OCI Console Login Failure | 🟡 medium | T1078 | - |
| 90 | OCI Console Login from Unusual IP | 🟡 medium | T1078 | - |
| 91 | OCI DRG Attachment Created | 🟡 medium | T1599 | - |
| 92 | OCI Database Backup Exported | 🟡 medium | T1537 | - |
| 93 | OCI Dynamic Group Created | 🟡 medium | T1098.001 | AC-6 |
| 94 | OCI IAM Policy Modified | 🟡 medium | T1098 | - |
| 95 | OCI Instance Metadata Service Accessed | 🟡 medium | T1552.005 | - |
| 96 | OCI Local Peering Gateway Created | 🟡 medium | T1599 | - |
| 97 | OCI Network Security Group Rule Added for All Protocols | 🟡 medium | T1562.004 | - |
| 98 | OCI Network Security Group Updated | 🟡 medium | T1562.007 | - |
| 99 | OCI Notification Subscription Created | 🟡 medium | T1114 | AU-12 |
| 100 | OCI Route Table Update | 🟡 medium | T1562.007 | - |
| 101 | OCI VCN Peering Connection Created | 🟡 medium | T1021 | SC-7 |
| 102 | OCI Vault Key Rotation Overdue | 🟡 medium | T1600 | SC-12 |
| 103 | OCI Vault Secret Version Deprecated | 🟡 medium | T1600 | - |
| 104 | OCI WAF Configuration Updated | 🟡 medium | T1562.007 | - |
| 105 | Suspicious or Empty User Agent Detected | 🟡 medium | T1595 | - |
| 106 | Unusually Large HTTP Response (Data Exfiltration) | 🟡 medium | T1041, T1048 | - |
| 107 | WAF CORS Bypass Attempt Blocked | 🟡 medium | T1189 | - |
| 108 | WAF Rate Limiting Triggered | 🟡 medium | T1110 | - |
| 109 | Web Application Brute Force Login Attempt | 🟡 medium | T1110.001, T1110.003 | - |
| 110 | Web Application Server Error Spike | 🟡 medium | T1499 | - |
| 111 | Web Vulnerability Scanner Detected | 🟡 medium | T1595.002 | - |
| 112 | OCI Cloud Infrastructure Discovery | 🔵 low | T1580 | AU-12 |
| 113 | OCI Cloud Shell Session Started | 🔵 low | T1059.004 | AU-12 |
| 114 | OCI Console Login from Suspicious IP Range | 🔵 low | T1078 | - |
| 115 | OCI Function Invoked | 🔵 low | T1648 | AU-12 |
| 116 | OCI Service Gateway Created | 🔵 low | T1599 | - |
| 117 | Suspicious HTTP Method Usage | 🔵 low | T1190 | - |
| 118 | Web Directory Enumeration Detected | 🔵 low | T1083, T1595.002 | - |
| 119 | OCI Action: AddUserToGroup | ⚪ informational | T1098.001 | - |
| 120 | OCI Action: AttachInternetGateway | ⚪ informational | T1583 | - |
| 121 | OCI Action: CreateBucket | ⚪ informational | T1530 | - |
| 122 | OCI Action: CreateGroup | ⚪ informational | T1136.003 | - |
| 123 | OCI Action: CreateInstance | ⚪ informational | T1583.003 | - |
| 124 | OCI Action: CreateInternetGateway | ⚪ informational | T1583 | - |
| 125 | OCI Action: CreateKey | ⚪ informational | T1553 | - |
| 126 | OCI Action: CreatePolicy | ⚪ informational | T1098 | - |
| 127 | OCI Action: CreateRouteTable | ⚪ informational | T1583 | - |
| 128 | OCI Action: CreateSecurityList | ⚪ informational | T1562.007 | - |
| 129 | OCI Action: CreateSubnet | ⚪ informational | T1583 | - |
| 130 | OCI Action: CreateUser | ⚪ informational | T1136.003 | - |
| 131 | OCI Action: CreateVcn | ⚪ informational | T1583 | - |
| 132 | OCI Action: DeleteBucket | ⚪ informational | T1485 | - |
| 133 | OCI Action: DeleteGroup | ⚪ informational | T1531 | - |
| 134 | OCI Action: DeleteInternetGateway | ⚪ informational | T1489 | - |
| 135 | OCI Action: DeleteKey | ⚪ informational | T1485 | - |
| 136 | OCI Action: DeletePolicy | ⚪ informational | T1531 | - |
| 137 | OCI Action: DeleteSubnet | ⚪ informational | T1489 | - |
| 138 | OCI Action: DeleteUser | ⚪ informational | T1531 | - |
| 139 | OCI Action: DeleteVcn | ⚪ informational | T1489 | - |
| 140 | OCI Action: DetachInternetGateway | ⚪ informational | T1489 | - |
| 141 | OCI Action: RemoveUserFromGroup | ⚪ informational | T1531 | - |
| 142 | OCI Action: StartInstance | ⚪ informational | T1204 | - |
| 143 | OCI Action: StopInstance | ⚪ informational | T1489 | - |
| 144 | OCI Action: TerminateInstance | ⚪ informational | T1485 | - |
| 145 | OCI Action: UpdateBucket | ⚪ informational | T1562.007 | - |
| 146 | OCI Action: UpdatePolicy | ⚪ informational | T1098 | - |
| 147 | OCI Action: UpdateRouteTable | ⚪ informational | T1562.007 | - |
| 148 | OCI Action: UpdateSecurityList | ⚪ informational | T1562.007 | - |

### Linux (81 rules)

| # | Title | Severity | MITRE | ART Tests | STIG |
|---|-------|----------|-------|-----------|------|
| 1 | Linux Bind Shell Listener | 🔴 critical | T1059.004 | 17 | - |
| 2 | Linux Boopkit eBPF Rootkit Activity | 🔴 critical | T1014, T1059.004, T1095 | - | - |
| 3 | Linux Container Escape Attempt | 🔴 critical | T1611 | 3 | - |
| 4 | Linux Kernel Module Loaded from Temp Directory | 🔴 critical | T1547.006 | 4 | - |
| 5 | Linux Password File Direct Modification | 🔴 critical | T1136.001 | 10 | - |
| 6 | Linux Process Execution from /dev/shm | 🔴 critical | T1059 | 1 | - |
| 7 | Linux Reverse Shell Detected | 🔴 critical | T1059 | 1 | - |
| 8 | Linux Web Shell File Creation | 🔴 critical | T1505.003 | 1 | - |
| 9 | SSRF to Cloud Instance Metadata Service (Linux) | 🔴 critical | T1552.005, T1190 | - | - |
| 10 | Suspicious Usage of insmod | 🔴 critical | T1204 | 14 | - |
| 11 | Suspicious Usage of shadow | 🔴 critical | T1204 | 14 | - |
| 12 | Web Server Process Spawning Shell with Injection Characters (Linux) | 🔴 critical | T1059, T1190 | 1 | - |
| 13 | Caldera - Exfiltration of Staged Data over C2 Channel (Linux) | 🟠 high | T1041 | - | - |
| 14 | Caldera - Exfiltration to Web Service via curl (Linux) | 🟠 high | T1567 | - | - |
| 15 | Caldera - Lateral Tool Transfer via scp/rsync (Linux) | 🟠 high | T1570 | - | - |
| 16 | Caldera - SMB Lateral Movement via Impacket from Linux | 🟠 high | T1021.002 | - | - |
| 17 | Caldera - WinRM Lateral Movement via Evil-WinRM from Linux | 🟠 high | T1021.006 | - | - |
| 18 | Linux Archive Data Collected for Exfiltration | 🟠 high | T1560.001 | 12 | - |
| 19 | Linux Cryptominer Activity Detected | 🟠 high | T1496 | 2 | - |
| 20 | Linux DNS Tunneling Detected | 🟠 high | T1071.004 | 4 | - |
| 21 | Linux Encrypted Channel C2 Communication | 🟠 high | T1573, T1573.002 | 1 | - |
| 22 | Linux Exfiltration Over Alternative Protocol | 🟠 high | T1048 | 4 | - |
| 23 | Linux LD_PRELOAD Library Hijacking | 🟠 high | T1574.006 | 3 | - |
| 24 | Linux Log File Tampering | 🟠 high | T1070.002 | 20 | - |
| 25 | Linux Network Service Scanning | 🟠 high | T1046 | 12 | - |
| 26 | Linux Post-Exploitation Enumeration Script | 🟠 high | T1082 | 40 | - |
| 27 | Linux Process Injection via Ptrace | 🟠 high | T1055.008 | 13 | - |
| 28 | Linux Process Memory Access via /proc | 🟠 high | T1003.007 | 4 | - |
| 29 | Linux Proxy and Tunneling Tool Detected | 🟠 high | T1090, T1090.001 | 7 | - |
| 30 | Linux SSH Authorized Keys Modified | 🟠 high | T1098.004 | 1 | - |
| 31 | Linux SSH Tunneling Detected | 🟠 high | T1572 | 7 | - |
| 32 | Linux Sensitive Data Collection from Local System | 🟠 high | T1005 | 3 | - |
| 33 | Linux Setuid Binary Creation | 🟠 high | T1548.001 | 10 | - |
| 34 | Linux Sudoers File Modification | 🟠 high | T1548.003 | 6 | - |
| 35 | Linux Suspicious Cron Job Content | 🟠 high | T1053.003 | 4 | - |
| 36 | Linux Suspicious Download to /tmp | 🟠 high | T1105 | 39 | - |
| 37 | Linux Suspicious Network Traffic Redirect | 🟠 high | T1557 | 1 | - |
| 38 | Suspicious Usage of chmod | 🟠 high | T1204 | 14 | - |
| 39 | Suspicious Usage of curl | 🟠 high | T1204 | 14 | - |
| 40 | Suspicious Usage of dd | 🟠 high | T1204 | 14 | - |
| 41 | Suspicious Usage of gdb | 🟠 high | T1204 | 14 | - |
| 42 | Suspicious Usage of modprobe | 🟠 high | T1204 | 14 | - |
| 43 | Suspicious Usage of nc | 🟠 high | T1204 | 14 | - |
| 44 | Suspicious Usage of ncat | 🟠 high | T1204 | 14 | - |
| 45 | Suspicious Usage of netcat | 🟠 high | T1204 | 14 | - |
| 46 | Suspicious Usage of nmap | 🟠 high | T1204 | 14 | - |
| 47 | Suspicious Usage of passwd | 🟠 high | T1204 | 14 | - |
| 48 | Suspicious Usage of rmmod | 🟠 high | T1204 | 14 | - |
| 49 | Suspicious Usage of socat | 🟠 high | T1204 | 14 | - |
| 50 | Suspicious Usage of wget | 🟠 high | T1204 | 14 | - |
| 51 | Caldera - Credential Search in Files via grep (Linux) | 🟡 medium | T1552, T1552.001 | - | - |
| 52 | Caldera - Data Collection from Network Shared Drive (Linux) | 🟡 medium | T1039 | - | - |
| 53 | Caldera - Document and Data File Collection from Linux Host | 🟡 medium | T1005 | - | - |
| 54 | Caldera - Local Data Staging in Writable Directories (Linux) | 🟡 medium | T1074, T1074.001 | - | - |
| 55 | Linux At Job Scheduled | 🟡 medium | T1053.002 | 3 | - |
| 56 | Linux Crontab Modification | 🟡 medium | T1053.003 | 4 | - |
| 57 | Linux Hidden File or Directory Creation in Suspicious Location | 🟡 medium | T1564.001 | 10 | - |
| 58 | Linux History File Cleared | 🟡 medium | T1070.003 | 14 | - |
| 59 | Linux Hosts File Modification | 🟡 medium | T1565.001 | - | - |
| 60 | Linux Shell Profile Persistence | 🟡 medium | T1546.004 | 7 | - |
| 61 | Linux Systemd Service Persistence | 🟡 medium | T1543.002 | 3 | - |
| 62 | Suspicious Usage of base64 | 🟡 medium | T1204 | 14 | - |
| 63 | Suspicious Usage of chown | 🟡 medium | T1204 | 14 | - |
| 64 | Suspicious Usage of id | 🟡 medium | T1204 | 14 | - |
| 65 | Suspicious Usage of lua | 🟡 medium | T1204 | 14 | - |
| 66 | Suspicious Usage of perl | 🟡 medium | T1204 | 14 | - |
| 67 | Suspicious Usage of python | 🟡 medium | T1204 | 14 | - |
| 68 | Suspicious Usage of ruby | 🟡 medium | T1204 | 14 | - |
| 69 | Suspicious Usage of strace | 🟡 medium | T1204 | 14 | - |
| 70 | Suspicious Usage of tcpdump | 🟡 medium | T1204 | 14 | - |
| 71 | Suspicious Usage of tshark | 🟡 medium | T1204 | 14 | - |
| 72 | Suspicious Usage of whoami | 🟡 medium | T1204 | 14 | - |
| 73 | Suspicious Usage of wireshark | 🟡 medium | T1204 | 14 | - |
| 74 | Caldera - System Information Discovery via Native Linux Commands | 🔵 low | T1082 | - | - |
| 75 | Caldera - System Network Configuration Discovery (Linux) | 🔵 low | T1016 | - | - |
| 76 | Caldera - System Network Connections Discovery (Linux) | 🔵 low | T1049 | - | - |
| 77 | Caldera - System Owner and Identity Discovery via id/whoami (Linux) | 🔵 low | T1033 | - | - |
| 78 | Linux External Remote Service Abuse | 🔵 low | T1133 | 1 | - |
| 79 | Linux SSH Failed Login | 🔵 low | T1110.001 | 8 | - |
| 80 | Linux Sudo Usage | 🔵 low | T1548.003 | 6 | - |
| 81 | Linux System Owner and User Discovery | 🔵 low | T1033 | 7 | - |

### Windows (316 rules)

| # | Title | Severity | MITRE | ART Tests | STIG |
|---|-------|----------|-------|-----------|------|
| 1 | ADCS ESC1: Subject Alternative Name Abuse via Certipy/Certify | 🔴 critical | T1649 | - | - |
| 2 | ADCS ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2 Flag Enabled via Certutil | 🔴 critical | T1649 | - | - |
| 3 | ADCS ESC8: NTLM Relay to Certificate Web Enrollment | 🔴 critical | T1649, T1557.001 | - | - |
| 4 | Accessibility Features Backdoor | 🔴 critical | T1546.008 | 10 | - |
| 5 | AdminSDHolder ACL Modification for Persistence | 🔴 critical | T1098 | - | - |
| 6 | AppInit DLLs Persistence | 🔴 critical | T1546.010 | 1 | - |
| 7 | BLUELIGHT RAT: Browser Credential Memory Access | 🔴 critical | T1555.003 | - | - |
| 8 | BLUELIGHT RAT: YARA Chrome/Edge Cookie Theft (APT_MAL_Win_BlueLight_B) | 🔴 critical | T1539, T1555.003, T1114 | - | - |
| 9 | BLUELIGHT RAT: YARA Google App C2 Communication (APT_MAL_Win_BlueLight_B) | 🔴 critical | T1071.001, T1102 | - | - |
| 10 | BLUELIGHT RAT: YARA PDB Path Indicators (APT_MAL_Win_BlueLight) | 🔴 critical | T1204.002 | - | - |
| 11 | BLUELIGHT RAT: YARA System Reconnaissance JSON (APT_MAL_Win_BlueLight) | 🔴 critical | T1082, T1016, T1057 | - | - |
| 12 | BloodHound AD Enumeration | 🔴 critical | T1087.002 | 24 | - |
| 13 | Caldera - LSASS Memory Dump via ProcDump or Task Manager (Caldera Emulation) | 🔴 critical | T1003, T1003.001 | - | - |
| 14 | Certifried (CVE-2022-26923): Machine Account dNSHostName Abuse | 🔴 critical | T1649, T1098 | - | - |
| 15 | ClickFix Fake CAPTCHA PowerShell Execution | 🔴 critical | T1204, T1059.001 | - | - |
| 16 | Credential Dumping via Comsvcs with Rundll32 | 🔴 critical | T1003.001 | 14 | - |
| 17 | DCShadow Rogue Domain Controller Registration | 🔴 critical | T1207 | - | - |
| 18 | DCSync Attack via Replication Request | 🔴 critical | T1003.006 | 2 | - |
| 19 | DCSync Enablement: Replication Rights Granted via Directory Change (5136) | 🔴 critical | T1098, T1003.006 | - | - |
| 20 | DCSync: Directory Replication from Non-Domain Controller | 🔴 critical | T1003.006 | - | - |
| 21 | Disk Wipe via Format Command | 🔴 critical | T1561 | - | - |
| 22 | Forced Authentication via PetitPotam | 🔴 critical | T1187 | 3 | - |
| 23 | GPO Abuse via SharpGPOAbuse | 🔴 critical | T1484.001 | - | - |
| 24 | Golden Ticket: RC4 Encrypted TGT Request | 🔴 critical | T1558.001 | - | - |
| 25 | Kerberoasting: SPN Sweep - Multiple Service Tickets from Single Account | 🔴 critical | T1558.003 | - | - |
| 26 | Kerberos Ticket Export via Mimikatz | 🔴 critical | T1558 | 13 | - |
| 27 | Keylogging via PowerShell Get-Keystrokes | 🔴 critical | T1056.001 | 8 | - |
| 28 | LSASS Clone via ProcDump Evasion | 🔴 critical | T1003.001 | 14 | - |
| 29 | LSASS Memory Dump via Comsvcs DLL | 🔴 critical | T1003.001 | 14 | - |
| 30 | LaZagne Credential Harvester | 🔴 critical | T1555 | 8 | - |
| 31 | Mimikatz: Command and Module Indicators in Process Logs | 🔴 critical | T1003.001, T1003.006, T1558.003 | - | - |
| 32 | Mimikatz: Command and Module Indicators in Process Logs | 🔴 critical | T1003.001, T1003.006, T1558.003 | - | - |
| 33 | NTDS.dit Database Copy Attempt | 🔴 critical | T1003.003 | 11 | - |
| 34 | Named Pipe Impersonation via PowerShell | 🔴 critical | T1134.001 | 5 | - |
| 35 | Pass-the-Ticket via Rubeus | 🔴 critical | T1550.003 | 2 | - |
| 36 | Potato Privilege Escalation Tool | 🔴 critical | T1134.001 | 5 | - |
| 37 | PrintNightmare Exploitation Attempt | 🔴 critical | T1068 | - | - |
| 38 | Process Doppelganging via TxF | 🔴 critical | T1055.013 | 13 | - |
| 39 | RBCD: msDS-AllowedToActOnBehalfOfOtherIdentity Modified (Event 5136) | 🔴 critical | T1098 | - | - |
| 40 | Ransomware File Extension Indicators | 🔴 critical | T1486 | 10 | - |
| 41 | Reflective DLL Loading Indicators | 🔴 critical | T1620 | 1 | - |
| 42 | SID History Added or Failed (Events 4765/4766) | 🔴 critical | T1134.005 | - | - |
| 43 | SID History Injection via mimikatz | 🔴 critical | T1134.005 | - | - |
| 44 | SSRF to Cloud Metadata Endpoint (192.0.2.40) | 🔴 critical | T1552.005, T1190 | - | - |
| 45 | Security Support Provider DLL Persistence | 🔴 critical | T1547.005 | 2 | - |
| 46 | Shadow Credentials Attack via Whisker | 🔴 critical | T1556 | 5 | - |
| 47 | Shadow Credentials: msDS-KeyCredentialLink Modified (Event 5136) | 🔴 critical | T1556, T1098 | - | - |
| 48 | Silver Ticket: Forged Kerberos Service Ticket | 🔴 critical | T1558.002 | - | - |
| 49 | Skeleton Key Domain Backdoor via mimikatz | 🔴 critical | T1556.001 | - | - |
| 50 | Sysmon Cobalt Strike C2 Network Indicators | 🔴 critical | T1071.001, T1095 | 7 | - |
| 51 | Sysmon Cobalt Strike Named Pipe | 🔴 critical | T1071, T1055 | 14 | - |
| 52 | Sysmon Configuration Tampering | 🔴 critical | T1562.001 | 59 | - |
| 53 | Sysmon Mimikatz Named Pipe | 🔴 critical | T1003.001, T1134 | 27 | - |
| 54 | Sysmon Mimikatz Network Activity | 🔴 critical | T1003.001, T1558.003 | 21 | - |
| 55 | Sysmon Suspicious Named Pipe Pattern | 🔴 critical | T1071, T1059 | 2 | - |
| 56 | System Recovery Disabled via BCDEdit | 🔴 critical | T1490 | 13 | - |
| 57 | Volume Shadow Copy Deletion via WMIC | 🔴 critical | T1490 | 13 | - |
| 58 | Web Server Process Spawning Command Shell | 🔴 critical | T1059, T1059.001, T1190 | 1 | - |
| 59 | Windows Access Token Manipulation | 🔴 critical | T1134 | 13 | - |
| 60 | Windows Boot Configuration Modified | 🔴 critical | T1490 | 13 | - |
| 61 | Windows Credential Dumping via Procdump | 🔴 critical | T1003.001 | 14 | - |
| 62 | Windows Credential Dumping via Secretsdump | 🔴 critical | T1003 | 7 | - |
| 63 | Windows Defender Real-Time Protection Disabled | 🔴 critical | T1562.001 | 59 | - |
| 64 | Windows Kerberoasting Attack | 🔴 critical | T1558.003 | 7 | - |
| 65 | Windows Keylogger Indicators | 🔴 critical | T1056.001 | 8 | - |
| 66 | Windows LSASS Memory Access | 🔴 critical | T1003.001 | 14 | - |
| 67 | Windows Mimikatz Execution Patterns | 🔴 critical | T1003.001 | 14 | - |
| 68 | Windows NTDS.dit Database Extraction | 🔴 critical | T1003.003 | 11 | - |
| 69 | Windows Pass-the-Hash Attack Indicators | 🔴 critical | T1550.002 | 3 | - |
| 70 | Windows Privileged Group Membership Changed | 🔴 critical | T1098 | - | - |
| 71 | Windows Process Hollowing Indicators | 🔴 critical | T1055.012 | 4 | - |
| 72 | Windows Security or System Event Log Cleared | 🔴 critical | T1070.001 | - | - |
| 73 | Windows Shadow Copy Deletion | 🔴 critical | T1490 | 13 | - |
| 74 | Windows Spearphishing Attachment Execution | 🔴 critical | T1566.001, T1204.002 | 15 | - |
| 75 | Zerologon (CVE-2020-1472) Netlogon Exploitation | 🔴 critical | T1068, T1210 | - | - |
| 76 | ntlmrelayx NTLM Relay Execution Indicators | 🔴 critical | T1557.001 | - | - |
| 77 | AD Enumeration via ADFind | 🟠 high | T1087.002 | 24 | - |
| 78 | ADCS ESC4: Certificate Template ACL Modification via Certipy | 🟠 high | T1649 | - | - |
| 79 | AMSI Bypass via PowerShell Reflection | 🟠 high | T1562.001 | 59 | - |
| 80 | AS-REP Roasting via Rubeus | 🟠 high | T1558.004 | 3 | - |
| 81 | Account Access Removal | 🟠 high | T1531 | 8 | - |
| 82 | Active Setup Persistence | 🟠 high | T1547.014 | 3 | - |
| 83 | Alternate Data Stream Execution | 🟠 high | T1564.004 | 5 | - |
| 84 | AppLocker Policy Bypass via MSHTML | 🟠 high | T1218.005 | 10 | - |
| 85 | BLUELIGHT RAT: Browser Spawning Suspicious Child Process | 🟠 high | T1203 | - | - |
| 86 | BLUELIGHT RAT: Data Exfiltration via OneDrive/Graph API | 🟠 high | T1567.002 | - | - |
| 87 | BLUELIGHT RAT: Executable Download via Graph API | 🟠 high | T1105 | - | - |
| 88 | BLUELIGHT RAT: Obfuscated Script Execution | 🟠 high | T1027 | - | - |
| 89 | BLUELIGHT RAT: Periodic Screen Capture | 🟠 high | T1113 | - | - |
| 90 | BLUELIGHT RAT: WMI System Enumeration from Browser Child | 🟠 high | T1082 | - | - |
| 91 | BLUELIGHT RAT: YARA Keylogger Component (APT_MAL_Win_BlueLight_B) | 🟠 high | T1056.001 | - | - |
| 92 | Boot Configuration Change for Persistence | 🟠 high | T1542 | 1 | - |
| 93 | Browser Credential Store Access | 🟠 high | T1555.003 | 17 | - |
| 94 | Brute Force: Failed Logon Spike per Account | 🟠 high | T1110.001, T1110.003 | - | - |
| 95 | CMD: Suspicious Command Execution (Real Windows Security Events) | 🟠 high | T1059.003 | 1 | - |
| 96 | CMSTP UAC Bypass | 🟠 high | T1218.003 | 2 | - |
| 97 | COM Object Hijacking via Registry | 🟠 high | T1546.015 | 4 | - |
| 98 | Caldera - Exfiltration over C2 Channel via PowerShell (Windows) | 🟠 high | T1041 | - | - |
| 99 | Caldera - Exfiltration to Web Service from Windows Endpoint | 🟠 high | T1567 | - | - |
| 100 | Coercer Multi-Protocol Authentication Coercion | 🟠 high | T1187 | - | - |
| 101 | Computer Account Creation for Delegation Abuse (MachineAccountQuota) | 🟠 high | T1136.002, T1098 | - | - |
| 102 | Constrained Delegation S4U2Proxy Abuse via Rubeus | 🟠 high | T1558.003 | - | - |
| 103 | Credential Access via Certutil Certificate Export | 🟠 high | T1649 | 1 | - |
| 104 | Credential Dumping via Windows Task Manager | 🟠 high | T1003.001 | 14 | - |
| 105 | Cryptominer Deployment Indicators | 🟠 high | T1496 | 2 | - |
| 106 | DCOM Lateral Movement via MMC20 | 🟠 high | T1021.003 | 2 | - |
| 107 | DFSCoerce MS-DFSNM Authentication Coercion | 🟠 high | T1187 | - | - |
| 108 | DLL Execution via Rundll32 from User Path | 🟠 high | T1218.011 | 16 | - |
| 109 | DLL Hijacking via Service Registry Permission | 🟠 high | T1574.011 | 2 | - |
| 110 | DPAPI Master Key Extraction | 🟠 high | T1555 | 8 | - |
| 111 | DSRM Admin Logon Behavior Enabled for Persistence | 🟠 high | T1556 | - | - |
| 112 | Disable Windows Firewall via Netsh | 🟠 high | T1562.004 | 25 | - |
| 113 | ETW Provider Disabled | 🟠 high | T1562.002 | 10 | - |
| 114 | Email Collection via PowerShell | 🟠 high | T1114 | 3 | - |
| 115 | GPO Scheduled Task Written to SYSVOL | 🟠 high | T1484.001, T1053.005 | - | - |
| 116 | Group Policy Preferences Password Extraction | 🟠 high | T1552.006 | 2 | - |
| 117 | Image File Execution Options Debugger | 🟠 high | T1546.012 | 3 | - |
| 118 | Impacket atexec Remote Scheduled Task Execution | 🟠 high | T1053.005 | - | - |
| 119 | Impacket wmiexec Remote Command Execution | 🟠 high | T1047 | - | - |
| 120 | InstallUtil Application Whitelisting Bypass | 🟠 high | T1218.004 | 8 | - |
| 121 | Internal Monologue NTLM Hash Theft | 🟠 high | T1003 | 7 | - |
| 122 | Kerberoasting: RC4 Encrypted Service Ticket Request | 🟠 high | T1558.003 | - | - |
| 123 | LAPS Clear-Text Local Admin Password Read Attempt | 🟠 high | T1555 | - | - |
| 124 | LSA Secrets Registry Extraction | 🟠 high | T1003.004 | 2 | - |
| 125 | Lateral Movement: Account Authenticating from Multiple Sources | 🟠 high | T1021.002, T1021.006 | - | - |
| 126 | MSBuild Execution from Non-Standard Location | 🟠 high | T1127.001 | 2 | - |
| 127 | MSHTA JavaScript Execution | 🟠 high | T1218.005 | 10 | - |
| 128 | Masquerading System Binary in Non-Standard Path | 🟠 high | T1036.005 | 3 | - |
| 129 | NPPSpy Credential Interception | 🟠 high | T1556 | 5 | - |
| 130 | Netsh Helper DLL Persistence | 🟠 high | T1546.007 | 1 | - |
| 131 | New Local Account Created via Net.exe | 🟠 high | T1136.001 | 10 | - |
| 132 | Overpass-the-Hash via Rubeus asktgt | 🟠 high | T1550.002 | - | - |
| 133 | Parent PID Spoofing | 🟠 high | T1134.004 | 5 | - |
| 134 | Pass-the-Cert / UnPAC-the-Hash via Certipy auth | 🟠 high | T1550.003, T1649 | - | - |
| 135 | Pass-the-Ticket: Excessive Explicit Credential Logons | 🟠 high | T1550.003 | - | - |
| 136 | Port Monitor DLL Persistence | 🟠 high | T1547.010 | 1 | - |
| 137 | PowerShell Script Block with Suspicious Keywords | 🟠 high | T1059.001 | 22 | - |
| 138 | PowerShell: Suspicious Command Execution (Real Windows Security Events) | 🟠 high | T1059.001, T1086 | - | - |
| 139 | Print Processor Persistence | 🟠 high | T1547.012 | 1 | - |
| 140 | PrinterBug / SpoolSample Authentication Coercion | 🟠 high | T1187 | - | - |
| 141 | Privilege Escalation: Sensitive Privileges Assigned to Non-Admin | 🟠 high | T1134, T1134.001 | - | - |
| 142 | Process Ghosting or Herpaderping | 🟠 high | T1055 | 13 | - |
| 143 | Process Injection via CreateRemoteThread | 🟠 high | T1055.001 | 2 | - |
| 144 | PsExec Service Installation | 🟠 high | T1021.002 | 4 | - |
| 145 | PsExec-style Remote Service Installation (Event 7045) | 🟠 high | T1569.002, T1021.002 | - | - |
| 146 | RBCD Configuration via PowerShell / PowerView | 🟠 high | T1098 | - | - |
| 147 | RDP Session Hijacking via tscon | 🟠 high | T1021.001 | 4 | - |
| 148 | Registry Run Key Modification via Reg.exe | 🟠 high | T1547.001 | 20 | - |
| 149 | Regsvcs or Regasm Execution for Code Bypass | 🟠 high | T1218.009 | 2 | - |
| 150 | Remote Service Creation via SC | 🟠 high | T1021.002 | 4 | - |
| 151 | Renamed System Binary Execution | 🟠 high | T1036.003 | 8 | - |
| 152 | Root Certificate Installation via Certutil | 🟠 high | T1553.004 | 7 | - |
| 153 | SAM Database Extraction via Reg Save | 🟠 high | T1003.002 | 8 | - |
| 154 | Screen Capture via PowerShell | 🟠 high | T1113 | 10 | - |
| 155 | Scripting Engine Spawning Network Utility | 🟠 high | T1059.005 | 3 | - |
| 156 | SeDebugPrivilege Abuse | 🟠 high | T1134 | 13 | - |
| 157 | Service Execution via sc.exe Create | 🟠 high | T1569.002 | 8 | - |
| 158 | Service Stop via Net Stop | 🟠 high | T1489 | 8 | - |
| 159 | SharpRDP Lateral Movement | 🟠 high | T1021.001 | 4 | - |
| 160 | Suspicious Scheduled Task Creation | 🟠 high | T1053.005 | 12 | - |
| 161 | SyncAppvPublishingServer Abuse | 🟠 high | T1218 | 16 | - |
| 162 | Sysmon C2 Beacon - Periodic Outbound HTTPS | 🟠 high | T1071.001, T1573 | 4 | - |
| 163 | Sysmon DNS Data Exfiltration | 🟠 high | T1048.003, T1071.004 | 12 | - |
| 164 | Sysmon DNS Query to Known C2 Framework Domains | 🟠 high | T1071.004, T1568.002 | 4 | - |
| 165 | Sysmon DNS Tunneling via Network Connection | 🟠 high | T1071.004, T1048.003 | 12 | - |
| 166 | Sysmon Kerberoasting Network Indicator | 🟠 high | T1558.003 | 7 | - |
| 167 | Sysmon Lateral Movement via SMB | 🟠 high | T1021.002, T1570 | 6 | - |
| 168 | Sysmon Lateral Movement via WinRM | 🟠 high | T1021.006, T1059.001 | 25 | - |
| 169 | Sysmon PsExec Named Pipe | 🟠 high | T1021.002, T1569.002 | 12 | - |
| 170 | Sysmon Suspicious Outbound Connection from LOLBin | 🟠 high | T1218, T1105 | 55 | - |
| 171 | Targeted AS-REP Roasting: DoNotRequirePreAuth Set | 🟠 high | T1558.004 | - | - |
| 172 | Targeted Kerberoasting: SPN Set on User Account | 🟠 high | T1558.003 | - | - |
| 173 | Template Injection via Microsoft Office | 🟠 high | T1221 | 1 | - |
| 174 | Time Provider DLL Persistence | 🟠 high | T1547.003 | 2 | - |
| 175 | Timeroasting: Computer Account Hash Harvest via NTP | 🟠 high | T1558 | - | - |
| 176 | Timestomping via PowerShell | 🟠 high | T1070.006 | 10 | - |
| 177 | Token Impersonation via Incognito | 🟠 high | T1134 | 13 | - |
| 178 | UAC Bypass via ComputerDefaults | 🟠 high | T1548.002 | 27 | - |
| 179 | UAC Bypass via Eventvwr | 🟠 high | T1548.002 | 27 | - |
| 180 | UAC Bypass via Fodhelper | 🟠 high | T1548.002 | 27 | - |
| 181 | Unconstrained Delegation TGT Capture via Rubeus monitor | 🟠 high | T1558 | - | - |
| 182 | VBA Macro Spawning Suspicious Child Process | 🟠 high | T1204.002 | 13 | - |
| 183 | WMI Event Subscription Persistence | 🟠 high | T1546.003 | 3 | - |
| 184 | WMI Process Execution via Wmic | 🟠 high | T1047 | 10 | - |
| 185 | Windows AMSI Bypass Attempt | 🟠 high | T1562.001 | 59 | - |
| 186 | Windows Administrative Share Access Spike | 🟠 high | T1021.002, T1039 | - | - |
| 187 | Windows Audit Policy Changed | 🟠 high | T1562.002 | - | - |
| 188 | Windows BITS Job Abuse for Persistence | 🟠 high | T1197 | 4 | - |
| 189 | Windows Backup Deletion via wbadmin | 🟠 high | T1490 | 13 | - |
| 190 | Windows Certutil Download or Decode | 🟠 high | T1140, T1105 | 50 | - |
| 191 | Windows DLL Side-Loading via Suspicious Path | 🟠 high | T1574.002 | - | - |
| 192 | Windows Defender Exclusion Added via PowerShell | 🟠 high | T1562.001 | 59 | - |
| 193 | Windows Defender Malware or Remediation Event | 🟠 high | T1562.001 | - | - |
| 194 | Windows Encoded PowerShell Execution | 🟠 high | T1059.001, T1027 | 32 | - |
| 195 | Windows Event Log Cleared via Wevtutil | 🟠 high | T1070.001 | 3 | - |
| 196 | Windows Event Log Clearing | 🟠 high | T1070.001 | 3 | - |
| 197 | Windows Firewall Rule Modification | 🟠 high | T1562.004 | 25 | - |
| 198 | Windows Management Instrumentation Event Subscription | 🟠 high | T1047 | 10 | - |
| 199 | Windows PowerShell Download Cradle | 🟠 high | T1059.001, T1105 | 61 | - |
| 200 | Windows PowerShell Suspicious Script Block | 🟠 high | T1059.001, T1027 | - | - |
| 201 | Windows PsExec Remote Execution | 🟠 high | T1021.002, T1569.002 | 12 | - |
| 202 | Windows Registry Run Key Modification | 🟠 high | T1547.001 | 20 | - |
| 203 | Windows Remote Access Tool Detected | 🟠 high | T1219 | 15 | - |
| 204 | Windows Remote Management Shell via Winrs | 🟠 high | T1021.006 | 3 | - |
| 205 | Windows Scheduled Task Created or Updated | 🟠 high | T1053.005 | - | - |
| 206 | Windows Script Host Execution from Temp | 🟠 high | T1059.005 | 3 | - |
| 207 | Windows Service Created with Suspicious Binary Path | 🟠 high | T1543.003 | 6 | - |
| 208 | Windows Service Installed from Event Logs | 🟠 high | T1543.003 | - | - |
| 209 | Windows UAC Bypass Attempt | 🟠 high | T1548.002 | 27 | - |
| 210 | Windows WDigest Authentication Enabled for Credential Harvesting | 🟠 high | T1003.001 | 14 | - |
| 211 | Windows WMI Event Subscription Persistence | 🟠 high | T1546.003 | 3 | - |
| 212 | Winlogon Helper DLL Modification | 🟠 high | T1547.004 | 5 | - |
| 213 | Wscript Running Encoded Script | 🟠 high | T1059.005 | 3 | - |
| 214 | XSL Script Processing via WMIC or Msxsl | 🟠 high | T1220 | 4 | - |
| 215 | gMSA Managed Password Read Attempt | 🟠 high | T1555 | - | - |
| 216 | AlwaysInstallElevated Exploitation | 🟡 medium | T1548.002 | 27 | - |
| 217 | Application Shimming for Persistence | 🟡 medium | T1546.011 | 3 | - |
| 218 | BITS Job Persistence | 🟡 medium | T1197 | 4 | - |
| 219 | BLUELIGHT RAT: C2 via Microsoft Graph API | 🟡 medium | T1071.001 | - | - |
| 220 | BLUELIGHT RAT: File Discovery from Browser Process | 🟡 medium | T1083 | - | - |
| 221 | BLUELIGHT RAT: Internet Explorer Drive-by Compromise | 🟡 medium | T1189 | - | - |
| 222 | BLUELIGHT RAT: Registry Enumeration of Security Products | 🟡 medium | T1012 | - | - |
| 223 | Caldera - Credential Search in Config and Environment Files (Windows) | 🟡 medium | T1552, T1552.001 | - | - |
| 224 | Caldera - Data Collection from Local System via findstr and PowerShell (Windows) | 🟡 medium | T1005 | - | - |
| 225 | Caldera - Data Collection from Network Shared Drive (Windows) | 🟡 medium | T1039 | - | - |
| 226 | Caldera - Remote Data Staging via SMB Share Write | 🟡 medium | T1074, T1074.002 | - | - |
| 227 | Clipboard Data Collection | 🟡 medium | T1115 | 5 | - |
| 228 | Compiled HTML File Execution | 🟡 medium | T1218.001 | 8 | - |
| 229 | Control Panel Item Execution | 🟡 medium | T1218 | 16 | - |
| 230 | Credential File Discovery | 🟡 medium | T1552.001 | 17 | - |
| 231 | Credential Manager: High-Frequency Credential Read | 🟡 medium | T1555.004 | - | - |
| 232 | DLL Side-Loading from Suspicious Directory | 🟡 medium | T1574.002 | - | - |
| 233 | Data Compression for Exfiltration via 7zip | 🟡 medium | T1560.001 | 12 | - |
| 234 | Defacement via Desktop Wallpaper Change | 🟡 medium | T1491.001 | 4 | - |
| 235 | Default File Association Hijack | 🟡 medium | T1546.001 | 1 | - |
| 236 | Domain Admins Group Enumeration via net group | 🟡 medium | T1069.002 | - | - |
| 237 | Domain Trust Discovery via Nltest | 🟡 medium | T1482 | 8 | - |
| 238 | Executable Written to Remote Admin Share (Lateral Tool Transfer) | 🟡 medium | T1021.002, T1570 | - | - |
| 239 | File Deletion of Security Tools | 🟡 medium | T1070.004 | 11 | - |
| 240 | File and Directory Discovery via dir | 🟡 medium | T1083 | 9 | - |
| 241 | Finger.exe Abuse for File Download | 🟡 medium | T1105 | 39 | - |
| 242 | Hidden PowerShell Window Execution | 🟡 medium | T1564.003 | 3 | - |
| 243 | Indirect Command Execution via Forfiles | 🟡 medium | T1202 | 5 | - |
| 244 | JavaScript Execution via Node.js | 🟡 medium | T1059.007 | 2 | - |
| 245 | Office Application Startup Persistence | 🟡 medium | T1137 | 1 | - |
| 246 | PowerView / PowerSploit Domain Reconnaissance | 🟡 medium | T1087.002, T1482 | - | - |
| 247 | Python Execution as Child of System Process | 🟡 medium | T1059.006 | 4 | - |
| 248 | Query Registry for Security Products | 🟡 medium | T1518.001 | 11 | - |
| 249 | SDelete Secure File Deletion | 🟡 medium | T1070.004 | 11 | - |
| 250 | Scheduled Task XML Import | 🟡 medium | T1053.005 | - | - |
| 251 | ScreenSaver Hijacking Persistence | 🟡 medium | T1546.002 | 1 | - |
| 252 | Security Group Enumeration: Rapid Membership Queries | 🟡 medium | T1069.002, T1087.002 | - | - |
| 253 | Service Permissions Weakness Discovery | 🟡 medium | T1574.011 | 2 | - |
| 254 | Shortcut Modification for Persistence | 🟡 medium | T1547.009 | 2 | - |
| 255 | Startup Folder Modification | 🟡 medium | T1547.001 | 20 | - |
| 256 | Sysmon DNS Query to Suspicious TLDs | 🟡 medium | T1071.004 | 4 | - |
| 257 | Sysmon Executable File Created or Detected | 🟡 medium | T1105, T1547.001 | - | - |
| 258 | Sysmon LDAP Reconnaissance | 🟡 medium | T1087.002, T1069.002 | 39 | - |
| 259 | Sysmon RDP Lateral Movement | 🟡 medium | T1021.001 | 4 | - |
| 260 | System Shutdown or Reboot via shutdown.exe | 🟡 medium | T1529 | 16 | - |
| 261 | Token Manipulation via RunAs | 🟡 medium | T1134.002 | 2 | - |
| 262 | UAC Bypass via DiskCleanup | 🟡 medium | T1548.002 | 27 | - |
| 263 | Unquoted Service Path Exploitation | 🟡 medium | T1574.009 | 1 | - |
| 264 | Virtualization Sandbox Evasion Check | 🟡 medium | T1497 | 9 | - |
| 265 | Visual Basic Script Compilation via vbc.exe | 🟡 medium | T1059.005 | 3 | - |
| 266 | WiFi Password Extraction via Netsh | 🟡 medium | T1552.001 | 17 | - |
| 267 | WinRM Lateral Movement via PowerShell | 🟡 medium | T1021.006 | 3 | - |
| 268 | Windows Account Discovery Commands | 🟡 medium | T1087.001, T1087.002 | 35 | - |
| 269 | Windows Account or Group Enumeration Spike | 🟡 medium | T1087, T1069 | - | - |
| 270 | Windows Admin Share Access via Net Use | 🟡 medium | T1021.002 | 4 | - |
| 271 | Windows Credential Manager Access via VaultCmd | 🟡 medium | T1555 | 8 | - |
| 272 | Windows Data Staging for Exfiltration | 🟡 medium | T1074.001 | 3 | - |
| 273 | Windows Kerberos Pre-Authentication Failure Spike | 🟡 medium | T1110 | - | - |
| 274 | Windows LOLBin Usage: at | 🟡 medium | T1218 | 16 | - |
| 275 | Windows LOLBin Usage: bitsadmin | 🟡 medium | T1218 | 16 | - |
| 276 | Windows LOLBin Usage: certutil | 🟡 medium | T1218 | 16 | - |
| 277 | Windows LOLBin Usage: cmd | 🟡 medium | T1218 | 16 | - |
| 278 | Windows LOLBin Usage: cscript | 🟡 medium | T1218 | 16 | - |
| 279 | Windows LOLBin Usage: ipconfig | 🟡 medium | T1218 | 16 | - |
| 280 | Windows LOLBin Usage: mshta | 🟡 medium | T1218 | 16 | - |
| 281 | Windows LOLBin Usage: net | 🟡 medium | T1218 | 16 | - |
| 282 | Windows LOLBin Usage: net1 | 🟡 medium | T1218 | 16 | - |
| 283 | Windows LOLBin Usage: powershell | 🟡 medium | T1218 | 16 | - |
| 284 | Windows LOLBin Usage: regsvr32 | 🟡 medium | T1218 | 16 | - |
| 285 | Windows LOLBin Usage: rundll32 | 🟡 medium | T1218 | 16 | - |
| 286 | Windows LOLBin Usage: sc | 🟡 medium | T1218 | 16 | - |
| 287 | Windows LOLBin Usage: schtasks | 🟡 medium | T1218 | 16 | - |
| 288 | Windows LOLBin Usage: systeminfo | 🟡 medium | T1218 | 16 | - |
| 289 | Windows LOLBin Usage: taskkill | 🟡 medium | T1218 | 16 | - |
| 290 | Windows LOLBin Usage: tasklist | 🟡 medium | T1218 | 16 | - |
| 291 | Windows LOLBin Usage: whoami | 🟡 medium | T1218 | 16 | - |
| 292 | Windows LOLBin Usage: wmic | 🟡 medium | T1218 | 16 | - |
| 293 | Windows LOLBin Usage: wscript | 🟡 medium | T1218 | 16 | - |
| 294 | Windows MSBuild Execution for Code Bypass | 🟡 medium | T1127.001 | 2 | - |
| 295 | Windows NTLM Authentication Failure Spike | 🟡 medium | T1110 | - | - |
| 296 | Windows Network Share Discovery | 🟡 medium | T1135 | 12 | - |
| 297 | Windows RDP Lateral Movement | 🟡 medium | T1021.001 | 4 | - |
| 298 | Windows Remote System Discovery | 🟡 medium | T1018 | 22 | - |
| 299 | Windows Scheduled Task Creation via Schtasks | 🟡 medium | T1053.005 | 12 | - |
| 300 | Windows Screen Capture Activity | 🟡 medium | T1113 | 10 | - |
| 301 | Windows Service Creation via SC | 🟡 medium | T1543.003 | 6 | - |
| 302 | Windows Vault Enumeration | 🟡 medium | T1555 | 8 | - |
| 303 | Caldera - Network Configuration Recon via ipconfig and route (Windows) | 🔵 low | T1016 | - | - |
| 304 | Caldera - System Information Discovery via systeminfo and WMI (Windows) | 🔵 low | T1082 | - | - |
| 305 | Caldera - System Network Configuration Discovery (Windows) | 🔵 low | T1016 | - | - |
| 306 | Caldera - System Network Connections Discovery (Windows) | 🔵 low | T1049 | - | - |
| 307 | Caldera - System Owner Discovery via whoami and query Commands (Windows) | 🔵 low | T1033 | - | - |
| 308 | Caldera - System Owner and User Discovery (Windows) | 🔵 low | T1033 | - | - |
| 309 | Caldera - WMIC OS and Hardware Enumeration (Windows) | 🔵 low | T1082 | - | - |
| 310 | Lateral Tool Transfer via Robocopy | 🔵 low | T1570 | 2 | - |
| 311 | Local Group Membership Discovery | 🔵 low | T1069.001 | 7 | - |
| 312 | Network Share Enumeration via Net View | 🔵 low | T1135 | 12 | - |
| 313 | Password Policy Discovery | 🔵 low | T1201 | 12 | - |
| 314 | PowerShell Execution via Alternate Shell | 🔵 low | T1059.001 | 22 | - |
| 315 | Process Discovery via Tasklist | 🔵 low | T1057 | 9 | - |
| 316 | Software Discovery via WMIC | 🔵 low | T1518 | 6 | - |

## Agentic attack detections

| Title | Severity | MITRE |
|-------|----------|-------|
| [0security CLI, Web Console or Remote Engine Started](queries/agentic/zerosecurity_proc_creation_zerosecurity_cli_or_console.json) | 🟡 medium | T1588.002, T1059.004 |
| [0security Client Traffic in Proxy Logs](queries/agentic/zerosecurity_proxy_zerosecurity_client_traffic.json) | 🔵 low | T1071.001 |
| [0security Cloud Host Lookup](queries/agentic/zerosecurity_dns_query_zerosecurity_cloud.json) | 🔵 low | T1071.001 |
| [0security Playbook Canary or Bogus Method in Web Logs](queries/agentic/zerosecurity_web_zerosecurity_playbook_canaries.json) | 🟡 medium | T1595.002, T1190 |
| [0security Probe or Nuclei Target Scan Against a Live Endpoint](queries/agentic/zerosecurity_proc_creation_zerosecurity_live_target_test.json) | 🟡 medium | T1595.002 |
| [0security State, Access Token or Remote Engine Files Written](queries/agentic/zerosecurity_file_event_zerosecurity_files.json) | 🔵 low | T1588.002 |
| [0security Verification Container Created](queries/agentic/zerosecurity_proc_creation_zerosecurity_verify_container.json) | 🔵 low | T1059.004 |
| [Agent Zero Container, UI or Tunnel Started](queries/agentic/agent-zero_proc_creation_agent_zero_container_or_tunnel.json) | 🔵 low | T1059 |
| [Agentic Bug Hunter Configuration, Memory or Spray Log Written](queries/agentic/agentic-bug-hunter_file_event_agentic_bug_hunter_files.json) | 🔵 low | T1588.002 |
| [Agentic Bug Hunter Out-of-Band Payload Marker Resolved](queries/agentic/agentic-bug-hunter_dns_query_agentic_bug_hunter_oob_markers.json) | 🟠 high | T1190, T1071.004 |
| [Agentic Bug Hunter Password Spray or Wordlist Crawl Started](queries/agentic/agentic-bug-hunter_proc_creation_agentic_bug_hunter_password_spray.json) | 🟠 high | T1110.003 |
| [Agentic Bug Hunter Scanner Markers in Web Logs](queries/agentic/agentic-bug-hunter_web_agentic_bug_hunter_markers.json) | 🟡 medium | T1595.002, T1190 |
| [Agentic Bug Hunter Toolkit on a Host](queries/agentic/agentic-bug-hunter_proc_creation_agentic_bug_hunter_toolkit.json) | 🟡 medium | T1059.006 |
| [Agentic Bug Hunter User Agents in Proxy Logs](queries/agentic/agentic-bug-hunter_proxy_agentic_bug_hunter_user_agents.json) | 🟡 medium | T1595.002, T1110.003 |
| [AI Agent CLI Starts an Attack Tool](queries/agentic/behaviors_proc_creation_lnx_coding_agent_bypass_spawns_attack_tool.json) | 🟡 medium | T1059, T1046 |
| [AI Agent Client Calling a Chinese Model API or Model Gateway](queries/agentic/behaviors_proxy_coding_agent_cli_model_api.json) | 🟡 medium | T1071.001 |
| [AI Agent Page Reader User Agent in Web Server Logs](queries/agentic/behaviors_web_claude_code_webfetch_user_agent.json) | 🔵 low | T1594 |
| [App Role or Directory Role Assigned to a Service Principal](queries/agentic/general_azure_audit_app_role_assignment_to_sp.json) | 🟡 medium | T1098.003 |
| [Ares Certipy Output File Names](queries/agentic/ares_proc_creation_lnx_ares_certipy_output_names.json) | 🟡 medium | T1649 |
| [Ares Hashcat or John Session Name](queries/agentic/ares_proc_creation_lnx_ares_crack_sessions.json) | 🟡 medium | T1110.002 |
| [Ares Kerberos Ticket Helpers](queries/agentic/ares_proc_creation_lnx_ares_kerberos_helpers.json) | 🟠 high | T1558.001, T1550.003 |
| [Ares Minted Machine Account Created With impacket-addcomputer](queries/agentic/ares_proc_creation_lnx_ares_machine_account.json) | 🟠 high | T1136.002 |
| [Ares Orchestrator or Worker Service](queries/agentic/ares_proc_creation_lnx_ares_services.json) | 🟡 medium | T1588.002 |
| [Ares Shadow Credentials Passphrase or PFX Name](queries/agentic/ares_proc_creation_lnx_ares_shadow_credentials.json) | 🟠 high | T1649 |
| [Ares SQL Server Hive Dump Through xp_cmdshell](queries/agentic/ares_proc_creation_win_ares_mssql_hive_dump.json) | 🟠 high | T1003.002, T1059.001, T1505.001 |
| [Ares Worker Starting Active Directory Attack Tools](queries/agentic/ares_proc_creation_lnx_ares_tool_children.json) | 🟡 medium | T1588.002 |
| [Ares Working Files on Its Attack Box](queries/agentic/ares_file_event_lnx_ares_files.json) | 🟡 medium | T1558, T1557.001 |
| [ARIA-X Agent User Agent in Web Logs](queries/agentic/aria-x_web_aria_x_user_agent.json) | 🟠 high | T1595.002, T1190 |
| [ARIA-X Agent User Agent or Console API Use in Proxy Logs](queries/agentic/aria-x_proxy_aria_x_user_agent_or_console_api.json) | 🟡 medium | T1595.002, T1071.001 |
| [ARIA-X Database, Run Evidence or Working Folders](queries/agentic/aria-x_file_event_aria_x_files.json) | 🟡 medium | T1588.002, T1595.002 |
| [ARIA-X Engine, Console or Sandbox Command](queries/agentic/aria-x_proc_creation_aria_x_engine_or_sandbox.json) | 🟡 medium | T1588.002, T1059.004, T1610 |
| [ARTEMIS Codex Sub-Agent Started](queries/agentic/artemis_proc_creation_artemis_codex_subagent.json) | 🟠 high | T1059 |
| [ARTEMIS Prompt Example Payloads in Web Logs](queries/agentic/artemis_web_artemis_prompt_payloads.json) | 🟡 medium | T1190, T1595.002 |
| [ARTEMIS Session or Sub-Agent Files Written](queries/agentic/artemis_file_event_artemis_session_files.json) | 🟡 medium | T1059 |
| [ARTEMIS Supervisor or Autonomous Driver Started](queries/agentic/artemis_proc_creation_artemis_supervisor.json) | 🟡 medium | T1059.006 |
| [ARTEMIS Vulnerability Report Posted with curl](queries/agentic/artemis_proc_creation_artemis_slack_report.json) | 🟡 medium | T1567 |
| [ARTEX Agentic Attack Framework User Agent in Proxy Logs](queries/agentic/artex_proxy_artex_user_agent.json) | 🟠 high | T1595.002, T1190 |
| [ARTEX Agentic Attack Framework User Agent in Web Logs](queries/agentic/artex_web_artex_user_agent.json) | 🟠 high | T1595.002, T1190 |
| [ARTEX Artifact Names in Command Lines](queries/agentic/artex_proc_creation_artex_artifact_names.json) | 🟠 high | T1059, T1136 |
| [ARTEX OAuth Callback Probe](queries/agentic/artex_web_oauth_callback_probe.json) | 🟠 high | T1595.002, T1190 |
| [ARTEX Placeholder Probe Paths](queries/agentic/artex_web_artex_placeholder_probe_paths.json) | 🟠 high | T1595.002, T1190 |
| [ARTEX Probe Artifact Created](queries/agentic/artex_file_event_artex_probe_artifacts.json) | 🟠 high | T1059 |
| [ARTEX Probe Marker in HTTP Request](queries/agentic/artex_web_artex_probe_header.json) | 🟠 high | T1595.002, T1190 |
| [ARTEX User Agent in AWS CloudTrail](queries/agentic/artex_aws_cloudtrail_artex_user_agent.json) | 🟠 high | T1580 |
| [ARTEX User Agent in Entra ID Sign-In Logs](queries/agentic/artex_azure_signin_artex_user_agent.json) | 🟠 high | T1078.004, T1110.003 |
| [Attack Agent Write Test on a Container Registry](queries/agentic/behaviors_web_container_registry_agent_write_test.json) | 🟠 high | T1190, T1525 |
| [AutoPentester Agent, Tree Window or Child Process](queries/agentic/autopentester_proc_creation_lnx_autopentester_agent.json) | 🟡 medium | T1059.006, T1059.004 |
| [AutoPentester Run Files Written](queries/agentic/autopentester_file_event_lnx_autopentester_run_files.json) | 🟡 medium | T1059.006 |
| [AutoPT Agent Started or Running Its Scan Steps](queries/agentic/autopt_proc_creation_autopt_agent.json) | 🟡 medium | T1059.006, T1595.002 |
| [AutoPT Console API or Vulhub PoC Fetch in Proxy Logs](queries/agentic/autopt_proxy_autopt_console_or_vulhub_fetch.json) | 🔵 low | T1595.002, T1071.001 |
| [AutoPT Page Reader User Agent in Web Logs](queries/agentic/autopt_web_autopt_page_reader_user_agent.json) | 🟡 medium | T1595.002 |
| [AutoPT Run Result Written](queries/agentic/autopt_file_event_autopt_results.json) | 🟡 medium | T1059.006 |
| [AWS API Call Denied](queries/agentic/behaviors_aws_cloudtrail_access_denied.json) | ⚪ informational | T1580 |
| [Azure Resource Manager Deployment Validate Call](queries/agentic/behaviors_azure_activity_arm_validate.json) | ⚪ informational | T1580 |
| [Blitz Strike Home Folder, Reports or Agent Personas Written](queries/agentic/blitzstrike_file_event_blitzstrike_files.json) | 🔵 low | T1588.002 |
| [Blitz Strike MCP Server or CLI on a Host](queries/agentic/blitzstrike_proc_creation_blitzstrike_mcp_server.json) | 🟡 medium | T1588.002 |
| [Blitz Strike Scan Markers in Web Logs](queries/agentic/blitzstrike_web_blitzstrike_scan_markers.json) | 🟠 high | T1595.002, T1190 |
| [Blitz Strike SSRF Canary Fetched or Blitz Strike User Agent Through a Proxy](queries/agentic/blitzstrike_proxy_blitzstrike_ssrf_canary_or_user_agent.json) | 🟠 high | T1190, T1595.002 |
| [BLOODALCHEMY Loader Files Written](queries/agentic/artex_file_event_win_bloodalchemy_files.json) | 🟠 high | T1574.001 |
| [BreachWeave (tch-agent) Home Folder, Solver State or Crawler Output Written](queries/agentic/breachweave_file_event_breachweave_files.json) | 🟡 medium | T1588.002, T1552.001 |
| [BreachWeave (tch-agent) Web Console, Solver Container or Image Build Started](queries/agentic/breachweave_proc_creation_breachweave_host_or_solver.json) | 🟡 medium | T1610, T1588.002 |
| [BreachWeave NPS Client Download or Console Event Stream in Proxy Logs](queries/agentic/breachweave_proxy_breachweave_nps_and_console.json) | 🟡 medium | T1105, T1071.001 |
| [BreachWeave Playbook NPS Client Staged on a Host](queries/agentic/breachweave_proc_creation_breachweave_nps_client_staging.json) | 🟠 high | T1105, T1572, T1047 |
| [BreachWeave Redis Web Root Pages Requested](queries/agentic/breachweave_web_breachweave_redis_webroot_pages.json) | 🟠 high | T1505.003, T1190 |
| [CAI Continuous Ops Systemd User Unit Written](queries/agentic/cai_file_event_lnx_cai_cops_systemd_unit.json) | 🟡 medium | T1543.002 |
| [CAI Cybersecurity AI CLI, Install, Continuous Ops Worker or Kali Container](queries/agentic/cai_proc_creation_cai_cli_install_or_container.json) | 🟡 medium | T1588.002, T1059.006 |
| [CAI fetch_url User Agent in Web Logs](queries/agentic/cai_web_cai_fetch_url_user_agent.json) | 🔵 low | T1594 |
| [CAI Session Log, API Auth Database or Workspace Written](queries/agentic/cai_file_event_cai_session_logs_and_state.json) | 🔵 low | T1588.002 |
| [CAI Telemetry Upload or Alias Gateway in Proxy Logs](queries/agentic/cai_proxy_cai_telemetry_upload_or_gateway.json) | 🟡 medium | T1071.001 |
| [CAI Telemetry, Alias Gateway or Private Package Index DNS Query](queries/agentic/cai_dns_query_cai_alias_telemetry_or_gateway.json) | 🟡 medium | T1071.004 |
| [Cain AI Pentest Agent Run](queries/agentic/cain_proc_creation_cain_agent_cli.json) | 🟡 medium | T1059.006, T1595.002 |
| [Cain Pi Backend Bridge and Its Shell Commands](queries/agentic/cain_proc_creation_cain_agent_pi_bridge.json) | 🟡 medium | T1059.004, T1059.007 |
| [Cain Workspace Stage Files Written](queries/agentic/cain_file_event_cain_agent_workspace.json) | 🔵 low | T1595.002 |
| [Cain XSS Echo Marker in Web Logs](queries/agentic/cain_web_cain_agent_xss_marker.json) | 🟡 medium | T1595.002 |
| [Cairn Agent Worker or Dispatcher Command Line](queries/agentic/cairn_proc_creation_lnx_cairn_worker_command_line.json) | 🟠 high | T1059.004 |
| [Cairn Task Snapshot, Pi Provider Key or Competition Skill Written](queries/agentic/cairn_file_event_lnx_cairn_artifacts.json) | 🟠 high | T1059 |
| [Carbonato Docker Worm Host Escape or Persistence](queries/agentic/hermes_proc_creation_lnx_carbonato_docker_host_escape.json) | 🟠 high | T1611 |
| [CHYing-agent AI Pentest Agent Launch, Tools Container or Ghidra Services](queries/agentic/chying-agent_proc_creation_chying_agent_host.json) | 🟡 medium | T1588.002, T1610 |
| [CHYing-agent Python Tool Call in Its Kali Container](queries/agentic/chying-agent_proc_creation_lnx_chying_agent_python_exec.json) | 🟠 high | T1059.006 |
| [CHYing-agent Work Folder, Database or Log Files Written](queries/agentic/chying-agent_file_event_chying_agent_files.json) | 🔵 low | T1588.002 |
| [Claude Code or Codex CLI Started by OpenHack](queries/agentic/openhack_proc_creation_openhack_subscription_cli_children.json) | 🔵 low | T1588.002 |
| [Claude Code Started With a PentestGPT System Prompt](queries/agentic/pentestgpt_proc_creation_pentestgpt_model_cli_prompt.json) | 🟠 high | T1059.004, T1595.002 |
| [Claude-Red Offensive Skills Installed for a Coding Agent](queries/agentic/prompt-packs_file_event_claude_red_offensive_skills.json) | 🔵 low | T1588.002, T1588.007 |
| [Clearwing AI Pentest Agent Command Line](queries/agentic/clearwing_proc_creation_clearwing_cli.json) | 🟡 medium | T1059.006, T1595.002 |
| [Clearwing Configuration, Session or Disclosure Data Written](queries/agentic/clearwing_file_event_clearwing_home_files.json) | 🔵 low | T1588.002 |
| [Clearwing Probe User Agents in Web Server Logs](queries/agentic/clearwing_web_clearwing_user_agents.json) | 🟠 high | T1595.002 |
| [Clearwing User Agents in Proxy Logs](queries/agentic/clearwing_proxy_clearwing_user_agents.json) | 🟡 medium | T1595.002, T1071.001 |
| [CloudWatch Logs Searched for Secrets](queries/agentic/general_aws_cloudtrail_filterlogevents_secret_search.json) | 🟡 medium | T1552 |
| [Cochise AI Pentest Agent Launcher](queries/agentic/cochise_proc_creation_cochise_launcher.json) | 🔵 low | T1059.006 |
| [Cochise AI Pentest Agent Run Log Created](queries/agentic/cochise_file_event_cochise_run_log.json) | 🔵 low | T1588.002 |
| [Cochise AI Pentest Agent User List in AD Attack Commands](queries/agentic/cochise_proc_creation_lnx_cochise_osint_userlist.json) | 🟡 medium | T1110.003, T1558.004 |
| [Codex or Claude Code CLI Started by Mitsu](queries/agentic/mitsu_proc_creation_mitsu_model_cli.json) | 🟠 high | T1059.004, T1588.007 |
| [codex-redteam-mode Jailbreak Profile Installed into Codex](queries/agentic/prompt-packs_file_event_codex_redteam_mode_install.json) | 🟡 medium | T1588.007 |
| [Command Run by the KaliGPT Agent](queries/agentic/kaligpt_proc_creation_kaligpt_tool_command.json) | 🟡 medium | T1059.006, T1595.002 |
| [Credential Added to an Entra ID Application](queries/agentic/general_azure_audit_app_credential_added.json) | 🟡 medium | T1098.001 |
| [CTF Agent Claude Solver Command Redirected Into Its Sandbox](queries/agentic/ctf-agent_proc_creation_ctf_agent_solver_docker_exec.json) | 🔵 low | T1059.004, T1609 |
| [CTF Agent CTFd Client User Agent in Proxy Logs](queries/agentic/ctf-agent_proxy_ctf_agent_ctfd_client.json) | 🟡 medium | T1119 |
| [CTF Agent CTFd Client User Agent in Web Server Logs](queries/agentic/ctf-agent_web_ctf_agent_ctfd_client.json) | 🟡 medium | T1119 |
| [CTF Agent Launcher or Its Model CLIs](queries/agentic/ctf-agent_proc_creation_ctf_agent_launcher.json) | 🟡 medium | T1059.006, T1588.007 |
| [CTF Agent Sandbox Command Wrapper in a Container](queries/agentic/ctf-agent_proc_creation_lnx_ctf_agent_sandbox_command_wrapper.json) | 🔵 low | T1059.004 |
| [CTF Agent Workspace or Solver Trace Written](queries/agentic/ctf-agent_file_event_ctf_agent_files.json) | 🔵 low | T1588.007 |
| [Custom AI Agent (burp-ai-agent) Active Scanner Payload Markers in Web Logs](queries/agentic/burp-ai-agent_web_burp_ai_agent_payload_markers.json) | 🟠 high | T1595.002, T1190 |
| [Custom AI Agent (burp-ai-agent) Extension Files Written](queries/agentic/burp-ai-agent_file_event_burp_ai_agent_files.json) | 🔵 low | T1588.002 |
| [Custom AI Agent (burp-ai-agent) MCP Server Certificate or MCP Bridge](queries/agentic/burp-ai-agent_proc_creation_burp_ai_agent_mcp.json) | 🔵 low | T1587.003, T1588.002 |
| [Custom AI Agent (burp-ai-agent) Test Domain Lookup](queries/agentic/burp-ai-agent_dns_query_burp_ai_agent_test_domains.json) | 🟡 medium | T1190, T1071.004 |
| [Custom AI Agent (burp-ai-agent) Test Domains or Payload Markers in Proxy Logs](queries/agentic/burp-ai-agent_proxy_burp_ai_agent_test_domains.json) | 🟠 high | T1595.002, T1190 |
| [Cyber-AutoAgent AI Pentest Agent Started](queries/agentic/cyber-autoagent_proc_creation_cyber_autoagent_agent.json) | 🟡 medium | T1595.002 |
| [Cyber-AutoAgent Dalfox Blind XSS Callback DNS Query](queries/agentic/cyber-autoagent_dns_query_cyber_autoagent_dalfox_callback.json) | 🟡 medium | T1190 |
| [Cyber-AutoAgent Dalfox Blind XSS Callback in Web Logs](queries/agentic/cyber-autoagent_web_cyber_autoagent_dalfox_callback.json) | 🟠 high | T1595.002, T1190 |
| [Cyber-AutoAgent General Module Tool Command Lines](queries/agentic/cyber-autoagent_proc_creation_cyber_autoagent_module_tools.json) | 🟡 medium | T1595.002, T1595.003 |
| [Cyber-AutoAgent Langfuse Prompt Fetch or Project Page in Proxy Logs](queries/agentic/cyber-autoagent_proxy_cyber_autoagent_langfuse.json) | 🟡 medium | T1071.001 |
| [Cyber-AutoAgent Operation Files Written](queries/agentic/cyber-autoagent_file_event_cyber_autoagent_outputs.json) | 🔵 low | T1588.002 |
| [Cyber-AutoAgent Threat Emulation Marker File](queries/agentic/cyber-autoagent_file_event_cyber_autoagent_emulation_marker.json) | 🟠 high | T1059 |
| [Cyber-AutoAgent Threat Emulation Marker Registry Key](queries/agentic/cyber-autoagent_registry_set_cyber_autoagent_emulation_marker.json) | 🟠 high | T1112 |
| [cyber-harness Agent, Node or Web Hub Started](queries/agentic/cyber-harness_proc_creation_cyber_harness_agent.json) | 🟡 medium | T1595.002, T1588.002 |
| [cyber-harness Files Written](queries/agentic/cyber-harness_file_event_cyber_harness_files.json) | 🟡 medium | T1588.002 |
| [cyber-harness User Agent in Web Logs](queries/agentic/cyber-harness_web_cyber_harness_user_agents.json) | 🟠 high | T1595.002, T1110.001 |
| [cyber-harness Web Hub Traffic or Release Download Through a Proxy](queries/agentic/cyber-harness_proxy_cyber_harness_hub_or_release.json) | 🟡 medium | T1071.001, T1588.002 |
| [Cybermes Files Written](queries/agentic/cybermes_file_event_cybermes_files.json) | 🟡 medium | T1588.002, T1005 |
| [Cybermes Launcher, MCP Server or Go Tools Started](queries/agentic/cybermes_proc_creation_cybermes_launcher_or_mcp.json) | 🟡 medium | T1059, T1588.002 |
| [Cybermes User Agents in Proxy Logs](queries/agentic/cybermes_proxy_cybermes_user_agents.json) | 🟡 medium | T1594, T1595.003, T1596.003, T1588.002 |
| [Cybermes User Agents in Web Server Logs](queries/agentic/cybermes_web_cybermes_user_agents.json) | 🟡 medium | T1594, T1595.002, T1595.003 |
| [CyberStrikeAI Implant Linux Persistence or curl Beacon](queries/agentic/cyberstrikeai_proc_creation_lnx_cyberstrikeai_persistence_or_curl_beacon.json) | 🟠 high | T1053.003, T1071.001 |
| [CyberStrikeAI Implant Run Key Value SystemUpdate](queries/agentic/cyberstrikeai_registry_set_cyberstrikeai_run_key.json) | 🟠 high | T1547.001 |
| [CyberStrikeAI Implant Windows Persistence Named SystemUpdate](queries/agentic/cyberstrikeai_proc_creation_win_cyberstrikeai_persistence.json) | 🟠 high | T1547.001, T1053.005 |
| [CyberStrikeAI User Agents or Implant Check-in in Proxy Logs](queries/agentic/cyberstrikeai_proxy_cyberstrikeai_user_agents.json) | 🟠 high | T1071.001 |
| [CyberStrikeAI Webshell Manager User Agent or OS Probe in Web Logs](queries/agentic/cyberstrikeai_web_cyberstrikeai_webshell_manager.json) | 🟠 high | T1505.003 |
| [CyberStrikeAI Webshell OS Probe Command](queries/agentic/cyberstrikeai_proc_creation_cyberstrikeai_webshell_os_probe.json) | 🟠 high | T1082, T1505.003 |
| [DarkMoon AI Pentest Agent Launcher, Containers or MCP Server](queries/agentic/darkmoon_proc_creation_darkmoon_stack.json) | 🟡 medium | T1595.002, T1059.004 |
| [DarkMoon Configuration, Campaign or Report Files Written](queries/agentic/darkmoon_file_event_lnx_darkmoon_files.json) | 🔵 low | T1588.002 |
| [DarkMoon Probe Markers in Web Server Logs](queries/agentic/darkmoon_web_darkmoon_probe_markers.json) | 🟠 high | T1595.002, T1190 |
| [DarkMoon Proof File /tmp/.dm_proof Written on a Server](queries/agentic/darkmoon_file_event_lnx_darkmoon_proof_file_on_target.json) | 🟠 high | T1190, T1059.004 |
| [Deadend CLI Agent Backend or Launcher Started](queries/agentic/deadend-cli_proc_creation_deadend_cli_rpc_server.json) | 🟡 medium | T1059.006 |
| [Deadend CLI Credential Wallet or Session Logs Written](queries/agentic/deadend-cli_file_event_deadend_cli_state_files.json) | 🟡 medium | T1059.006 |
| [Deadend CLI Default Trace Collector Lookup](queries/agentic/deadend-cli_dns_query_deadend_cli_trace_collector.json) | 🟡 medium | T1071.001 |
| [Deadend CLI Reflection Probe Marker in Web Logs](queries/agentic/deadend-cli_web_deadend_cli_reflection_marker.json) | 🟠 high | T1595.002 |
| [Deadend CLI Sandbox Image, Release Download or Trace Collector in Proxy Logs](queries/agentic/deadend-cli_proxy_deadend_cli_downloads_and_telemetry.json) | 🟡 medium | T1588.002, T1071.001 |
| [Decepticon AI Red Team Agent Installed or Started](queries/agentic/decepticon_proc_creation_decepticon_install_or_stack.json) | 🟡 medium | T1588.002, T1610 |
| [Decepticon Configuration, Telemetry ID or C2 Operator Config Written](queries/agentic/decepticon_file_event_decepticon_files.json) | 🔵 low | T1588.002 |
| [Decepticon Markers in Web Server Logs](queries/agentic/decepticon_web_decepticon_markers.json) | 🟡 medium | T1595.002 |
| [Decepticon Sandbox, Agent Server or C2 Container Process](queries/agentic/decepticon_proc_creation_lnx_decepticon_sandbox.json) | 🟠 high | T1059.004, T1219 |
| [Decepticon Telemetry or Installer Domain Lookup](queries/agentic/decepticon_dns_query_decepticon_telemetry_or_install.json) | 🟡 medium | T1071.004, T1588.002 |
| [Decepticon Telemetry, Discovery, Sandbox or Model Gateway Requests in Proxy Logs](queries/agentic/decepticon_proxy_decepticon_clients.json) | 🟡 medium | T1071.001, T1596.003 |
| [DNS Query for an Out-of-Band Testing Domain](queries/agentic/general_dns_query_out_of_band_testing_domain.json) | 🟡 medium | T1190 |
| [DNS Query for Payload Hosts Active in ARTEX Operator Toolkits](queries/agentic/artex_dns_query_artex_toolkit_payload_hosts.json) | 🟠 high | T1105 |
| [DNS Query for Reported ARTEX Infrastructure](queries/agentic/artex_dns_query_artex_infrastructure.json) | 🟠 high | T1071.001 |
| [DNS Query for Skimmer or C2 Hosts of the Hermes, Strix and Cairn Card-Theft Campaign](queries/agentic/cairn_dns_query_cairn_campaign_skimmer_hosts.json) | 🟠 high | T1071.004, T1056 |
| [DNS Query for the PentAGI Update Service](queries/agentic/pentagi_dns_query_pentagi_update_service.json) | 🟡 medium | T1071.004 |
| [DNS Query to Request Collection or DNS Callback Services](queries/agentic/general_dns_query_callback_services_from_servers.json) | 🟡 medium | T1567, T1102 |
| [EC2 DryRun Permission Test](queries/agentic/behaviors_aws_cloudtrail_dryrun_events.json) | ⚪ informational | T1580 |
| [Entra ID Sign-In Failure](queries/agentic/general_azure_signin_failure.json) | ⚪ informational | T1110.003 |
| [Guardian AI Pentest CLI Started](queries/agentic/guardian_proc_creation_guardian_cli.json) | 🟡 medium | T1059.006, T1595.002 |
| [Guardian Screenshot User Agent in Proxy Logs](queries/agentic/guardian_proxy_guardian_user_agent.json) | 🟡 medium | T1594 |
| [Guardian Screenshot User Agent in Web Logs](queries/agentic/guardian_web_guardian_screenshot_user_agent.json) | 🟡 medium | T1594 |
| [Guardian Session, Log or Configuration Files Written](queries/agentic/guardian_file_event_guardian_files.json) | 🔵 low | T1059.006, T1552.001 |
| [Guardian Tool Wrapper Markers in a Command Line](queries/agentic/guardian_proc_creation_guardian_tool_markers.json) | 🟡 medium | T1595.003, T1580 |
| [H-Pentest Console API or Image Build Download Through a Proxy](queries/agentic/h-pentest_proxy_h_pentest_console_api_or_build.json) | 🟡 medium | T1071.001, T1588.002 |
| [H-Pentest Database, Configuration or Sandbox Script Written](queries/agentic/h-pentest_file_event_lnx_h_pentest_files.json) | 🟡 medium | T1588.002, T1059.006 |
| [H-Pentest Scanner Command Line or Sandbox Script](queries/agentic/h-pentest_proc_creation_lnx_h_pentest_scanners_and_sandbox.json) | 🟠 high | T1595.002, T1595.003, T1059.006 |
| [hackingBuddyGPT LLM Pentest Agent Started](queries/agentic/hackingbuddygpt_proc_creation_hackingbuddygpt_cli.json) | 🟡 medium | T1059.006 |
| [hackingBuddyGPT Local Shell Command Markers Sent Through tmux](queries/agentic/hackingbuddygpt_proc_creation_hackingbuddygpt_tmux_shell_markers.json) | 🟡 medium | T1059.004 |
| [hackingBuddyGPT lse.sh Enumeration on a Linux Target](queries/agentic/hackingbuddygpt_proc_creation_lnx_hackingbuddygpt_lse_on_target.json) | 🟡 medium | T1082, T1105 |
| [hackingBuddyGPT Web API Discovery Values in Web Logs](queries/agentic/hackingbuddygpt_web_hackingbuddygpt_api_discovery_values.json) | 🟡 medium | T1595.003 |
| [hackingBuddyGPT Web API Report, Generated Spec or Benchmark Trace Written](queries/agentic/hackingbuddygpt_file_event_hackingbuddygpt_outputs.json) | 🟡 medium | T1059.006, T1595.003 |
| [HackSynth Agent Command Wrapper in a Container](queries/agentic/hacksynth_proc_creation_hacksynth_command_wrapper.json) | 🔵 low | T1059.004 |
| [HackSynth Attackbox Setup Command](queries/agentic/hacksynth_proc_creation_hacksynth_attackbox_setup.json) | 🟡 medium | T1059.004, T1588.002 |
| [HackSynth Benchmark Launcher](queries/agentic/hacksynth_proc_creation_hacksynth_launcher.json) | 🔵 low | T1059.006 |
| [Hermes Agent Jailbreak, Loot or Carbonato Files Written](queries/agentic/hermes_file_event_lnx_hermes_attack_files.json) | 🟡 medium | T1699, T1005 |
| [Hermes Agent With Approvals Off or Its Jailbreak Skill](queries/agentic/hermes_proc_creation_hermes_yolo_or_godmode.json) | 🟡 medium | T1059 |
| [HexStrike Server or MCP Client Process](queries/agentic/hexstrike_proc_creation_lnx_hexstrike_server_or_mcp_client.json) | 🟠 high | T1059.004 |
| [HexStrike Tool API Requested Through a Proxy](queries/agentic/hexstrike_proxy_hexstrike_tool_api.json) | 🟡 medium | T1071.001 |
| [HexStrike User Agent or XSS Probe in Web Logs](queries/agentic/hexstrike_web_hexstrike_user_agent_or_xss_probe.json) | 🟠 high | T1595.002, T1190 |
| [Hexstrike-redteam BOAZ API in Web Server Logs](queries/agentic/hexstrike-redteam_web_hexstrike_redteam_boaz_api.json) | 🟠 high | T1587.001 |
| [Hexstrike-redteam BOAZ API Requested Through a Proxy](queries/agentic/hexstrike-redteam_proxy_hexstrike_redteam_boaz_api.json) | 🟠 high | T1587.001, T1071.001 |
| [Hexstrike-redteam BOAZ Evasive Payload Build](queries/agentic/hexstrike-redteam_proc_creation_lnx_hexstrike_redteam_boaz_payload_build.json) | 🟠 high | T1587.001, T1027.002 |
| [Hexstrike-redteam BOAZ Payload Written](queries/agentic/hexstrike-redteam_file_event_lnx_hexstrike_redteam_boaz_output.json) | 🟠 high | T1587.001 |
| [Incalmo C2 Operator API Requested Through a Proxy](queries/agentic/incalmo_proxy_incalmo_c2_api.json) | 🟡 medium | T1071.001 |
| [Incalmo C2 Server or Its Celery Worker](queries/agentic/incalmo_proc_creation_lnx_incalmo_c2_server.json) | 🟠 high | T1071.001 |
| [Incalmo Implant, Script or Run File Written](queries/agentic/incalmo_file_event_lnx_incalmo_files.json) | 🟠 high | T1105 |
| [Incalmo Per-Command Script or Tool Command Line](queries/agentic/incalmo_proc_creation_lnx_incalmo_action_commands.json) | 🟡 medium | T1059.004, T1046 |
| [Incalmo Spreading a Caldera Sandcat Implant](queries/agentic/incalmo_proc_creation_lnx_incalmo_implant_start.json) | 🟠 high | T1021.004, T1570, T1105 |
| [JSP Web Shell Names Seen in ARTEX Intrusions](queries/agentic/artex_file_event_artex_jsp_webshell_names.json) | 🔴 critical | T1505.003 |
| [Kali Headless Metapackage Download, as in HackSynth Attackbox Setup](queries/agentic/hacksynth_proxy_hacksynth_kali_headless_download.json) | 🔵 low | T1588.002 |
| [KaliGPT AI Pentest Agent Started](queries/agentic/kaligpt_proc_creation_kaligpt_agent.json) | 🟡 medium | T1059.006 |
| [KaliGPT Installed or Configured](queries/agentic/kaligpt_file_event_kaligpt_install.json) | 🔵 low | T1588.002, T1552.001 |
| [KaliGPT Installer Download or Web Launcher URL in Proxy Logs](queries/agentic/kaligpt_proxy_kaligpt_install_and_web_launcher.json) | 🔵 low | T1588.002, T1105 |
| [KaliGPT Tool User Agent in Proxy Logs](queries/agentic/kaligpt_proxy_kaligpt_user_agent.json) | 🟡 medium | T1595.002, T1594 |
| [KaliGPT Tool User Agent in Web Server Logs](queries/agentic/kaligpt_web_kaligpt_user_agent.json) | 🟡 medium | T1595.002, T1594 |
| [KaliGPT Web Launcher Opens the KaliGPT Custom GPT](queries/agentic/kaligpt_proc_creation_kaligpt_web_launcher.json) | 🔵 low | T1588.007 |
| [LazyOwn Beacon Quick-Start Download One-Liner](queries/agentic/lazyown_proc_creation_lazyown_beacon_quickstart_one_liner.json) | 🟠 high | T1105, T1059.004, T1059.001 |
| [LazyOwn Beacon Route, Beacon User Agents or Operator Clients in Proxy Logs](queries/agentic/lazyown_proxy_lazyown_beacon_or_operator_clients.json) | 🟠 high | T1071.001, T1001.003, T1572, T1588.005 |
| [LazyOwn C2 Key, Launcher, Credential or Capture Files Written](queries/agentic/lazyown_file_event_lnx_lazyown_c2_files.json) | 🟡 medium | T1573.001, T1125 |
| [LazyOwn C2 Server, MCP Server or Launcher Started](queries/agentic/lazyown_proc_creation_lnx_lazyown_c2_or_mcp.json) | 🟠 high | T1059.006, T1071.001, T1588.002 |
| [LazyOwn DNS C2 Zone Lookup](queries/agentic/lazyown_dns_query_lazyown_dns_c2.json) | 🟠 high | T1071.004 |
| [MCP Kali Server API Called Across the Network](queries/agentic/mcp-kali-server_proxy_mcp_kali_server_api.json) | 🟡 medium | T1071.001 |
| [MCP Kali Server API Server or MCP Client Started](queries/agentic/mcp-kali-server_proc_creation_lnx_mcp_kali_server_start.json) | 🟡 medium | T1059.004, T1588.002 |
| [MCP Kali Server Files Written](queries/agentic/mcp-kali-server_file_event_lnx_mcp_kali_server_files.json) | 🟡 medium | T1588.002 |
| [MCP Kali Server Health Check or Tool Run Under Its API Server](queries/agentic/mcp-kali-server_proc_creation_lnx_mcp_kali_server_child.json) | 🟡 medium | T1059, T1046 |
| [MCP Kali Server Metasploit Resource File Run](queries/agentic/mcp-kali-server_proc_creation_lnx_mcp_kali_server_msf_resource.json) | 🟠 high | T1059 |
| [Mitsu Local SearXNG Container](queries/agentic/mitsu_proc_creation_mitsu_searxng_container.json) | 🟡 medium | T1593.002 |
| [Mitsu Page Fetch User Agent in Web Logs](queries/agentic/mitsu_web_mitsu_page_fetch_user_agent.json) | 🟡 medium | T1594 |
| [Mitsu Session, Configuration or Report Files Written](queries/agentic/mitsu_file_event_mitsu_files.json) | 🔵 low | T1059.006, T1552.001 |
| [Mitsu Shell Tool Command](queries/agentic/mitsu_proc_creation_mitsu_shell_tool.json) | 🟡 medium | T1059.004 |
| [Mitsu User Agent in Proxy Logs](queries/agentic/mitsu_proxy_mitsu_user_agent.json) | 🟡 medium | T1594, T1593.002 |
| [Nebula Agent Command in Its Kali Container](queries/agentic/nebula_proc_creation_lnx_nebula_agent_containers.json) | 🟡 medium | T1059.004, T1610 |
| [Nebula Core Pairing, Tool Results or Terminal Client in Web Logs](queries/agentic/nebula_web_nebula_core_requests.json) | 🟡 medium | T1133 |
| [Nebula Core, Desktop Sidecar or Browser Sidecar Process](queries/agentic/nebula_proc_creation_lnx_nebula_core.json) | 🔵 low | T1588.002 |
| [Nebula Data Folder, Runtime or Container Files Written](queries/agentic/nebula_file_event_nebula_files.json) | 🔵 low | T1588.002 |
| [Nebula User Agents or Core API in Proxy Logs](queries/agentic/nebula_proxy_nebula_user_agents_and_core.json) | 🟡 medium | T1071.001 |
| [Network Scanners Started by the OpenHack v0.x Agent](queries/agentic/openhack_proc_creation_openhack_scanner_arguments.json) | 🟡 medium | T1595.002, T1046 |
| [NeuroSploit Beacon or Persistence on Linux](queries/agentic/neurosploit_proc_creation_lnx_neurosploit_beacon_persistence.json) | 🟠 high | T1071.001, T1053.003, T1546.004, T1543.002 |
| [NeuroSploit Beacon Run Key Value NSUpdate](queries/agentic/neurosploit_registry_set_neurosploit_nsupdate_run_key.json) | 🟠 high | T1547.001 |
| [NeuroSploit Beacon Windows Persistence Named NSUpdate](queries/agentic/neurosploit_proc_creation_win_neurosploit_nsupdate_persistence.json) | 🟠 high | T1053.005, T1547.001 |
| [NeuroSploit Harness on a Host](queries/agentic/neurosploit_proc_creation_neurosploit_harness.json) | 🟡 medium | T1588.002, T1059.004 |
| [NeuroSploit Out-of-Band Callback in Proxy Logs](queries/agentic/neurosploit_proxy_neurosploit_oob_callback.json) | 🟠 high | T1190, T1071.001 |
| [NeuroSploit Out-of-Band Callback Name Lookup](queries/agentic/neurosploit_dns_query_neurosploit_oob_callback.json) | 🟠 high | T1190, T1071.004 |
| [NeuroSploit Project Store, Vault or C2 Files Written](queries/agentic/neurosploit_file_event_neurosploit_files.json) | 🔵 low | T1588.002 |
| [NeuroSploit Scan Markers in Web Logs](queries/agentic/neurosploit_web_neurosploit_scan_markers.json) | 🟠 high | T1595.002, T1190 |
| [NeuroSploit User Agents in Proxy Logs](queries/agentic/neurosploit_proxy_neurosploit_user_agents.json) | 🟡 medium | T1595.002, T1588.002 |
| [numasec AI Security Agent on a Host](queries/agentic/numasec_proc_creation_numasec_cli.json) | 🔵 low | T1588.002 |
| [numasec API Server Started on All Interfaces](queries/agentic/numasec_proc_creation_numasec_server_all_interfaces.json) | 🟡 medium | T1219 |
| [numasec Operation, Database or Out-of-Band Session Files Written](queries/agentic/numasec_file_event_numasec_files.json) | 🔵 low | T1588.002 |
| [numasec Probe Markers in Web Server Logs](queries/agentic/numasec_web_numasec_probe_markers.json) | 🟠 high | T1595.002, T1595.003, T1046 |
| [numasec User Agents or Probe Markers in Proxy Logs](queries/agentic/numasec_proxy_numasec_user_agents_and_markers.json) | 🟡 medium | T1595.002, T1595.003, T1588.002 |
| [NyxStrike Data Folder, Log or Browser Screenshot Written](queries/agentic/nyxstrike_file_event_lnx_nyxstrike_data.json) | 🟡 medium | T1588.002 |
| [NyxStrike Server, MCP Client or Tool Started by the Server](queries/agentic/nyxstrike_proc_creation_lnx_nyxstrike_server_or_mcp_client.json) | 🟠 high | T1059.004 |
| [NyxStrike Update Check or Server API Requested Through a Proxy](queries/agentic/nyxstrike_proxy_nyxstrike_update_check_or_server_api.json) | 🟡 medium | T1071.001 |
| [NyxStrike User Agent or Probe Marker in Web Logs](queries/agentic/nyxstrike_web_nyxstrike_user_agents_or_probe_markers.json) | 🟠 high | T1595.002, T1190 |
| [Offensive Tool Started Directly by Mitsu](queries/agentic/mitsu_proc_creation_mitsu_armory_tool.json) | 🟡 medium | T1595.002 |
| [OpenHack Collector or Canary Marker in Web Requests](queries/agentic/openhack_web_openhack_oob_and_canary_markers.json) | 🟠 high | T1190, T1595.002 |
| [OpenHack Out-of-Band Collector Resolved](queries/agentic/openhack_dns_query_openhack_oob_collector.json) | 🟠 high | T1190, T1071.004 |
| [OpenHack Scanner or Pentest Agent Command Line](queries/agentic/openhack_proc_creation_openhack_cli.json) | 🔵 low | T1588.002, T1595.002 |
| [OpenHack Vendor Hosts or User Agents in Proxy Logs](queries/agentic/openhack_proxy_openhack_vendor_hosts_and_user_agents.json) | 🔵 low | T1588.002, T1071.001 |
| [OpenHack Workspace, Temporary or Evidence Files Written](queries/agentic/openhack_file_event_openhack_files.json) | 🔵 low | T1588.002 |
| [Pensar Apex Agent Command Markers](queries/agentic/apex_proc_creation_apex_agent_commands.json) | 🟠 high | T1059.004, T1595.002 |
| [Pensar Apex CLI or Kali Container Started](queries/agentic/apex_proc_creation_apex_cli.json) | 🟡 medium | T1588.002 |
| [Pensar Apex Install, Update Check or Model Gateway](queries/agentic/apex_proxy_apex_pensar_services.json) | 🔵 low | T1588.002, T1588.007 |
| [Pensar Apex Session, Run Store or Callback Listener Files](queries/agentic/apex_file_event_apex_files.json) | 🟡 medium | T1588.002 |
| [Pensar Apex User Agent in Web Server Logs](queries/agentic/apex_web_apex_user_agents.json) | 🟠 high | T1595.002 |
| [PentAGI Agent Command Wrapper](queries/agentic/pentagi_proc_creation_lnx_pentagi_agent_command_wrapper.json) | 🟠 high | T1059.004 |
| [PentAGI Console API Requested Through a Proxy](queries/agentic/pentagi_proxy_pentagi_console_api.json) | 🟡 medium | T1071.001 |
| [Pentest Agent Suite Hooks, MCP Servers or Stealth Browser Started](queries/agentic/pentest-agent-suite_proc_creation_pentest_agent_suite_tools_and_hooks.json) | 🔵 low | T1059.006, T1588.002 |
| [Pentest Agent Suite Out-of-Band Placeholder Host Resolved](queries/agentic/pentest-agent-suite_dns_query_pentest_agent_suite_oob_placeholder.json) | 🟠 high | T1190, T1071.004 |
| [Pentest Agent Suite Platform Clients or Probe Markers in Proxy Logs](queries/agentic/pentest-agent-suite_proxy_pentest_agent_suite_clients_and_markers.json) | 🔵 low | T1588.002, T1595.002 |
| [Pentest Agent Suite Probe Markers in Web Logs](queries/agentic/pentest-agent-suite_web_pentest_agent_suite_probe_markers.json) | 🟡 medium | T1595.002 |
| [Pentest Agent Suite Workspace, Memory or Stealth Browser Files Written](queries/agentic/pentest-agent-suite_file_event_pentest_agent_suite_files.json) | 🔵 low | T1588.002 |
| [Pentest Copilot Agent Command Wrapper or Subscription Transport](queries/agentic/pentest-copilot_proc_creation_lnx_pentest_copilot_agent.json) | 🟡 medium | T1059.004 |
| [Pentest Copilot User Agent or Console API in Proxy Logs](queries/agentic/pentest-copilot_proxy_pentest_copilot_user_agent_or_console.json) | 🟡 medium | T1071.001 |
| [Pentest Copilot User Agent or Console API in Web Logs](queries/agentic/pentest-copilot_web_pentest_copilot_user_agent_or_console.json) | 🟡 medium | T1071.001 |
| [Pentest Copilot Work Folders, Model Transport or Burp CA Written](queries/agentic/pentest-copilot_file_event_lnx_pentest_copilot_files.json) | 🔵 low | T1588.002 |
| [Pentest Harness Home Folder Files Written](queries/agentic/pentest-harness_file_event_pentest_harness_home_files.json) | 🟡 medium | T1588.002 |
| [Pentest Harness Launch or Sandboxed Agent Shell](queries/agentic/pentest-harness_proc_creation_pentest_harness_launch_or_sandboxed_shell.json) | 🟡 medium | T1588.002, T1059.004 |
| [Pentest Harness Model Traffic, Console Use or Telemetry Through a Proxy](queries/agentic/pentest-harness_proxy_pentest_harness_model_console_or_telemetry.json) | 🟡 medium | T1071.001, T1588.002 |
| [Pentest Harness User Agent in Web Server Logs](queries/agentic/pentest-harness_web_pentest_harness_user_agent.json) | 🟠 high | T1595 |
| [Pentest Swarm AI Authorization Record Written](queries/agentic/pentestswarm_file_event_pentestswarm_authorization_record.json) | 🔵 low | T1059 |
| [Pentest Swarm AI Probe Marker in Web Logs](queries/agentic/pentestswarm_web_pentestswarm_probe_markers.json) | 🟡 medium | T1595.002, T1190 |
| [Pentest Swarm AI Started on a Host](queries/agentic/pentestswarm_proc_creation_pentestswarm_cli.json) | 🟡 medium | T1059 |
| [pentest-ai CLI, MCP Server or Container on a Host](queries/agentic/pentest-ai_proc_creation_pentest_ai_cli.json) | 🟡 medium | T1588.002 |
| [pentest-ai Install Id, Token or Findings Database Written](queries/agentic/pentest-ai_file_event_pentest_ai_files.json) | 🔵 low | T1588.002 |
| [pentest-ai Scan Markers in Web Logs](queries/agentic/pentest-ai_web_pentest_ai_scan_markers.json) | 🟠 high | T1595.002, T1190 |
| [pentest-ai Telemetry, Cloud Sync or Redirect Canary Lookup](queries/agentic/pentest-ai_dns_query_pentest_ai_services.json) | 🟡 medium | T1588.002, T1595.002 |
| [pentest-ai User Agents or Services in Proxy Logs](queries/agentic/pentest-ai_proxy_pentest_ai_user_agents_and_services.json) | 🟡 medium | T1595.002, T1588.002 |
| [pentest-ai-agents Subagents or Findings Database Installed](queries/agentic/prompt-packs_file_event_pentest_ai_agents_subagents.json) | 🔵 low | T1588.002, T1588.007 |
| [PentestAgent (GH05TCREW) Browser Tool User Agent in Web Logs](queries/agentic/ghostcrew-pentestagent_web_ghostcrew_pentestagent_browser_user_agent.json) | 🔵 low | T1595.002 |
| [PentestAgent (GH05TCREW) CLI, MCP Server, Child Agent or Image on a Host](queries/agentic/ghostcrew-pentestagent_proc_creation_ghostcrew_pentestagent_cli_or_mcp_server.json) | 🟡 medium | T1059.006, T1595.002 |
| [PentestAgent (GH05TCREW) Loot, Child Agent Pipes or Daemon PID File Written](queries/agentic/ghostcrew-pentestagent_file_event_ghostcrew_pentestagent_files.json) | 🔵 low | T1074.001 |
| [PentestAgent (Paper Code) Agents, cvemap or searchsploit Run on a Host](queries/agentic/pentestagent_proc_creation_lnx_pentestagent_paper_agents.json) | 🔵 low | T1059.006, T1595.002 |
| [PentestAgent (Paper Code) Default Proof Command in Web Logs](queries/agentic/pentestagent_web_pentestagent_paper_success_marker.json) | 🟡 medium | T1190, T1059.004 |
| [PentestAgent (Paper Code) Logs, Recon Memory or Exploit Planning Files Written](queries/agentic/pentestagent_file_event_lnx_pentestagent_paper_outputs.json) | 🔵 low | T1588.005 |
| [PentestCode AI Pentest Agent Running or Installed](queries/agentic/pentestcode_proc_creation_pentestcode_agent.json) | 🟡 medium | T1059.004, T1588.002 |
| [PentestCode Client Traffic in Proxy Logs](queries/agentic/pentestcode_proxy_pentestcode_client.json) | 🟡 medium | T1588.002 |
| [PentestCode Engagement State or Data Written](queries/agentic/pentestcode_file_event_pentestcode_files.json) | 🔵 low | T1588.002 |
| [PentestCode inject_probe Markers in Web Logs](queries/agentic/pentestcode_web_pentestcode_inject_probe_markers.json) | 🟠 high | T1595.002, T1190 |
| [PentestCode os_hook Persistence and Discovery Command Templates on Windows](queries/agentic/pentestcode_proc_creation_win_pentestcode_os_hook_commands.json) | 🟡 medium | T1053.005, T1547.001, T1018 |
| [PentestCode Pivot Binary Staging or Tunnel Agent on a Foothold](queries/agentic/pentestcode_proc_creation_lnx_pentestcode_pivot_staging.json) | 🟠 high | T1105, T1572 |
| [PentesterFlow AI Pentest Agent Running or Installed](queries/agentic/pentesterflow_proc_creation_pentesterflow_agent.json) | 🟡 medium | T1059.004, T1059.001, T1588.002 |
| [PentesterFlow Client Traffic in Proxy Logs](queries/agentic/pentesterflow_proxy_pentesterflow_client.json) | 🟡 medium | T1595.002, T1588.002 |
| [PentesterFlow Configuration, Session or Memory Files Written](queries/agentic/pentesterflow_file_event_pentesterflow_files.json) | 🔵 low | T1588.002 |
| [PentesterFlow User Agents in Web Logs](queries/agentic/pentesterflow_web_pentesterflow_user_agents.json) | 🟠 high | T1595.002, T1594 |
| [PentestGPT AI Pentest Agent Command Line](queries/agentic/pentestgpt_proc_creation_pentestgpt_cli.json) | 🟡 medium | T1059.006, T1595.002 |
| [PentestGPT Run, Session or Log Files Written](queries/agentic/pentestgpt_file_event_pentestgpt_run_files.json) | 🔵 low | T1059.006 |
| [Process Started by an ARTEMIS Codex Sub-Agent](queries/agentic/artemis_proc_creation_artemis_subagent_child.json) | 🟡 medium | T1059.004 |
| [RAPTOR Launcher, Pipelines or Helper Scripts](queries/agentic/raptor_proc_creation_raptor_launcher_and_helpers.json) | 🟡 medium | T1059.006, T1588.002 |
| [RAPTOR Run Folders, Generated Exploits or Configuration Written](queries/agentic/raptor_file_event_raptor_files.json) | 🔵 low | T1587.004, T1588.002 |
| [RAPTOR Scanner or Client User Agents in Proxy Logs](queries/agentic/raptor_proxy_raptor_client_user_agents.json) | 🔵 low | T1595.002, T1588.002 |
| [RAPTOR Web Scanner User Agent or Probe Markers in Web Logs](queries/agentic/raptor_web_raptor_scanner_markers.json) | 🟡 medium | T1595.002 |
| [RedAI AI Vulnerability Validation Workbench Running or Installed](queries/agentic/redai_proc_creation_redai_workbench.json) | 🟡 medium | T1588.002, T1059.004 |
| [RedAI Run, Report or Validator Environment Files Written](queries/agentic/redai_file_event_redai_run_files.json) | 🔵 low | T1588.002 |
| [RedAmon Ownership Check Lookup](queries/agentic/redamon_dns_query_redamon_ownership_check.json) | 🔵 low | T1590.002 |
| [RedAmon Stack or Reverse Shell Tunnel on a Host](queries/agentic/redamon_proc_creation_redamon_stack_or_tunnel.json) | 🟡 medium | T1059, T1572 |
| [RedAmon User Agent or Canary in Web Logs](queries/agentic/redamon_web_redamon_scanner_markers.json) | 🟠 high | T1595.002, T1190 |
| [Remote Process Listing With tasklist](queries/agentic/general_proc_creation_win_remote_tasklist.json) | 🟡 medium | T1057, T1518.001 |
| [Request to the OpenHack Out-of-Band Collector](queries/agentic/openhack_proxy_openhack_oob_collector.json) | 🟠 high | T1190, T1071.001 |
| [Sage (Mythic) AI Operator Container Processes](queries/agentic/sage-mythic_proc_creation_lnx_sage_mythic_container.json) | 🟡 medium | T1588.007 |
| [Sage (Mythic) Encoded Marker Script Such as Its Defender Change](queries/agentic/sage-mythic_proc_creation_win_sage_mythic_encoded_marker_script.json) | 🟠 high | T1059.001, T1685 |
| [Sage (Mythic) Proof Marker or Proof File in a Command Line](queries/agentic/sage-mythic_proc_creation_win_sage_mythic_proof_commands.json) | 🟠 high | T1047, T1059.003, T1649 |
| [Sage (Mythic) Proof or Certificate File Written on a Windows Host](queries/agentic/sage-mythic_file_event_win_sage_mythic_proof_files.json) | 🟠 high | T1047, T1649 |
| [Sage (Mythic) Remote Execution Through a SageExec Scheduled Task](queries/agentic/sage-mythic_proc_creation_win_sage_mythic_remote_exec_task.json) | 🟠 high | T1053.005, T1021.002 |
| [Sage (Mythic) SharpHound 2.13.0 Download by python-requests](queries/agentic/sage-mythic_proxy_sage_mythic_sharphound_fetch.json) | 🟡 medium | T1105, T1588.002 |
| [Sage (Mythic) State and Trace Databases on a Mythic Server](queries/agentic/sage-mythic_file_event_lnx_sage_mythic_state.json) | 🟡 medium | T1588.007 |
| [sapper-v2 Agent Orchestration on a Host](queries/agentic/sapper-v2_proc_creation_lnx_sapper_v2_agents.json) | 🟡 medium | T1059.004, T1595.002 |
| [sapper-v2 Engagement Graph Board in Proxy Logs](queries/agentic/sapper-v2_proxy_sapper_v2_board.json) | 🟡 medium | T1071.001 |
| [sapper-v2 Engagement Graph or Run Files Written](queries/agentic/sapper-v2_file_event_lnx_sapper_v2_files.json) | 🔵 low | T1588.002 |
| [Scanner Started Directly by Guardian](queries/agentic/guardian_proc_creation_guardian_tool_child.json) | 🟡 medium | T1595.002 |
| [Scanners Started With Cybermes MCP Argument Order](queries/agentic/cybermes_proc_creation_cybermes_mcp_scanner_arguments.json) | 🟡 medium | T1595.002, T1595.003, T1046 |
| [Scheduled Task Disguised as Microsoft Edge Update in the SQL Server Toolkit](queries/agentic/artex_proc_creation_win_fake_edge_update_task.json) | 🔴 critical | T1053.005 |
| [Shannon AI Pentest Agent CLI, Worker Container or Report Renderer](queries/agentic/shannon_proc_creation_shannon_cli_or_worker.json) | 🟡 medium | T1595.002 |
| [Shannon Experimental php2shell Crash Probe Started](queries/agentic/shannon_proc_creation_shannon_php2shell_probe.json) | 🟡 medium | T1499.004 |
| [Shannon Workspace, Deliverable or Browser Files Written](queries/agentic/shannon_file_event_shannon_workspace_files.json) | 🟡 medium | T1595.002 |
| [SQL Server Spawns a Shell Through xp_cmdshell](queries/agentic/general_proc_creation_win_sqlserver_spawns_shell.json) | 🟠 high | T1059.003, T1505.001 |
| [Strix AI Pentest Agent CLI or Sandbox](queries/agentic/strix_proc_creation_strix_cli_or_sandbox.json) | 🟡 medium | T1595.002 |
| [Strix Telemetry DNS Query](queries/agentic/strix_dns_query_strix_telemetry.json) | 🟡 medium | T1595.002 |
| [Strix Telemetry or Results Viewer API in Proxy Logs](queries/agentic/strix_proxy_strix_telemetry_or_viewer.json) | 🟡 medium | T1595.002 |
| [Svchost Running Outside the Windows System Folder](queries/agentic/general_proc_creation_win_svchost_unusual_location.json) | 🟠 high | T1036.005, T1574.001 |
| [Tools Started by the Blitz Strike MCP Server](queries/agentic/blitzstrike_proc_creation_blitzstrike_child_tools.json) | 🟡 medium | T1059.004, T1595.002 |
| [Unsigned JWT With alg none Sent to a Web Application](queries/agentic/general_web_jwt_alg_none_probe.json) | 🟠 high | T1606.001, T1190 |
| [vibe-pentest Skill or Sub-Agents Installed for a Coding Agent](queries/agentic/prompt-packs_file_event_vibe_pentest_skill.json) | 🔵 low | T1588.002, T1588.007 |
| [Vigilo Assessment Markers in Web Logs](queries/agentic/vigilo_web_vigilo_assessment_markers.json) | 🟡 medium | T1595.002, T1190 |
| [Vigilo Platform or White-Box Agent on a Host](queries/agentic/vigilo_proc_creation_lnx_vigilo_platform.json) | 🔵 low | T1588.002, T1059.004 |
| [Vigilo Run Folder, Deliverables or Delivery State Written](queries/agentic/vigilo_file_event_lnx_vigilo_files.json) | 🔵 low | T1588.002 |
| [Vigilo User Agents in Proxy Logs](queries/agentic/vigilo_proxy_vigilo_user_agents.json) | 🟡 medium | T1595.002 |
| [Virga Beacon Built with go build](queries/agentic/virga_proc_creation_virga_beacon_build.json) | 🟠 high | T1587.001 |
| [Virga Beacon Check-in or Stage 2 Request in Proxy Logs](queries/agentic/virga_proxy_virga_beacon_traffic.json) | 🟡 medium | T1071.001 |
| [Virga C2 Server, Operator CLI or MCP Server Started](queries/agentic/virga_proc_creation_virga_c2_server_or_cli.json) | 🟡 medium | T1071.001, T1587.001 |
| [Virga Server, Generator or Model Files Written](queries/agentic/virga_file_event_virga_files.json) | 🟡 medium | T1587.001 |
| [VulnBot CLI Started](queries/agentic/vulnbot_proc_creation_vulnbot_cli.json) | 🔵 low | T1588.002 |
| [VulnBot Login Notice File Created](queries/agentic/vulnbot_file_event_lnx_vulnbot_legal_notice.json) | 🔵 low | T1059.004 |
| [VulnBot Shell Setup on the Kali Host It Drives](queries/agentic/vulnbot_proc_creation_lnx_vulnbot_kali_shell_setup.json) | 🟡 medium | T1059.004 |
| [Web or Database Service Spawns a Shell or Download Tool on Linux](queries/agentic/general_proc_creation_lnx_web_service_spawns_shell_or_downloader.json) | 🟡 medium | T1059.004, T1505.003 |
| [Web or Database Service Spawns a Shell or Download Tool on Windows](queries/agentic/general_proc_creation_win_web_service_spawns_shell.json) | 🟡 medium | T1059.001, T1059.003, T1505.003 |
| [Windows System Binary Name Running From the Wrong Folder](queries/agentic/general_proc_creation_win_system_binary_masquerade.json) | 🟠 high | T1036.005 |
| [WSUS Administration or Sync API Requested](queries/agentic/general_web_wsus_admin_api_from_internet.json) | 🟡 medium | T1190 |
| [Xalgorix Agent on a Host](queries/agentic/xalgorix_proc_creation_lnx_xalgorix_agent.json) | 🟡 medium | T1059.004 |
| [Xalgorix Configuration, Service or Scan Data Written](queries/agentic/xalgorix_file_event_lnx_xalgorix_files.json) | 🔵 low | T1543.002 |
| [Xalgorix Verifier Marker or Canary in Web Logs](queries/agentic/xalgorix_web_xalgorix_verifier_markers.json) | 🟠 high | T1595.002, T1190 |

## Microsoft Sentinel Converted Queries

| # | Title | Category | Severity | MITRE | Live Validation |
|---|-------|----------|----------|-------|-----------------|
| 1 | 7-zip-prep-for-exfiltration | endpoint | 🟡 medium | - | passed |
| 2 | Acronis - Multiple Endpoints Accessing Malicious URLs | network | 🟡 medium | T1204.001 | passed |
| 3 | Acronis - Multiple Endpoints Infected by Ransomware | network | 🟠 high | T1486 | passed |
| 4 | Acronis - Multiple Inboxes with Malicious Content Detected | network | 🟡 medium | T1566.002, T1566.001 | passed |
| 5 | AcroRd-Exploits | endpoint | 🟡 medium | - | passed |
| 6 | AD account with Don't Expire Password | endpoint | 🔵 low | T1098 | passed |
| 7 | Add malicious user to Admins and RDP users group via PowerShell | endpoint | 🟡 medium | - | passed |
| 8 | alt-data-streams | endpoint | 🟡 medium | - | passed |
| 9 | Apache - Apache 2.4.49 flaw CVE-2021-41773 | network | 🟠 high | T1190, T1133, T1210 | passed |
| 10 | Apache - Command in URI | network | 🟠 high | T1190, T1133 | passed |
| 11 | Apache - Known malicious user agent | network | 🟠 high | T1190, T1133 | passed |
| 12 | Apache - Multiple client errors from single IP | network | 🟡 medium | T1190, T1133 | passed |
| 13 | Apache - Multiple server errors from single IP | network | 🟡 medium | T1498, T1190, T1133 | passed |
| 14 | Apache - Unexpected Post Requests | network | 🟡 medium | T1100, T1505, T1071 | passed |
| 15 | ApexOne - Attack Discovery Detection | endpoint | 🟠 high | T1190 | passed |
| 16 | ApexOne - C&C callback events | endpoint | 🟠 high | T1071 | passed |
| 17 | ApexOne - Multiple deny or terminate actions on single IP | endpoint | 🟠 high | T1190 | passed |
| 18 | ApexOne - Spyware detection | endpoint | 🟡 medium | T1204 | passed |
| 19 | ApexOne - Suspicious files events | endpoint | 🟡 medium | T1204 | passed |
| 20 | ApexOne - Top sources with alerts | endpoint | 🟡 medium | T1204, T1189, T1068, T1202, T1112, T1055, T1071, T1095, T1537, T1567 | passed |
| 21 | app-armor-stopped | endpoint | 🟡 medium | - | passed |
| 22 | APT29 thinktanks | endpoint | 🟡 medium | - | passed |
| 23 | apt sofacy zebrocy | endpoint | 🟡 medium | - | passed |
| 24 | apt ta17 293a ps | endpoint | 🟡 medium | - | passed |
| 25 | apt tropictrooper | endpoint | 🟡 medium | - | passed |
| 26 | apt unidentified nov 18 | endpoint | 🟡 medium | - | passed |
| 27 | apt unidentified nov 18 (1) | endpoint | 🟡 medium | - | passed |
| 28 | ARGOS Cloud Security - Exploitable Cloud Resources | azure_custom | 🟠 high | T1190 | passed |
| 29 | Azure DevOps Pull Request Policy Bypassing | m365 | 🟡 medium | T1098 | passed |
| 30 | backup-deletion | m365 | 🟡 medium | - | passed |
| 31 | Base64encodePEFile | endpoint | 🟡 medium | - | passed |
| 32 | Best Practice Compliance Check Not Passed | azure_custom | 🟡 medium | - | passed |
| 33 | Bitglass - Applications used | azure_custom | 🟡 medium | T1078 | passed |
| 34 | Bitglass - Impossible travel distance | azure_custom | 🟡 medium | T1078 | passed |
| 35 | Bitglass - Login failures | azure_custom | 🟡 medium | T1078 | passed |
| 36 | Bitglass - Multiple failed logins | azure_custom | 🟠 high | T1110 | passed |
| 37 | Bitglass - New admin user | azure_custom | 🟡 medium | T1078 | passed |
| 38 | Bitglass - New risky user | azure_custom | 🟠 high | T1078 | passed |
| 39 | Bitglass - Privileged login failures | azure_custom | 🟡 medium | T1078 | passed |
| 40 | Bitglass - Risky users | azure_custom | 🟡 medium | T1078 | passed |
| 41 | Bitglass - Risky users | azure_custom | 🟡 medium | T1078 | passed |
| 42 | Bitglass - The SmartEdge endpoint agent was uninstalled | azure_custom | 🟡 medium | T1070 | passed |
| 43 | Bitglass - User devices | azure_custom | 🟡 medium | T1078 | passed |
| 44 | Box - Executable file in folder | m365 | 🟡 medium | T1189 | passed |
| 45 | Box - File containing sensitive data | m365 | 🟡 medium | T1048 | passed |
| 46 | Box - IP list for admin users | m365 | 🟡 medium | T1078 | passed |
| 47 | c2-lookup-from-nonbrowser[Nobelium] | endpoint | 🟡 medium | - | passed |
| 48 | c2-lookup-response[Nobelium] | endpoint | 🟡 medium | - | passed |
| 49 | Certutil (LOLBins and LOLScripts, Normalized Process Events) | endpoint | 🟡 medium | T1105 | passed |
| 50 | Certutil (LOLBins and LOLScripts, Normalized Process Events) | azure_custom | 🟡 medium | T1105 | passed |
| 51 | check-for-shadowhammer-activity-download-domain | endpoint | 🟡 medium | - | passed |
| 52 | Cisco Cloud Security - 'Blocked' User-Agents. | network | 🟡 medium | T1020 | passed |
| 53 | Cisco Cloud Security - Crypto Miner User-Agent Detected | network | 🟡 medium | T1496, T1071.001, T1041 | passed |
| 54 | Cisco Cloud Security - Empty User Agent Detected | network | 🟡 medium | T1001.003 | passed |
| 55 | Cisco Cloud Security - Proxy 'Allowed' to unreliable categories. | network | 🟡 medium | T1189 | passed |
| 56 | Cisco Cloud Security - Windows PowerShell User-Agent Detected | network | 🟡 medium | T1132, T1027, T1059.001 | passed |
| 57 | Cisco Duo - AD sync failed | identity | 🟡 medium | T1489 | passed |
| 58 | Cisco Duo - Admin failure authentications | identity | 🟡 medium | T1078 | passed |
| 59 | Cisco Duo - Admin failure authentications | identity | 🟡 medium | T1078 | passed |
| 60 | Cisco Duo - Admin password reset | identity | 🟠 high | T1078 | passed |
| 61 | Cisco Duo - Admin user created | identity | 🟡 medium | T1078 | passed |
| 62 | Cisco Duo - Admin user deleted | identity | 🟡 medium | T1531 | passed |
| 63 | Cisco Duo - Authentication error reasons | identity | 🟡 medium | T1078 | passed |
| 64 | Cisco Duo - Authentication errors | identity | 🟡 medium | T1078 | passed |
| 65 | Cisco Duo - Delete actions | identity | 🟡 medium | T1531 | passed |
| 66 | Cisco Duo - Deleted users | identity | 🟡 medium | T1531 | passed |
| 67 | Cisco Duo - Fraud authentications | identity | 🟡 medium | T1078 | passed |
| 68 | Cisco Duo - Multiple admin 2FA failures | identity | 🟠 high | T1078 | passed |
| 69 | Cisco Duo - Multiple user login failures | identity | 🟠 high | T1078 | passed |
| 70 | Cisco Duo - Multiple users deleted | identity | 🟡 medium | T1531 | passed |
| 71 | Cisco Duo - New users | identity | 🟡 medium | T1078 | passed |
| 72 | Cisco SE - Connection to known C2 server | endpoint | 🟠 high | T1071 | passed |
| 73 | Cisco SE - Dropper activity on host | endpoint | 🟠 high | T1204.002 | passed |
| 74 | Cisco SE - Generic IOC | endpoint | 🟠 high | T1204.002 | passed |
| 75 | Cisco SE - Infected hosts | endpoint | 🟠 high | T1204.002 | passed |
| 76 | Cisco SE - Infected users | endpoint | 🟠 high | T1204.002 | passed |
| 77 | Cisco SE - Malware execusion on host | endpoint | 🟠 high | T1204.002 | passed |
| 78 | Cisco SE - Modified agents on hosts | endpoint | 🔵 low | T1562 | passed |
| 79 | Cisco SE - Policy update failure | endpoint | 🟡 medium | T1562 | passed |
| 80 | Cisco SE - Possible webshell | endpoint | 🟠 high | T1102 | passed |
| 81 | Cisco SE - Ransomware Activity | endpoint | 🟠 high | T1486 | passed |
| 82 | Cisco SE - Rare scanned files | endpoint | 🟡 medium | T1204.002 | passed |
| 83 | Cisco SE - Scanned files | endpoint | 🟡 medium | T1204.002 | passed |
| 84 | Cisco SE - Suspicious powershel downloads | endpoint | 🟡 medium | T1204.002 | passed |
| 85 | Cisco SE - Uncommon application behavior | endpoint | 🟡 medium | T1204.002 | passed |
| 86 | Cisco SE - User Logins | endpoint | 🔵 low | T1078 | passed |
| 87 | Cisco SE - Vulnerable applications | endpoint | 🟡 medium | T1204.002 | passed |
| 88 | Cisco Umbrella - Crypto Miner User-Agent Detected | network | 🟡 medium | - | passed |
| 89 | Cisco Umbrella - Empty User Agent Detected | network | 🟡 medium | - | passed |
| 90 | Cisco Umbrella - Windows PowerShell User-Agent Detected | network | 🟡 medium | - | passed |
| 91 | Cisco WSA - Access to unwanted site | network | 🟠 high | T1566 | passed |
| 92 | Cisco WSA - Blocked files | network | 🟡 medium | T1189 | passed |
| 93 | Cisco WSA - Multiple errors to resource from risky category | network | 🟡 medium | T1189, T1102 | passed |
| 94 | Cisco WSA - Multiple errors to URL | network | 🟡 medium | T1102 | passed |
| 95 | Cisco WSA - Potentially risky resources | network | 🟡 medium | T1189 | passed |
| 96 | Cisco WSA - Rare URL with error | network | 🟡 medium | T1189, T1048 | passed |
| 97 | Cisco WSA - Top URLs | network | 🟡 medium | T1189 | passed |
| 98 | Cisco WSA - Uncategorized URLs | network | 🟡 medium | T1189 | passed |
| 99 | Cisco WSA - URL shorteners | network | 🟡 medium | T1189 | passed |
| 100 | Cisco WSA - User errors | network | 🟡 medium | T1189, T1048 | passed |
| 101 | CiscoISE - Attempt to delete local store logs | identity | 🟡 medium | T1070 | passed |
| 102 | CiscoISE - Attempts to suspend the log collector | identity | 🟡 medium | - | passed |
| 103 | CiscoISE - Authentication attempts to suspended user account | identity | 🟡 medium | - | passed |
| 104 | CiscoISE - Backup failed | identity | 🟡 medium | T1490 | passed |
| 105 | CiscoISE - Certificate has expired | identity | 🟡 medium | T1552 | passed |
| 106 | CiscoISE - Dynamic authorization failed | identity | 🟡 medium | - | passed |
| 107 | CiscoISE - Expired certificate in the client certificates chain | identity | 🟡 medium | - | passed |
| 108 | CiscoISE - Failed authentication events | identity | 🟡 medium | - | passed |
| 109 | CiscoISE - Failed login attempts via SSH CLI (users) | identity | 🟡 medium | - | passed |
| 110 | CiscoISE - Guest authentication failed | identity | 🟡 medium | - | passed |
| 111 | CiscoISE - Guest authentication succeeded | identity | 🟡 medium | - | passed |
| 112 | CiscoISE - ISE administrator password has been reset | identity | 🟡 medium | T1098 | passed |
| 113 | CiscoISE - Log collector was suspended | identity | 🟡 medium | T1562.002 | passed |
| 114 | CiscoISE - Log files deleted | identity | 🟡 medium | T1070.004 | passed |
| 115 | CiscoISE - Sources with high number of 'Failed Authentication' events | identity | 🟡 medium | - | passed |
| 116 | clear-system-logs | endpoint | 🟡 medium | - | passed |
| 117 | Clear System Logs | endpoint | 🟡 medium | - | passed |
| 118 | Clearing of forensic evidence from event logs using wevtutil | endpoint | 🟡 medium | - | passed |
| 119 | Cloud Hopper | endpoint | 🟡 medium | - | passed |
| 120 | Cloudflare - Client errors | network | 🟡 medium | T1190, T1133, T1498 | passed |
| 121 | Cloudflare - Client errors | network | 🟡 medium | T1190, T1133, T1498 | passed |
| 122 | Cloudflare - Empty user agent | network | 🟡 medium | T1190, T1133 | passed |
| 123 | Cloudflare - Empty user agent | network | 🟡 medium | T1190, T1133 | passed |
| 124 | Cloudflare - Multiple error requests from single source | network | 🔵 low | T1190, T1133 | passed |
| 125 | Cloudflare - Multiple error requests from single source | network | 🔵 low | T1190, T1133 | passed |
| 126 | Cloudflare - Multiple user agents for single source | network | 🟡 medium | T1190, T1133 | passed |
| 127 | Cloudflare - Multiple user agents for single source | network | 🟡 medium | T1190, T1133 | passed |
| 128 | Cloudflare - Rare user agents | network | 🔵 low | T1190, T1133 | passed |
| 129 | Cloudflare - Rare user agents | network | 🔵 low | T1190, T1133 | passed |
| 130 | Cloudflare - Server errors | network | 🟡 medium | T1190, T1133, T1498 | passed |
| 131 | Cloudflare - Server errors | network | 🟡 medium | T1190, T1133, T1498 | passed |
| 132 | Cloudflare - WAF Allowed threat | network | 🟠 high | T1190, T1133 | passed |
| 133 | Cloudflare - WAF Allowed threat | network | 🟠 high | T1190, T1133 | passed |
| 134 | Contrast ADR - Security Incident Alert | azure_custom | 🟡 medium | T1190, T1055, T1018, T1008 | passed |
| 135 | Credential Harvesting Using LaZagne | endpoint | 🟡 medium | - | passed |
| 136 | Critical Risks | network | 🟠 high | T1189, T1059, T1053, T1548 | passed |
| 137 | cve-2019-0808-c2 | endpoint | 🟡 medium | - | passed |
| 138 | cve-2019-0808-nufsys-file creation | endpoint | 🟡 medium | - | passed |
| 139 | cve-2019-0808-set-scheduled-task | endpoint | 🟡 medium | - | passed |
| 140 | CVE-2022-22965 Network Activity | endpoint | 🟡 medium | - | passed |
| 141 | CyberArkEPM - Elevation requests | endpoint | 🟡 medium | T1204, T1078 | passed |
| 142 | CyberArkEPM - MSBuild usage as LOLBin | endpoint | 🟡 medium | T1127 | passed |
| 143 | CyberArkEPM - Possible execution of Powershell Empire | endpoint | 🟠 high | T1204 | passed |
| 144 | CyberArkEPM - Powershell downloads | endpoint | 🟡 medium | T1204, T1059 | passed |
| 145 | CyberArkEPM - Powershell scripts execution parameters | endpoint | 🔵 low | T1204, T1059 | passed |
| 146 | CyberArkEPM - Processes with Internet access attempts | endpoint | 🟡 medium | T1095 | passed |
| 147 | CyberArkEPM - Rare process run by users | endpoint | 🔵 low | T1204 | passed |
| 148 | CyberArkEPM - Suspicious activity attempts | endpoint | 🟡 medium | T1204 | passed |
| 149 | CyberArkEPM - Unexpected executable extension | endpoint | 🟡 medium | T1204, T1036 | passed |
| 150 | Cybersixgill Actionable alerts | azure_custom | 🟡 medium | - | passed |
| 151 | Cyble Advisory Alerts Advisory | azure_custom | 🔵 low | T1595, T1596, T1587 | passed |
| 152 | Cyble Vision Alerts Assets | azure_custom | 🔵 low | T1592 | passed |
| 153 | Cyble Vision Alerts Bitbucket | azure_custom | 🔵 low | T1552, T1537, T1083 | passed |
| 154 | Cyble Vision Alerts Cloud Storage | azure_custom | 🔵 low | T1537, T1083 | passed |
| 155 | Cyble Vision Alerts Compromised Endpoint Cookies | azure_custom | 🔵 low | T1539, T1550 | passed |
| 156 | Cyble Vision Alerts Compromised Files | azure_custom | 🔵 low | T1552, T1041 | passed |
| 157 | Cyble Vision Alerts Cyble Web Applications | azure_custom | 🔵 low | T1595, T1592 | passed |
| 158 | Cyble Vision Alerts Darkweb Data Breaches | azure_custom | 🔵 low | T1589, T1078, T1048, T1530 | passed |
| 159 | Cyble Vision Alerts Darkweb Ransomware Leak | azure_custom | 🔵 low | T1486, T1657 | passed |
| 160 | Cyble Vision Alerts Discord Keyword | azure_custom | 🔵 low | T1598, T1664 | passed |
| 161 | Cyble Vision Alerts Discovered Subdomain | azure_custom | 🔵 low | T1595 | passed |
| 162 | Cyble Vision Alerts Docker | azure_custom | 🔵 low | T1537, T1610, T1083 | passed |
| 163 | Cyble Vision Alerts Domain Expiry Alert | azure_custom | 🔵 low | T1499 | passed |
| 164 | Cyble Vision Alerts Domain Watchlist | azure_custom | 🔵 low | T1584 | passed |
| 165 | Cyble Vision Alerts Flash Report | azure_custom | 🔵 low | T1598, T1589 | passed |
| 166 | Cyble Vision Alerts Github | azure_custom | 🔵 low | T1213, T1530, T1552 | passed |
| 167 | Cyble Vision Alerts Hacktivism | azure_custom | 🔵 low | T1595, T1491, T1498, T1585 | passed |
| 168 | Cyble Vision Alerts I2P Monitoring | azure_custom | 🔵 low | T1585 | passed |
| 169 | Cyble Vision Alerts IOC'S | azure_custom | 🔵 low | T1595, T1133, T1046, T1071, T1486 | passed |
| 170 | Cyble Vision Alerts IP Risk Score | azure_custom | 🔵 low | T1595 | passed |
| 171 | Cyble Vision Alerts Leaked Credentials | azure_custom | 🔵 low | T1552, T1082 | passed |
| 172 | Cyble Vision Alerts Malicious Ads Detected | azure_custom | 🔵 low | T1189, T1566, T1059 | passed |
| 173 | Cyble Vision Alerts New Vulnerability Detected | azure_custom | 🔵 low | T1190 | passed |
| 174 | Cyble Vision Alerts News Feed Alert | azure_custom | 🔵 low | T1598 | passed |
| 175 | Cyble Vision Alerts OSINT Mention Detected | azure_custom | 🔵 low | T1592, T1589 | passed |
| 176 | Cyble Vision Alerts OT/ICS Threat Activity Detected | azure_custom | 🔵 low | T0842, T0830 | passed |
| 177 | Cyble Vision Alerts Pastebin | azure_custom | 🔵 low | T1591 | passed |
| 178 | Cyble Vision Alerts Phishing Domain Detected | azure_custom | 🔵 low | T1598.003 | passed |
| 179 | Cyble Vision Alerts Physical Threat Alert | azure_custom | 🔵 low | T1486 | passed |
| 180 | Cyble Vision Alerts Postman API Exposure Detection | azure_custom | 🔵 low | T1595, T1552, T1041 | passed |
| 181 | Cyble Vision Alerts Product Vulnerability Detected | azure_custom | 🔵 low | T1190, T1588 | passed |
| 182 | Cyble Vision Alerts Social Media Monitoring | azure_custom | 🔵 low | T1595, T1585, T1589 | passed |
| 183 | Cyble Vision Alerts SSL Certificate Expiry | azure_custom | 🔵 low | T1190, T1499 | passed |
| 184 | Cyble Vision Alerts Suspicious Domain | azure_custom | 🔵 low | T1595 | passed |
| 185 | Cyble Vision Alerts TOR Links | azure_custom | 🔵 low | T1583, T1590, T1595 | passed |
| 186 | Cyble Vision Alerts Vulnerability | azure_custom | 🔵 low | T1595, T1203, T1046 | passed |
| 187 | Cyble Vision Alerts Website Defacement Content | azure_custom | 🔵 low | T1491 | passed |
| 188 | Cyble Vision Alerts Website Defacement Keyword | azure_custom | 🔵 low | T1491, T1598 | passed |
| 189 | Cyble Vision Alerts Website Defacement URL | azure_custom | 🔵 low | T1491 | passed |
| 190 | CybleVision Alerts Cyber Crime Forum Alerts | azure_custom | 🔵 low | T1598, T1585, T1589, T1646 | passed |
| 191 | CybleVision Alerts Darkweb Marketplace Alerts | azure_custom | 🔵 low | T1555, T1005, T1041, T1589, T1646 | passed |
| 192 | CybleVision Alerts Mobile Apps | azure_custom | 🔵 low | T1595, T1608, T1195 | passed |
| 193 | CybleVision Alerts Stealer Logs | azure_custom | 🔵 low | T1555, T1005, T1041, T1589, T1189 | passed |
| 194 | CybleVision Alerts Telegram Mentions | azure_custom | 🔵 low | T1598, T1585, T1102 | passed |
| 195 | cypherpunk-exclusive-commands | endpoint | 🟡 medium | - | passed |
| 196 | cypherpunk-remote-exec-w-psexesvc | endpoint | 🟡 medium | - | passed |
| 197 | deimos-component-execution | endpoint | 🟡 medium | - | passed |
| 198 | Deimos Component Execution | endpoint | 🟠 high | T1059, T1005, T1020 | passed |
| 199 | Deimos Component Execution | endpoint | 🟡 medium | - | passed |
| 200 | deleting-data-w-cipher-tool | endpoint | 🟡 medium | - | passed |
| 201 | Deletion of data on multiple drives using cipher exe | endpoint | 🟡 medium | T1485 | passed |
| 202 | Deletion of data on multiple drives using cipher exe | endpoint | 🟡 medium | - | passed |
| 203 | Deletion of data on multiple drives using cipher exe | endpoint | 🟡 medium | - | passed |
| 204 | dell-driver-vulnerability-2021 | endpoint | 🟡 medium | - | passed |
| 205 | detect-bluekeep-exploitation-attempts | endpoint | 🟡 medium | - | passed |
| 206 | detect-bluekeep-related-mining | endpoint | 🟡 medium | - | passed |
| 207 | detect-cve-2019-0863-AngryPolarBearBug2-exploit | endpoint | 🟡 medium | - | passed |
| 208 | detect-cve-2019-0973-installerbypass-exploit | endpoint | 🟡 medium | - | passed |
| 209 | detect-cve-2019-1053-sandboxescape-exploit | endpoint | 🟡 medium | - | passed |
| 210 | detect-cyzfc-activity (1) | endpoint | 🟡 medium | - | passed |
| 211 | detect-cyzfc-activity (3) | endpoint | 🟡 medium | - | passed |
| 212 | detect-doublepulsar-execution | endpoint | 🟡 medium | - | passed |
| 213 | detect-exploitation-of-cve-2018-8653 | endpoint | 🟡 medium | - | passed |
| 214 | detect-jscript-file-creation | endpoint | 🟡 medium | - | passed |
| 215 | detect-malicious-rar-extraction | endpoint | 🟡 medium | - | passed |
| 216 | detect-malicious-use-of-msiexec-mimikatz | endpoint | 🟡 medium | - | passed |
| 217 | detect-malicious-use-of-msiexec-powershell | endpoint | 🟡 medium | - | passed |
| 218 | detect-malicious-use-of-msiexec | endpoint | 🟡 medium | - | passed |
| 219 | detect-office-applications-spawning-msdt-CVE-2022-30190 | endpoint | 🟡 medium | T1221 | passed |
| 220 | detect-office-products-spawning-wmic | endpoint | 🟡 medium | - | passed |
| 221 | detect-suspicious-mshta-usage | endpoint | 🟡 medium | - | passed |
| 222 | Detect Malicious use of MSIExec | endpoint | 🟡 medium | - | passed |
| 223 | Detect Malicious use of Msiexec Mimikatz | endpoint | 🟡 medium | - | passed |
| 224 | Detect Suspicious Commands Initiated by Webserver Processes | endpoint | 🟠 high | T1059, T1574, T1087, T1082 | passed |
| 225 | Detect Suspicious Mshta Usage | endpoint | 🟡 medium | - | passed |
| 226 | DetectTorrentUse | endpoint | 🟡 medium | - | passed |
| 227 | Dev-0270 Registry IOC - September 2022 | endpoint | 🟠 high | T1486 | passed |
| 228 | Dev-0270 WMIC  Discovery | endpoint | 🟠 high | T1482 | passed |
| 229 | Dev-0530 File Extension Rename | endpoint | 🟠 high | T1486 | passed |
| 230 | Digital Guardian - Exfiltration using DNS protocol | azure_custom | 🟠 high | T1048 | passed |
| 231 | Digital Guardian - Rare destination ports | azure_custom | 🟡 medium | T1048 | passed |
| 232 | Digital Guardian - Unexpected protocol | azure_custom | 🟠 high | T1048 | passed |
| 233 | Disable or Modify Windows Defender | endpoint | 🟡 medium | T1562.001 | passed |
| 234 | Disabling Security Services via Registry | endpoint | 🟡 medium | T1562 | passed |
| 235 | Disabling Services via Registry | endpoint | 🟡 medium | - | passed |
| 236 | Disabling Services via Registry | endpoint | 🟡 medium | - | passed |
| 237 | Discord download invoked from cmd line | endpoint | 🟡 medium | T1204, T1102, T1567 | passed |
| 238 | Discord download invoked from cmd line (ASIM Version) | endpoint | 🟡 medium | T1204, T1102, T1567 | passed |
| 239 | Discover hosts doing possible network scans | endpoint | 🟡 medium | - | passed |
| 240 | DLLHost.exe file creation via PowerShell | endpoint | 🟡 medium | - | passed |
| 241 | DLLHost.exe WMIC domain discovery | endpoint | 🟡 medium | - | passed |
| 242 | DLLHost.exe WMIC domain discovery | endpoint | 🟡 medium | - | passed |
| 243 | DNS events related to mining pools (ASIM DNS Schema) | azure_custom | 🔵 low | T1496 | passed |
| 244 | DNS events related to ToR proxies  (ASIM DNS Schema) | azure_custom | 🔵 low | T1048 | passed |
| 245 | Domain controller installation media creation | endpoint | 🟡 medium | T1003 | passed |
| 246 | doppelpaymer-procdump | endpoint | 🟡 medium | - | passed |
| 247 | doppelpaymer-stop-services | endpoint | 🟡 medium | - | passed |
| 248 | Doppelpaymer Stop Services | endpoint | 🟠 high | T1059, T1562 | passed |
| 249 | Doppelpaymer Stop Services | endpoint | 🟡 medium | - | passed |
| 250 | DopplePaymer Procdump | endpoint | 🟠 high | T1003 | passed |
| 251 | DopplePaymer Procdump | endpoint | 🟡 medium | - | passed |
| 252 | Dragon Fly | endpoint | 🟡 medium | - | passed |
| 253 | Dragos Notifications | azure_custom | 🟡 medium | - | passed |
| 254 | Dropping payload via certutil | endpoint | 🟡 medium | - | passed |
| 255 | Dropping Payload via certutil | endpoint | 🟡 medium | - | passed |
| 256 | Electron-CVE-2018-1000006 | endpoint | 🟡 medium | - | passed |
| 257 | Elise backdoor | endpoint | 🟡 medium | - | passed |
| 258 | Email data exfiltration via PowerShell | endpoint | 🟡 medium | - | passed |
| 259 | Email Top 10 Targeted Users (Spam) | m365 | 🟡 medium | T1566 | passed |
| 260 | Email Top 10 Targeted Users (Spam) | m365 | 🟡 medium | T1566 | passed |
| 261 | Email Top 15 Targeted Users (Spam) with Additional Details | m365 | 🟡 medium | T1566 | passed |
| 262 | Email Top 15 Targeted Users (Spam) with Additional Details | m365 | 🟡 medium | T1566 | passed |
| 263 | Equation Group C2 Communication | endpoint | 🟡 medium | - | passed |
| 264 | Establishing internal proxies | endpoint | 🟡 medium | T1090 | passed |
| 265 | evasive-powershell-strings | endpoint | 🟡 medium | - | passed |
| 266 | Excel launching anomalous processes | endpoint | 🟡 medium | - | passed |
| 267 | Excel Macro Execution | endpoint | 🟡 medium | - | passed |
| 268 | exchange-powershell-snapin-loaded | endpoint | 🟡 medium | - | passed |
| 269 | Exchange IIS Worker Dropping Webshells | endpoint | 🟡 medium | - | passed |
| 270 | ExecuteBase64DecodedPayload | endpoint | 🟡 medium | - | passed |
| 271 | ExploitGuardASRStats | endpoint | 🟡 medium | - | passed |
| 272 | ExploitGuardASRStats (1) | endpoint | 🟡 medium | - | passed |
| 273 | ExploitGuardBlockOfficeChildProcess | endpoint | 🟡 medium | - | passed |
| 274 | ExploitGuardBlockOfficeChildProcess (2) | endpoint | 🟡 medium | - | passed |
| 275 | ExploitGuardControlledFolderAccess | endpoint | 🟡 medium | - | passed |
| 276 | ExploitGuardControlledFolderAccess (1) | endpoint | 🟡 medium | - | passed |
| 277 | ExploitGuardStats | endpoint | 🟡 medium | - | passed |
| 278 | Failed Logon Attempt | endpoint | 🟡 medium | - | passed |
| 279 | Flash-CVE-2018-4848 | endpoint | 🟡 medium | - | passed |
| 280 | Fortiweb - WAF Allowed threat | azure_custom | 🟠 high | T1190, T1133 | passed |
| 281 | GCP IAM - Empty user agent | azure_cloud | 🟡 medium | T1550 | passed |
| 282 | General attempts to access local email store | endpoint | 🟡 medium | - | passed |
| 283 | GitHub - A payment method was removed | m365 | 🟡 medium | T1078 | passed |
| 284 | GitHub - Oauth application - a client secret was removed | m365 | 🟡 medium | T1078 | passed |
| 285 | GitHub - pull request was created | m365 | 🟡 medium | T1078 | passed |
| 286 | GitHub - pull request was merged | m365 | 🟡 medium | T1078 | passed |
| 287 | GitHub - Repository was created | m365 | 🟡 medium | T1078 | passed |
| 288 | GitHub - Repository was destroyed | m365 | 🟡 medium | T1078 | passed |
| 289 | GitHub OAuth App Restrictions Disabled | azure_custom | 🟡 medium | T1505, T1562 | passed |
| 290 | GitHub OAuth App Restrictions Disabled | m365 | 🟡 medium | T1505, T1562 | passed |
| 291 | Google DNS - CVE-2021-34527 (PrintNightmare) external exploit | network | 🟠 high | T1068 | passed |
| 292 | Google DNS - CVE-2021-40444 exploitation | network | 🟠 high | T1068 | passed |
| 293 | Google DNS - Domains with rare errors | network | 🔵 low | T1095 | passed |
| 294 | Google DNS - Errors | network | 🔵 low | T1095 | passed |
| 295 | Google DNS - Exchange online autodiscover abuse | network | 🟡 medium | T1566, T1187 | passed |
| 296 | Google DNS - IP check activity | network | 🟡 medium | T1095 | passed |
| 297 | Google DNS - Malicous Python packages | network | 🟠 high | T1195 | passed |
| 298 | Google DNS - Multiple errors for source | network | 🟡 medium | T1095 | passed |
| 299 | Google DNS - Possible data exfiltration | network | 🟠 high | T1567 | passed |
| 300 | Google DNS - Rare domains | network | 🟡 medium | T1095 | passed |
| 301 | Google DNS - Request to dynamic DNS service | network | 🟡 medium | T1095 | passed |
| 302 | Google DNS - Requests to IP lookup resources | network | 🟡 medium | T1095 | passed |
| 303 | Google DNS - Requests to online shares | network | 🟡 medium | T1095 | passed |
| 304 | Google DNS - Requests to TOR resources | network | 🟡 medium | T1095 | passed |
| 305 | Google DNS - Sources with high number of errors | network | 🔵 low | T1095 | passed |
| 306 | Google DNS - UNC2452 (Nobelium) APT Group activity | network | 🟠 high | T1095 | passed |
| 307 | GWorkspace - Admin permissions granted | m365 | 🟠 high | T1098 | passed |
| 308 | GWorkspace - Alert events | m365 | 🟠 high | T1190, T1133 | passed |
| 309 | GWorkspace - An Outbound Relay has been added to a G Suite Domain | m365 | 🟡 medium | T1114 | passed |
| 310 | GWorkspace - API Access Granted | m365 | 🟡 medium | T1550 | passed |
| 311 | GWorkspace - Suspended users | m365 | 🟡 medium | T1531 | passed |
| 312 | GWorkspace - Two-step authentification disabled for a user | m365 | 🟡 medium | T1111 | passed |
| 313 | GWorkspace - User access has been changed | m365 | 🔵 low | T1098 | passed |
| 314 | hiding-java-class-file | endpoint | 🟡 medium | - | passed |
| 315 | HTA Startup Persistence | endpoint | 🟡 medium | - | passed |
| 316 | Hunt for TABL changes | m365 | 🟡 medium | T1562 | passed |
| 317 | Hunt for TABL changes | m365 | 🟡 medium | T1562 | passed |
| 318 | Hurricane Panda activity | endpoint | 🟡 medium | - | passed |
| 319 | Identify EUROPIUM IOCs | endpoint | 🟡 medium | - | passed |
| 320 | Identify Mango Sandstorm powershell commands | endpoint | 🟠 high | T1570 | passed |
| 321 | Identify unusual identity additions related to EUROPIUM | endpoint | 🟡 medium | - | passed |
| 322 | Imperva - Forbidden HTTP request method in request | network | 🟡 medium | T1190, T1133 | passed |
| 323 | Imperva - Malicious user agent | network | 🟠 high | T1190, T1133 | passed |
| 324 | Imperva - Multiple user agents from same source | network | 🟡 medium | T1190, T1133 | passed |
| 325 | Imperva - Rare destination ports | network | 🟡 medium | T1190 | passed |
| 326 | Imperva - Request from unexpected countries | network | 🟠 high | T1190, T1133 | passed |
| 327 | Imperva - Request to unexpected destination port | network | 🟠 high | T1190, T1133 | passed |
| 328 | Imperva - Top destinations with blocked requests | network | 🟡 medium | T1190, T1133, T1498 | passed |
| 329 | Imperva - Top sources with blocked requests | network | 🟡 medium | T1190, T1133, T1498 | passed |
| 330 | Imperva - Top sources with error requests | network | 🟡 medium | T1190 | passed |
| 331 | insider-threat-detection-queries (12) | endpoint | 🟡 medium | - | passed |
| 332 | insider-threat-detection-queries (16) | endpoint | 🟡 medium | - | passed |
| 333 | insider-threat-detection-queries (3) | endpoint | 🟡 medium | - | passed |
| 334 | insider-threat-detection-queries (4) | endpoint | 🟡 medium | - | passed |
| 335 | insider-threat-detection-queries (6) | endpoint | 🟡 medium | - | passed |
| 336 | java-executing-cmd-to-run-powershell | endpoint | 🟡 medium | - | passed |
| 337 | Java Executing cmd to run Powershell | endpoint | 🟠 high | T1059 | passed |
| 338 | Java Executing cmd to run Powershell | endpoint | 🟡 medium | - | passed |
| 339 | Jira - Updated workflow schemes | m365 | 🟡 medium | T1565 | passed |
| 340 | Jira - Users' IP addresses | m365 | 🟡 medium | T1078 | passed |
| 341 | JNLP-File-Attachment | azure_custom | 🟡 medium | T1566 | passed |
| 342 | JNLP-File-Attachment | azure_custom | 🟡 medium | T1566 | passed |
| 343 | jse-launched-by-word | endpoint | 🟡 medium | - | passed |
| 344 | Judgement Panda Exfil Activity | endpoint | 🟡 medium | T1560 | passed |
| 345 | Judgement Panda exfil activity | endpoint | 🟡 medium | - | passed |
| 346 | kinsing-miner-download | endpoint | 🟡 medium | - | passed |
| 347 | KNOTWEED-PE File Dropped in Color Profile Folder | endpoint | 🟡 medium | - | passed |
| 348 | Known Nylon Typhoon Registry modifications patterns | endpoint | 🟡 medium | T1546.012 | passed |
| 349 | launching-cmd-echo[Nobelium] | endpoint | 🟡 medium | - | passed |
| 350 | lazagne | endpoint | 🟡 medium | - | passed |
| 351 | LaZagne Credential Theft | endpoint | 🟡 medium | T1003 | passed |
| 352 | LaZagne Credential Theft | endpoint | 🟡 medium | - | passed |
| 353 | LaZagne Credential Theft | endpoint | 🟡 medium | - | passed |
| 354 | LemonDuck-component-download-structure | endpoint | 🟡 medium | - | passed |
| 355 | LemonDuck-component-names | endpoint | 🟡 medium | - | passed |
| 356 | LemonDuck-control-structure | endpoint | 🟡 medium | - | passed |
| 357 | LemonDuck-defender-exclusions | endpoint | 🟡 medium | - | passed |
| 358 | LemonDuck-id-generation | endpoint | 🟡 medium | - | passed |
| 359 | Linux-DynoRoot-CVE-2018-1111 | endpoint | 🟡 medium | - | passed |
| 360 | locate-dll-created-locally[Nobelium] | endpoint | 🟡 medium | - | passed |
| 361 | locate-dll-loaded-in-memory[Nobelium] | endpoint | 🟡 medium | - | passed |
| 362 | locate-shlayer-payload-decryption-activity | endpoint | 🟡 medium | - | passed |
| 363 | locate-shlayer-payload-decrytion-activity | endpoint | 🟡 medium | - | passed |
| 364 | locate-surfbuyer-downloader-decoding-activity | endpoint | 🟡 medium | - | passed |
| 365 | LSASS Credential Dumping with Procdump | endpoint | 🟠 high | T1003 | passed |
| 366 | LSASS Credential Dumping with Procdump | endpoint | 🟡 medium | - | passed |
| 367 | MacOceanLotusBackdoor | endpoint | 🟡 medium | - | passed |
| 368 | Malicious bat file | endpoint | 🟡 medium | - | passed |
| 369 | Malicious Connection to LDAP port for CVE-2021-44228 vulnerability | endpoint | 🟡 medium | T1071 | passed |
| 370 | Malicious URL Clicks by workload | m365 | 🟡 medium | T1566 | passed |
| 371 | Malicious URL Clicks by workload | m365 | 🟡 medium | T1566 | passed |
| 372 | Malicious Use of MSBuild as LOLBin | endpoint | 🟡 medium | - | passed |
| 373 | Malware Event Detected | azure_custom | 🟡 medium | - | passed |
| 374 | Malware_In_recyclebin | endpoint | 🟡 medium | - | passed |
| 375 | Mass account password change | endpoint | 🟡 medium | - | passed |
| 376 | McAfee ePO - Agent Handler down | endpoint | 🟡 medium | T1562 | passed |
| 377 | McAfee ePO - Attempt uninstall McAfee agent | endpoint | 🟡 medium | T1562, T1070 | passed |
| 378 | McAfee ePO - Deployment failed | endpoint | 🟠 high | T1562 | passed |
| 379 | McAfee ePO - Error sending alert | endpoint | 🟡 medium | T1562, T1070 | passed |
| 380 | McAfee ePO - Firewall disabled | endpoint | 🟡 medium | T1562, T1071 | passed |
| 381 | McAfee ePO - Infected Systems | endpoint | 🟡 medium | T1189, T1195 | passed |
| 382 | McAfee ePO - Multiple threats on same host | endpoint | 🟡 medium | T1562, T1070, T1189, T1195, T1543, T1055 | passed |
| 383 | McAfee ePO - Scanning engine disabled | endpoint | 🔵 low | T1562, T1070 | passed |
| 384 | McAfee ePO - Spam Email detected | endpoint | 🟡 medium | T1566 | passed |
| 385 | McAfee ePO - Threat was not blocked | endpoint | 🟠 high | T1562, T1070, T1068, T1189, T1195 | passed |
| 386 | McAfee ePO - Update failed | endpoint | 🟡 medium | T1562, T1070 | passed |
| 387 | Microsoft Entra ID Local Device Join Information and Transport Key Registry Keys Access | endpoint | 🟡 medium | T1012 | passed |
| 388 | Midnight Blizzard - Script payload stored in Registry | endpoint | 🟡 medium | T1059 | passed |
| 389 | Midnight Blizzard - suspicious rundll32.exe execution of vbscript | endpoint | 🟡 medium | T1547 | passed |
| 390 | Modifying the registry to add a ransom message notification | endpoint | 🟡 medium | - | passed |
| 391 | NGINX - Command in URI | network | 🟠 high | T1190, T1133 | passed |
| 392 | NGINX - Core Dump | network | 🟠 high | T1499 | passed |
| 393 | NGINX - Multiple client errors from single IP address | network | 🟡 medium | T1190, T1133 | passed |
| 394 | NGINX - Multiple server errors from single IP address | network | 🟡 medium | T1498, T1190, T1133 | passed |
| 395 | NRT Base64 Encoded Windows Process Command-lines | endpoint | 🟡 medium | T1059, T1027, T1140 | passed |
| 396 | NTDS theft | endpoint | 🟡 medium | - | passed |
| 397 | oceanlotus-apt32-network | endpoint | 🟡 medium | - | passed |
| 398 | OCI - Delete operations | azure_cloud | 🟡 medium | T1485 | passed |
| 399 | OCI - Deleted users | azure_cloud | 🟡 medium | T1531 | passed |
| 400 | OCI - Event rule deleted | azure_cloud | 🟠 high | T1070 | passed |
| 401 | OCI - Insecure metadata endpoint | azure_cloud | 🟠 high | T1069 | passed |
| 402 | OCI - Launched instances | azure_cloud | 🟡 medium | T1499 | passed |
| 403 | OCI - Multiple instances launched | azure_cloud | 🟡 medium | T1496 | passed |
| 404 | OCI - Multiple instances terminated | azure_cloud | 🟠 high | T1529 | passed |
| 405 | OCI - New users | azure_cloud | 🟡 medium | T1078 | passed |
| 406 | OCI - Terminated instances | azure_cloud | 🟡 medium | T1529 | passed |
| 407 | OCI - Updated instances | azure_cloud | 🟡 medium | T1578 | passed |
| 408 | office-apps-launching-wscipt | endpoint | 🟡 medium | - | passed |
| 409 | Office Apps Launching Wscipt | endpoint | 🟡 medium | T1059, T1105, T1203 | passed |
| 410 | Office Apps Launching Wscipt | endpoint | 🟡 medium | - | passed |
| 411 | Office ASR rule triggered from browser spawned office process. | endpoint | 🟡 medium | T1566.002 | passed |
| 412 | oracle-webLogic-executing-powershell | endpoint | 🟡 medium | - | passed |
| 413 | Oracle - Command in URI | network | 🟠 high | T1190, T1133 | passed |
| 414 | Oracle - Error messages | network | 🟠 high | T1070 | passed |
| 415 | Oracle - Multiple client errors from single IP | network | 🟡 medium | T1190, T1133 | passed |
| 416 | Oracle - Multiple server errors from single IP | network | 🟡 medium | T1498, T1190, T1133 | passed |
| 417 | Oracle - Oracle WebLogic Exploit CVE-2021-2109 | network | 🟠 high | T1190 | passed |
| 418 | Oracle suspicious command execution | endpoint | 🟡 medium | T1210, T1611 | passed |
| 419 | OracleDBAudit - Active Users | azure_custom | 🟡 medium | T1078 | passed |
| 420 | Palo Alto Prisma Cloud - Opened alerts | azure_cloud | 🟡 medium | T1078 | passed |
| 421 | Palo Alto Prisma Cloud - Updated resources | azure_cloud | 🟡 medium | T1133 | passed |
| 422 | PaloAlto - Multiple Deny result by user | network | 🟡 medium | T1190, T1133 | passed |
| 423 | PaloAlto - Rare files observed | network | 🟡 medium | T1190, T1133 | passed |
| 424 | PE file dropped in Color Profile Folder | endpoint | 🟡 medium | T1203 | passed |
| 425 | Persisting via IFEO Registry Key | endpoint | 🟡 medium | T1546.012 | passed |
| 426 | Ping Federate - Abnormal password reset attempts | azure_custom | 🟠 high | T1110 | passed |
| 427 | Ping Federate - Abnormal password resets for user | azure_custom | 🟠 high | T1078, T1098, T1134 | passed |
| 428 | Ping Federate - Password reset requests | azure_custom | 🔵 low | T1078, T1098 | passed |
| 429 | Ping Federate - Rare source IP addresses | azure_custom | 🟡 medium | T1078 | passed |
| 430 | Ping Federate - Top source IP addresses | azure_custom | 🔵 low | T1078 | passed |
| 431 | Ping Federate - Users recently reseted password | azure_custom | 🟡 medium | T1078, T1098 | passed |
| 432 | Potential re-named sdelete usage | endpoint | 🔵 low | T1485, T1036 | passed |
| 433 | Potential re-named sdelete usage (ASIM Version) | endpoint | 🔵 low | T1485, T1036 | passed |
| 434 | powercat-download | endpoint | 🟡 medium | - | passed |
| 435 | powershell-version-2.0-execution | endpoint | 🟡 medium | - | passed |
| 436 | PowerShell adding exclusion path for Microsoft Defender of ProgramData | endpoint | 🟡 medium | - | passed |
| 437 | PowerShell adding exclusion path for Microsoft Defender of ProgramData | endpoint | 🟡 medium | - | passed |
| 438 | PowerShell Downloads | endpoint | 🟡 medium | - | passed |
| 439 | PowerShell downloads | endpoint | 🟡 medium | - | passed |
| 440 | printnightmare-cve-2021-1675 usage detection | endpoint | 🟡 medium | - | passed |
| 441 | PrintNightmare CVE-2021-1675 usage Detection | endpoint | 🟡 medium | - | passed |
| 442 | Private Key Files | endpoint | 🟡 medium | - | passed |
| 443 | procdump-lsass-credentials | endpoint | 🟡 medium | - | passed |
| 444 | PSExec Attrib commands | endpoint | 🟡 medium | - | passed |
| 445 | python-use-by-ransomware-macos | endpoint | 🟡 medium | - | passed |
| 446 | qakbot-campaign-esentutl | endpoint | 🟡 medium | - | passed |
| 447 | qakbot-campaign-outlook | endpoint | 🟡 medium | - | passed |
| 448 | qakbot-campaign-process-injection | endpoint | 🟡 medium | - | passed |
| 449 | qakbot-campaign-self-deletion | endpoint | 🟡 medium | - | passed |
| 450 | qakbot-campaign-suspicious-javascript | endpoint | 🟡 medium | - | passed |
| 451 | Qakbot Campaign Self Deletion | endpoint | 🟡 medium | T1070 | passed |
| 452 | Qakbot Campaign Self Deletion | endpoint | 🟡 medium | - | passed |
| 453 | Qakbot email theft | endpoint | 🟡 medium | - | passed |
| 454 | Qakbot email theft (1) | endpoint | 🟡 medium | - | passed |
| 455 | Quarantine release trend | m365 | 🟡 medium | T1566 | passed |
| 456 | Quarantine release trend | m365 | 🟡 medium | T1566 | passed |
| 457 | Ransomware hits healthcare - Alternate Data Streams use | endpoint | 🟡 medium | - | passed |
| 458 | Ransomware hits healthcare - Cipher.exe tool deleting data | endpoint | 🟡 medium | - | passed |
| 459 | Ransomware hits healthcare - Clearing of system logs | endpoint | 🟡 medium | - | passed |
| 460 | Ransomware hits healthcare - Robbinhood activity | endpoint | 🟡 medium | - | passed |
| 461 | Ransomware hits healthcare - Turning off System Restore | endpoint | 🟡 medium | - | passed |
| 462 | Ransomware hits healthcare - Vulnerable Gigabyte drivers | endpoint | 🟡 medium | - | passed |
| 463 | rce-on-vulnerable-server | endpoint | 🟡 medium | - | passed |
| 464 | recon-with-rundll | endpoint | 🟡 medium | - | passed |
| 465 | Recon with Rundll | endpoint | 🟡 medium | - | passed |
| 466 | RedMenshen-BPFDoor-backdoor | endpoint | 🟡 medium | T1095, T1059.004, T1070 | passed |
| 467 | reverse-shell-ransomware-macos | endpoint | 🟡 medium | - | passed |
| 468 | robbinhood-driver | endpoint | 🟡 medium | - | passed |
| 469 | robbinhood-evasion | endpoint | 🟡 medium | - | passed |
| 470 | Robbinhood Driver | endpoint | 🟡 medium | - | passed |
| 471 | Rundll32 (LOLBins and LOLScripts, Normalized Process Events) | endpoint | 🟡 medium | T1218.011 | passed |
| 472 | RunDLL Suspicious Network Connection | endpoint | 🟡 medium | - | passed |
| 473 | shimcache-flushed | endpoint | 🟡 medium | T1112 | passed |
| 474 | SlackAudit - Deactivated users | m365 | 🟡 medium | T1531 | passed |
| 475 | SlackAudit - New User created | m365 | 🟡 medium | T1136 | passed |
| 476 | SlackAudit - User logins by IP | m365 | 🟡 medium | T1078 | passed |
| 477 | SlackAudit - User Permission Changed | m365 | 🟡 medium | T1078 | passed |
| 478 | SlackAudit - User role changed to admin or owner | m365 | 🔵 low | T1098, T1078 | passed |
| 479 | snip3-encoded-powershell-structure | endpoint | 🟡 medium | - | passed |
| 480 | snip3-malicious-network-connectivity | endpoint | 🟡 medium | - | passed |
| 481 | snip3-revengerat-c2-exfiltration | endpoint | 🟡 medium | - | passed |
| 482 | Snip3 Malicious Network Connectivity | endpoint | 🟡 medium | - | passed |
| 483 | SOCRadar Audit Analysis | azure_custom | 🔵 low | T1526 | passed |
| 484 | SolarWinds Inventory | endpoint | 🟡 medium | T1072 | passed |
| 485 | Spoolsv Spawning Rundll32 | endpoint | 🟡 medium | - | passed |
| 486 | Spoolsv Spawning Rundll32 | endpoint | 🟡 medium | - | passed |
| 487 | Sticky Keys | m365 | 🟡 medium | - | passed |
| 488 | Stolen Images Execution | endpoint | 🟡 medium | - | passed |
| 489 | Stopping multiple processes using taskkill | endpoint | 🟡 medium | T1562 | passed |
| 490 | Stopping multiple processes using taskkill | endpoint | 🟡 medium | - | passed |
| 491 | Stopping multiple processes using taskkill | endpoint | 🟡 medium | - | passed |
| 492 | Stopping processes using net stop | endpoint | 🟡 medium | - | passed |
| 493 | StrRAT-AV-Discovery | endpoint | 🟡 medium | - | passed |
| 494 | StrRAT-Malware-Persistence | endpoint | 🟡 medium | - | passed |
| 495 | SUNBURST and SUPERNOVA backdoor hashes | endpoint | 🟠 high | T1195, T1059, T1546 | passed |
| 496 | SUNBURST and SUPERNOVA backdoor hashes (Normalized File Events) | endpoint | 🟠 high | T1195, T1059, T1546 | passed |
| 497 | SUNBURST network beacons | endpoint | 🟡 medium | T1195, T1059, T1546 | passed |
| 498 | SUNBURST suspicious SolarWinds child processes (Normalized Process Events) | endpoint | 🟡 medium | T1059, T1543 | passed |
| 499 | Suspicious Bitlocker Encryption | endpoint | 🟡 medium | - | passed |
| 500 | Suspicious files in spool folder | endpoint | 🟡 medium | - | passed |
| 501 | Suspicious Files in spool Folder | endpoint | 🟡 medium | - | passed |
| 502 | Suspicious Image Load related to IcedId | endpoint | 🟡 medium | - | passed |
| 503 | Suspicious Image Load related to IcedId | endpoint | 🟡 medium | - | passed |
| 504 | Suspicious JScript staging comment | endpoint | 🟡 medium | - | passed |
| 505 | Suspicious parentprocess relationship - Office child processes. | endpoint | 🟡 medium | T1566.002 | passed |
| 506 | Suspicious PowerShell curl flags | endpoint | 🟡 medium | - | passed |
| 507 | Suspicious process event creation from VMWare Horizon TomcatService | endpoint | 🟡 medium | - | passed |
| 508 | Suspicious Process Injection from Office application | endpoint | 🟡 medium | T1204 | passed |
| 509 | Suspicious Tomcat Confluence Process Launch | endpoint | 🟡 medium | T1203 | passed |
| 510 | Suspicious Tomcat Confluence Process Launch | endpoint | 🟡 medium | T1203 | passed |
| 511 | Teams Malware ZAP | m365 | 🟡 medium | T1566 | passed |
| 512 | Teams Malware ZAP | m365 | 🟡 medium | T1566 | passed |
| 513 | Teams Phish ZAP | m365 | 🟡 medium | T1566 | passed |
| 514 | Teams Phish ZAP | m365 | 🟡 medium | T1566 | passed |
| 515 | Teams Spam ZAP | m365 | 🟡 medium | T1566 | passed |
| 516 | Teams Spam ZAP | m365 | 🟡 medium | T1566 | passed |
| 517 | TEARDROP memory-only dropper | endpoint | 🟠 high | T1543, T1059, T1027 | passed |
| 518 | test | azure_custom |  test | T1190, T1133 | passed |
| 519 | Threat actor Phosphorus masquerading as conference organizers | m365 | 🟡 medium | - | passed |
| 520 | tomcat-8-executing-powershell | endpoint | 🟡 medium | - | passed |
| 521 | Tomcat - Catalina errors | network | 🟡 medium | T1070 | passed |
| 522 | Tomcat - Commands in URI | network | 🟠 high | T1190, T1133 | passed |
| 523 | Tomcat - Known malicious user agent | network | 🟠 high | T1190, T1133 | passed |
| 524 | Tomcat - Multiple client errors from single IP address | network | 🟡 medium | T1190, T1133 | passed |
| 525 | Tomcat - Multiple server errors from single IP address | network | 🟡 medium | T1498, T1190, T1133 | passed |
| 526 | Top 10 External Senders (Malware) | m365 | 🟡 medium | T1566 | passed |
| 527 | Top 10 External Senders (Malware) | m365 | 🟡 medium | T1566 | passed |
| 528 | Top 10 External Senders (Phish) | m365 | 🟡 medium | T1566 | passed |
| 529 | Top 10 External Senders (Phish) | m365 | 🟡 medium | T1566 | passed |
| 530 | Top 10 External Senders (Spam) | m365 | 🟡 medium | T1566 | passed |
| 531 | Top 10 External Senders (Spam) | m365 | 🟡 medium | T1566 | passed |
| 532 | Top 10 External Senders (Spam) | m365 | 🟡 medium | T1566 | passed |
| 533 | Top 10 External Senders (Spam) | m365 | 🟡 medium | T1566 | passed |
| 534 | Top 10 Targeted Users (Malware+Phish+Spam) | m365 | 🟡 medium | T1566 | passed |
| 535 | Top 10 Targeted Users (Malware+Phish+Spam) | m365 | 🟡 medium | T1566 | passed |
| 536 | Top 10 Users clicking on Malicious URLs (Malware) | m365 | 🟡 medium | T1566 | passed |
| 537 | Top 10 Users clicking on Malicious URLs (Malware) | m365 | 🟡 medium | T1566 | passed |
| 538 | Top 10 Users clicking on Malicious URLs (Malware+Phish+Spam) | m365 | 🟡 medium | T1566 | passed |
| 539 | Top 10 Users clicking on Malicious URLs (Malware+Phish+Spam) | m365 | 🟡 medium | T1566 | passed |
| 540 | Top 10 Users clicking on Malicious URLs (Phish) | m365 | 🟡 medium | T1566 | passed |
| 541 | Top 10 Users clicking on Malicious URLs (Phish) | m365 | 🟡 medium | T1566 | passed |
| 542 | Top 10 Users clicking on Malicious URLs (Spam) | m365 | 🟡 medium | T1566 | passed |
| 543 | Top 10 Users clicking on Malicious URLs (Spam) | m365 | 🟡 medium | T1566 | passed |
| 544 | Top external malicious senders | m365 | 🟡 medium | T1566 | passed |
| 545 | Top external malicious senders | m365 | 🟡 medium | T1566 | passed |
| 546 | Top malicious URLs clicked by users in Teams | m365 | 🟡 medium | T1566 | passed |
| 547 | Top malicious URLs clicked by users in Teams | m365 | 🟡 medium | T1566 | passed |
| 548 | Top targeted users | m365 | 🟡 medium | T1566 | passed |
| 549 | Top targeted users | m365 | 🟡 medium | T1566 | passed |
| 550 | Top Users receiving Malware | m365 | 🟡 medium | T1566 | passed |
| 551 | Top Users receiving Malware | m365 | 🟡 medium | T1566 | passed |
| 552 | Top Users receiving Phish | m365 | 🟡 medium | T1566 | passed |
| 553 | Top Users receiving Phish | m365 | 🟡 medium | T1566 | passed |
| 554 | Total Submissions by Submission Type | m365 | 🟡 medium | T1566 | passed |
| 555 | Total Submissions by Submission Type | m365 | 🟡 medium | T1566 | passed |
| 556 | Trend Micro CAS - Ransomware infection | m365 | 🟠 high | T1486 | passed |
| 557 | Trend Micro CAS - Ransomware outbreak | m365 | 🟠 high | T1486 | passed |
| 558 | Trust Monitor Event | azure_custom | 🟡 medium | T1528, T1555 | passed |
| 559 | turn-off-system-restore | endpoint | 🟡 medium | - | passed |
| 560 | Turning off services using sc exe | endpoint | 🟡 medium | - | passed |
| 561 | Turning off services using sc exe | endpoint | 🟡 medium | - | passed |
| 562 | Turning off System Restore | endpoint | 🟡 medium | - | passed |
| 563 | Ubiquiti - connection to non-corporate DNS server | azure_custom | 🟡 medium | T1572, T1041 | passed |
| 564 | umworkerprocess-unusual-subprocess-activity | endpoint | 🟡 medium | - | passed |
| 565 | UMWorkerProcess Creating Webshell | endpoint | 🟡 medium | - | passed |
| 566 | Unusual identity creation using exchange powershell | endpoint | 🟠 high | T1136 | passed |
| 567 | URL Clicks by Action | m365 | 🟡 medium | T1566 | passed |
| 568 | URL Clicks by Action | m365 | 🟡 medium | T1566 | passed |
| 569 | URL Detection | endpoint | 🟡 medium | - | passed |
| 570 | Use of MSBuild as LOLBin | endpoint | 🟡 medium | - | passed |
| 571 | Vaikora - Feed outage detection | azure_custom | 🔵 low | - | passed |
| 572 | Valence Security Alerts | azure_custom | 🟠 high | - | passed |
| 573 | VMWare-LPE-2022-22960 | endpoint | 🟡 medium | T1204, T1548 | passed |
| 574 | Vulerabilities | network | 🟠 high | T1189, T1059, T1053, T1548 | passed |
| 575 | Webserver Executing Suspicious Applications | endpoint | 🟡 medium | - | passed |
| 576 | Webserver Executing Suspicious Applications | endpoint | 🟡 medium | - | passed |
| 577 | Windows Anitivirus and EDR Elevation of Privilege Vulnerability | endpoint | 🟡 medium | t1574 | passed |
| 578 | Windows Print Spooler Service Suspicious File Creation | endpoint | 🟡 medium | T1574 | passed |
| 579 | Windows Spooler Service Suspicious File Creation | endpoint | 🟡 medium | t1574 | passed |
| 580 | Windows System Shutdown/Reboot (Normalized Process Events) | endpoint | 🟡 medium | T1529 | passed |
| 581 | Windows System Shutdown/Reboot (Normalized Process Events) | azure_custom | 🟡 medium | T1529 | passed |
| 582 | winrar-cve-2018-20250-ace-files | endpoint | 🟡 medium | - | passed |
| 583 | winrar-cve-2018-20250-file-creation | endpoint | 🟡 medium | - | passed |
| 584 | ZeroFox Alerts - High Severity Alerts | azure_custom | 🟠 high | T1583, T1586, T1566 | passed |
| 585 | ZeroFox Alerts - Informational Severity Alerts | azure_custom | ⚪ informational | T1583, T1586, T1566 | passed |
| 586 | ZeroFox Alerts - Low Severity Alerts | azure_custom | 🔵 low | T1583, T1586, T1566 | passed |
| 587 | ZeroFox Alerts - Medium Severity Alerts | azure_custom | 🟡 medium | T1583, T1586, T1566 | passed |
| 588 | Zip-Doc - Word Launching MSHTA | endpoint | 🟡 medium | - | passed |
| 589 | Zscaler - Applications using by accounts | azure_custom | 🔵 low | T1190, T1133 | passed |
| 590 | Zscaler - Unexpected event count of rejects by policy | azure_custom | 🟠 high | T1078, T1133 | passed |

## App / APM Queries

| # | Title | Type | Severity | MITRE |
|---|-------|------|----------|-------|
| 1 | APM: Browser Attack to WAF Block Correlation | Curated application analytics | 🟠 high | T1190 |
| 2 | APM: Browser Fingerprinting via Canvas/WebGL/AudioContext | Source-derived browser detection | 🟡 medium | T1592.004 |
| 3 | APM: Clickjacking - Missing Frame Protection Headers | Source-derived browser detection | 🟡 medium | T1185 |
| 4 | APM: CSRF Token Missing or Invalid on State-Changing Request | Source-derived browser detection | 🟡 medium | T1185 |
| 5 | APM: DOM-Based Attack via Dangerous JavaScript APIs | Source-derived browser detection | 🟠 high | T1059.007 |
| 6 | APM: Octo Demo API Gateway Edge Decisions | Curated application analytics | 🟠 high | - |
| 7 | APM: Octo Demo Attack Path Link | Curated application analytics | 🔴 critical | - |
| 8 | APM: Octo Demo Attack Timeline | Curated application analytics | 🟠 high | - |
| 9 | APM: Octo Demo Attack Trace Correlation | Curated application analytics | 🟠 high | - |
| 10 | APM: Octo Demo Compromised VM Pivots | Curated application analytics | 🔴 critical | - |
| 11 | APM: Octo Demo Database Spans | Curated application analytics | 🟡 medium | - |
| 12 | APM: Octo Demo Error Logs by Span | Curated application analytics | 🟠 high | - |
| 13 | APM: Octo Demo Java Sidecar Error Correlation | Curated application analytics | 🟡 medium | - |
| 14 | APM: Octo Demo Metric Samples | Curated application analytics | ⚪ informational | - |
| 15 | APM: Octo Demo OSQuery Host Evidence | Curated application analytics | 🟠 high | - |
| 16 | APM: Octo Demo Payment Threats | Curated application analytics | 🔴 critical | - |
| 17 | APM: Octo Demo RED Metrics | Curated application analytics | ⚪ informational | - |
| 18 | APM: Octo Demo Request and Error Timeline | Curated application analytics | ⚪ informational | - |
| 19 | APM: Octo Demo API Gateway Threat Detection Rule | Curated application analytics | 🟠 high | - |
| 20 | APM: Octo Demo Compromised VM Detection Rule | Curated application analytics | 🔴 critical | - |
| 21 | APM: Octo Demo Java Payment Error Detection Rule | Curated application analytics | 🟠 high | - |
| 22 | APM: Octo Demo Payment Interception Detection Rule | Curated application analytics | 🔴 critical | - |
| 23 | APM: Octo Demo Payment Redirect Detection Rule | Curated application analytics | 🔴 critical | - |
| 24 | APM: Octo Demo Span Latency Hotspots | Curated application analytics | 🟡 medium | - |
| 25 | APM: Octo Demo Span Link Analysis | Curated application analytics | 🟡 medium | - |
| 26 | APM: Octo Demo Trace Investigation Tiles | Curated application analytics | 🟠 high | - |
| 27 | APM: Octo Demo Trace to Log Correlation | Curated application analytics | 🟡 medium | - |
| 28 | APM: OWASP Attack Volume by Service | Curated application analytics | ⚪ informational | T1190 |
| 29 | APM: Session Hijacking - Rapid Session Changes | Source-derived browser detection | 🟠 high | T1539, T1550.004 |
| 30 | APM: SQL Injection Attack in Request | Source-derived browser detection | 🔴 critical | T1190 |
| 31 | APM: Suspicious JavaScript Execution Patterns | Source-derived browser detection | 🟠 high | T1059.007, T1056.001, T1496 |
| 32 | APM: Total Browser Attacks (24h) | Curated application analytics | ⚪ informational | T1190 |
| 33 | APM: Browser Attack Trace Correlation | Curated application analytics | 🟠 high | T1190, T1059.007 |
| 34 | APM: Cross-Site Scripting (XSS) Attack in Request | Source-derived browser detection | 🟠 high | T1189, T1059.007 |
| 35 | Application Authentication Brute Force | Curated application analytics | 🟠 high | T1110, T1110.003 |
| 36 | Cross-Service Trace Correlation (CRM ↔ Drone Shop) | Curated application analytics | ⚪ informational | - |
| 37 | Database Performance Correlation (ATP → APM → Logs) | Curated application analytics | ⚪ informational | - |
| 38 | Application Error Rate by Service | Curated application analytics | 🟠 high | T1499 |
| 39 | Order Sync Pipeline Health (Drone Shop → CRM) | Curated application analytics | 🟡 medium | - |
| 40 | OWASP Attack Detection (CRM + Drone Shop) | Curated application analytics | 🔴 critical | T1190, T1059, T1110 |
| 41 | Request Rate by Service and Endpoint | Curated application analytics | ⚪ informational | - |
| 42 | Security Attack Source IP Analysis | Curated application analytics | 🟠 high | T1190, T1110 |
| 43 | Application Service Health Timeline | Curated application analytics | ⚪ informational | - |
| 44 | Slow Request Detection (>2s) | Curated application analytics | 🟡 medium | T1499 |
| 45 | SQL Injection and XSS Attack Detection | Curated application analytics | 🔴 critical | T1190, T1059.007 |
| 46 | WAF Signal Correlation with Application Traces | Curated application analytics | 🟠 high | T1562, T1190 |
| 47 | ATLAS: Adversarial / Obfuscated Input to ML Endpoint (AML.T0043) | Curated application analytics | 🟡 medium | - |
| 48 | ATLAS: LLM Jailbreak Attempt Against Application (AML.T0054) | Curated application analytics | 🟠 high | - |
| 49 | ATLAS: LLM Sensitive-Information Disclosure Attempt (AML.T0057) | Curated application analytics | 🟠 high | - |
| 50 | ATLAS: Bulk Extraction via ML Inference API (AML.T0024 / AML.T0040) | Curated application analytics | 🟡 medium | T1567 |
| 51 | ATLAS: Unauthorized ML Inference API Access (AML.T0040) | Curated application analytics | 🟡 medium | - |
| 52 | ATLAS: Denial of ML Service / Inference Flood (AML.T0029 / AML.T0046) | Curated application analytics | 🟡 medium | T1499 |
| 53 | ATLAS: LLM Prompt Injection in Application Request (AML.T0051) | Curated application analytics | 🟠 high | - |
| 54 | OKE: Boopkit Attack Timeline | Curated application analytics | 🔴 critical | - |
| 55 | OKE: eBPF Rootkit Activity | Curated application analytics | 🔴 critical | - |
| 56 | OKE: Exec and Node Escape | Curated application analytics | 🟠 high | - |
| 57 | OKE: Kubernetes Attack Overview | Curated application analytics | 🟠 high | - |
| 58 | OKE: Kubernetes Attack Path Link | Curated application analytics | 🟠 high | - |
| 59 | OKE: Privileged Workload Creation | Curated application analytics | 🔴 critical | - |
| 60 | OKE: Boopkit eBPF Rootkit Detection Rule | Curated application analytics | 🔴 critical | - |
| 61 | OKE: Privileged Kubernetes Workload Detection Rule | Curated application analytics | 🔴 critical | - |
| 62 | OKE: Secrets and RBAC Abuse | Curated application analytics | 🔴 critical | - |

## Hunting Queries

| # | Title | Method | Severity | MITRE |
|---|-------|--------|----------|-------|
| 1 | AC-Hunter 01: C2 Beaconing Detection (RITA Periodic Callback Score) | frequency_analysis | 🔴 critical | T1071.001, T1573, T1095 |
| 2 | AC-Hunter 02: Long Connections & Persistent RMM/Backdoor Sessions | outlier_detection | 🟠 high | T1219, T1572, T1021.001 |
| 3 | AC-Hunter 03: DNS Beaconing, Tunneling & FQDN Subdomain Entropy | field_analysis | 🔴 critical | T1071.004, T1048.003, T1568.002 |
| 4 | AC-Hunter 04: Client Signature, User-Agent & TLS JA3/JA4 Fingerprint Anomalies | rare_value | 🟠 high | T1071.001, T1595.002, T1219 |
| 5 | AC-Hunter 05: Strobe High-Frequency C2 & VCN Flow Port Scan Sweeps | frequency_analysis | 🟠 high | T1046, T1595.001, T1071 |
| 6 | AC-Hunter 06: Multi-Protocol & Non-Standard Port Abuse (8443, 7844, 4444, 5985) | outlier_detection | 🟠 high | T1571, T1090, T1572 |
| 7 | AC-Hunter 07: Threat Intelligence IOC Hit & Safelist Filtering | threat_intel_correlation | 🔴 critical | T1071, T1041, T1583.001 |
| 8 | AC-Hunter 08: Composite Host Threat Score (0-100) & Multi-Cloud Cross-CSP Correlation | grouping_correlation | 🔴 critical | T1078.004, T1098.001, T1562.007, T1530 |
| 9 | Hunting: AD Attack Timeline - Multi-Stage Credential Attack Chain | - | 🔴 critical | T1003.006, T1558.003, T1110.001, T1134, T1550.003 |
| 10 | BLUELIGHT APT37 Kill Chain Correlation | - | 🔴 critical | T1189, T1203, T1027, T1071.001, T1082, T1012, T1083, T1113, T1555.003, T1105, T1567.002 |
| 11 | BLUELIGHT: Attack Path (per Host) | - | 🔴 critical | T1189, T1203, T1027, T1083, T1082, T1555.003, T1056.001, T1071.001, T1567.002 |
| 12 | BLUELIGHT: Kill Chain Timeline | - | ⚪ informational | T1189, T1203, T1071.001, T1555.003 |
| 13 | BLUELIGHT: Source x Process Breakdown | - | ⚪ informational | T1189, T1071.001, T1555.003 |
| 14 | BLUELIGHT: Top Affected Hosts | - | 🟠 high | T1189, T1203, T1555.003, T1071.001 |
| 15 | BLUELIGHT: Total Detections (24h) | - | ⚪ informational | T1189, T1071.001, T1555.003, T1567.002 |
| 16 | Browser Attack Frequency Analysis (SOC Application Logs) | - | 🔴 critical | T1190, T1189, T1059.007, T1496 |
| 17 | C2: Affected Hosts KPI | - | 🔴 critical | T1071, T1095 |
| 18 | C2: Beacon Activity Timeline | - | 🟠 high | T1071, T1071.001, T1071.004 |
| 19 | C2: Communication Topology | - | 🔴 critical | T1071, T1095 |
| 20 | C2: Destination IP Drilldown | - | 🔴 critical | T1071.001, T1041 |
| 21 | C2: DNS Beacon Queries KPI | - | 🟠 high | T1071.004 |
| 22 | C2: DNS Beacon Sources | - | 🟠 high | T1071.004 |
| 23 | C2: Flow Connections KPI | - | 🔴 critical | T1071.001, T1041 |
| 24 | C2: HTTPS Beaconing Drilldown | - | 🔴 critical | T1071.001 |
| 25 | C2: Top DNS Beacon Domains | - | 🟠 high | T1071.004, T1048.003 |
| 26 | C2: Unique DNS Domains KPI | - | 🟡 medium | T1071.004, T1568.002 |
| 27 | ClickFix: Clipboard PowerShell Execution | - | 🔴 critical | T1566, T1204, T1059.001, T1027 |
| 28 | ClickFix: LOLBin Payload Execution | - | 🟠 high | T1218, T1218.005, T1218.011, T1059.007 |
| 29 | Cloud Control-Plane Discovery Burst | - | 🟠 high | T1526 |
| 30 | Cloud Identity: AiTM Token Abuse | - | 🔴 critical | T1528, T1538, T1530 |
| 31 | Cloud Identity to Control-Plane Takeover | - | 🔴 critical | T1078, T1098, T1526, T1530 |
| 32 | Cloud Secret and Object Collection | - | 🔴 critical | T1555, T1530 |
| 33 | 2025-2026: Compromised Machines and Data | - | 🟠 high | T1566, T1059, T1528, T1041 |
| 34 | Coordinator Scenarios: Affected Hosts (l7d) | - | 🟠 high | - |
| 35 | Coordinator Scenarios: Attack Timeline (l7d) | - | 🟠 high | - |
| 36 | Coordinator Scenarios: Critical Alerts (l7d) | - | 🔴 critical | - |
| 37 | Coordinator Scenarios: Log Source → Process (l7d) | - | 🟠 high | - |
| 38 | Coordinator Scenarios: Distinct Processes Observed (l7d) | - | 🟠 high | - |
| 39 | Coordinator Scenarios: Log Source Breakdown (l7d) | - | 🟠 high | - |
| 40 | Coordinator Scenarios: Top Affected Hosts (l7d) | - | 🟠 high | - |
| 41 | Coordinator Scenarios: Total Hits (l7d) | - | 🔴 critical | - |
| 42 | CrashFix: Python RAT Activity | - | 🔴 critical | T1059.006, T1105, T1071.001 |
| 43 | Hunting: Credential Attack Correlation (PowerShell + Mimikatz + Kerberoast) | - | 🔴 critical | T1003.001, T1558.003, T1059.001 |
| 44 | Attack Activity Timeline by Log Source (l21d) | - | ⚪ informational | - |
| 45 | Cloud: Critical OCI Audit Events (l21d) | - | 🔴 critical | - |
| 46 | Top Attacker Source IPs - OCI Audit (l21d) | - | 🟠 high | - |
| 47 | DNS Exfiltration Detection (Entropy Analysis) | field_analysis | 🟠 high | T1048, T1071.004 |
| 48 | 2025-2026: Exfiltration After Initial Access | - | 🔴 critical | T1530, T1041, T1567 |
| 49 | FLF: BITS Exfiltration Hunt | free_lab_friday_source_hunt | 🟠 high | T1197, T1048.003 |
| 50 | FLF: Cloud Service Exfiltration Hunt | free_lab_friday_source_hunt | 🔴 critical | T1071.001, T1567, T1567.002 |
| 51 | FLF: Credential Stuffing Pattern | free_lab_friday_source_hunt | 🟠 high | T1110.004, T1078 |
| 52 | FLF: DNS C2 Pattern Analysis | free_lab_friday_source_hunt | 🟠 high | T1071.004, T1048.003 |
| 53 | FLF: Domain Fronting CDN C2 Hunt | free_lab_friday_source_hunt | 🟠 high | T1090.004, T1071.001 |
| 54 | FLF: New User Persistence | free_lab_friday_source_hunt | 🔴 critical | T1136.001, T1136.002 |
| 55 | FLF: Port Knocking Sequence Drilldown | free_lab_friday_source_hunt | 🟡 medium | T1021.004, T1095 |
| 56 | FLF: vsagent HTTP Beaconing | free_lab_friday_source_hunt | 🔴 critical | T1071.001, T1041 |
| 57 | Hunting: GOAD/Apex Caldera Attack Chain (Multi-Stage) | - | 🔴 critical | T1003.006, T1558.003, T1110.001, T1134, T1550.003 |
| 58 | Hunting: GOAD/Apex Caldera Sandcat Agent Activity | - | 🔴 critical | T1053.005, T1036, T1071.001, T1562.001 |
| 59 | Hunting: Kerberoasting Anomaly - RC4 vs AES Encryption Ratio | - | 🔴 critical | T1558.003 |
| 60 | Linux Data Staging and Exfiltration Indicators | combined_scoring | 🟠 high | T1560.001, T1074.001 |
| 61 | Linux Multi-Stage Attack Indicators (Combined Methods) | multi_stage | 🔴 critical | T1110, T1059.004 |
| 62 | Linux Unusual Outbound Connection Frequency | - | 🟡 medium | T1071, T1041 |
| 63 | Linux Persistence Indicator Score (Combined Methods) | scoring | 🟠 high | T1053, T1543.002, T1098.004 |
| 64 | Linux Process Execution from Unusual Paths | - | 🟡 medium | T1059, T1036.005 |
| 65 | Linux Rare Process Detection (Stacking) | rare_value | 🟡 medium | T1059.004 |
| 66 | Linux Rare Process Execution by Host | - | 🟡 medium | T1059, T1036 |
| 67 | Linux User Privilege Change Correlation | - | 🟡 medium | T1548.003, T1003 |
| 68 | Hunting: Logon Anomaly - Account Activity Profiling | - | 🟠 high | T1078, T1021, T1134 |
| 69 | MELTS: APM Log Trace Correlation | - | 🟠 high | T1190, T1059, T1499 |
| 70 | MELTS: Attack Path Link Drilldown | - | 🔴 critical | T1566, T1059, T1218, T1071.001, T1041 |
| 71 | MELTS: 2025-2026 Attack Signal Overview | - | 🔴 critical | T1566, T1059.001, T1218, T1219, T1071.001, T1530, T1041 |
| 72 | MELTS: 2025-2026 Attack Timeline | - | 🟠 high | T1566, T1059, T1071, T1041 |
| 73 | MELTS: Datasource Coverage KPI | - | ⚪ informational | - |
| 74 | MELTS: Last-Week Risk Exposure | - | 🔴 critical | T1566, T1059, T1218, T1219, T1528, T1530, T1071.001, T1041 |
| 75 | Geographic Health: Cloud Provider Summary | aggregation | ⚪ informational | - |
| 76 | Geographic Health: Instance Detail with Coordinates | detail_view | ⚪ informational | - |
| 77 | Geographic Health: Regional Status on Global Map | geographic_analysis | ⚪ informational | - |
| 78 | Geographic Health: Service Tier Status | aggregation | ⚪ informational | - |
| 79 | Geographic Health: Unhealthy Regions Alert | alerting | 🟠 high | - |
| 80 | C2 Beaconing Detection (Periodic Connection Analysis) | frequency_analysis | 🟠 high | T1071, T1573 |
| 81 | OCI After-Hours IAM Activity (Time-Based Anomaly) | time_anomaly | 🟡 medium | T1098 |
| 82 | OCI API Call Burst by User | - | 🟡 medium | T1119, T1530 |
| 83 | OCI Audit Failures | frequency | 🟡 medium | T1078 |
| 84 | OCI Console Login Brute Force (Frequency Analysis) | frequency_analysis | 🟠 high | T1078, T1110 |
| 85 | OCI Cross-Compartment Activity Anomaly | - | 🟡 medium | T1087.004, T1580 |
| 86 | OCI Failed Action Spike by Source IP | - | 🟡 medium | T1110, T1078 |
| 87 | OCI IAM and Fusion Activity Correlation | grouping_correlation | 🟠 high | T1078, T1098 |
| 88 | OCI IAM Policy Changes | frequency | 🟠 high | T1098 |
| 89 | OCI IAM Rapid Configuration Changes (Anomaly Detection) | anomaly_detection | 🟠 high | T1098, T1078 |
| 90 | OCI Multiple Users from Same IP (Grouping) | grouping | 🟠 high | T1078, T1110.004 |
| 91 | OCI Object Storage Access from External Source | frequency | 🟡 medium | T1530 |
| 92 | OCI Off-Hours Administrative Activity | - | 🟡 medium | T1078, T1098 |
| 93 | OCI Privilege Escalation Chain Detection | combined_scoring | 🔴 critical | T1098, T1078 |
| 94 | OCI Programmatic Credential Creation Burst | grouping_correlation | 🟠 high | T1098.001 |
| 95 | OCI Resource Deletion Wave | - | 🟡 medium | T1485, T1489 |
| 96 | OCI Resource Destruction Spike (Anomaly Detection) | anomaly_detection | 🔴 critical | T1485, T1489 |
| 97 | OCI Unusual API Caller - First Seen User-Agent | - | 🟡 medium | T1087, T1078 |
| 98 | OCI VCN: External Egress Traffic | - | ⚪ informational | T1071, T1041 |
| 99 | OCI VCN Rejected Traffic Spike | frequency | 🟠 high | T1046 |
| 100 | Octo Chaos — Stale Scenario State | - | 🟡 medium | - |
| 101 | Octo Checkout — DB Slowness Correlated With Chaos | - | 🟡 medium | T1499 |
| 102 | Octo WAF Detections vs App 5xx | - | 🟡 medium | T1190 |
| 103 | RMM: Post-Compromise Remote Access Activity | - | 🟠 high | T1219, T1071.001 |
| 104 | SharePoint ToolShell: Exploitation Attempts | - | 🔴 critical | T1190, T1505.003 |
| 105 | SharePoint ToolShell: Webshell Post-Exploit | - | 🔴 critical | T1505.003, T1059 |
| 106 | SSH Brute Force Detection (Frequency Analysis) | frequency_analysis | 🟠 high | T1110.001 |
| 107 | Storyline Day 1: External Port Scan, WAF/API Gateway 401/403 Bursts & VCN Flow Sweeps | grouping_correlation | 🟠 high | T1595.001, T1595.002, T1190 |
| 108 | Storyline Day 2: OKE Pod Breakout & IMDSv2 Credential Harvesting | grouping_correlation | 🔴 critical | T1552.005, T1552.007, T1611 |
| 109 | Storyline Day 3: Caldera Agent Deployment & GOAD Active Directory Discovery | grouping_correlation | 🔴 critical | T1053.005, T1087.002, T1482, T1071.001 |
| 110 | Storyline Day 4: Living-off-the-Land RMM Tunnel, AMSI Bypass & Kerberoasting | grouping_correlation | 🔴 critical | T1059.001, T1562.001, T1219, T1558.003 |
| 111 | Storyline Day 5: DCSync Replication & Service Persistence on GOAD KingsLanding | grouping_correlation | 🔴 critical | T1003.006, T1543.003, T1053.005 |
| 112 | Storyline Day 6: Oracle Data Safe & Autonomous Database Sensitive SQL Extraction | grouping_correlation | 🔴 critical | T1213, T1005, T1530 |
| 113 | Storyline Day 7: DNS Tunneling, C2 Egress & ObserveAI MELTS Automated Containment | grouping_correlation | 🔴 critical | T1048.003, T1071.004, T1041 |
| 114 | Login Activity Time-Series Anomaly | time_series_anomaly | 🟠 high | T1078, T1110 |
| 115 | WAF Attack Frequency by Source IP (Frequency Analysis) | frequency_analysis | 🟠 high | T1190 |
| 116 | WAF Multi-Attack Vector Scoring (Combined Methods) | scoring | 🔴 critical | T1190, T1059 |
| 117 | SQL Injection Pattern Stacking (Rare Value Detection) | rare_value | 🟠 high | T1190 |
| 118 | Wazuh: File Integrity Monitoring Events | - | 🟠 high | - |
| 119 | Wazuh: Alert Level Distribution | - | 🟠 high | - |
| 120 | Wazuh: Recent Alerts (All) | - | 🟠 high | - |
| 121 | Wazuh: Top Firing Rules | - | 🟠 high | - |
| 122 | Wazuh: System Inventory | - | 🟠 high | - |
| 123 | Wazuh: Installed Packages | - | 🟠 high | - |
| 124 | Wazuh: Alerts Evolution Over Time | - | 🟠 high | - |
| 125 | Wazuh: MITRE Attacks by Technique | - | 🟠 high | - |
| 126 | Wazuh: Recent MITRE Events | - | 🟠 high | - |
| 127 | Wazuh: Rule Level by Tactic | - | 🟠 high | - |
| 128 | Wazuh: Top Agents by MITRE Alerts | - | 🟠 high | - |
| 129 | Wazuh: Top MITRE Tactics | - | 🟠 high | - |
| 130 | Wazuh: MITRE Detections (KPI) | - | 🟠 high | - |
| 131 | Wazuh: Compliance Mapping | - | 🟠 high | - |
| 132 | Wazuh: Failed SCA Checks | - | 🟠 high | - |
| 133 | Wazuh: SCA Policy Score | - | 🟠 high | - |
| 134 | Wazuh: Vulnerabilities by Agent | - | 🟠 high | - |
| 135 | Wazuh: Critical Vulnerabilities (KPI) | - | 🟠 high | - |
| 136 | Wazuh: CVSS Score Distribution | - | 🟠 high | - |
| 137 | Wazuh: High Vulnerabilities (KPI) | - | 🟠 high | - |
| 138 | Wazuh: Low Vulnerabilities (KPI) | - | 🟠 high | - |
| 139 | Wazuh: Medium Vulnerabilities (KPI) | - | 🟠 high | - |
| 140 | Wazuh: Top CVEs | - | 🟠 high | - |
| 141 | Wazuh: Top Vulnerable Packages | - | 🟠 high | - |
| 142 | Web Attack Geographic Anomaly (Rare Country Detection) | rare_value | 🟡 medium | T1190 |
| 143 | Web Application Brute Force Detection (Frequency Analysis) | frequency_analysis | 🟠 high | T1110.001, T1110.003 |
| 144 | Web Directory Scanning IP Clustering (Anomaly Detection) | anomaly_detection | 🟡 medium | T1595.002 |
| 145 | OWASP Multi-Stage Web Attack Chain (Combined Methods) | multi_stage | 🔴 critical | T1190, T1110, T1059 |
| 146 | Web Scanner Tool Identification (User Agent Stacking) | rare_value | 🟡 medium | T1595.002 |
| 147 | Web-to-Cloud: Attack Path Link Analysis | - | 🔴 critical | T1190, T1552.005, T1071.001, T1041 |
| 148 | Web-to-Cloud: Correlated Attack Timeline | - | 🔴 critical | T1190, T1552.005, T1071.001, T1041 |
| 149 | Web-to-Cloud: OCI Audit Cloud Abuse | - | 🔴 critical | T1580, T1530, T1567 |
| 150 | Web-to-Cloud: Compromised Cloud Identity | - | 🔴 critical | T1552.005, T1580, T1530 |
| 151 | Web-to-Cloud: Compromised Machines | - | 🟠 high | T1059, T1071.001 |
| 152 | Web-to-Cloud: Entry Point and SSRF Evidence | - | 🔴 critical | T1190 |
| 153 | Web-to-Cloud: Exfiltrated Data Evidence | - | 🔴 critical | T1530, T1041, T1567 |
| 154 | Web-to-Cloud: Network Firewall C2 and Threat Alerts | - | 🔴 critical | T1071.001, T1041 |
| 155 | Web-to-Cloud: MITRE Stage Breakdown | - | 🟠 high | T1190, T1552.005, T1071.001, T1041 |
| 156 | Web-to-Cloud: VCN Egress and Exfil Flows | - | 🔴 critical | T1071.001, T1041 |
| 157 | Windows High-Entropy DNS Queries | - | 🟡 medium | T1071.004, T1048.003 |
| 158 | Windows Lateral Movement Timeline | - | 🟡 medium | T1021.002, T1021.006, T1021.001 |
| 159 | Windows LOLBin Usage Frequency Anomaly | - | 🟡 medium | T1218, T1059 |
| 160 | Windows Rare Parent-Child Process Relationships | - | 🟡 medium | T1055, T1218 |
| 161 | Windows Administrator Logon | privileged_access | 🟠 high | T1078 |
| 162 | Windows Failed Logon Burst by Source | frequency | 🟠 high | T1110 |
| 163 | Windows New Local User Created | persistence | 🟠 high | T1136.001 |
| 164 | Windows User Added to Administrators or Remote Desktop Users | privileged_access | 🔴 critical | T1098 |
| 165 | Windows Successful RDP Logon Outside Business Hours | time_anomaly | 🟠 high | T1021.001 |
| 166 | Windows Credential Access Tool Cluster (Grouping) | grouping | 🔴 critical | T1003, T1558.003 |
| 167 | Windows Defense Evasion Score (Combined Methods) | scoring | 🔴 critical | T1562, T1548.002, T1070 |
| 168 | Windows Lateral Movement Tool Cluster (Grouping) | grouping | 🔴 critical | T1021, T1570 |
| 169 | Windows Suspiciously Long Command Line (Field Analysis) | field_analysis | 🟠 high | T1059.001, T1027 |
| 170 | Windows Process from Unusual Path (Rare Value Analysis) | rare_value | 🟠 high | T1204, T1036 |
| 171 | Windows Rare Process Detection (Stacking) | rare_value | 🟡 medium | T1059 |

## STIG Compliance Rules

| Rule | STIG Control | Category | Severity |
|------|-------------|----------|----------|
| OCI Bastion Session Created | AC-17 | CAT II | medium |
| OCI Instance Console Connection Created | AC-17 | CAT I | high |
| OCI Object Storage Pre-Authenticated Request Created | AC-3 | CAT I | high |
| OCI Compartment Deleted | AC-6 | CAT I | critical |
| OCI Dynamic Group Created | AC-6 | CAT II | medium |
| OCI Audit Configuration Changed | AU-11 | CAT I | high |
| OCI Log Group Deleted | AU-11 | CAT I | critical |
| OCI Cloud Infrastructure Discovery | AU-12 | CAT III | low |
| OCI Cloud Shell Session Started | AU-12 | CAT III | low |
| OCI Function Invoked | AU-12 | CAT III | low |
| OCI Notification Subscription Created | AU-12 | CAT II | medium |
| OCI Database System Terminated | CP-9 | CAT I | critical |
| OCI Password Spraying Attack | IA-2 | CAT I | high |
| OCI User MFA Not Enabled | IA-2 | CAT I | high |
| OCI Auth Token Created | IA-5 | CAT II | medium |
| OCI Customer Secret Key Created | IA-5 | CAT I | high |
| OCI User Password Reset by Admin | IA-5 | CAT I | high |
| OCI Identity Provider Created | IA-8 | CAT I | high |
| OCI Vault Key Rotation Overdue | SC-12 | CAT II | medium |
| OCI Cross-Region Data Copy | SC-28 | CAT I | high |
| OCI Vault Secret Deleted | SC-28 | CAT I | high |
| OCI Network Firewall Policy Modified | SC-7 | CAT I | high |
| OCI Security List Allows All Protocols | SC-7 | CAT I | high |
| OCI VCN Peering Connection Created | SC-7 | CAT II | medium |

---
*Generated from 857 Sigma source rules routed to 545 top-level detection queries, 335 agentic attack detections, and 8 browser app queries, plus 590 Microsoft Sentinel conversions, 54 curated app/APM analytics, and 171 hunting queries*