# ARTEX Defense Playbook (Dec 2026)

> Repository reference. Three IPv4 literals are redacted. See the [ARTEX dashboard runbook](../ARTEX_DEFENSE_DASHBOARD.md) for private lookup preparation.

Source: *"STOP ARTEX. Detect the attack. Break the chain."* — Joas Antonio dos Santos, Defender Field Guide, Dec 2026 (attached by Adi, t1203u, 2026-12-13).
Distilled by Firstmate for: OCI Log Analytics Detection (ARTEX Defense Dashboard), OCI Guardian, ObserveAI. FM IDs: FM-ARTEX-LA-DASHBOARD-20261213, FM-ARTEX-GUARDIAN-KB-20261213, FM-ARTEX-OBSERVEAI-KB-20261213.

> All indicators below are **leads, not verdicts**. Keep source, confidence and expiry on every IOC. Never attribute on IP alone.

## 1. Defense chain (4 layers)

| Layer | Focus | Control families |
|---|---|---|
| Exposure | Public apps, APIs, VPN/ZTNA, upload routes, admin consoles, metadata endpoints | Edge (WAF, rate limits, inventory) |
| Identity | Sign-ins, OAuth apps, service principals, workload identities | Detection (sign-in + audit correlation) |
| Workload | Web workers, servers, containers, EDR telemetry | Deception (decoys) + Detection |
| Data | Secrets, vaults, object storage, databases | Hardening (least privilege, private vaults, short-lived creds) |

Cross-cutting control types: **Edge / Detection / Deception / Hardening**.

## 2. Attack phases

| # | Phase | Observable behaviour |
|---|---|---|
| 01 | Recon | Rapid path discovery; varied/rotating clients; probing without the normal browser asset loads (no CSS/JS/img fetches) |
| 02 | Access | Password spraying; use of exposed secrets; SSRF; anonymous uploads |
| 03 | Expand | New OAuth credentials / app secrets; unusual Graph API calls; workload-identity privilege changes |
| 04 | Objective | Post-exploitation tooling — Storm-3358 used **WISP**, **vshell**, **AdaptixC2** (Microsoft, Nov 6 2026) |

## 3. Perimeter defense

1. **Inventory** every public app / API / VPN: upload routes, admin consoles, cloud metadata exposure, ZTNA entry points.
2. **WAF**: validate JWT signatures, block unsigned tokens (`alg: none`), rate-limit by **account + route**.
3. **Hunt** (leads, not auto-block): UA `norma/0.4` + high path diversity + JA3/JA4 TLS fingerprint that mismatches the claimed client.
4. **Retain** per request: route, status, request ID, user agent, TLS fingerprint, WAF action — joined to origin logs. Trust client-IP headers only when set by your own proxy.

## 4. Detection engineering

**Triage rule:** 2 independent signals within 15 minutes on the same entity = investigate. **Any decoy secret use = urgent.**

| Source | Detection | Pivot |
|---|---|---|
| WAF / web | Path diversity + error burst (4xx) + a successful (2xx) hit on a sensitive route. Compare against approved scanners. | Request ID → origin logs |
| Identity | Many failed users → a success, followed by new app credential or role grant | Join sign-in & audit logs by identity |
| EDR / server | Web worker (nginx/httpd/w3wp/node/java/python) spawning a shell + outbound connection; files/paths `artex-exec-*` and `__artex-exec-drop` on hosts not authorised for testing | Process tree, host network flows |
| Cloud / AD | Unexpected secret read + new principal or privilege grant | CloudTrail, Entra audit, **OCI Audit**, vault logs |

### OCI mapping (for Log Analytics / Guardian / ObserveAI)
- WAF/web → OCI WAF logs, Load Balancer access logs, API Gateway access logs.
- Identity → OCI Audit (IAM: CreateApiKey, CreateAuthToken, CreateCustomerSecretKey, CreateOAuthClientCredential, AddUserToGroup, Create/UpdatePolicy), OCI IAM Identity Domains sign-in events.
- Workload → Linux audit/syslog, EDR/OCI Cloud Guard/Wazuh process events, VCN Flow Logs.
- Data → OCI Vault GetSecretBundle in Audit, Object Storage access logs.

## 5. Hands-on lab (Suricata)

Repo: https://github.com/ThreatDefence/agentic-attack-detections (MIT)
- PCAP: `frameworks/artex/tests/artex-sample.pcap`
- Rules: `frameworks/artex/suricata/artex.rules`
- Expected SIDs: **3800001** (branded UA), **3800020** (probe path), **3800023** (unsigned JWT)

## 6. Deception engineering
`decoys/decoy.py` builds a chain: honey document → honey identity → honey vault, correlated by `ChainId`.
Always `--dry-run` first, review `decoy-plan.json`, and **never** grant decoys access to real workloads.

## 7. Hardening
- Identity: phishing-resistant MFA; block legacy auth; restrict OAuth consent and new app credentials; alert on privilege grants.
- Secrets: revoke leaked keys (deleting the commit is not enough); short-lived tokens; managed identities / instance principals; private vaults.
- Workload: patch KEVs; sandbox uploads; restrict SSRF and web-worker outbound egress.
- Network/admin: segment admin paths; deny east-west; LAPS / gMSA / JIT access.

## 8. Threat intel (Nov 2026 — leads only)

| Type | Value | Note |
|---|---|---|
| IPv4 | <PRIVATE_IOC_1> | Reported ARTEX server |
| IPv4 | <PRIVATE_IOC_2> | Reported ARTEX server |
| IPv4 | <PRIVATE_IOC_3> | Reported WISP C2 |
| HTTP UA | artex-pentest/1.0 | Observed (not hard-coded in tool) |
| HTTP UA | artex-verify/1.0 | Observed (not hard-coded in tool) |
| HTTP UA | norma/0.4 | Code-derived |
| Path/file marker | artex-exec- , __artex-exec-drop | Code-derived |

Feeds in the ThreatDefence repo: `feeds/stix2.1-bundle.json`, `feeds/sentinel-watchlist.csv` (watchlist `AGENTIC_IOCs`).
Every IOC row must carry: source, confidence, first_seen, expiry.

## 9. Incident response timeline

| Window | Action |
|---|---|
| 0–15 min | Validate & scope: join by account / session / resource / timestamps |
| 15–30 min | Contain: isolate hosts, revoke sessions, rotate keys, disable compromised principals, block confirmed C2 |
| 30–60 min | Preserve raw WAF / sign-in / cloud audit / EDR logs (UTC) |
| Post-containment | Recover & verify: no new app credentials or privilege grants remain |

## 10. Operationalize

| When | Goal |
|---|---|
| Day 1 | Visibility + IOC sweep |
| Day 2–7 | PCAP replay, tune detections, deploy decoys |
| Day 8–30 | Blast-radius reduction (hardening backlog) |

## 11. References
1. Microsoft Security Blog — ARTEX defender guidance (Nov 25, 2026)
2. CISA — Defending Against Malicious Use of AOFs (Nov 30, 2026)
3–4, 6. ThreatDefence `agentic-attack-detections` (MIT)
5. Microsoft — Storm-3358 targets finance (Nov 6, 2026)
