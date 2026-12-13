# ARTEX Defense Dashboard

The dashboard adds 12 saved searches alongside the [Agentic attack detections](AGENTIC_ATTACK_DETECTIONS.md). Use the [December 2026 playbook](knowledge/artex-defense-playbook-2026-12.md) for the threat model and response timeline.

| Tile | Analyst action |
| --- | --- |
| Recon | Check 20 or more distinct paths, 10 or more 4xx responses and a sensitive-route 2xx in a 15-minute bucket. Review the user-agent leads and confirmed JA3/JA4 mismatches. Pivot through the request ID. |
| Access | Check five or more distinct failed users followed by a success on the same origin and auth realm. Investigate unsigned JWT attempts using the verifier outcome and request ID. |
| Expand | Review successful API key, auth token, customer secret key and OAuth credential creation. Check group and policy grants within 15 minutes after a failed sign-in by the grant actor. |
| Objective | Check web-worker shell starts followed by allowed outbound connections attributable to that shell within 15 minutes. Review endpoint file and tool markers against approved testing. |
| Data | Check unexpected successful Vault reads and successful new-principal creation by the same actor within 15 minutes, in either order. |
| Triage | Investigate two different signal families for one scoped entity within a rolling 15 minutes. Use the current and previous event IDs to verify independent evidence. |
| Urgent | Investigate any use of a registered decoy secret, including a denied attempt. |
| IOC | Review active IPv4 matches with their provenance and expiry. Require independent evidence before attribution or containment. The lookup drives analyst triage only. |

## Required telemetry

The searches use the normalized `SOC ARTEX Defense Logs` source. The operator owns the parser and the mapping from the contributing feeds. Existing feed names alone do not satisfy this contract. The input must preserve event time, deduplicate source events, and keep source event IDs available for analyst pivots.

| Feed | Normalized fields and event values |
| --- | --- |
| WAF, load balancer or API gateway | `Event Name` is `HttpRequest` or `TlsClientMismatch`. Map `Request URL` to a canonical path without query text, `HTTP Status Code` to an integer, and `Request Type` to `sensitive` only for an operator-reviewed route inventory. Set `Resource Name` to the scoped application and populate `Request ID`, `Source IP` and `User Agent`. Use a trusted edge classifier and populate `Fingerprint` for JA3/JA4 mismatch events. |
| JWT verifier | Emit `UnsignedJwt` when the verified algorithm metadata indicates an unsigned JWT attempt. Map `Security Result` to the verifier outcome. Keep `Request ID`, `Request URL` and `Resource Name` for pivots. Exclude authorization headers, token bodies and claims. |
| Identity sign-in | Map the provider outcome to `SignInFailure` or `SignInSuccess`. Preserve the normalized account as `User Name`, the realm as `Resource Name`, the trusted origin as `Source IP` and the scoped actor as `Principal ID`. |
| Audit and Vault | Map the audit operation name to `Event Name`, the actor to `Principal ID`, the target to `Resource Name` and the outcome to `Event Status`. Successful operations use `success`. Mark a successful `GetSecretBundle` with `Security Result` equal to `unexpected` only when it falls outside the approved actor-to-secret baseline. Map principal creation to `CreateUser` or `CreateServicePrincipal` as applicable. |
| Endpoint and network | Emit `ProcessStart`, `FileObserved` and `OutboundConnect` with scoped `Host Name`. Normalize process and file basenames to lowercase. Populate `Process Guid` on both the shell start and the egress event from process-attributed telemetry, and record `Destination IP` and the `allow` verdict on permitted egress. Host-only flow logs are insufficient for this join. |
| Decoy monitoring | Emit `DecoySecretUsed` only for a trusted match to your decoy inventory. Keep event, actor, decoy resource and outcome identifiers. Keep secret material out of normalized records. |

For cross-phase triage, set `Correlation ID` to a stable, type-qualified key scoped to one tenant and one actor, host, or session. Resolve cross-feed aliases upstream. An IP address is insufficient for this key. Set `Event Type` to the matching family (`recon`, `access`, `expand`, `objective`, `data`) and preserve a unique `Event ID` for each source event. Each event belongs to at most one family. The search uses TLS mismatch, unsigned JWT attempts, successful IAM changes, endpoint marker events and unexpected successful Vault reads. IOC-only hits and decoys use their own tiles.

Recon and password spray use fixed buckets. A burst can straddle two buckets. The spray search requires the latest failure to precede the latest success in the bucket and uses IP and realm only to scope that behavioral review. Tune the starting thresholds and compare against approved scanners, shared egress and known automation. The triage and Data tiles use elapsed event time across bucket boundaries. [Oracle Link and time grouping](https://docs.oracle.com/en-us/iaas/log-analytics/doc/link.html) · [Oracle eventstats positional functions](https://docs.oracle.com/en-us/iaas/log-analytics/doc/eventstats.html) · [Oracle sequence](https://docs.oracle.com/en-us/iaas/log-analytics/doc/sequence.html)

## Prepare the private IOC lookup

Generate the CSV from the original unredacted playbook. Choose a new path outside version control.

```sh
python3 scripts/build_artex_ioc_lookup.py /path/to/private-playbook.md /private/path/ARTEX_IOCS.csv
```

The lookup uses an exact `indicator` key under `ARTEX_IOCS`. Each row includes `source`, `confidence`, `first_seen` and `expiry`. The search accepts events in the indicator's validity interval while the indicator is still current. The source gives month precision, so `2026-11-01T00:00:00Z` represents the beginning of the reported month. `2026-12-31T00:00:00Z` is the exclusive review expiry chosen for this seed. Renew only with reviewed evidence. [Oracle lookup syntax](https://docs.oracle.com/en-us/iaas/log-analytics/doc/lookup.html)

The playbook's user-agent and file indicators have the same month precision and review expiry. Their saved searches retain the underlying observations for retrospective behavioral review.

| Indicator | Source | Confidence | First seen (month) | Expiry (UTC) |
| --- | --- | --- | --- | --- |
| `artex-pentest/1.0` | STOP ARTEX, observed | Low | 2026-11 | 2026-12-31 00:00 |
| `artex-verify/1.0` | STOP ARTEX, observed | Low | 2026-11 | 2026-12-31 00:00 |
| `norma/0.4` | STOP ARTEX, code-derived | Low | 2026-11 | 2026-12-31 00:00 |
| `artex-exec-*` | STOP ARTEX, code-derived | Low | 2026-11 | 2026-12-31 00:00 |
| `__artex-exec-drop` | STOP ARTEX, code-derived | Low | 2026-11 | 2026-12-31 00:00 |

## Local verification

```sh
python3 -m pytest scripts/test_artex_defense.py -q --tb=line
OCI_COMPARTMENT_ID=offline python3 scripts/deploy_dashboard.py --dry-run --dashboard-name 'ARTEX Defense Dashboard'
python3 scripts/generate_hunting_bundle.py --check
python3 scripts/hunting_integration_cli.py validate
```

The saved-search and dashboard payloads are locally validated. Provider parsing, populated tiles and analyst acceptance need a separately approved acceptance run with representative normalized events and a reviewed lookup.

The hunting bundle exposes the searches for inspection with blocked readiness. It reports the unregistered source and source-specific fields. Its dependency analyzer also flags advanced commands and functions such as `sequence`, `lookup` and `lag`. The dashboard builder packages the saved searches independently of the hunting bundle's export gate.
