# Third-Party Detection Content Policy

This repository can convert third-party detection query languages into OCI Log
Analytics QL, but it must not become an unreviewed mirror of third-party rule
content.

## Elastic Detection Rules

Elastic's public `elastic/detection-rules` repository states that its rules,
code, and related content are licensed under Elastic License v2. The project may
use that repository as an interoperability reference and may analyze a local
checkout to produce aggregate compatibility metrics.

Do not commit copied Elastic rule bodies, rule names, descriptions, notes,
investigation guides, TOML files, hunting queries, EQL, ES|QL, Kuery, Lucene, or
derived converted Logan QL from Elastic source content unless legal approval has
explicitly cleared the import and notice requirements.

Allowed without additional approval:

- Aggregate counts by rule type, language, operator marker, or field name.
- Self-authored synthetic examples that demonstrate language syntax.
- Converter support for user-pasted Elastic TOML or query snippets.
- References to the upstream repository URL and license name.

Not allowed without approval:

- Vendoring `elastic/detection-rules` files or generated exports.
- Committing Elastic rule text, query text, descriptions, notes, or rule IDs.
- Promoting converted Elastic rules into `queries/**` as project detection
  content.
- Training examples that are copied from Elastic rule or hunting TOML.

## Converter Behavior

Backend converters should return metadata that identifies source language,
support level, warnings, and dependency requirements. For third-party inputs,
they should not persist source content. Generated repository artifacts should
store only capability summaries and self-authored examples.

## ThreatDefence agentic-attack-detections (MIT)

The expansion continues the approved MIT import from merged PR #28. It includes
335 of 344 upstream Sigma rules and their compiled OCI Log Analytics queries.
The eligibility report lists the nine exclusions. The source revision is
`4fe185e671b52d94acdb1007372f72862d1df5c3`.
[ThreatDefence upstream](https://github.com/ThreatDefence/agentic-attack-detections/tree/4fe185e671b52d94acdb1007372f72862d1df5c3) ·
[Eligibility report](AGENTIC_ATTACK_DETECTIONS.md)

Adi signed off on the MIT import on 2026-12-01 at 19:03 EET (Europe/Bucharest)
in a GitHub review comment. [PR #28](https://github.com/adibirzu/oci-log-analytics-detections/pull/28)

> Da, aprob PR #28 în review-ul GitHub (sign-off maintainer pe importul MIT).

1. **Generated JSON.** The maintainer sign-off covers retention of the licensed
   source YAML and its derived OCI queries under this policy.
2. **Synthetic examples.** This item does not apply because the import adds
   detections and no examples.
3. **License and source.** This item is met. Each YAML rule has an `author`
   and a commit-pinned `references` URL. Query `sigma_id` links to the rule.
   [MIT notice](../rules/agentic/LICENSE.ThreatDefence-agentic-attack-detections.txt) ·
   [Query notice](../queries/agentic/NOTICE.md)
4. **Local checks.** This item applies. The sensitive-value scan, third-party
   artifact tests, and import contract tests passed locally.

## Review Checklist

Before committing work that mentions third-party detection repositories:

1. Confirm generated JSON does not contain third-party rule bodies or queries.
2. Confirm examples are synthetic and self-authored.
3. Confirm license names and source URLs are retained in docs or metadata.
4. Run the sensitive-value scan and the third-party artifact tests.
