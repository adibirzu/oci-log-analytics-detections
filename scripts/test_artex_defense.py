"""Offline contracts for the ARTEX defense dashboard and its IOC input."""
import csv
from datetime import datetime
import json
from pathlib import Path
import subprocess
import sys

import pytest

from scripts import deploy_dashboard as dashboard
from scripts.kql._validation import validate_logan_query_local

ROOT = Path(__file__).resolve().parents[1]
NAME = "ARTEX Defense Dashboard"
PHASES = {
    "recon_path_burst": ("Recon", ("distinctcount('Request URL')", "Errors >= 10", "SensitiveHits >= 1")),
    "recon_client_signature": ("Recon", ("TlsClientMismatch", "norma/0.4", "artex-pentest/1.0", "artex-verify/1.0")),
    "access_password_spray": ("Access", ("distinctcount('User Name')", "FailedUsers >= 5", "latest(Time) as LastFailure", "LastFailure < LastSuccess")),
    "access_unsigned_jwt": ("Access", ("UnsignedJwt",)),
    "expand_new_credential": ("Expand", ("CreateApiKey", "CreateAuthToken", "CreateOAuthClientCredential")),
    "expand_grant_after_failure": ("Expand", ("SignInFailure", "then", "AddUserToGroup", "CreatePolicy", "UpdatePolicy", "| where GrantSequences > 0")),
    "objective_shell_egress": ("Objective", ("Parent Process Name", "'Process Guid'", "then", "OutboundConnect", "| where EgressSequences > 0")),
    "objective_tool_markers": ("Objective", ("artex-exec-", "__artex-exec-drop", "wisp", "vshell", "adaptixc2")),
    "data_vault_and_principal": ("Data", ("GetSecretBundle", "unexpected", "CreateUser", "CreateServicePrincipal")),
}
SUPPLEMENT = {"correlation", "decoy_secret_use", "ioc_lookup"}


def query_for(slug):
    return json.loads((ROOT / "queries/hunting" / f"artex_{slug}.json").read_text())


@pytest.mark.parametrize("slug", PHASES)
def test_phase_saved_search(slug):
    phase, criteria = PHASES[slug]
    query = query_for(slug)
    assert query["title"].startswith(f"ARTEX {phase}")
    assert query["type"] == "hunting"
    assert all(criterion in query["query"] for criterion in criteria)
    assert validate_logan_query_local(query["query"]) == []


def test_dashboard_inventory_and_saved_searches():
    definition = dashboard.select_dashboards([NAME])[NAME]
    widgets = definition["widgets"]
    expected = {f"hunting/artex_{slug}.json" for slug in PHASES.keys() | SUPPLEMENT}
    assert {widget["query_file"] for widget in widgets} == expected
    assert len(widgets) == len(expected)
    inventory = dashboard.build_dashboard_inventory(dashboards={NAME: definition})
    assert dashboard.validate_dashboard_inventory(inventory) == []
    tracked = json.loads((ROOT / "queries/dashboard_inventory.json").read_text())
    current = next(item for item in dashboard.build_dashboard_inventory()["dashboards"] if item["name"] == NAME)
    assert next(item for item in tracked["dashboards"] if item["name"] == NAME) == current

    queries = [json.loads((ROOT / "queries" / widget["query_file"]).read_text()) for widget in widgets]
    payload = dashboard.build_dashboard_json("soc-artex-test", NAME, definition["description"], widgets, queries)
    assert len(payload["savedSearches"]) == len(expected)
    assert {tile["savedSearchId"] for tile in payload["tiles"]} == {item["id"] for item in payload["savedSearches"]}
    assert [item["displayName"] for item in payload["savedSearches"]] == [query["title"] for query in queries]
    assert [item["uiConfig"]["queryString"] for item in payload["savedSearches"]] == [
        query["query"] for query in queries
    ]
    assert all(tile["column"] + tile["width"] <= 12 for tile in payload["tiles"])


def test_correlation_uses_distinct_signal_families_for_one_entity():
    query = query_for("correlation")
    assert validate_logan_query_local(query["query"]) == []
    assert "by 'Correlation ID'" in query["query"]
    assert "'Event Type' != PreviousFamily" in query["query"]
    assert "'Start Time' - PreviousTime <= 15min" in query["query"]
    assert "'Correlation ID' != null" in query["query"]
    assert "Source IP" not in query["query"]
    assert "ARTEX_IOCS" not in query["query"]


def test_decoy_use_has_a_standalone_urgent_path():
    alert = query_for("decoy_secret_use")
    assert alert["level"] == "critical"
    assert "DecoySecretUsed" in alert["query"]
    assert validate_logan_query_local(alert["query"]) == []
    assert "DecoySecretUsed" not in query_for("correlation")["query"]


def test_ioc_query_presents_only_active_leads_with_provenance():
    query = query_for("ioc_lookup")
    assert query["level"] == "informational"
    assert validate_logan_query_local(query["query"]) == []
    assert "ARTEX_IOCS" in query["query"]
    for column in ("source", "confidence", "first_seen", "expiry"):
        assert f"{column} as" in query["query"]
    assert "now() < toDate(IocExpiry)" in query["query"]


def test_ioc_export_preserves_three_private_values_and_provenance(tmp_path):
    source = tmp_path / "brief.md"
    source.write_text(
        "## 8. Threat intel (Nov 2026 — leads only)\n\n"
        "| IPv4 | 192.0.2.1 | Reported ARTEX server |\n"
        "| IPv4 | 192.0.2.2 | Reported ARTEX server |\n"
        "| IPv4 | 192.0.2.3 | Reported WISP C2 |\n"
        "## 9. Incident response timeline\n"
        "| IPv4 | 192.0.2.4 | Unrelated |\n",
        encoding="utf-8",
    )
    output = tmp_path / "ARTEX_IOCS.csv"
    result = subprocess.run(
        [sys.executable, "scripts/build_artex_ioc_lookup.py", str(source), str(output)],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "192.0.2." not in result.stdout
    assert output.stat().st_mode & 0o777 == 0o600
    with output.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert [row["indicator"] for row in rows] == ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    for row in rows:
        assert row["source"]
        assert row["confidence"] == "low"
        assert datetime.fromisoformat(row["first_seen"]) < datetime.fromisoformat(row["expiry"])


def test_ioc_export_rejects_redacted_reference(tmp_path):
    output = tmp_path / "ARTEX_IOCS.csv"
    result = subprocess.run(
        [sys.executable, "scripts/build_artex_ioc_lookup.py",
         "docs/knowledge/artex-defense-playbook-2026-12.md", str(output)],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 2
    assert "three distinct IPv4 indicators" in result.stderr
    assert not output.exists()


@pytest.mark.parametrize(
    "stage",
    [
        "link 'Correlation ID' | sequence name = Matches span = 15min [ 'Event Name' = 'A' ]{1,} then [ 'Event Name' = 'B' ]{1,} select 'Event Name' | where Matches > 0",
        "lookup table=ARTEX_IOCS select source as IocSource using 'Source IP'=indicator",
    ],
)
def test_local_validator_accepts_sequence_and_lookup_options(stage):
    assert validate_logan_query_local(f"'Log Source' = 'SOC ARTEX Defense Logs' | {stage}") == []


@pytest.mark.parametrize("field", ["name", "table", "UnknownArtexField"])
def test_local_validator_rejects_unmapped_fields_in_search(field):
    assert validate_logan_query_local(f"'Log Source' = 'SOC ARTEX Defense Logs' and {field} = 'value'") == [
        f"unsupported OCI field reference: {field}"
    ]
