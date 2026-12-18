# Agentic offline detection results

Seed `17` produced 522 HIT, 0 MISS and 0 NO-FIXTURE across 522 bindings for 335 imported rules and 9 sources.
The near-miss controls produced 0 hits. Positive controls produced 10 cross-hits.

The source Sigma condition defines the controls. Each raw NDJSON record is parsed through its source's configured JSON paths before the local SEARCH evaluator applies the compiled OCL.
The controls include 2 documented overrides. A near-miss changes one parser input field along with the fixture marker.
The endpoint sources expect Sysmon JSON and normalized Linux syslog JSON. The table reports local parser and SEARCH results. OCI ingestion and query behavior remain unverified.

Regenerate with `python3 scripts/generate_agentic_attack_logs.py`. Use `--check` to verify report freshness.

## Local parser coverage

| Source | Parser | Local format |
| --- | --- | --- |
| SOC Windows Sysmon Logs | SOC Windows Sysmon JSON Parser | JSON / scalar JSONPath |
| SOC Linux Syslog Logs | SOC Linux Syslog JSON Parser | JSON / scalar JSONPath |
| SOC Web Application Logs | SOC Web Application JSON Parser | JSON / scalar JSONPath |
| SOC Load Balancer Access Logs | SOC Load Balancer Access JSON Parser | JSON / scalar JSONPath |
| SOC Proxy Logs | agentic-SOC Proxy Logs JSON Parser | JSON / scalar JSONPath |
| Azure Activity Logs | agentic-Azure Activity Logs JSON Parser | JSON / scalar JSONPath |
| Azure Entra ID Audit Logs | agentic-Azure Entra ID Audit Logs JSON Parser | JSON / scalar JSONPath |
| Azure Entra ID Sign-in Logs | agentic-Azure Entra ID Sign-in Logs JSON Parser | JSON / scalar JSONPath |
| SOC AWS CloudTrail Logs | agentic-SOC AWS CloudTrail Logs JSON Parser | JSON / scalar JSONPath |

## Rule/source controls

| Sigma rule file | Source | Expected positive | Observed positive | Near-miss hits | Status | Reason |
| --- | --- | ---: | ---: | ---: | --- | --- |
| `rules/agentic/process_creation/agent-zero_proc_creation_agent_zero_container_or_tunnel.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/agent-zero_proc_creation_agent_zero_container_or_tunnel.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/agentic-bug-hunter_dns_query_agentic_bug_hunter_oob_markers.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/agentic-bug-hunter_dns_query_agentic_bug_hunter_oob_markers.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/agentic-bug-hunter_file_event_agentic_bug_hunter_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/agentic-bug-hunter_file_event_agentic_bug_hunter_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/agentic-bug-hunter_proc_creation_agentic_bug_hunter_password_spray.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/agentic-bug-hunter_proc_creation_agentic_bug_hunter_password_spray.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/agentic-bug-hunter_proc_creation_agentic_bug_hunter_toolkit.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/agentic-bug-hunter_proc_creation_agentic_bug_hunter_toolkit.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/agentic-bug-hunter_proxy_agentic_bug_hunter_user_agents.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/agentic-bug-hunter_web_agentic_bug_hunter_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/agentic-bug-hunter_web_agentic_bug_hunter_markers.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/apex_file_event_apex_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/apex_file_event_apex_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/apex_proc_creation_apex_agent_commands.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/apex_proc_creation_apex_agent_commands.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/apex_proc_creation_apex_cli.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/apex_proc_creation_apex_cli.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/apex_proxy_apex_pensar_services.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/apex_web_apex_user_agents.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/apex_web_apex_user_agents.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/ares_file_event_lnx_ares_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/ares_proc_creation_lnx_ares_certipy_output_names.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/ares_proc_creation_lnx_ares_crack_sessions.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/ares_proc_creation_lnx_ares_kerberos_helpers.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/ares_proc_creation_lnx_ares_machine_account.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/ares_proc_creation_lnx_ares_services.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/ares_proc_creation_lnx_ares_shadow_credentials.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/ares_proc_creation_lnx_ares_tool_children.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/ares_proc_creation_win_ares_mssql_hive_dump.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/aria-x_file_event_aria_x_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/aria-x_file_event_aria_x_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/aria-x_proc_creation_aria_x_engine_or_sandbox.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/aria-x_proc_creation_aria_x_engine_or_sandbox.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/aria-x_proxy_aria_x_user_agent_or_console_api.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/aria-x_web_aria_x_user_agent.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/aria-x_web_aria_x_user_agent.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/artemis_file_event_artemis_session_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/artemis_file_event_artemis_session_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/artemis_proc_creation_artemis_codex_subagent.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/artemis_proc_creation_artemis_codex_subagent.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/artemis_proc_creation_artemis_slack_report.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/artemis_proc_creation_artemis_slack_report.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/artemis_proc_creation_artemis_subagent_child.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/artemis_proc_creation_artemis_subagent_child.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/artemis_proc_creation_artemis_supervisor.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/artemis_proc_creation_artemis_supervisor.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/artemis_web_artemis_prompt_payloads.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/artemis_web_artemis_prompt_payloads.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/cloudtrail/artex_aws_cloudtrail_artex_user_agent.yaml` | SOC AWS CloudTrail Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/signinlogs/artex_azure_signin_artex_user_agent.yaml` | Azure Entra ID Sign-in Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/artex_dns_query_artex_infrastructure.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/artex_dns_query_artex_infrastructure.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/artex_dns_query_artex_toolkit_payload_hosts.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/artex_dns_query_artex_toolkit_payload_hosts.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/artex_file_event_artex_jsp_webshell_names.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/artex_file_event_artex_jsp_webshell_names.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/artex_file_event_artex_probe_artifacts.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/artex_file_event_artex_probe_artifacts.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/artex_file_event_win_bloodalchemy_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/artex_proc_creation_artex_artifact_names.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/artex_proc_creation_artex_artifact_names.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/artex_proc_creation_win_fake_edge_update_task.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/artex_proxy_artex_user_agent.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/artex_web_artex_placeholder_probe_paths.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/artex_web_artex_placeholder_probe_paths.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/artex_web_artex_probe_header.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/artex_web_artex_user_agent.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/artex_web_artex_user_agent.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/artex_web_oauth_callback_probe.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/artex_web_oauth_callback_probe.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/autopentester_file_event_lnx_autopentester_run_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/autopentester_proc_creation_lnx_autopentester_agent.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/autopt_file_event_autopt_results.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/autopt_file_event_autopt_results.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/autopt_proc_creation_autopt_agent.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/autopt_proc_creation_autopt_agent.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/autopt_proxy_autopt_console_or_vulhub_fetch.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/autopt_web_autopt_page_reader_user_agent.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/autopt_web_autopt_page_reader_user_agent.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/cloudtrail/behaviors_aws_cloudtrail_access_denied.yaml` | SOC AWS CloudTrail Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/cloudtrail/behaviors_aws_cloudtrail_dryrun_events.yaml` | SOC AWS CloudTrail Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/activitylogs/behaviors_azure_activity_arm_validate.yaml` | Azure Activity Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/behaviors_proc_creation_lnx_coding_agent_bypass_spawns_attack_tool.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/behaviors_proc_creation_lnx_coding_agent_bypass_spawns_attack_tool.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/behaviors_proxy_coding_agent_cli_model_api.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/behaviors_web_claude_code_webfetch_user_agent.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/behaviors_web_claude_code_webfetch_user_agent.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/behaviors_web_container_registry_agent_write_test.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/behaviors_web_container_registry_agent_write_test.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/blitzstrike_file_event_blitzstrike_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/blitzstrike_file_event_blitzstrike_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/blitzstrike_proc_creation_blitzstrike_child_tools.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/blitzstrike_proc_creation_blitzstrike_child_tools.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/blitzstrike_proc_creation_blitzstrike_mcp_server.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/blitzstrike_proc_creation_blitzstrike_mcp_server.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/blitzstrike_proxy_blitzstrike_ssrf_canary_or_user_agent.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/blitzstrike_web_blitzstrike_scan_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/breachweave_file_event_breachweave_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/breachweave_file_event_breachweave_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/breachweave_proc_creation_breachweave_host_or_solver.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/breachweave_proc_creation_breachweave_host_or_solver.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/breachweave_proc_creation_breachweave_nps_client_staging.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/breachweave_proc_creation_breachweave_nps_client_staging.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/breachweave_proxy_breachweave_nps_and_console.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/breachweave_web_breachweave_redis_webroot_pages.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/breachweave_web_breachweave_redis_webroot_pages.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/burp-ai-agent_dns_query_burp_ai_agent_test_domains.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/burp-ai-agent_dns_query_burp_ai_agent_test_domains.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/burp-ai-agent_file_event_burp_ai_agent_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/burp-ai-agent_file_event_burp_ai_agent_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/burp-ai-agent_proc_creation_burp_ai_agent_mcp.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/burp-ai-agent_proc_creation_burp_ai_agent_mcp.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/burp-ai-agent_proxy_burp_ai_agent_test_domains.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/burp-ai-agent_web_burp_ai_agent_payload_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/burp-ai-agent_web_burp_ai_agent_payload_markers.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/cai_dns_query_cai_alias_telemetry_or_gateway.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/cai_dns_query_cai_alias_telemetry_or_gateway.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cai_file_event_cai_session_logs_and_state.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cai_file_event_cai_session_logs_and_state.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cai_file_event_lnx_cai_cops_systemd_unit.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cai_proc_creation_cai_cli_install_or_container.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cai_proc_creation_cai_cli_install_or_container.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/cai_proxy_cai_telemetry_upload_or_gateway.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/cai_web_cai_fetch_url_user_agent.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/cai_web_cai_fetch_url_user_agent.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cain_file_event_cain_agent_workspace.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cain_file_event_cain_agent_workspace.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cain_proc_creation_cain_agent_cli.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cain_proc_creation_cain_agent_cli.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cain_proc_creation_cain_agent_pi_bridge.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cain_proc_creation_cain_agent_pi_bridge.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/cain_web_cain_agent_xss_marker.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/cain_web_cain_agent_xss_marker.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/cairn_dns_query_cairn_campaign_skimmer_hosts.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/cairn_dns_query_cairn_campaign_skimmer_hosts.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cairn_file_event_lnx_cairn_artifacts.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cairn_proc_creation_lnx_cairn_worker_command_line.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/chying-agent_file_event_chying_agent_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/chying-agent_file_event_chying_agent_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/chying-agent_proc_creation_chying_agent_host.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/chying-agent_proc_creation_chying_agent_host.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/chying-agent_proc_creation_lnx_chying_agent_python_exec.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/clearwing_file_event_clearwing_home_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/clearwing_file_event_clearwing_home_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/clearwing_proc_creation_clearwing_cli.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/clearwing_proc_creation_clearwing_cli.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/clearwing_proxy_clearwing_user_agents.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/clearwing_web_clearwing_user_agents.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/clearwing_web_clearwing_user_agents.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cochise_file_event_cochise_run_log.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cochise_file_event_cochise_run_log.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cochise_proc_creation_cochise_launcher.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cochise_proc_creation_cochise_launcher.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cochise_proc_creation_lnx_cochise_osint_userlist.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/ctf-agent_file_event_ctf_agent_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/ctf-agent_file_event_ctf_agent_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/ctf-agent_proc_creation_ctf_agent_launcher.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/ctf-agent_proc_creation_ctf_agent_launcher.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/ctf-agent_proc_creation_ctf_agent_solver_docker_exec.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/ctf-agent_proc_creation_ctf_agent_solver_docker_exec.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/ctf-agent_proc_creation_lnx_ctf_agent_sandbox_command_wrapper.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/ctf-agent_proxy_ctf_agent_ctfd_client.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/ctf-agent_web_ctf_agent_ctfd_client.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/ctf-agent_web_ctf_agent_ctfd_client.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/cyber-autoagent_dns_query_cyber_autoagent_dalfox_callback.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/cyber-autoagent_dns_query_cyber_autoagent_dalfox_callback.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cyber-autoagent_file_event_cyber_autoagent_emulation_marker.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cyber-autoagent_file_event_cyber_autoagent_emulation_marker.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cyber-autoagent_file_event_cyber_autoagent_outputs.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cyber-autoagent_file_event_cyber_autoagent_outputs.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cyber-autoagent_proc_creation_cyber_autoagent_agent.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cyber-autoagent_proc_creation_cyber_autoagent_agent.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cyber-autoagent_proc_creation_cyber_autoagent_module_tools.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cyber-autoagent_proc_creation_cyber_autoagent_module_tools.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/cyber-autoagent_proxy_cyber_autoagent_langfuse.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/registry_set/cyber-autoagent_registry_set_cyber_autoagent_emulation_marker.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/cyber-autoagent_web_cyber_autoagent_dalfox_callback.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/cyber-autoagent_web_cyber_autoagent_dalfox_callback.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cyber-harness_file_event_cyber_harness_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cyber-harness_file_event_cyber_harness_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cyber-harness_proc_creation_cyber_harness_agent.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cyber-harness_proc_creation_cyber_harness_agent.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/cyber-harness_proxy_cyber_harness_hub_or_release.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/cyber-harness_web_cyber_harness_user_agents.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/cyber-harness_web_cyber_harness_user_agents.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cybermes_file_event_cybermes_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/cybermes_file_event_cybermes_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cybermes_proc_creation_cybermes_launcher_or_mcp.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cybermes_proc_creation_cybermes_launcher_or_mcp.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cybermes_proc_creation_cybermes_mcp_scanner_arguments.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cybermes_proc_creation_cybermes_mcp_scanner_arguments.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/cybermes_proxy_cybermes_user_agents.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/cybermes_web_cybermes_user_agents.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/cybermes_web_cybermes_user_agents.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cyberstrikeai_proc_creation_cyberstrikeai_webshell_os_probe.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cyberstrikeai_proc_creation_cyberstrikeai_webshell_os_probe.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cyberstrikeai_proc_creation_lnx_cyberstrikeai_persistence_or_curl_beacon.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/cyberstrikeai_proc_creation_win_cyberstrikeai_persistence.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/cyberstrikeai_proxy_cyberstrikeai_user_agents.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/registry_set/cyberstrikeai_registry_set_cyberstrikeai_run_key.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/cyberstrikeai_web_cyberstrikeai_webshell_manager.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/cyberstrikeai_web_cyberstrikeai_webshell_manager.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/darkmoon_file_event_lnx_darkmoon_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/darkmoon_file_event_lnx_darkmoon_proof_file_on_target.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/darkmoon_proc_creation_darkmoon_stack.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/darkmoon_proc_creation_darkmoon_stack.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/darkmoon_web_darkmoon_probe_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/darkmoon_web_darkmoon_probe_markers.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/deadend-cli_dns_query_deadend_cli_trace_collector.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/deadend-cli_dns_query_deadend_cli_trace_collector.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/deadend-cli_file_event_deadend_cli_state_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/deadend-cli_file_event_deadend_cli_state_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/deadend-cli_proc_creation_deadend_cli_rpc_server.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/deadend-cli_proc_creation_deadend_cli_rpc_server.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/deadend-cli_proxy_deadend_cli_downloads_and_telemetry.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/deadend-cli_web_deadend_cli_reflection_marker.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/deadend-cli_web_deadend_cli_reflection_marker.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/decepticon_dns_query_decepticon_telemetry_or_install.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/decepticon_dns_query_decepticon_telemetry_or_install.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/decepticon_file_event_decepticon_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/decepticon_file_event_decepticon_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/decepticon_proc_creation_decepticon_install_or_stack.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/decepticon_proc_creation_decepticon_install_or_stack.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/decepticon_proc_creation_lnx_decepticon_sandbox.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/decepticon_proxy_decepticon_clients.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/decepticon_web_decepticon_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/decepticon_web_decepticon_markers.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/cloudtrail/general_aws_cloudtrail_filterlogevents_secret_search.yaml` | SOC AWS CloudTrail Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/auditlogs/general_azure_audit_app_credential_added.yaml` | Azure Entra ID Audit Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/auditlogs/general_azure_audit_app_role_assignment_to_sp.yaml` | Azure Entra ID Audit Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/signinlogs/general_azure_signin_failure.yaml` | Azure Entra ID Sign-in Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/general_dns_query_callback_services_from_servers.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/general_dns_query_callback_services_from_servers.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/general_dns_query_out_of_band_testing_domain.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/general_dns_query_out_of_band_testing_domain.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/general_proc_creation_lnx_web_service_spawns_shell_or_downloader.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/general_proc_creation_win_remote_tasklist.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/general_proc_creation_win_sqlserver_spawns_shell.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/general_proc_creation_win_svchost_unusual_location.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/general_proc_creation_win_system_binary_masquerade.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/general_proc_creation_win_web_service_spawns_shell.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/general_web_jwt_alg_none_probe.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/general_web_jwt_alg_none_probe.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/general_web_wsus_admin_api_from_internet.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/general_web_wsus_admin_api_from_internet.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/ghostcrew-pentestagent_file_event_ghostcrew_pentestagent_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/ghostcrew-pentestagent_file_event_ghostcrew_pentestagent_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/ghostcrew-pentestagent_proc_creation_ghostcrew_pentestagent_cli_or_mcp_server.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/ghostcrew-pentestagent_proc_creation_ghostcrew_pentestagent_cli_or_mcp_server.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/ghostcrew-pentestagent_web_ghostcrew_pentestagent_browser_user_agent.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/ghostcrew-pentestagent_web_ghostcrew_pentestagent_browser_user_agent.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/guardian_file_event_guardian_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/guardian_file_event_guardian_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/guardian_proc_creation_guardian_cli.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/guardian_proc_creation_guardian_cli.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/guardian_proc_creation_guardian_tool_child.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/guardian_proc_creation_guardian_tool_markers.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/guardian_proc_creation_guardian_tool_markers.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/guardian_proxy_guardian_user_agent.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/guardian_web_guardian_screenshot_user_agent.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/guardian_web_guardian_screenshot_user_agent.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/h-pentest_file_event_lnx_h_pentest_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/h-pentest_proc_creation_lnx_h_pentest_scanners_and_sandbox.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/h-pentest_proxy_h_pentest_console_api_or_build.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/hackingbuddygpt_file_event_hackingbuddygpt_outputs.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/hackingbuddygpt_file_event_hackingbuddygpt_outputs.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/hackingbuddygpt_proc_creation_hackingbuddygpt_cli.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/hackingbuddygpt_proc_creation_hackingbuddygpt_cli.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/hackingbuddygpt_proc_creation_hackingbuddygpt_tmux_shell_markers.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/hackingbuddygpt_proc_creation_lnx_hackingbuddygpt_lse_on_target.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/hackingbuddygpt_web_hackingbuddygpt_api_discovery_values.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/hackingbuddygpt_web_hackingbuddygpt_api_discovery_values.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/hacksynth_proc_creation_hacksynth_attackbox_setup.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/hacksynth_proc_creation_hacksynth_command_wrapper.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT | The anchored timeout wrapper requires its real executable token. The control leaves the shell command operand empty. |
| `rules/agentic/process_creation/hacksynth_proc_creation_hacksynth_launcher.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/hacksynth_proc_creation_hacksynth_launcher.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/hacksynth_proxy_hacksynth_kali_headless_download.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/hermes_file_event_lnx_hermes_attack_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/hermes_proc_creation_hermes_yolo_or_godmode.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/hermes_proc_creation_hermes_yolo_or_godmode.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/hermes_proc_creation_lnx_carbonato_docker_host_escape.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/hexstrike-redteam_file_event_lnx_hexstrike_redteam_boaz_output.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/hexstrike-redteam_proc_creation_lnx_hexstrike_redteam_boaz_payload_build.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/hexstrike-redteam_proxy_hexstrike_redteam_boaz_api.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/hexstrike-redteam_web_hexstrike_redteam_boaz_api.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/hexstrike-redteam_web_hexstrike_redteam_boaz_api.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/hexstrike_proc_creation_lnx_hexstrike_server_or_mcp_client.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/hexstrike_proxy_hexstrike_tool_api.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/hexstrike_web_hexstrike_user_agent_or_xss_probe.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/hexstrike_web_hexstrike_user_agent_or_xss_probe.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/incalmo_file_event_lnx_incalmo_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/incalmo_proc_creation_lnx_incalmo_action_commands.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/incalmo_proc_creation_lnx_incalmo_c2_server.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/incalmo_proc_creation_lnx_incalmo_implant_start.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/incalmo_proxy_incalmo_c2_api.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/kaligpt_file_event_kaligpt_install.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/kaligpt_proc_creation_kaligpt_agent.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/kaligpt_proc_creation_kaligpt_tool_command.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/kaligpt_proc_creation_kaligpt_web_launcher.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/kaligpt_proc_creation_kaligpt_web_launcher.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/kaligpt_proxy_kaligpt_install_and_web_launcher.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/kaligpt_proxy_kaligpt_user_agent.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/kaligpt_web_kaligpt_user_agent.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/kaligpt_web_kaligpt_user_agent.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/lazyown_dns_query_lazyown_dns_c2.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/lazyown_dns_query_lazyown_dns_c2.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/lazyown_file_event_lnx_lazyown_c2_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/lazyown_proc_creation_lazyown_beacon_quickstart_one_liner.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/lazyown_proc_creation_lazyown_beacon_quickstart_one_liner.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/lazyown_proc_creation_lnx_lazyown_c2_or_mcp.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/lazyown_proxy_lazyown_beacon_or_operator_clients.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/mcp-kali-server_file_event_lnx_mcp_kali_server_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/mcp-kali-server_proc_creation_lnx_mcp_kali_server_child.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT | The command field must start with the actual lookup executable. The control only represents a local executable lookup. |
| `rules/agentic/process_creation/mcp-kali-server_proc_creation_lnx_mcp_kali_server_msf_resource.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/mcp-kali-server_proc_creation_lnx_mcp_kali_server_start.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/mcp-kali-server_proxy_mcp_kali_server_api.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/mitsu_file_event_mitsu_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/mitsu_file_event_mitsu_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/mitsu_proc_creation_mitsu_armory_tool.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/mitsu_proc_creation_mitsu_armory_tool.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/mitsu_proc_creation_mitsu_model_cli.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/mitsu_proc_creation_mitsu_model_cli.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/mitsu_proc_creation_mitsu_searxng_container.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/mitsu_proc_creation_mitsu_searxng_container.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/mitsu_proc_creation_mitsu_shell_tool.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/mitsu_proc_creation_mitsu_shell_tool.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/mitsu_proxy_mitsu_user_agent.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/mitsu_web_mitsu_page_fetch_user_agent.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/mitsu_web_mitsu_page_fetch_user_agent.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/nebula_file_event_nebula_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/nebula_proc_creation_lnx_nebula_agent_containers.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/nebula_proc_creation_lnx_nebula_core.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/nebula_proxy_nebula_user_agents_and_core.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/nebula_web_nebula_core_requests.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/nebula_web_nebula_core_requests.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/neurosploit_dns_query_neurosploit_oob_callback.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/neurosploit_dns_query_neurosploit_oob_callback.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/neurosploit_file_event_neurosploit_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/neurosploit_file_event_neurosploit_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/neurosploit_proc_creation_lnx_neurosploit_beacon_persistence.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/neurosploit_proc_creation_neurosploit_harness.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/neurosploit_proc_creation_neurosploit_harness.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/neurosploit_proc_creation_win_neurosploit_nsupdate_persistence.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/neurosploit_proxy_neurosploit_oob_callback.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/neurosploit_proxy_neurosploit_user_agents.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/registry_set/neurosploit_registry_set_neurosploit_nsupdate_run_key.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/neurosploit_web_neurosploit_scan_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/neurosploit_web_neurosploit_scan_markers.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/numasec_file_event_numasec_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/numasec_file_event_numasec_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/numasec_proc_creation_numasec_cli.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/numasec_proc_creation_numasec_cli.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/numasec_proc_creation_numasec_server_all_interfaces.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/numasec_proc_creation_numasec_server_all_interfaces.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/numasec_proxy_numasec_user_agents_and_markers.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/numasec_web_numasec_probe_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/nyxstrike_file_event_lnx_nyxstrike_data.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/nyxstrike_proc_creation_lnx_nyxstrike_server_or_mcp_client.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/nyxstrike_proxy_nyxstrike_update_check_or_server_api.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/nyxstrike_web_nyxstrike_user_agents_or_probe_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/nyxstrike_web_nyxstrike_user_agents_or_probe_markers.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/openhack_dns_query_openhack_oob_collector.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/openhack_dns_query_openhack_oob_collector.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/openhack_file_event_openhack_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/openhack_file_event_openhack_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/openhack_proc_creation_openhack_cli.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/openhack_proc_creation_openhack_cli.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/openhack_proc_creation_openhack_scanner_arguments.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/openhack_proc_creation_openhack_scanner_arguments.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/openhack_proc_creation_openhack_subscription_cli_children.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/openhack_proc_creation_openhack_subscription_cli_children.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/openhack_proxy_openhack_oob_collector.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/openhack_proxy_openhack_vendor_hosts_and_user_agents.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/openhack_web_openhack_oob_and_canary_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/openhack_web_openhack_oob_and_canary_markers.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/pentagi_dns_query_pentagi_update_service.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/pentagi_dns_query_pentagi_update_service.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentagi_proc_creation_lnx_pentagi_agent_command_wrapper.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/pentagi_proxy_pentagi_console_api.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/pentest-agent-suite_dns_query_pentest_agent_suite_oob_placeholder.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/pentest-agent-suite_dns_query_pentest_agent_suite_oob_placeholder.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentest-agent-suite_file_event_pentest_agent_suite_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentest-agent-suite_file_event_pentest_agent_suite_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentest-agent-suite_proc_creation_pentest_agent_suite_tools_and_hooks.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentest-agent-suite_proc_creation_pentest_agent_suite_tools_and_hooks.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/pentest-agent-suite_proxy_pentest_agent_suite_clients_and_markers.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentest-agent-suite_web_pentest_agent_suite_probe_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentest-agent-suite_web_pentest_agent_suite_probe_markers.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/pentest-ai_dns_query_pentest_ai_services.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/pentest-ai_dns_query_pentest_ai_services.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentest-ai_file_event_pentest_ai_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentest-ai_file_event_pentest_ai_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentest-ai_proc_creation_pentest_ai_cli.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentest-ai_proc_creation_pentest_ai_cli.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/pentest-ai_proxy_pentest_ai_user_agents_and_services.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentest-ai_web_pentest_ai_scan_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentest-ai_web_pentest_ai_scan_markers.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentest-copilot_file_event_lnx_pentest_copilot_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentest-copilot_proc_creation_lnx_pentest_copilot_agent.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/pentest-copilot_proxy_pentest_copilot_user_agent_or_console.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentest-copilot_web_pentest_copilot_user_agent_or_console.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentest-copilot_web_pentest_copilot_user_agent_or_console.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentest-harness_file_event_pentest_harness_home_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentest-harness_file_event_pentest_harness_home_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentest-harness_proc_creation_pentest_harness_launch_or_sandboxed_shell.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentest-harness_proc_creation_pentest_harness_launch_or_sandboxed_shell.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/pentest-harness_proxy_pentest_harness_model_console_or_telemetry.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentest-harness_web_pentest_harness_user_agent.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentest-harness_web_pentest_harness_user_agent.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentestagent_file_event_lnx_pentestagent_paper_outputs.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentestagent_proc_creation_lnx_pentestagent_paper_agents.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentestagent_web_pentestagent_paper_success_marker.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentestagent_web_pentestagent_paper_success_marker.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentestcode_file_event_pentestcode_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentestcode_file_event_pentestcode_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentestcode_proc_creation_lnx_pentestcode_pivot_staging.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentestcode_proc_creation_pentestcode_agent.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentestcode_proc_creation_pentestcode_agent.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentestcode_proc_creation_win_pentestcode_os_hook_commands.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/pentestcode_proxy_pentestcode_client.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentestcode_web_pentestcode_inject_probe_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentestcode_web_pentestcode_inject_probe_markers.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentesterflow_file_event_pentesterflow_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentesterflow_file_event_pentesterflow_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentesterflow_proc_creation_pentesterflow_agent.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentesterflow_proc_creation_pentesterflow_agent.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/pentesterflow_proxy_pentesterflow_client.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentesterflow_web_pentesterflow_user_agents.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentesterflow_web_pentesterflow_user_agents.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentestgpt_file_event_pentestgpt_run_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentestgpt_file_event_pentestgpt_run_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentestgpt_proc_creation_pentestgpt_cli.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentestgpt_proc_creation_pentestgpt_cli.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentestgpt_proc_creation_pentestgpt_model_cli_prompt.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentestgpt_proc_creation_pentestgpt_model_cli_prompt.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentestswarm_file_event_pentestswarm_authorization_record.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/pentestswarm_file_event_pentestswarm_authorization_record.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentestswarm_proc_creation_pentestswarm_cli.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/pentestswarm_proc_creation_pentestswarm_cli.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentestswarm_web_pentestswarm_probe_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/pentestswarm_web_pentestswarm_probe_markers.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/prompt-packs_file_event_claude_red_offensive_skills.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/prompt-packs_file_event_claude_red_offensive_skills.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/prompt-packs_file_event_codex_redteam_mode_install.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/prompt-packs_file_event_codex_redteam_mode_install.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/prompt-packs_file_event_pentest_ai_agents_subagents.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/prompt-packs_file_event_pentest_ai_agents_subagents.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/prompt-packs_file_event_vibe_pentest_skill.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/prompt-packs_file_event_vibe_pentest_skill.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/raptor_file_event_raptor_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/raptor_file_event_raptor_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/raptor_proc_creation_raptor_launcher_and_helpers.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/raptor_proc_creation_raptor_launcher_and_helpers.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/raptor_proxy_raptor_client_user_agents.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/raptor_web_raptor_scanner_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/raptor_web_raptor_scanner_markers.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/redai_file_event_redai_run_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/redai_file_event_redai_run_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/redai_proc_creation_redai_workbench.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/redai_proc_creation_redai_workbench.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/redamon_dns_query_redamon_ownership_check.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/redamon_dns_query_redamon_ownership_check.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/redamon_proc_creation_redamon_stack_or_tunnel.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/redamon_proc_creation_redamon_stack_or_tunnel.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/redamon_web_redamon_scanner_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/redamon_web_redamon_scanner_markers.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/sage-mythic_file_event_lnx_sage_mythic_state.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/sage-mythic_file_event_win_sage_mythic_proof_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/sage-mythic_proc_creation_lnx_sage_mythic_container.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/sage-mythic_proc_creation_win_sage_mythic_encoded_marker_script.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/sage-mythic_proc_creation_win_sage_mythic_proof_commands.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/sage-mythic_proc_creation_win_sage_mythic_remote_exec_task.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/sage-mythic_proxy_sage_mythic_sharphound_fetch.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/sapper-v2_file_event_lnx_sapper_v2_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/sapper-v2_proc_creation_lnx_sapper_v2_agents.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/sapper-v2_proxy_sapper_v2_board.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/shannon_file_event_shannon_workspace_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/shannon_file_event_shannon_workspace_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/shannon_proc_creation_shannon_cli_or_worker.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/shannon_proc_creation_shannon_cli_or_worker.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/shannon_proc_creation_shannon_php2shell_probe.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/shannon_proc_creation_shannon_php2shell_probe.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/strix_dns_query_strix_telemetry.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/strix_dns_query_strix_telemetry.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/strix_proc_creation_strix_cli_or_sandbox.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/strix_proc_creation_strix_cli_or_sandbox.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/strix_proxy_strix_telemetry_or_viewer.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/vigilo_file_event_lnx_vigilo_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/vigilo_proc_creation_lnx_vigilo_platform.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/vigilo_proxy_vigilo_user_agents.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/vigilo_web_vigilo_assessment_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/vigilo_web_vigilo_assessment_markers.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/virga_file_event_virga_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/virga_file_event_virga_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/virga_proc_creation_virga_beacon_build.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/virga_proc_creation_virga_beacon_build.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/virga_proc_creation_virga_c2_server_or_cli.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/virga_proc_creation_virga_c2_server_or_cli.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/virga_proxy_virga_beacon_traffic.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/vulnbot_file_event_lnx_vulnbot_legal_notice.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/vulnbot_proc_creation_lnx_vulnbot_kali_shell_setup.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/vulnbot_proc_creation_vulnbot_cli.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/vulnbot_proc_creation_vulnbot_cli.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/xalgorix_file_event_lnx_xalgorix_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/xalgorix_proc_creation_lnx_xalgorix_agent.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/xalgorix_web_xalgorix_verifier_markers.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/xalgorix_web_xalgorix_verifier_markers.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/zerosecurity_dns_query_zerosecurity_cloud.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/dns_query/zerosecurity_dns_query_zerosecurity_cloud.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/zerosecurity_file_event_zerosecurity_files.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/file_event/zerosecurity_file_event_zerosecurity_files.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/zerosecurity_proc_creation_zerosecurity_cli_or_console.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/zerosecurity_proc_creation_zerosecurity_cli_or_console.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/zerosecurity_proc_creation_zerosecurity_live_target_test.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/zerosecurity_proc_creation_zerosecurity_live_target_test.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/zerosecurity_proc_creation_zerosecurity_verify_container.yaml` | SOC Windows Sysmon Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/process_creation/zerosecurity_proc_creation_zerosecurity_verify_container.yaml` | SOC Linux Syslog Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/proxy/zerosecurity_proxy_zerosecurity_client_traffic.yaml` | SOC Proxy Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/zerosecurity_web_zerosecurity_playbook_canaries.yaml` | SOC Web Application Logs | 1 | 1 | 0 | HIT |  |
| `rules/agentic/webserver/zerosecurity_web_zerosecurity_playbook_canaries.yaml` | SOC Load Balancer Access Logs | 1 | 1 | 0 | HIT |  |

## Cross-hits

Each row records a positive fixture that also matched another rule in its category.

| Matching rule | Positive fixture rule | Source | Category |
| --- | --- | --- | --- |
| `rules/agentic/webserver/autopt_web_autopt_page_reader_user_agent.yaml` | `rules/agentic/webserver/ghostcrew-pentestagent_web_ghostcrew_pentestagent_browser_user_agent.yaml` | SOC Web Application Logs | webserver |
| `rules/agentic/webserver/autopt_web_autopt_page_reader_user_agent.yaml` | `rules/agentic/webserver/ghostcrew-pentestagent_web_ghostcrew_pentestagent_browser_user_agent.yaml` | SOC Load Balancer Access Logs | webserver |
| `rules/agentic/process_creation/cyberstrikeai_proc_creation_lnx_cyberstrikeai_persistence_or_curl_beacon.yaml` | `rules/agentic/process_creation/neurosploit_proc_creation_lnx_neurosploit_beacon_persistence.yaml` | SOC Linux Syslog Logs | process_creation |
| `rules/agentic/dns_query/general_dns_query_callback_services_from_servers.yaml` | `rules/agentic/dns_query/general_dns_query_out_of_band_testing_domain.yaml` | SOC Windows Sysmon Logs | dns_query |
| `rules/agentic/dns_query/general_dns_query_callback_services_from_servers.yaml` | `rules/agentic/dns_query/general_dns_query_out_of_band_testing_domain.yaml` | SOC Linux Syslog Logs | dns_query |
| `rules/agentic/dns_query/general_dns_query_callback_services_from_servers.yaml` | `rules/agentic/dns_query/pentest-agent-suite_dns_query_pentest_agent_suite_oob_placeholder.yaml` | SOC Windows Sysmon Logs | dns_query |
| `rules/agentic/dns_query/general_dns_query_callback_services_from_servers.yaml` | `rules/agentic/dns_query/pentest-agent-suite_dns_query_pentest_agent_suite_oob_placeholder.yaml` | SOC Linux Syslog Logs | dns_query |
| `rules/agentic/dns_query/general_dns_query_out_of_band_testing_domain.yaml` | `rules/agentic/dns_query/pentest-agent-suite_dns_query_pentest_agent_suite_oob_placeholder.yaml` | SOC Windows Sysmon Logs | dns_query |
| `rules/agentic/dns_query/general_dns_query_out_of_band_testing_domain.yaml` | `rules/agentic/dns_query/pentest-agent-suite_dns_query_pentest_agent_suite_oob_placeholder.yaml` | SOC Linux Syslog Logs | dns_query |
| `rules/agentic/process_creation/general_proc_creation_win_web_service_spawns_shell.yaml` | `rules/agentic/process_creation/general_proc_creation_win_sqlserver_spawns_shell.yaml` | SOC Windows Sysmon Logs | process_creation |
