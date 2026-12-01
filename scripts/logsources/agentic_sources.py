"""Parser bindings for the agentic detection sources and synthetic upload shape."""

from dataclasses import dataclass, replace

from . import endpoint_sources as endpoint
from . import web_sources as web


@dataclass(frozen=True)
class Source:
    display: str
    internal: str
    parser: str
    parser_display: str
    description: str
    fields: list[tuple[str, str, int]]
    sample: dict


def _existing(module, prefix):
    spec = Source(*(getattr(module, f"{prefix}_{name}") for name in (
        "SOURCE_DISPLAY", "SOURCE_INTERNAL", "PARSER_NAME", "PARSER_DISPLAY",
        "SOURCE_DESC", "FIELD_MAPPINGS", "EXAMPLE",
    )))
    return replace(spec, fields=spec.fields + getattr(module, f"{prefix}_AGENTIC_FIELD_MAPPINGS", []))



def _json_source(display, internal, description, bindings, sample):
    return Source(
        display, internal, internal + "JsonParser", "agentic-" + display + " JSON Parser",
        description, [(name, "$." + path, sequence)
                      for sequence, (name, path) in enumerate(bindings.items(), 1)],
        sample,
    )


PROXY = _json_source(
    "SOC Proxy Logs", "socProxySource",
    "Normalized JSON proxy access events using the Sigma proxy taxonomy.",
    {
        "msg": "msg", "time": "timestamp", "Request URL": "c-uri",
        "Query String": "c-uri-query", "URI Path": "c-uri-stem",
        "User Agent": "c-useragent", "HTTP Request Host": "cs-host",
        "HTTP Method": "cs-method", "DNS Query": "r-dns", "HTTP Cookie": "cs-cookie",
        "Response Code": "sc-status", "Client IP": "c-ip", "Destination IP": "dst_ip",
        "Host Name": "hostname", "User": "user", "Referrer": "cs-referer",
        "Request Headers": "cs-headers",
    },
    {
        "timestamp": "2026-02-15T14:30:00.000Z", "msg": "Synthetic proxy response",
        "c-uri": "https://proxy.example.org/status?format=json", "c-uri-query": "format=json",
        "c-uri-stem": "/status", "c-useragent": "Example Browser", "cs-host": "proxy.example.org",
        "cs-method": "GET", "r-dns": "proxy.example.org", "cs-cookie": "demo=enabled",
        "sc-status": "200", "c-ip": "192.0.2.23", "dst_ip": "198.51.100.40",
        "hostname": "gateway.example.org", "user": "example-user",
        "cs-referer": "https://example.org/", "cs-headers": "Accept: application/json",
    },
)

_AZURE_BASE = {"time": "time", "User": "identity", "Source IP": "callerIpAddress"}
_AZURE_SAMPLE = {
    "time": "2026-02-15T14:30:00.000Z", "identity": "example-user",
    "callerIpAddress": "192.0.2.23",
}
AZURE_ACTIVITY = _json_source(
    "Azure Activity Logs", "socAzureActivitySource",
    "Azure Activity JSON with the operation name used by the AzureActivity mapping.",
    {**_AZURE_BASE, "Azure Operation Name": "operationName"},
    {**_AZURE_SAMPLE, "operationName": "Microsoft.Resources/example/read"},
)
AZURE_AUDIT = _json_source(
    "Azure Entra ID Audit Logs", "socAzureEntraAuditSource",
    "Azure Entra audit JSON with the operation message, when supplied by the feed.",
    {**_AZURE_BASE, "Azure Audit Message": "properties.message"},
    {**_AZURE_SAMPLE, "properties": {"message": "Synthetic audit action"}},
)
AZURE_SIGNIN = _json_source(
    "Azure Entra ID Sign-in Logs", "socAzureEntraSignInSource",
    "Azure Entra sign-in resource-log JSON with result and client user agent.",
    {**_AZURE_BASE, "Azure Result Type": "resultType", "User Agent": "properties.userAgent"},
    {**_AZURE_SAMPLE, "resultType": "0", "properties": {"userAgent": "Example Browser"}},
)

AWS_CLOUDTRAIL = _json_source(
    "SOC AWS CloudTrail Logs", "socAwsCloudTrailSource",
    "Raw AWSCloudTrail audit events with scalar fields for the CloudTrail mapping.",
    {
        "time": "eventTime", "AWS Event Source": "eventSource", "Event Name": "eventName",
        "AWS Error Code": "errorCode", "AWS Error Message": "errorMessage",
        "AWS Filter Pattern": "requestParameters.filterPattern", "User Agent": "userAgent",
        "User": "userIdentity.userName", "Source IP": "sourceIPAddress",
    },
    {
        "eventTime": "2026-02-15T14:30:00.000Z", "eventSource": "control.example.org",
        "eventName": "DescribeResources", "errorCode": "AccessDenied", "errorMessage": "Synthetic denial",
        "requestParameters": {"filterPattern": "example"}, "userAgent": "Example Browser",
        "userIdentity": {"userName": "example-user"}, "sourceIPAddress": "192.0.2.23",
    },
)

PROXY_SOURCE_DISPLAY = PROXY.display
PROXY_FIELD_MAPPINGS = PROXY.fields
PROXY_EXAMPLE = PROXY.sample
AGENTIC_EXTRA_SOURCES = (PROXY, AZURE_ACTIVITY, AZURE_AUDIT, AZURE_SIGNIN, AWS_CLOUDTRAIL)


def source_registry():
    sources = (
        _existing(endpoint, "WINDOWS"), _existing(endpoint, "LINUX"),
        _existing(web, "WEBAPP"), _existing(web, "LB"),
        *AGENTIC_EXTRA_SOURCES,
    )
    return {source.display: source for source in sources}
