"""What the columns in hunting queries describe.

Only a column listed here counts as "hunted for" or as "where to look". Every other column
gives "unknown": a name that Volk does not know may narrow the search to one machine, user or
source address, and an empty result would then say nothing about the rest. The value can narrow
a search in the same way, so ``query_shape.narrow_value`` checks that too. Columns that identify
one process, or that hold an object or account name, are left out on purpose.
"""
from __future__ import annotations


def _names(prefix: str, names: str) -> set[str]:
    return {prefix + n for n in names.split()}


_FILE = "FileName FolderPath SHA1 SHA256 MD5 FileSize"
_VERSION = "VersionInfoCompanyName VersionInfoProductName VersionInfoProductVersion VersionInfoInternalFileName VersionInfoOriginalFileName VersionInfoFileDescription"
_HASH = "md5 sha1 sha256 sha512"

_ECS = (
    _names("", "service.name powershell.file.script_block_text user_agent.original rule.name rule.id threat.technique.id threat.technique.name threat.tactic.id threat.tactic.name")
    | _names("event.", "action code type outcome category") | _names("winlog.", "event_id channel provider_name")
    | _names("winlog.event_data.", "ServiceName ImagePath ServiceFileName TaskName TaskContent ScriptBlockText LogonType GrantedAccess TargetImage SourceImage PipeName CallTrace CommandLine ParentImage Image")
    | {f"{p}{n}" for p in ("process.", "process.parent.") for n in "name executable command_line args args_count pe.original_file_name pe.imphash code_signature.subject_name code_signature.trusted code_signature.exists code_signature.status".split()}
    | {f"{p}hash.{h}" for p in ("process.", "process.parent.", "file.", "dll.") for h in _HASH.split()}
    | _names("file.", "name path extension directory size type target_path pe.original_file_name code_signature.subject_name code_signature.trusted")
    | _names("dll.", "name path code_signature.trusted code_signature.subject_name") | _names("registry.", "path key value hive data.strings data.type")
    | _names("dns.", "question.name question.type question.registered_domain response_code answers.data resolved_ip")
    | _names("destination.", "ip port domain bytes") | _names("url.", "full domain original path query scheme extension registered_domain")
    | _names("http.", "request.method request.body.content request.bytes response.status_code response.bytes") | _names("network.", "protocol transport direction application bytes")
    | _names("tls.", "client.ja3 client.server_name server.ja3s server.subject server.issuer version") | _names("email.", "subject from.address sender.address attachments.file.name attachments.file.extension direction")
)

HUNTED: dict[str, set[str]] = {
    "kql": (
        _names("", _FILE) | _names("Process", f"CommandLine IntegrityLevel TokenElevation {_VERSION}") | _names("InitiatingProcess", f"{_FILE} CommandLine IntegrityLevel TokenElevation ParentFileName SignerType SignatureStatus {_VERSION}")
        | _names("", "ActionType RemoteUrl RemoteIP RemotePort RemoteIPType LocalPort Protocol LogonType FailureReason PreviousFileName PreviousFolderPath FileOriginUrl FileOriginIP FileOriginReferrerUrl")
        | _names("", "RegistryKey RegistryValueName RegistryValueData RegistryValueType PreviousRegistryKey PreviousRegistryValueName PreviousRegistryValueData")
        | _names("", "Signer SignerHash Issuer IssuerHash IsSigned IsTrusted IsRootSignerMicrosoft SignatureType")
        | _names("", "Subject SenderFromAddress SenderFromDomain SenderMailFromAddress SenderMailFromDomain SenderDisplayName SenderIPv4 SenderIPv6 ThreatTypes ThreatNames DetectionMethods DeliveryAction DeliveryLocation EmailDirection AttachmentCount UrlCount Url UrlDomain FileType")
        | _names("", "Application ApplicationId OperationName ErrorCode UserAgent ClientAppUsed ActivityType ObjectType QueryType Query")
    ),
    "cql": _ECS | (
        _names("", "FileName FilePath ImageFileName CommandLine OriginalFilename SHA256HashData SHA1HashData MD5HashData IntegrityLevel WindowTitle ProcessCreateFlags")
        | _names("Parent", "BaseFileName ImageFileName CommandLine") | _names("GrandParent", "BaseFileName ImageFileName CommandLine") | _names("Target", "FileName ImageFileName")
        | _names("", "DomainName RequestType RemoteAddressIP4 RemoteAddressIP6 RemotePort RPort LocalPort LPort Protocol ConnectionDirection HttpUrl HttpHost HttpPath HttpMethod")
        | _names("", "RegObjectName RegValueName RegStringValue RegOperationType ServiceDisplayName ServiceImagePath ServiceDescription TaskName TaskExecCommand TaskExecArguments ScriptContent ScriptContentName ContentSHA256HashData")
        | _names("", "LogonType Technique Tactic Objective DetectName DetectDescription PatternId Severity SeverityName IOCType IOCValue")
    ),
    "lucene": _ECS,
}

_ECS_WHERE = _names("host.", "name hostname id ip os.name os.family os.type os.platform os.version domain") | _names("agent.", "id name type") | {"observer.name", "observer.hostname", "cloud.instance.id", "cloud.account.id"}

# These stay in the control query, which must still find every host in scope.
WHERE: dict[str, set[str]] = {
    "kql": _names("", "DeviceName DeviceId MachineGroup OSPlatform OSVersion"),
    "cql": _ECS_WHERE | _names("", "ComputerName aid cid event_platform MachineDomain OU SiteName ProductType"),
    "lucene": _ECS_WHERE,
}
