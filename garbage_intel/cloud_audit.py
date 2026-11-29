"""Offline audit of exported AWS CloudTrail logs and IAM policies.

Catalogue area 09 (G-0401, G-0402, G-0403). This module reads only files the
operator exported and placed on disk. It never imports an AWS SDK, reads
credentials, opens a socket or calls a cloud API: everything is plain JSON
and stdlib.

Three jobs:

* :func:`load_cloudtrail` collects CloudTrail records from JSON files, gzip
  files and nested export directories;
* :func:`group_by_service` groups those records by AWS service;
* :func:`iam_change_sequence` lists IAM changes in chronological order;
* :func:`expand_iam_policy` turns wildcard actions and resources into explicit
  lists so a policy can be reviewed statically.

The action universe used for expansion is a curated subset of AWS actions.
It is deliberately explicit: anything the catalogue cannot resolve is
returned as unresolved instead of being silently dropped. An operator can
supply a complete catalogue (``known_actions``) and a resource inventory
(``known_resources``) for a precise expansion.
"""

from __future__ import annotations

import gzip
import json
import os
import re
import zlib
from copy import deepcopy
from datetime import datetime, timezone
from fnmatch import translate
from pathlib import Path
from typing import Any, Iterable

from .errors import ValidationError

# Where CloudTrail puts the records in an exported document.
_RECORD_KEYS = ("Records", "records", "events", "Events", "CloudTrailEvents")
# One of these is enough to treat a mapping as a CloudTrail record. It keeps
# digest files (which contain a "logFiles" list) out of the result.
_RECORD_MARKERS = frozenset({
    "eventSource", "eventName", "eventID", "eventTime", "userIdentity",
    "awsRegion", "requestParameters", "responseElements",
})
# Some exporters wrap the payload one or two levels deeper.
_CONTAINER_KEYS = ("data", "payload", "response", "result", "body", "content")

_MAX_JSON_BYTES = 64 * 1024 * 1024  # per file, after decompression
_MAX_FILES = 10_000
_MAX_EVENTS = 200_000
_MAX_NEST = 4
_MAX_STATEMENTS = 1_000
_MAX_POLICY_ITEMS = 10_000

# Prefixes of read-only IAM API calls. CloudTrail's own "readOnly" flag wins
# when present; this list is the fallback for older exports.
_READ_ONLY_PREFIXES = (
    "describe", "get", "list", "lookup", "simulate", "validate", "generate",
    "check", "search", "query", "view", "export",
)

# Curated action catalogue, enough for ordinary static review of common
# services. It is a subset: pass ``known_actions`` when completeness matters.
_BUILTIN_ACTION_NAMES = {
    "iam": """
        AddRoleToInstanceProfile AddUserToGroup AttachGroupPolicy AttachRolePolicy AttachUserPolicy
        ChangePassword CreateAccessKey CreateAccountAlias CreateGroup CreateInstanceProfile
        CreateLoginProfile CreateOpenIDConnectProvider CreatePolicy CreatePolicyVersion CreateRole
        CreateSAMLProvider CreateServiceLinkedRole CreateServiceSpecificCredential CreateUser
        CreateVirtualMFADevice DeactivateMFADevice DeleteAccessKey DeleteGroup DeleteGroupPolicy
        DeleteInstanceProfile DeleteLoginProfile DeleteOpenIDConnectProvider DeletePolicy
        DeletePolicyVersion DeleteRole DeleteRolePermissionsBoundary DeleteRolePolicy DeleteSAMLProvider
        DeleteSSHPublicKey DeleteServerCertificate DeleteServiceLinkedRole DeleteServiceSpecificCredential
        DeleteSigningCertificate DeleteUser DeleteUserPermissionsBoundary DeleteUserPolicy
        DeleteVirtualMFADevice DetachGroupPolicy DetachRolePolicy DetachUserPolicy EnableMFADevice
        GenerateCredentialReport GenerateOrganizationsAccessReport GenerateServiceLastAccessedDetails
        GetAccessKeyLastUsed GetAccountAuthorizationDetails GetAccountPasswordPolicy GetAccountSummary
        GetContextKeysForCustomPolicy GetContextKeysForPrincipalPolicy GetCredentialReport GetGroup
        GetGroupPolicy GetInstanceProfile GetLoginProfile GetOpenIDConnectProvider GetPolicy
        GetPolicyVersion GetRole GetRolePermissionsBoundary GetRolePolicy GetSAMLProvider GetSSHPublicKey
        GetServerCertificate GetServiceLinkedRoleDeletionStatus GetUser GetUserPermissionsBoundary
        GetUserPolicy ListAccessKeys ListAccountAliases ListAttachedGroupPolicies
        ListAttachedRolePolicies ListAttachedUserPolicies ListEntitiesForPolicy ListGroupPolicies
        ListGroups ListGroupsForUser ListInstanceProfiles ListInstanceProfilesForRole ListMFADevices
        ListOpenIDConnectProviders ListPolicies ListPoliciesGrantingServiceAccess ListPolicyVersions
        ListRolePolicies ListRoles ListSAMLProviders ListSSHPublicKeys ListServerCertificates
        ListServiceSpecificCredentials ListSigningCertificates ListUsers ListUserPolicies
        ListVirtualMFADevices PassRole PutGroupPolicy PutRolePermissionsBoundary PutRolePolicy
        PutUserPermissionsBoundary PutUserPolicy RemoveClientIDFromOpenIDConnectProvider
        RemoveRoleFromInstanceProfile RemoveUserFromGroup ResetInstanceProfile
        ResetServiceSpecificCredential ResyncMFADevice SetDefaultPolicyVersion SetPermissionsBoundary
        SimulateCustomPolicy SimulatePrincipalPolicy TagInstanceProfile TagRole TagServerCertificate
        TagUser UntagInstanceProfile UntagRole UntagServerCertificate UntagUser UpdateAccessKey
        UpdateAccountPasswordPolicy UpdateAssumeRolePolicy UpdateGroup UpdateLoginProfile
        UpdateOpenIDConnectProviderThumbprint UpdateRole UpdateRoleDescription UpdateSAMLProvider
        UpdateSSHPublicKey UpdateServerCertificate UpdateServiceSpecificCredential
        UpdateSigningCertificate UpdateUser UploadSSHPublicKey UploadServerCertificate
        UploadSigningCertificate
    """,
    "s3": """
        AbortMultipartUpload CreateBucket DeleteBucket DeleteBucketPolicy DeleteBucketWebsite
        DeleteObject DeleteObjects GetAccelerateConfiguration GetAccessControlList GetAnalyticsConfiguration
        GetBucketAcl GetBucketCORS GetBucketLocation GetBucketLogging GetBucketNotification
        GetBucketPolicy GetBucketReplication GetBucketRequestPayment GetBucketTagging GetBucketVersioning
        GetBucketWebsite GetInventoryConfiguration GetLifecycleConfiguration GetMetricsConfiguration
        GetObject GetObjectAcl GetObjectLegalHold GetObjectLockConfiguration GetObjectRetention
        GetObjectTagging GetObjectVersion GetObjectVersionAcl GetPolicy GetPublicAccessBlock HeadBucket
        ListAllMyBuckets ListBucket ListBucketAnalyticsConfigurations ListBucketInventoryConfigurations
        ListBucketMetricsConfigurations ListBuckets ListMultipartUploadParts ListObjectVersions
        ListObjects ListObjectsV2 ListParts PutAccelerateConfiguration PutAccessControlList PutBucketAcl
        PutBucketCORS PutBucketLogging PutBucketNotification PutBucketPolicy PutBucketReplication
        PutBucketRequestPayment PutBucketTagging PutBucketVersioning PutBucketWebsite
        PutInventoryConfiguration PutLifecycleConfiguration PutMetricsConfiguration PutObject PutObjectAcl
        PutObjectLegalHold PutObjectLockConfiguration PutObjectRetention PutObjectTagging
        PutPublicAccessBlock RestoreObject
    """,
    "ec2": """
        AcceptVpcPeeringConnection AllocateAddress AssociateIamInstanceProfile AttachVolume
        AuthorizeSecurityGroupEgress AuthorizeSecurityGroupIngress CreateImage CreateInternetGateway
        CreateKeyPair CreateRoute CreateRouteTable CreateSecurityGroup CreateSnapshot CreateSubnet
        CreateTags CreateVolume CreateVpc DeleteInternetGateway DeleteRoute DeleteRouteTable
        DeleteSecurityGroup DeleteSnapshot DeleteSubnet DeleteTags DeleteVolume DeleteVpc
        DescribeAddresses DescribeImages DescribeInstances DescribeKeyPairs DescribeRouteTables
        DescribeSecurityGroups DescribeSnapshots DescribeSubnets DescribeVolumes DescribeVpcs
        DetachVolume DisassociateIamInstanceProfile ModifyInstanceAttribute ModifySecurityGroupRules
        ModifySubnetAttribute ModifyVolume RebootInstances ReleaseAddress ReplaceRoute
        RevokeSecurityGroupEgress RevokeSecurityGroupIngress RunInstances StartInstances
        StopInstances TerminateInstances
    """,
    "sts": """
        AssumeRole AssumeRoleWithSAML AssumeRoleWithWebIdentity DecodeAuthorizationMessage
        GetAccessKeyInfo GetCallerIdentity GetFederationToken GetSessionToken
    """,
    "kms": """
        CreateAlias CreateGrant CreateKey Decrypt DeleteAlias DeleteImportedKeyMaterial DescribeKey
        DisableKey EnableKey Encrypt GenerateDataKey GenerateDataKeyPair GetKeyPolicy ListAliases
        ListGrants ListKeys PutKeyPolicy RevokeGrant ScheduleKeyDeletion UpdateAlias UpdateKeyDescription
    """,
    "lambda": """
        AddLayerVersionPermission AddPermission CreateAlias CreateCodeSigningConfig
        CreateEventSourceMapping CreateFunction CreateFunctionUrlConfig CreateLayerVersion DeleteAlias
        DeleteCodeSigningConfig DeleteEventSourceMapping DeleteFunction DeleteFunctionConcurrency
        DeleteFunctionUrlConfig DeleteLayerVersion GetAlias GetCodeSigningConfig GetEventSourceMapping
        GetFunction GetFunctionConfiguration GetFunctionUrlConfig GetLayerVersion Invoke InvokeAsync
        ListAliases ListCodeSigningConfigs ListEventSourceMappings ListFunctions ListLayerVersions
        ListLayers PublishLayerVersion PublishVersion PutFunctionConcurrency PutProvisionedConcurrencyConfig
        RemoveLayerVersionPermission RemovePermission UpdateAlias UpdateCodeSigningConfig
        UpdateEventSourceMapping UpdateFunctionCode UpdateFunctionConfiguration UpdateFunctionUrlConfig
    """,
    "dynamodb": """
        BatchGetItem BatchWriteItem CreateBackup CreateGlobalTable CreateTable DeleteBackup DeleteItem
        DeleteTable DescribeBackup DescribeContinuousBackups DescribeGlobalTable DescribeTable GetItem
        ListBackups ListTables PutItem Query Scan UpdateItem UpdateTable
    """,
    "cloudtrail": """
        AddTags CreateEventDataStore CreateTrail DeleteEventDataStore DeleteTrail
        DescribeEventDataStores DescribeTrails GetEventDataStore GetEventSelectors
        GetInsightSelectors GetTrail GetTrailStatus ListEventDataStores ListPublicKeys ListQueries
        ListTags LookupEvents PutEventSelectors PutInsightSelectors RemoveTags StartLogging StopLogging
        UpdateEventDataStore UpdateTrail
    """,
    "logs": """
        CreateLogGroup CreateLogStream DeleteLogGroup DeleteLogStream DeleteMetricFilter
        DeleteRetentionPolicy DescribeLogGroups DescribeLogStreams DescribeMetricFilters FilterLogEvents
        GetLogEvents GetLogRecord PutLogEvents PutMetricFilter PutRetentionPolicy TagResource UntagResource
    """,
    "sns": """
        CreateTopic DeleteTopic GetTopicAttributes ListTopics Publish SetTopicAttributes Subscribe
        Unsubscribe ConfirmSubscription ListSubscriptions ListTagsForResource TagResource UntagResource
    """,
    "sqs": """
        AddPermission CreateQueue DeleteQueue DeleteQueueTags GetQueueAttributes GetQueueUrl ListQueues
        ListQueueTags PurgeQueue ReceiveMessage RemovePermission SendMessage SendMessageBatch
        SetQueueAttributes TagQueue UntagQueue
    """,
    "rds": """
        CreateDBInstance CreateDBSnapshot DeleteDBInstance DeleteDBSnapshot DescribeDBInstances
        DescribeDBSnapshots ModifyDBInstance RebootDBInstance RestoreDBInstanceFromDBSnapshot
        StartDBInstance StopDBInstance
    """,
    "monitoring": """
        DeleteAlarms DescribeAlarms DescribeAlarmsForMetric GetMetricData GetMetricStatistics
        PutMetricAlarm PutMetricData SetAlarmState TagResource UntagResource
    """,
    "secretsmanager": """
        CancelRotateSecret CreateSecret DeleteResourcePolicy DeleteSecret DescribeSecret GetResourcePolicy
        GetSecretValue ListSecrets ListSecretVersionIds PutResourcePolicy PutSecretValue RemoveRegionsFromReplication
        RestoreSecret RotateSecret TagResource UntagResource UpdateSecret UpdateSecretVersionStage ValidateResourcePolicy
    """,
    "ssm": """
        AddTagsToResource CreateAssociation CreateDocument DeleteAssociation DeleteDocument DeleteParameter
        GetAssociation GetDocument GetParameter GetParameters GetParametersByPath LabelParameterVersion
        ListAssociations ListDocuments ListTagsForResource PutParameter RemoveTagsFromResource SendCommand
        UpdateAssociation UpdateDocument UpdateParameter
    """,
    "organizations": """
        AcceptHandshake AttachPolicy CancelHandshake CreateAccount CreateGovCloudAccount
        CreateOrganizationalUnit CreatePolicy DeclineHandshake DeleteOrganizationalUnit DeletePolicy
        DescribeAccount DescribeOrganization DescribeOrganizationalUnit DescribePolicy DetachPolicy
        EnablePolicyType InviteAccountToOrganization ListAccounts ListOrganizationalUnitsForParent
        ListPolicies ListRoots MoveAccount RemoveAccountFromOrganization UpdateOrganizationalUnit
        UpdatePolicy
    """,
}
_BUILTIN_ACTIONS: dict[str, frozenset[str]] = {
    service: frozenset(names.split()) for service, names in _BUILTIN_ACTION_NAMES.items()
}
_BUILTIN_UNIVERSE: frozenset[str] = frozenset(
    f"{service}:{action}" for service, actions in _BUILTIN_ACTIONS.items() for action in actions
)


# ---------------------------------------------------------------------------
# G-0401: loading exported logs
# ---------------------------------------------------------------------------

def _is_record(value: Any) -> bool:
    return isinstance(value, dict) and bool(_RECORD_MARKERS.intersection(value))


def _copy_record(value: dict[str, Any]) -> dict[str, Any]:
    return deepcopy(value)


def _extract_events(payload: Any, depth: int = 0) -> list[dict[str, Any]]:
    """Pull CloudTrail records out of a parsed JSON document."""
    if depth > _MAX_NEST:
        return []
    if isinstance(payload, list):
        return [_copy_record(item) for item in payload[:_MAX_EVENTS] if _is_record(item)]
    if isinstance(payload, dict):
        for key in _RECORD_KEYS:
            value = payload.get(key)
            if isinstance(value, list):
                return [_copy_record(item) for item in value[:_MAX_EVENTS] if _is_record(item)]
            if isinstance(value, dict):
                found = _extract_events(value, depth + 1)
                if found:
                    return found
        if _is_record(payload):
            return [_copy_record(payload)]
        for key in _CONTAINER_KEYS:
            value = payload.get(key)
            if isinstance(value, (dict, list)):
                found = _extract_events(value, depth + 1)
                if found:
                    return found
    return []


def _read_bounded_json(path: Path) -> Any:
    with path.open("rb") as handle:
        magic = handle.read(2)
    opener = gzip.open if magic == b"\x1f\x8b" else open
    try:
        with opener(path, "rb") as handle:
            raw = handle.read(_MAX_JSON_BYTES + 1)
    except (OSError, EOFError, gzip.BadGzipFile, zlib.error) as exc:
        raise ValidationError(f"cannot read {path}: {exc}") from exc
    if len(raw) > _MAX_JSON_BYTES:
        raise ValidationError(f"file too large to review safely: {path}")
    try:
        return json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"invalid JSON in {path}: {exc}") from exc


def load_cloudtrail(path_or_dir: str | os.PathLike[str]) -> list[dict[str, Any]]:
    """Load CloudTrail records from a local JSON/gzip file or a directory tree.

    Accepts a bare list of records, a CloudTrail ``{"Records": [...]}``
    document, the usual ``Records``/``events``-wrapped variants, and a document
    wrapped in ``data``/``payload``/``response``/``result``. Gzip is detected
    by magic bytes as well as by the ``.gz`` suffix. In a directory, files are
    visited in sorted order, symlinks are skipped and non-JSON files (digest
    metadata, README, etc.) are ignored.

    Only local paths are accepted; a URL raises :class:`ValidationError`.
    Files are capped at 64 MiB after decompression and the result at 200,000
    records, so a hostile export cannot exhaust the process.
    """
    raw_path = os.fspath(path_or_dir)
    if "://" in str(raw_path) or str(raw_path).startswith("\\\\"):
        raise ValidationError("only local CloudTrail export files are accepted")
    path = Path(raw_path)
    try:
        exists = path.exists()
    except OSError as exc:
        raise ValidationError(f"cannot access {path}: {exc}") from exc
    if not exists:
        raise ValidationError(f"CloudTrail export not found: {path}")

    if path.is_file():
        files = [path]
    elif path.is_dir():
        candidates = sorted(item for item in path.rglob("*") if item.is_file() and not item.is_symlink())
        files = [item for item in candidates if item.suffix.lower() in (".json", ".gz")]
        if len(files) > _MAX_FILES:
            raise ValidationError(f"too many export files in {path} (limit {_MAX_FILES})")
    else:
        raise ValidationError(f"not a regular file or directory: {path}")

    events: list[dict[str, Any]] = []
    for file in files:
        events.extend(_extract_events(_read_bounded_json(file)))
        if len(events) > _MAX_EVENTS:
            raise ValidationError(f"too many CloudTrail records (limit {_MAX_EVENTS})")
    return events


# ---------------------------------------------------------------------------
# G-0401: grouping
# ---------------------------------------------------------------------------

_SERVICE_SUFFIXES = (".amazonaws.com.cn", ".amazonaws.com", ".amazonaws")


def service_name(event: dict[str, Any]) -> str:
    """Normalise an event's source into a short AWS service name."""
    source = event.get("eventSource") or event.get("awsService") or event.get("service") or ""
    source = str(source).strip().lower()
    for suffix in _SERVICE_SUFFIXES:
        if source.endswith(suffix):
            source = source[: -len(suffix)]
            break
    return source.split(".", 1)[0] if source else "unknown"


def group_by_service(events: Iterable[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Group records by AWS service, with service keys in alphabetical order.

    ``iam.amazonaws.com`` and ``iam.amazonaws.com.cn`` both become ``iam``.
    Records without a source go to ``unknown``. Record order inside a group
    is the order in which they were read.
    """
    groups: dict[str, list[dict[str, Any]]] = {}
    for event in events or ():
        if not isinstance(event, dict):
            continue
        groups.setdefault(service_name(event), []).append(event)
    return {key: groups[key] for key in sorted(groups)}


# ---------------------------------------------------------------------------
# G-0402: chronological IAM changes
# ---------------------------------------------------------------------------

def _time_key(value: Any) -> tuple[int, datetime]:
    if isinstance(value, str) and value.strip():
        try:
            moment = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            pass
        else:
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            return (0, moment.astimezone(timezone.utc))
    return (1, datetime.max.replace(tzinfo=timezone.utc))


def _read_only(event: dict[str, Any], name: str) -> bool:
    flag = event.get("readOnly")
    if isinstance(flag, bool):
        return flag
    if isinstance(flag, str):
        return flag.strip().lower() in ("true", "yes", "1")
    return name.strip().lower().startswith(_READ_ONLY_PREFIXES)


def iam_change_sequence(events: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return IAM changes ordered by ``eventTime`` (oldest first).

    Only IAM events are kept. Read-only calls are excluded, using CloudTrail's
    ``readOnly`` flag when it is present and a name prefix otherwise. Records
    with a missing or unparseable time go last, in their original order. The
    result carries ``eventTime``, ``eventSource``, ``eventName`` and a copy of
    ``requestParameters`` so the actual change can be reviewed.
    """
    selected: list[tuple[tuple[int, datetime], int, dict[str, Any]]] = []
    for index, event in enumerate(events or ()):
        if not isinstance(event, dict) or service_name(event) != "iam":
            continue
        name = str(event.get("eventName") or "")
        if _read_only(event, name):
            continue
        selected.append((_time_key(event.get("eventTime")), index, event))
    selected.sort(key=lambda item: (item[0], item[1]))
    result: list[dict[str, Any]] = []
    for _, _, event in selected:
        parameters = event.get("requestParameters")
        result.append({
            "eventTime": event.get("eventTime"),
            "eventSource": event.get("eventSource") or event.get("awsService") or event.get("service"),
            "eventName": event.get("eventName"),
            "requestParameters": deepcopy(parameters) if isinstance(parameters, dict) else {},
        })
    return result


# ---------------------------------------------------------------------------
# G-0403: static review of IAM policies
# ---------------------------------------------------------------------------

def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value]
    return [str(value)]


def _has_wildcard(value: str) -> bool:
    return "*" in value or "?" in value


def _matcher(pattern: str, ignore_case: bool = False):
    return re.compile(translate(pattern.lower() if ignore_case else pattern))


def _match_universe(pattern: str, universe: Iterable[str], ignore_case: bool = False) -> set[str]:
    matcher = _matcher(pattern, ignore_case)
    if ignore_case:
        return {item for item in universe if matcher.match(item.lower())}
    return {item for item in universe if matcher.match(item)}


def _canonical_action(action: str, universe: Iterable[str]) -> str:
    """Keep the catalogue's spelling for actions that differ only in case."""
    matches = _match_universe(action, universe, ignore_case=True)
    return next(iter(matches)) if len(matches) == 1 else action


def _check_universe(value: Any, label: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        raise ValidationError(f"{label} must be a list of strings")
    items: list[str] = []
    for item in value:
        if len(items) >= _MAX_POLICY_ITEMS:
            raise ValidationError(f"too many {label} (limit {_MAX_POLICY_ITEMS})")
        items.append(str(item))
    return items


def expand_iam_policy(
    policy: dict[str, Any],
    *,
    known_actions: Iterable[str] | None = None,
    known_resources: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Expand IAM policy wildcards into explicit lists for static review.

    ``Action`` patterns are matched against ``known_actions`` when supplied,
    otherwise against a curated built-in action catalogue. ``Resource``
    patterns are matched against ``known_resources`` when supplied; without an
    inventory there is no honest way to enumerate ARNs, so wildcard resources
    are reported as unresolved. ``NotAction``/``NotResource`` expand to the
    complement of the matching universe, when one is available.

    Returns a dictionary with ``actions`` and ``resources`` (union of all
    statements), per-statement entries in ``statements``, ``unresolved``
    patterns and human-readable ``warnings``. Nothing is fetched: the operator
    owns the completeness of any supplied catalogue or inventory.
    """
    if not isinstance(policy, dict):
        raise ValidationError("IAM policy must be a dict")
    statements = policy.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        raise ValidationError("IAM policy needs a Statement object or list")
    if len(statements) > _MAX_STATEMENTS:
        raise ValidationError(f"too many policy statements (limit {_MAX_STATEMENTS})")

    using_builtin = known_actions is None
    if using_builtin:
        actions_universe: list[str] = sorted(_BUILTIN_UNIVERSE)
    else:
        actions_universe = _check_universe(known_actions, "known_actions")
    actions_lower = {item.lower() for item in actions_universe}
    resources_inventory = _check_universe(known_resources, "known_resources")

    all_actions: set[str] = set()
    all_resources: set[str] = set()
    all_unresolved_actions: set[str] = set()
    all_unresolved_resources: set[str] = set()
    warnings: list[str] = []
    expanded: list[dict[str, Any]] = []

    for index, statement in enumerate(statements):
        if not isinstance(statement, dict):
            raise ValidationError(f"policy statement {index} must be a dict")
        actions_raw = _string_list(statement.get("Action"))
        not_actions_raw = _string_list(statement.get("NotAction"))
        resources_raw = _string_list(statement.get("Resource"))
        not_resources_raw = _string_list(statement.get("NotResource"))
        if sum(map(len, (actions_raw, not_actions_raw, resources_raw, not_resources_raw))) > _MAX_POLICY_ITEMS:
            raise ValidationError(f"too many actions or resources in statement {index}")

        actions: set[str] = set()
        unresolved_actions: set[str] = set()
        if not_actions_raw:
            excluded: set[str] = set()
            for pattern in not_actions_raw:
                if _has_wildcard(pattern):
                    matches = _match_universe(pattern, actions_universe, ignore_case=True)
                    if matches:
                        excluded.update(matches)
                    else:
                        unresolved_actions.add(pattern)
                else:
                    canonical = _canonical_action(pattern, actions_universe)
                    if canonical.lower() in actions_lower:
                        excluded.add(canonical)
                    else:
                        unresolved_actions.add(pattern)
            actions.update(item for item in actions_universe if item not in excluded)
            warnings.append(f"statement {index}: NotAction expands to the complement of the catalogue")
            if unresolved_actions:
                warnings.append(
                    f"statement {index}: some NotAction patterns did not match the catalogue "
                    f"({'built-in subset' if using_builtin else 'known_actions'}); "
                    "the complement below cannot account for them"
                )
        else:
            for pattern in actions_raw:
                if _has_wildcard(pattern):
                    matches = _match_universe(pattern, actions_universe, ignore_case=True)
                    if matches:
                        actions.update(matches)
                    else:
                        unresolved_actions.add(pattern)
                else:
                    actions.add(_canonical_action(pattern, actions_universe))
            if unresolved_actions:
                warnings.append(
                    f"statement {index}: some actions did not match the catalogue "
                    f"({'built-in subset' if using_builtin else 'known_actions'}); "
                    "pass a complete known_actions list for a full expansion"
                )

        resources: set[str] = set()
        unresolved_resources: set[str] = set()
        if not_resources_raw:
            if not resources_inventory:
                unresolved_resources.update(not_resources_raw)
                warnings.append(f"statement {index}: NotResource needs known_resources to expand")
            else:
                excluded_resources: set[str] = set()
                for pattern in not_resources_raw:
                    if _has_wildcard(pattern):
                        matches = _match_universe(pattern, resources_inventory)
                        if matches:
                            excluded_resources.update(matches)
                        else:
                            unresolved_resources.add(pattern)
                    elif pattern in resources_inventory:
                        excluded_resources.add(pattern)
                    else:
                        unresolved_resources.add(pattern)
                resources.update(item for item in resources_inventory if item not in excluded_resources)
        else:
            for pattern in resources_raw:
                if not _has_wildcard(pattern):
                    resources.add(pattern)
                elif not resources_inventory:
                    unresolved_resources.add(pattern)
                else:
                    matches = _match_universe(pattern, resources_inventory)
                    if matches:
                        resources.update(matches)
                    else:
                        unresolved_resources.add(pattern)
        if unresolved_resources:
            warnings.append(
                f"statement {index}: wildcard resources were not expanded; "
                "pass known_resources with the ARNs that exist in the account"
            )

        entry: dict[str, Any] = {
            "index": index,
            "sid": statement.get("Sid"),
            "effect": statement.get("Effect"),
            "actions": sorted(actions),
            "resources": sorted(resources),
            "unresolved": {
                "actions": sorted(unresolved_actions),
                "resources": sorted(unresolved_resources),
            },
        }
        if statement.get("Principal") is not None:
            entry["principal"] = deepcopy(statement["Principal"])
        if statement.get("Condition") is not None:
            entry["condition"] = deepcopy(statement["Condition"])
        if not_actions_raw:
            entry["not_action"] = not_actions_raw
        if not_resources_raw:
            entry["not_resource"] = not_resources_raw
        expanded.append(entry)

        all_actions.update(actions)
        all_resources.update(resources)
        all_unresolved_actions.update(unresolved_actions)
        all_unresolved_resources.update(unresolved_resources)

    if using_builtin:
        warnings.insert(
            0,
            "actions were expanded with a curated built-in catalogue (a subset of AWS); "
            "pass known_actions when completeness matters",
        )

    return {
        "version": policy.get("Version"),
        "actions": sorted(all_actions),
        "resources": sorted(all_resources),
        "statements": expanded,
        "unresolved": {
            "actions": sorted(all_unresolved_actions),
            "resources": sorted(all_unresolved_resources),
        },
        "warnings": warnings,
    }
