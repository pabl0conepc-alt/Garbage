"""Offline audit of exported container and Kubernetes artefacts.

Catalogue area 10, ideas G-0454 to G-0475. G-0451..G-0453 are already covered
by :mod:`garbage_intel.oci_inventory` and are deliberately not duplicated here.

Everything in this module works on documents the operator already exported:
JSON, a *small, explicit subset* of YAML, Docker ``inspect`` output, audit
event lists and RBAC/network manifests. Nothing opens a socket, pulls an image,
runs a container, reads a live cluster or resolves a registry tag. No external
dependency is imported: only the standard library and
:class:`garbage_intel.errors.ValidationError`.

The YAML reader is intentionally limited (no anchors, aliases, tags, explicit
multi-line scalars other than ``|``/``>``, or flow nesting deeper than a few
levels). Unsupported syntax raises ``ValidationError`` instead of being guessed
at: a wrong reading of a security setting is worse than a clear refusal.
"""

from __future__ import annotations

import copy
import gzip
import hashlib
import json
import os
import re
import zlib
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .errors import ValidationError

__all__ = [
    "MAX_TEXT_BYTES",
    "MAX_ITEMS",
    "yaml_documents",
    "inspect_image_config",
    "detect_root_user",
    "label_inventory",
    "image_inventory",
    "mutable_tag_findings",
    "analyze_compose_references", "analyze_compose",
    "compare_compose",
    "normalize_docker_inspect",
    "group_docker_events",
    "volume_usage",
    "detect_host_mounts",
    "capability_report",
    "isolation_modes",
    "compare_isolation",
    "seccomp_report",
    "validate_apparmor",
    "load_kubernetes_audit",
    "group_audit_events",
    "rbac_changes",
    "broad_cluster_bindings",
    "compare_rbac",
    "network_policy_map",
    "namespaces_without_policy",
    "pod_security_admission",
]

MAX_TEXT_BYTES = 8 * 1024 * 1024
MAX_ITEMS = 10_000
_MAX_LINES = 50_000
_MAX_FLOW_TOKENS = 2_000
_DOC_SEPARATOR = re.compile(r"^[ \t]*---[ \t]*(?:#.*)?$", re.MULTILINE)
_MAPPING_LINE = re.compile(r"^([^:#][^:]*|[^:#]+):(?:[ \t]+(.*)|[ \t]*)$")
_INT = re.compile(r"[+-]?[0-9]+\Z")
_FLOAT = re.compile(r"[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\Z")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_HEX_TAG = re.compile(r"[0-9a-f]{7,64}\Z")
_SEMVER_TAG = re.compile(r"v?[0-9]+(?:\.[0-9]+){0,2}(?:[-+][0-9A-Za-z._-]+)?\Z")
_YAML_FORBIDDEN = re.compile(r"(?:^|[ \t])(?:&[A-Za-z_]|[*][A-Za-z_]|!(?:![A-Za-z_]|[A-Za-z_]))")
_KUBE_LIST_KINDS = frozenset(
    {"List", "PodList", "DeploymentList", "NamespaceList", "NetworkPolicyList",
     "RoleList", "ClusterRoleList", "RoleBindingList", "ClusterRoleBindingList"}
)
_RBAC_KINDS = frozenset({"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"})
_RBAC_RESOURCES = frozenset(
    {"roles", "clusterroles", "rolebindings", "clusterrolebindings",
     "role", "clusterrole", "rolebinding", "clusterrolebinding"}
)
_MUTATING_VERBS = frozenset({"create", "update", "patch", "delete", "deletecollection"})
_BROAD_ROLE_NAMES = {"cluster-admin": "cluster-admin role", "admin": "admin role",
                    "edit": "edit role", "view": "wide read-only role"}
_MUTABLE_TAGS = frozenset(
    {"latest", "dev", "main", "master", "edge", "canary", "testing", "test",
     "staging", "unstable", "head", "nightly", "wip", "develop", "trunk"}
)
_SENSITIVE_MOUNT_RULES = (
    ("high", ("/var/run/docker.sock", "/run/docker.sock", "docker.sock", "/proc", "/sys", "/dev", "/")),
    ("medium", ("/var/lib/docker", "/var/run", "/run", "/etc", "/root", "/home")),
    ("low", (".ssh", ".aws", ".kube", "/var/run/secrets")),
)
_DANGEROUS_CAPABILITIES = frozenset(
    {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "DAC_OVERRIDE",
     "DAC_READ_SEARCH", "CHOWN", "SETUID", "SETGID", "MKNOD", "AUDIT_WRITE",
     "AUDIT_CONTROL", "NET_RAW", "IPC_OWNER", "LINUX_IMMUTABLE", "MAC_OVERRIDE",
     "SYS_BOOT", "SYS_TIME", "SYSLOG"}
)


# ---------------------------------------------------------------------------
# Small YAML/JSON reader, deliberately bounded and explicit
# ---------------------------------------------------------------------------

def _strip_comment(text: str) -> str:
    quote = ""
    for index, char in enumerate(text):
        if quote:
            if char == quote:
                if quote == "'" and index + 1 < len(text) and text[index + 1] == "'":
                    continue
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "#" and (index == 0 or text[index - 1].isspace()):
            return text[:index].rstrip()
    return text.rstrip()


class _FlowParser:
    """Reader for ``[a, b]`` / ``{key: value}`` YAML flow collections."""

    def __init__(self, text: str, label: str):
        self.text = text
        self.label = label
        self.pos = 0
        self.tokens = 0

    def _skip(self) -> None:
        while self.pos < len(self.text) and self.text[self.pos].isspace():
            self.pos += 1

    def _peek(self) -> str:
        self._skip()
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def _count(self) -> None:
        self.tokens += 1
        if self.tokens > _MAX_FLOW_TOKENS:
            raise ValidationError(f"{self.label}: flow collection is too large")

    def parse(self) -> Any:
        value = self._value()
        self._skip()
        if self.pos != len(self.text):
            raise ValidationError(f"{self.label}: unexpected text in flow collection")
        return value

    def _value(self, *, stop_on_colon: bool = False) -> Any:
        char = self._peek()
        if char == "[":
            return self._sequence()
        if char == "{":
            return self._mapping()
        if char in "\"'":
            return self._quoted()
        start = self.pos
        delimiters = ",]}: " if stop_on_colon else ",]}"
        while self.pos < len(self.text) and self.text[self.pos] not in delimiters:
            self.pos += 1
        token = self.text[start:self.pos].strip()
        self._count()
        return _plain_scalar(token, self.label)

    def _sequence(self) -> list[Any]:
        self.pos += 1  # '['
        values: list[Any] = []
        while True:
            char = self._peek()
            if char == "]":
                self.pos += 1
                return values
            if char == "":
                raise ValidationError(f"{self.label}: unterminated flow sequence")
            values.append(self._value())
            char = self._peek()
            if char == ",":
                self.pos += 1
            elif char != "]":
                raise ValidationError(f"{self.label}: expected ',' or ']' in flow sequence")

    def _mapping(self) -> dict[str, Any]:
        self.pos += 1  # '{'
        result: dict[str, Any] = {}
        while True:
            char = self._peek()
            if char == "}":
                self.pos += 1
                return result
            if char == "":
                raise ValidationError(f"{self.label}: unterminated flow mapping")
            key = self._value(stop_on_colon=True)
            if not isinstance(key, str):
                raise ValidationError(f"{self.label}: flow mapping keys must be strings")
            if self._peek() != ":":
                raise ValidationError(f"{self.label}: expected ':' after flow mapping key")
            self.pos += 1
            result[key] = self._value()
            char = self._peek()
            if char == ",":
                self.pos += 1
            elif char != "}":
                raise ValidationError(f"{self.label}: expected ',' or '}}' in flow mapping")

    def _quoted(self) -> str:
        quote = self.text[self.pos]
        start = self.pos
        self.pos += 1
        while self.pos < len(self.text):
            if self.text[self.pos] == "\\" and quote == '"':
                self.pos += 2
                continue
            if self.text[self.pos] == quote:
                if quote == "'" and self.pos + 1 < len(self.text) and self.text[self.pos + 1] == "'":
                    self.pos += 2
                    continue
                self.pos += 1
                token = self.text[start:self.pos]
                if quote == '"':
                    try:
                        return json.loads(token)
                    except ValueError as exc:
                        raise ValidationError(f"{self.label}: invalid double-quoted scalar") from exc
                return token[1:-1].replace("''", "'")
            self.pos += 1
        raise ValidationError(f"{self.label}: unterminated quoted scalar")


def _plain_scalar(token: str, label: str) -> Any:
    token = token.strip()
    if not token or token in ("null", "~", "Null", "NULL"):
        return None
    if token in ("true", "True", "TRUE"):
        return True
    if token in ("false", "False", "FALSE"):
        return False
    if _INT.fullmatch(token):
        return int(token)
    if _FLOAT.fullmatch(token):
        return float(token)
    if token.startswith("[") or token.startswith("{"):
        return _FlowParser(token, label).parse()
    if token.startswith('"') or token.startswith("'"):
        return _FlowParser(token, label + " quoted")._quoted()
    return token


class _YamlParser:
    """Parse the indentation-based YAML subset used by Kubernetes/Compose."""

    def __init__(self, text: str, label: str):
        self.label = label
        self.lines: list[tuple[int, str]] = []
        for number, raw in enumerate(text.splitlines(), 1):
            indent = len(raw) - len(raw.lstrip(" "))
            if raw[:indent].count("\t"):
                raise ValidationError(f"{label}: tabs are not valid YAML indentation (line {number})")
            content = _strip_comment(raw[indent:])
            if not content or content in ("...",):
                continue
            if _YAML_FORBIDDEN.search(content) or content.startswith("%"):
                raise ValidationError(
                    f"{label}: YAML anchors, aliases, tags and directives are not supported (line {number})"
                )
            self.lines.append((indent, content))
            if len(self.lines) > _MAX_LINES:
                raise ValidationError(f"{label}: too many YAML lines (limit {_MAX_LINES})")

    def parse(self) -> Any:
        if not self.lines:
            return None
        value, index = self._node(0, self.lines[0][0])
        if index != len(self.lines):
            raise ValidationError(f"{self.label}: inconsistent YAML indentation")
        return value

    def _node(self, index: int, indent: int) -> tuple[Any, int]:
        content = self.lines[index][1]
        if content == "-" or content.startswith("- "):
            return self._sequence(index, indent)
        return self._mapping(index, indent)

    def _next_indent(self, index: int, parent: int) -> int | None:
        if index < len(self.lines) and self.lines[index][0] > parent:
            return self.lines[index][0]
        return None

    def _sequence(self, index: int, indent: int) -> tuple[list[Any], int]:
        values: list[Any] = []
        while index < len(self.lines):
            current_indent, content = self.lines[index]
            if current_indent != indent or not (content == "-" or content.startswith("- ")):
                break
            rest = content[1:].strip()
            if rest.startswith("- "):
                raise ValidationError(f"{self.label}: nested inline sequences are not supported")
            child_indent = self._next_indent(index + 1, indent)
            if rest and _MAPPING_LINE.match(rest):
                # The first key starts right after "- "; later keys align with
                # it, while its value block may be indented further still.
                padding = len(content[1:]) - len(content[1:].lstrip(" "))
                map_indent = indent + 1 + padding
                key, value, end = self._pair(rest, index + 1, map_indent)
                mapping = {key: value}
                cursor = max(index + 1, end)
                while cursor < len(self.lines) and self.lines[cursor][0] == map_indent:
                    if self.lines[cursor][1].startswith("- "):
                        break
                    item_key, item_value, item_end = self._pair(
                        self.lines[cursor][1], cursor + 1, map_indent
                    )
                    if item_key in mapping:
                        raise ValidationError(f"{self.label}: duplicate YAML key {item_key!r}")
                    mapping[item_key] = item_value
                    cursor = max(cursor + 1, item_end)
                values.append(mapping)
                index = cursor
                continue
            if rest:
                if child_indent is not None:
                    raise ValidationError(f"{self.label}: unexpected nested content below a scalar item")
                values.append(_plain_scalar(rest, self.label))
                index += 1
                continue
            if child_indent is None:
                values.append(None)
                index += 1
                continue
            child, index = self._node(index + 1, child_indent)
            values.append(child)
        return values, index

    def _pair(self, content: str, next_index: int, indent: int) -> tuple[str, Any, int]:
        match = _MAPPING_LINE.match(content)
        if not match:
            raise ValidationError(f"{self.label}: expected 'key: value' at {content!r}")
        key = _plain_scalar(match.group(1).strip(), self.label)
        if not isinstance(key, str):
            raise ValidationError(f"{self.label}: YAML keys must be strings")
        raw_value = (match.group(2) or "").strip()
        value, end = self._value(raw_value, next_index, indent)
        return key, value, end

    def _value(self, token: str, next_index: int, indent: int) -> tuple[Any, int]:
        """Return the value and the index just after any nested block."""
        if token in ("|", "|-", "|+", ">", ">-", ">+"):
            parts: list[str] = []
            cursor = next_index
            while cursor < len(self.lines) and self.lines[cursor][0] > indent:
                parts.append(self.lines[cursor][1])
                cursor += 1
            folded = " " if token.startswith(">") else "\n"
            return folded.join(parts), cursor
        if token == "":
            child_indent = self._next_indent(next_index, indent)
            if child_indent is None:
                return None, next_index
            child, cursor = self._node(next_index, child_indent)
            return child, cursor
        if next_index < len(self.lines) and self.lines[next_index][0] > indent:
            raise ValidationError(f"{self.label}: unexpected nested content below {token!r}")
        return _plain_scalar(token, self.label), next_index

    def _mapping(self, index: int, indent: int) -> tuple[dict[str, Any], int]:
        result: dict[str, Any] = {}
        while index < len(self.lines):
            current_indent, content = self.lines[index]
            if current_indent != indent or content.startswith("- "):
                break
            key, value, end = self._pair(content, index + 1, indent)
            if key in result:
                raise ValidationError(f"{self.label}: duplicate YAML key {key!r}")
            result[key] = value
            index = max(index + 1, end)
        return result, index


def _read_local_bytes(source: str | os.PathLike[str]) -> bytes:
    raw_path = os.fspath(source)
    if "://" in str(raw_path) or str(raw_path).startswith("\\\\"):
        raise ValidationError("only local exported files are accepted")
    path = Path(raw_path)
    try:
        exists = path.exists()
    except OSError as exc:
        raise ValidationError(f"cannot access {path}: {exc}") from exc
    if not exists or not path.is_file():
        raise ValidationError(f"exported file not found: {path}")
    with path.open("rb") as handle:
        magic = handle.read(2)
    opener = gzip.open if magic == b"\x1f\x8b" else open
    try:
        with opener(path, "rb") as handle:
            data = handle.read(MAX_TEXT_BYTES + 1)
    except (OSError, EOFError, gzip.BadGzipFile, zlib.error) as exc:
        raise ValidationError(f"cannot read {path}: {exc}") from exc
    if len(data) > MAX_TEXT_BYTES:
        raise ValidationError(f"file too large to review safely: {path}")
    return data


def yaml_documents(source: Any) -> list[Any]:
    """Return parsed documents from local JSON/YAML text, bytes or objects.

    A string is a path when it names an existing local file; otherwise it is
    read as YAML/JSON text. URLs and UNC paths are rejected. Multi-document
    YAML (``---`` separators) is supported; empty documents are dropped. A
    JSON-lines stream is accepted as a list of documents when a whole-document
    ``json.loads`` fails.
    """
    if isinstance(source, (str, bytes, bytearray, os.PathLike)):
        if isinstance(source, (bytes, bytearray)):
            raw = bytes(source)
        elif isinstance(source, os.PathLike) or os.path.exists(os.fspath(source)):
            raw = _read_local_bytes(source)
        else:
            raw = str(source).encode("utf-8")
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ValidationError("exported document must be UTF-8") from exc
        try:
            parsed = json.loads(text)
        except ValueError:
            lines = [line for line in text.splitlines() if line.strip()]
            if lines and all(_looks_like_json_line(line) for line in lines):
                parsed = [json.loads(line) for line in lines]
            else:
                parsed = [
                    _YamlParser(chunk, "yaml document").parse()
                    for chunk in _DOC_SEPARATOR.split(text)
                ]
        if isinstance(parsed, list) and not (
            parsed and isinstance(parsed[0], Mapping) and "kind" in parsed[0]
        ):
            return parsed
        return [parsed]
    if isinstance(source, Mapping):
        return [copy.deepcopy(source)]
    if isinstance(source, (list, tuple)):
        return [copy.deepcopy(item) for item in source]
    raise ValidationError("source must be local text, bytes, a path, a mapping or a list")


def _looks_like_json_line(line: str) -> bool:
    try:
        json.loads(line)
    except ValueError:
        return False
    return True


def _mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValidationError(f"{label} must be an object")
    return dict(value)


def _optional_mapping(value: Any, label: str) -> dict[str, Any]:
    """Optional object field: absence is normal, a wrong type is an error."""
    return {} if value is None else _mapping(value, label)


def _list(value: Any, label: str) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        raise ValidationError(f"{label} must be a list")
    return list(value)


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _flatten_items(documents: Iterable[Any]) -> list[dict[str, Any]]:
    """Flatten Kubernetes List wrappers and nested lists into objects."""
    result: list[dict[str, Any]] = []
    for document in documents:
        if isinstance(document, (list, tuple)):
            result.extend(_flatten_items(document))
            continue
        if not isinstance(document, Mapping):
            continue
        item = dict(document)
        if item.get("kind") in _KUBE_LIST_KINDS and isinstance(item.get("items"), list):
            result.extend(_flatten_items(item["items"]))
        else:
            result.append(item)
        if len(result) > MAX_ITEMS:
            raise ValidationError(f"too many objects (limit {MAX_ITEMS})")
    return result


def _obj_name(obj: Mapping[str, Any]) -> str:
    metadata = obj.get("metadata")
    name = metadata.get("name") if isinstance(metadata, Mapping) else None
    if name is None:
        name = obj.get("name") or obj.get("Name") or obj.get("id")
    return _text(name)


def _obj_namespace(obj: Mapping[str, Any]) -> str:
    metadata = obj.get("metadata")
    namespace = metadata.get("namespace") if isinstance(metadata, Mapping) else None
    if namespace is None:
        namespace = obj.get("namespace")
    return _text(namespace)


def _pod_template(obj: Mapping[str, Any]) -> dict[str, Any]:
    kind = _text(obj.get("kind"))
    if kind == "Pod":
        return dict(obj)
    spec = obj.get("spec")
    if isinstance(spec, Mapping):
        template = spec.get("template")
        if isinstance(template, Mapping):
            return dict(template)
    return {}


def _containers(obj: Mapping[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    pod = _pod_template(obj)
    spec = pod.get("spec") if isinstance(pod.get("spec"), Mapping) else {}
    result: list[tuple[str, dict[str, Any]]] = []
    for key in ("containers", "initContainers", "ephemeralContainers"):
        for index, container in enumerate(_list(spec.get(key), f"spec.{key}")):
            if isinstance(container, Mapping):
                result.append((_obj_name(container) or f"{key}[{index}]", dict(container)))
    return result


def _source_kind(obj: Mapping[str, Any]) -> str:
    if "kind" in obj:
        return "kubernetes"
    if "Config" in obj and "HostConfig" in obj:
        return "docker-inspect"
    if "services" in obj:
        return "compose"
    if "process" in obj or "linux" in obj:
        return "oci-runtime"
    return "generic"


def _config_records(source: Any) -> list[dict[str, Any]]:
    """Normalise mixed exports into records with a source-specific view."""
    documents = yaml_documents(source)
    objects = _flatten_items(documents)
    records: list[dict[str, Any]] = []
    for obj in objects:
        kind = _source_kind(obj)
        record: dict[str, Any] = {
            "name": _obj_name(obj),
            "kind": _text(obj.get("kind")),
            "namespace": _obj_namespace(obj),
            "source": kind,
            "raw": obj,
        }
        if kind == "kubernetes":
            pod = _pod_template(obj)
            record["pod"] = pod
            record["containers"] = _containers(obj)
            record["name"] = record["name"] or _obj_name(pod)
        elif kind == "compose":
            services = obj.get("services")
            if isinstance(services, Mapping):
                for name, service in services.items():
                    if isinstance(service, Mapping):
                        records.append({
                            "name": _text(name), "kind": "ComposeService", "namespace": "",
                            "source": "compose", "raw": dict(service),
                            "containers": [(_text(name), dict(service))],
                        })
            continue
        else:
            record["containers"] = []
        records.append(record)
    return records


def _env_dict(values: Any, label: str, warnings: list[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    if isinstance(values, Mapping):
        for key, value in values.items():
            result[_text(key)] = _text(value)
    else:
        for item in _list(values, label):
            text = _text(item)
            if "=" not in text:
                warnings.append(f"{label}: environment entry without '=' was ignored")
                continue
            key, value = text.split("=", 1)
            result[key] = value
    return result


def _string_list(values: Any, label: str) -> list[str]:
    if values is None:
        return []
    if isinstance(values, (str, bytes)):
        return [_text(values)]
    return [_text(item) for item in _list(values, label)]


# ---------------------------------------------------------------------------
# G-0454..G-0458: image config, labels, inventory and mutable tags
# ---------------------------------------------------------------------------

def _json_object(data: Any, label: str) -> dict[str, Any]:
    if isinstance(data, Mapping):
        return dict(data)
    if isinstance(data, (bytes, bytearray)):
        try:
            data = bytes(data).decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ValidationError(f"{label} must be UTF-8 JSON") from exc
    if isinstance(data, str):
        try:
            parsed = json.loads(data)
        except ValueError as exc:
            raise ValidationError(f"{label} must be valid JSON") from exc
        if not isinstance(parsed, Mapping):
            raise ValidationError(f"{label} must be a JSON object")
        return dict(parsed)
    raise ValidationError(f"{label} must be a mapping or JSON text/bytes")


def _manifest_object(manifest: Any) -> dict[str, Any]:
    if manifest is None:
        return {}
    if isinstance(manifest, Mapping):
        return dict(manifest)
    documents = yaml_documents(manifest)
    if not documents:
        raise ValidationError("manifest must be a JSON object")
    return _mapping(documents[0], "manifest")


def _manifest_digest(parsed: Mapping[str, Any]) -> str:
    annotations = parsed.get("annotations")
    declared = annotations.get("org.opencontainers.image.digest") if isinstance(annotations, Mapping) else None
    if isinstance(declared, str) and _DIGEST.fullmatch(declared):
        return declared
    canonical = json.dumps(parsed, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return f"sha256:{hashlib.sha256(canonical).hexdigest()}"


def inspect_image_config(
    manifest: Any = None,
    blobs: Mapping[str, Any] | None = None,
    *,
    config_blob: Any = None,
) -> dict[str, Any]:
    """G-0454: read Env/Entrypoint/Cmd from an exported image config blob.

    The blob is never executed. It is found through ``manifest.config.digest``
    in ``blobs`` or supplied directly as ``config_blob``. Missing metadata is
    reported as ``None``, not guessed. Malformed input raises ValidationError.
    """
    parsed = _manifest_object(manifest)
    descriptor = parsed.get("config")
    digest = descriptor.get("digest") if isinstance(descriptor, Mapping) else None
    if config_blob is None:
        if not isinstance(blobs, Mapping) or not digest or digest not in blobs:
            raise ValidationError("image config blob is not exported; pass blobs or config_blob")
        config_blob = blobs[digest]
    config = _json_object(config_blob, "image config")
    inner = config.get("config") if isinstance(config.get("config"), Mapping) else config
    warnings: list[str] = []
    env = _env_dict(inner.get("Env"), "image config.Env", warnings)
    entrypoint = _string_list(inner.get("Entrypoint"), "image config.Entrypoint")
    cmd = _string_list(inner.get("Cmd"), "image config.Cmd")
    labels = inner.get("Labels")
    return {
        "digest": digest,
        "env": env,
        "entrypoint": entrypoint,
        "cmd": cmd,
        "user": _text(inner.get("User")) or None,
        "working_dir": _text(inner.get("WorkingDir")) or None,
        "labels": {_text(key): _text(value) for key, value in _optional_mapping(labels, "Labels").items()},
        "exposed_ports": sorted(_optional_mapping(inner.get("ExposedPorts"), "ExposedPorts").keys()),
        "volumes": sorted(_optional_mapping(inner.get("Volumes"), "Volumes").keys()),
        "warnings": warnings,
    }


def detect_root_user(config: Any) -> dict[str, Any]:
    """G-0455: flag an explicitly configured root user, never guess from absence.

    Accepts the result of :func:`inspect_image_config` or a raw image config
    object. ``root`` is ``None`` when the image does not declare a user.
    """
    if isinstance(config, Mapping) and "user" in config:
        user = config.get("user")
    elif isinstance(config, Mapping) and isinstance(config.get("config"), Mapping):
        user = config["config"].get("User")
    else:
        user = None
    if user is None:
        return {"root": None, "user": None, "status": "unknown",
                "reason": "image does not declare a user; runtime default cannot be inferred offline"}
    value = _text(user).strip()
    root = value.lower() in {"", "root", "0", "root:root", "0:0", "uid=0"}
    return {
        "root": root,
        "user": value,
        "status": "root" if root else "non_root",
        "reason": "declared user resolves to uid 0" if root else "declared user is not uid 0",
    }


def _image_specs(images: Any) -> list[dict[str, Any]]:
    if isinstance(images, Mapping):
        if isinstance(images.get("images"), list):
            items = images["images"]
        else:
            items = [dict({"name": key}, **dict(value) if isinstance(value, Mapping) else {})
                     for key, value in images.items()]
    else:
        items = _list(images, "images")
    result: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            raise ValidationError(f"images[{index}] must be an object")
        result.append(dict(item))
        if len(result) > MAX_ITEMS:
            raise ValidationError(f"too many images (limit {MAX_ITEMS})")
    return result


def _image_labels(spec: Mapping[str, Any], warnings: list[str]) -> dict[str, str]:
    name = _text(spec.get("name")) or "image"
    labels: dict[str, str] = {}
    direct = spec.get("labels")
    if direct is not None:
        labels.update({_text(key): _text(value) for key, value in _mapping(direct, f"{name}.labels").items()})
    manifest = _manifest_object(spec.get("manifest"))
    annotations = manifest.get("annotations")
    if isinstance(annotations, Mapping):
        labels.update({_text(key): _text(value) for key, value in annotations.items()})
    if spec.get("config_blob") is not None or spec.get("blobs") is not None:
        try:
            labels.update(inspect_image_config(
                spec.get("manifest"), spec.get("blobs"), config_blob=spec.get("config_blob")
            )["labels"])
        except ValidationError as exc:
            warnings.append(f"{name}: config labels unavailable ({exc})")
    return {key: labels[key] for key in sorted(labels)}


def label_inventory(images: Any) -> dict[str, Any]:
    """G-0456: catalogue OCI labels and compare conventions per project."""
    warnings: list[str] = []
    entries: list[dict[str, Any]] = []
    for index, spec in enumerate(_image_specs(images)):
        name = _text(spec.get("name")) or f"image[{index}]"
        entries.append({
            "name": name,
            "project": _text(spec.get("project")) or "<unassigned>",
            "labels": _image_labels(spec, warnings),
        })
    keys: dict[str, dict[str, Any]] = {}
    for entry in entries:
        for key, value in entry["labels"].items():
            item = keys.setdefault(key, {"present_in": [], "values": {}})
            item["present_in"].append(entry["name"])
            item["values"][entry["name"]] = value
    key_report = [
        {"key": key, "present_in": sorted(item["present_in"]),
         "values": {name: item["values"][name] for name in sorted(item["values"])}}
        for key, item in sorted(keys.items())
    ]
    by_project: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for entry in entries:
        by_project[entry["project"]].append(entry)
    conventions: list[dict[str, Any]] = []
    for project, group in sorted(by_project.items()):
        names = sorted(entry["name"] for entry in group)
        for key in sorted({label for entry in group for label in entry["labels"]}):
            present = sorted(entry["name"] for entry in group if key in entry["labels"])
            values = {entry["name"]: entry["labels"][key] for entry in group if key in entry["labels"]}
            conventions.append({
                "project": project,
                "key": key,
                "missing_in": [name for name in names if name not in present],
                "values": {name: values[name] for name in sorted(values)},
                "consistent": len(set(values.values())) <= 1,
            })
    return {"images": entries, "keys": key_report, "conventions": conventions, "warnings": warnings}


def _image_platform(spec: Mapping[str, Any], warnings: list[str]) -> str | None:
    platform = spec.get("platform")
    if isinstance(platform, Mapping):
        parts = [_text(platform.get("os")), _text(platform.get("architecture"))]
        variant = _text(platform.get("variant"))
        if variant:
            parts.append(variant)
        return "/".join(part for part in parts if part) or None
    if platform is not None:
        return _text(platform) or None
    if spec.get("config_blob") is not None or spec.get("blobs") is not None:
        try:
            config = _json_object(
                spec["config_blob"] if spec.get("config_blob") is not None
                else spec["blobs"][_manifest_object(spec.get("manifest")).get("config", {}).get("digest")],
                "image config",
            )
        except (ValidationError, KeyError, TypeError):
            return None
        parts = [_text(config.get("os")), _text(config.get("architecture"))]
        if config.get("variant"):
            parts.append(_text(config["variant"]))
        value = "/".join(part for part in parts if part)
        return value or None
    return None


def _ref_tag(ref: str) -> tuple[str, str | None]:
    if "@" in ref:
        name, _, pinned = ref.partition("@")
        if _DIGEST.fullmatch(pinned):
            return name, pinned
    name = ref
    if "/" in ref:
        prefix, _, tail = ref.rpartition("/")
        if ":" in tail:
            return ref, tail.rsplit(":", 1)[1]
        return ref, None
    if ":" in name:
        return name, name.rsplit(":", 1)[1]
    return name, None


def image_inventory(images: Any) -> dict[str, Any]:
    """G-0457: inventory exported images by digest, tag and declared platform."""
    warnings: list[str] = []
    entries: list[dict[str, Any]] = []
    for index, spec in enumerate(_image_specs(images)):
        manifest = _manifest_object(spec.get("manifest"))
        digest = _text(spec.get("digest"))
        tags: list[str] = []
        refs: list[str] = []
        for item in _list(spec.get("tags"), "tags"):
            tags.append(_text(item))
        if spec.get("tag") is not None:
            tags.append(_text(spec["tag"]))
        for key in ("ref", "image", "name"):
            value = spec.get(key)
            if value is not None:
                refs.append(_text(value))
        for ref in refs:
            _, candidate = _ref_tag(ref)
            if candidate and _DIGEST.fullmatch(candidate):
                if not digest:
                    digest = candidate
            elif candidate:
                tags.append(candidate)
        if not digest:
            digest = _manifest_digest(manifest)
            warnings.append(
                f"images[{index}]: digest computed from the manifest JSON; "
                "pass the registry-reported digest when known"
            )
        declared_tags = sorted({tag for tag in tags if tag and not _DIGEST.fullmatch(tag)})
        platform = _image_platform(spec, warnings)
        entries.append({
            "digest": digest,
            "tags": declared_tags,
            "platform": platform,
            "references": sorted(set(refs)),
        })
    entries.sort(key=lambda item: (item["digest"], item["tags"]))
    by_tag: dict[str, list[str]] = defaultdict(list)
    for entry in entries:
        for tag in entry["tags"]:
            by_tag[tag].append(entry["digest"])
    return {
        "entries": entries,
        "by_tag": {tag: sorted(set(digests)) for tag, digests in sorted(by_tag.items())},
        "platforms": sorted({entry["platform"] for entry in entries if entry["platform"]}),
        "counts": {"images": len(entries), "tags": len(by_tag)},
        "warnings": warnings,
    }


def _iter_image_users(documents: Iterable[Any]) -> list[tuple[str, str, str]]:
    users: list[tuple[str, str, str]] = []
    for obj in _flatten_items(documents):
        if not isinstance(obj, Mapping):
            continue
        services = obj.get("services")
        if isinstance(services, Mapping):
            for name, service in services.items():
                if isinstance(service, Mapping) and service.get("image"):
                    users.append((_text(name), _text(name), _text(service["image"])))
            continue
        kind = _source_kind(obj)
        if kind == "docker-inspect":
            config = obj.get("Config")
            image = config.get("Image") if isinstance(config, Mapping) else None
            if image:
                users.append((_obj_name(obj), _obj_name(obj), _text(image)))
            continue
        containers = _containers(obj)
        if containers:
            scope = f"{_obj_namespace(obj)}/{_obj_name(obj)}".strip("/") or "<unnamed>"
            for name, container in containers:
                if container.get("image"):
                    users.append((scope, name, _text(container["image"])))
        elif obj.get("image"):
            users.append((_obj_name(obj) or "<unnamed>", _obj_name(obj) or "<unnamed>", _text(obj["image"])))
    return users


def mutable_tag_findings(manifests: Any, *, extra_mutable_tags: Iterable[str] | None = None) -> dict[str, Any]:
    """G-0458: advisory-only detection of mutable image tags in manifests.

    Nothing is blocked or rewritten. A tag pinned with ``@sha256:...`` is
    ``pinned``; a known development tag or a missing tag is ``mutable``; any
    other tag is ``unverifiable`` because a name alone cannot prove immutability.
    """
    mutable = set(_MUTABLE_TAGS)
    if extra_mutable_tags is not None:
        mutable.update(_text(tag).strip().lower() for tag in extra_mutable_tags)
    findings: list[dict[str, Any]] = []
    for scope, container, image in _iter_image_users(yaml_documents(manifests)):
        _, pinned_or_tag = _ref_tag(image)
        if pinned_or_tag and _DIGEST.fullmatch(pinned_or_tag):
            status, reason = "pinned", "digest pinned with @sha256"
        elif pinned_or_tag is None:
            status, reason = "mutable", "no tag declared (implicit latest)"
        elif pinned_or_tag.lower() in mutable:
            status, reason = "mutable", f"tag {pinned_or_tag!r} is a known mutable name"
        elif _HEX_TAG.fullmatch(pinned_or_tag):
            status, reason = "pinned", "tag is a hexadecimal digest prefix"
        elif _SEMVER_TAG.fullmatch(pinned_or_tag):
            status, reason = "unverifiable", "version-like tag; registry policy decides whether it is mutable"
        else:
            status, reason = "unverifiable", "custom tag; immutability cannot be established offline"
        findings.append({
            "workload": scope, "container": container, "image": image,
            "tag": pinned_or_tag, "status": status, "reason": reason,
        })
    findings.sort(key=lambda item: (item["workload"], item["container"], item["image"]))
    counts = Counter(item["status"] for item in findings)
    return {
        "findings": findings,
        "counts": {"pinned": counts["pinned"], "mutable": counts["mutable"],
                   "unverifiable": counts["unverifiable"]},
        "warnings": ["advisory only: no deployment was blocked or altered"],
    }


# ---------------------------------------------------------------------------
# G-0459/G-0460: Compose references and release comparison
# ---------------------------------------------------------------------------

def _declared_names(section: Any, label: str) -> set[str]:
    names: set[str] = set()
    if isinstance(section, Mapping):
        for key, value in section.items():
            names.add(_text(key))
            if isinstance(value, Mapping):
                external = value.get("external")
                if isinstance(external, Mapping) and external.get("name"):
                    names.add(_text(external["name"]))
                elif value.get("name"):
                    names.add(_text(value["name"]))
    else:
        names.update(_text(item) for item in _list(section, label))
    return names


def _volume_sources(values: Any) -> list[tuple[str, str]]:
    """Return (source, target) pairs from Compose ``volumes`` entries."""
    sources: list[tuple[str, str]] = []
    for entry in _list(values, "volumes"):
        if isinstance(entry, Mapping):
            source = _text(entry.get("source"))
            target = _text(entry.get("target"))
        else:
            parts = _text(entry).split(":")
            source = parts[0] if parts else ""
            target = parts[1] if len(parts) > 1 else ""
        if source:
            sources.append((source, target))
    return sources


def analyze_compose_references(compose: Any) -> dict[str, Any]:
    """G-0459: normalise a Compose file and validate internal references."""
    documents = yaml_documents(compose)
    doc = next((item for item in documents if isinstance(item, Mapping) and "services" in item), None)
    if doc is None and documents and isinstance(documents[0], Mapping):
        doc = documents[0]
    if doc is None:
        raise ValidationError("Compose file must contain a mapping")
    raw_services = doc.get("services")
    if not isinstance(raw_services, Mapping):
        raise ValidationError("Compose file needs a 'services' mapping")
    declared = {
        "services": set(raw_services.keys()),
        "volumes": _declared_names(doc.get("volumes"), "volumes"),
        "networks": _declared_names(doc.get("networks"), "networks"),
        "secrets": _declared_names(doc.get("secrets"), "secrets"),
        "configs": _declared_names(doc.get("configs"), "configs"),
    }
    services: list[dict[str, Any]] = []
    problems: list[dict[str, str]] = []

    def check(kind: str, service: str, reference: str, valid: set[str]) -> None:
        if reference not in valid:
            problems.append({"type": f"missing_{kind}", "service": service, "reference": reference})

    for name, raw in raw_services.items():
        service_name = _text(name)
        if not isinstance(raw, Mapping):
            raise ValidationError(f"service {service_name} must be an object")
        service = dict(raw)
        depends = list(_list(service.get("depends_on"), "depends_on"))
        if isinstance(service.get("depends_on"), Mapping):
            depends = list(service["depends_on"].keys())
        links = [entry.split(":", 1)[0] for entry in _string_list(service.get("links"), "links")]
        networks = list(_list(service.get("networks"), "networks"))
        if isinstance(service.get("networks"), Mapping):
            networks = list(service["networks"].keys())
        volumes = _volume_sources(service.get("volumes"))
        volumes_from = [entry.split(":", 1)[0] for entry in _string_list(service.get("volumes_from"), "volumes_from")]
        secrets = [entry.get("source") if isinstance(entry, Mapping) else entry
                   for entry in _list(service.get("secrets"), "secrets")]
        configs = [entry.get("source") if isinstance(entry, Mapping) else entry
                   for entry in _list(service.get("configs"), "configs")]
        extends = service.get("extends")
        extends_service = extends.get("service") if isinstance(extends, Mapping) else None
        network_mode = _text(service.get("network_mode"))
        network_service = network_mode.split(":", 1)[1] if network_mode.startswith("service:") else None
        for reference in depends + links + volumes_from + [extends_service, network_service]:
            if reference:
                check("service", service_name, _text(reference), declared["services"])
        for source, _ in volumes:
            if source.startswith(("/", "./", "../", "~")) or re.match(r"^[A-Za-z]:", source):
                continue  # host bind: not a declared Compose volume
            check("volume", service_name, source, declared["volumes"])
        for reference in networks:
            check("network", service_name, _text(reference), declared["networks"])
        for reference in secrets:
            if reference:
                check("secret", service_name, _text(reference), declared["secrets"])
        for reference in configs:
            if reference:
                check("config", service_name, _text(reference), declared["configs"])
        services.append({
            "name": service_name,
            "image": _text(service.get("image")) or None,
            "depends_on": sorted({_text(item) for item in depends}),
            "links": sorted(set(links)),
            "networks": sorted({_text(item) for item in networks}),
            "network_mode": network_mode or None,
            "volumes": sorted(volumes),
            "volumes_from": sorted(set(volumes_from)),
            "secrets": sorted({_text(item) for item in secrets if item}),
            "configs": sorted({_text(item) for item in configs if item}),
            "privileged": service.get("privileged") is True,
            "user": _text(service.get("user")) or None,
            "cap_add": sorted(_string_list(service.get("cap_add"), "cap_add")),
            "cap_drop": sorted(_string_list(service.get("cap_drop"), "cap_drop")),
            "security_opt": sorted(_string_list(service.get("security_opt"), "security_opt")),
            "environment": _env_dict(service.get("environment"), f"{service_name}.environment", []),
        })
    services.sort(key=lambda item: item["name"])
    problems.sort(key=lambda item: (item["type"], item["service"], item["reference"]))
    counts = Counter(problem["type"] for problem in problems)
    return {
        "services": services,
        "declared": {key: sorted(value) for key, value in sorted(declared.items())},
        "problems": problems,
        "counts": {"services": len(services), **{
            name: counts[name] for name in ("missing_service", "missing_volume", "missing_network",
                                            "missing_secret", "missing_config")}},
        "version": doc.get("version"),
    }
analyze_compose = analyze_compose_references  # W8-FIX-01: compat alias for the pre-disambiguation name


_SECURITY_COMPOSE_FIELDS = frozenset({
    "image", "privileged", "user", "cap_add", "cap_drop", "security_opt", "environment",
    "volumes", "volumes_from", "networks", "network_mode", "ports", "pid", "ipc", "uts",
    "read_only", "devices", "group_add", "init", "deploy", "healthcheck",
})


def _stable(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def compare_compose(before: Any, after: Any) -> dict[str, Any]:
    """G-0460: compare two Compose releases and mark security-relevant changes."""
    old = analyze_compose_references(before)
    new = analyze_compose_references(after)
    old_services = {item["name"]: item for item in old["services"]}
    new_services = {item["name"]: item for item in new["services"]}
    changes: list[dict[str, Any]] = []
    for name in sorted(set(old_services) - set(new_services)):
        changes.append({"service": name, "field": "<service>", "status": "removed",
                        "before": _stable(old_services[name]), "after": None,
                        "security": True})
    for name in sorted(set(new_services) - set(old_services)):
        changes.append({"service": name, "field": "<service>", "status": "added",
                        "before": None, "after": _stable(new_services[name]),
                        "security": True})
    for name in sorted(set(old_services) & set(new_services)):
        old_service, new_service = old_services[name], new_services[name]
        for field in sorted(set(old_service) | set(new_service)):
            if _stable(old_service.get(field)) == _stable(new_service.get(field)):
                continue
            changes.append({
                "service": name,
                "field": field,
                "status": "changed",
                "before": _stable(old_service.get(field)),
                "after": _stable(new_service.get(field)),
                "security": field in _SECURITY_COMPOSE_FIELDS,
            })
    security_changes = [change for change in changes if change["security"]]
    return {
        "versions": {"before": old["version"], "after": new["version"]},
        "changes": changes,
        "security_changes": security_changes,
        "counts": {"added_services": sum(c["status"] == "added" for c in changes),
                   "removed_services": sum(c["status"] == "removed" for c in changes),
                   "changes": len(changes), "security_changes": len(security_changes)},
    }


# ---------------------------------------------------------------------------
# G-0461..G-0464: docker inspect, events, volumes and host mounts
# ---------------------------------------------------------------------------

def _mount_record(value: Any, label: str) -> dict[str, Any]:
    value = _mapping(value, label)
    return {
        "type": _text(value.get("Type") or value.get("type")) or None,
        "source": _text(value.get("Source") or value.get("source") or value.get("Name") or value.get("name")) or None,
        "target": _text(value.get("Destination") or value.get("target") or value.get("Target")) or None,
        "read_only": value.get("ReadOnly", value.get("read_only")) is True,
        "driver": _text(value.get("Driver") or value.get("driver")) or None,
    }


def normalize_docker_inspect(data: Any) -> dict[str, Any]:
    """G-0461: normalise administrator-exported ``docker inspect`` documents."""
    warnings: list[str] = []
    containers: list[dict[str, Any]] = []
    for index, obj in enumerate(_flatten_items(yaml_documents(data))):
        if not isinstance(obj, Mapping):
            warnings.append(f"inspect[{index}] is not an object and was skipped")
            continue
        config = obj.get("Config") if isinstance(obj.get("Config"), Mapping) else {}
        host = obj.get("HostConfig") if isinstance(obj.get("HostConfig"), Mapping) else {}
        state = obj.get("State") if isinstance(obj.get("State"), Mapping) else {}
        networks = obj.get("NetworkSettings")
        network_names = []
        if isinstance(networks, Mapping) and isinstance(networks.get("Networks"), Mapping):
            network_names = sorted(networks["Networks"].keys())
        mounts_raw = list(_list(host.get("Mounts"), "HostConfig.Mounts")) or list(_list(obj.get("Mounts"), "Mounts"))
        containers.append({
            "id": _text(obj.get("Id") or obj.get("ID") or obj.get("id")) or None,
            "name": _text(obj.get("Name") or obj.get("name")).lstrip("/") or None,
            "image": _text(config.get("Image") or obj.get("Image")) or None,
            "created": config.get("Created") or obj.get("Created"),
            "env": _env_dict(config.get("Env"), "Config.Env", warnings),
            "labels": {_text(k): _text(v) for k, v in _optional_mapping(config.get("Labels"), "Config.Labels").items()},
            "user": _text(config.get("User")) or None,
            "entrypoint": _string_list(config.get("Entrypoint"), "Config.Entrypoint"),
            "cmd": _string_list(config.get("Cmd"), "Config.Cmd"),
            "working_dir": _text(config.get("WorkingDir")) or None,
            "privileged": host.get("Privileged") is True,
            "read_only_rootfs": host.get("ReadonlyRootfs") is True,
            "network_mode": _text(host.get("NetworkMode")) or None,
            "pid_mode": _text(host.get("PidMode")) or None,
            "ipc_mode": _text(host.get("IpcMode")) or None,
            "uts_mode": _text(host.get("UTSMode")) or None,
            "cap_add": sorted(_string_list(host.get("CapAdd"), "HostConfig.CapAdd")),
            "cap_drop": sorted(_string_list(host.get("CapDrop"), "HostConfig.CapDrop")),
            "security_opt": sorted(_string_list(host.get("SecurityOpt"), "HostConfig.SecurityOpt")),
            "binds": sorted(_string_list(host.get("Binds"), "HostConfig.Binds")),
            "mounts": [_mount_record(item, f"inspect[{index}].mounts") for item in mounts_raw],
            "restart_policy": _text(host.get("RestartPolicy")) or None,
            "status": _text(state.get("Status")) or None,
            "networks": network_names,
        })
    containers.sort(key=lambda item: (item["name"] or "", item["id"] or ""))
    return {"containers": containers, "warnings": warnings}


def _coerce_events(events: Any) -> list[dict[str, Any]]:
    documents = yaml_documents(events)
    flattened: list[Any] = []
    for doc in documents:
        if isinstance(doc, Mapping):
            for key in ("events", "Events", "items", "Records", "records"):
                if isinstance(doc.get(key), list):
                    flattened.extend(doc[key])
                    break
            else:
                flattened.append(doc)
        elif isinstance(doc, list):
            flattened.extend(doc)
    result: list[dict[str, Any]] = []
    for index, item in enumerate(flattened):
        if isinstance(item, Mapping):
            result.append(dict(item))
        else:
            raise ValidationError(f"events[{index}] must be an object")
    if len(result) > MAX_ITEMS:
        raise ValidationError(f"too many events (limit {MAX_ITEMS})")
    return result


def _event_time(event: Mapping[str, Any]) -> tuple[int, float | datetime]:
    for key in ("timeNano", "time", "timestamp", "timeStamp"):
        value = event.get(key)
        if isinstance(value, bool):
            continue
        if isinstance(value, (int, float)):
            return (0, float(value))
        if isinstance(value, str) and value.strip():
            try:
                moment = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            except ValueError:
                continue
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            return (1, moment.astimezone(timezone.utc))
    return (2, 0.0)


def group_docker_events(events: Any) -> dict[str, Any]:
    """G-0462: group exported Docker events by container ID, oldest first."""
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in _coerce_events(events):
        actor = event.get("Actor") if isinstance(event.get("Actor"), Mapping) else {}
        cid = _text(event.get("id") or event.get("ID") or actor.get("ID")
                    or event.get("container_id") or "<unknown>")
        attributes = actor.get("Attributes")
        grouped[cid].append({
            "status": _text(event.get("status") or event.get("Action")) or None,
            "type": _text(event.get("Type") or event.get("type")) or None,
            "time": event.get("time", event.get("timestamp")),
            "sort_key": _event_time(event),
            "attributes": dict(attributes) if isinstance(attributes, Mapping) else {},
        })
    containers: list[dict[str, Any]] = []
    statuses: Counter[str] = Counter()
    for cid, items in grouped.items():
        items.sort(key=lambda item: item["sort_key"])
        counts = Counter(item["status"] or "<unknown>" for item in items)
        statuses.update(counts)
        attributes = items[0]["attributes"]
        containers.append({
            "id": cid,
            "count": len(items),
            "statuses": {key: counts[key] for key in sorted(counts)},
            "first": items[0]["time"],
            "last": items[-1]["time"],
            "image": attributes.get("image"),
            "name": attributes.get("name"),
            "events": [{key: value for key, value in item.items() if key != "sort_key"} for item in items],
        })
    containers.sort(key=lambda item: item["id"])
    return {"containers": containers, "total": sum(len(items) for items in grouped.values()),
            "statuses": {key: statuses[key] for key in sorted(statuses)}}


def _volume_records(volumes: Any) -> list[dict[str, Any]]:
    documents = yaml_documents(volumes)
    items: list[Any] = []
    for doc in documents:
        if isinstance(doc, Mapping):
            if isinstance(doc.get("Volumes"), list):
                items.extend(doc["Volumes"])
            elif isinstance(doc.get("volumes"), Mapping):
                for name, detail in doc["volumes"].items():
                    item = dict(detail) if isinstance(detail, Mapping) else {}
                    item.setdefault("Name", name)
                    items.append(item)
            elif doc and all(isinstance(value, Mapping) for value in doc.values()):
                # A plain {name: inspect-details} export from "docker volume ls".
                for name, detail in doc.items():
                    item = dict(detail)
                    item.setdefault("Name", name)
                    items.append(item)
            else:
                items.append(doc)
        elif isinstance(doc, list):
            items.extend(doc)
    result: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        name = _text(item.get("Name") or item.get("name")) or None
        if name:
            result.append({
                "name": name,
                "driver": _text(item.get("Driver") or item.get("driver")) or None,
                "mountpoint": _text(item.get("Mountpoint") or item.get("mountpoint")) or None,
                "scope": _text(item.get("Scope") or item.get("scope")) or None,
                "labels": {_text(k): _text(v) for k, v in _optional_mapping(item.get("Labels"), "volume.Labels").items()},
            })
    result.sort(key=lambda item: item["name"])
    return result


def _service_volume_refs(obj: Mapping[str, Any]) -> list[dict[str, str]]:
    refs: list[dict[str, str]] = []
    if isinstance(obj.get("services"), Mapping):
        pairs = list(obj["services"].items())
    elif isinstance(obj.get("Config"), Mapping) or "HostConfig" in obj:
        pairs = [(_obj_name(obj), obj)]
    else:
        pairs = [(_obj_name(obj) or "<unnamed>", obj)]
    for name, value in pairs:
        if not isinstance(value, Mapping):
            continue
        source_values = list(_list(value.get("volumes"), "volumes"))
        host = value.get("HostConfig")
        if isinstance(host, Mapping):
            source_values.extend(_list(host.get("Binds"), "Binds"))
            source_values.extend(_list(host.get("Mounts"), "Mounts"))
        source_values.extend(_list(value.get("Mounts"), "Mounts"))
        for entry in source_values:
            if isinstance(entry, Mapping):
                source = _text(entry.get("source") or entry.get("Source") or entry.get("Name") or entry.get("name"))
                target = _text(entry.get("target") or entry.get("Destination") or entry.get("Target"))
            else:
                parts = _text(entry).split(":")
                source = parts[0] if parts else ""
                target = parts[1] if len(parts) > 1 else ""
            if not source:
                continue
            kind = "bind" if source.startswith(("/", "./", "../", "~")) or re.match(r"^[A-Za-z]:", source) else "volume"
            refs.append({"service": _text(name), "source": source, "target": target, "type": kind})
    return refs


def volume_usage(volumes: Any, services: Any) -> dict[str, Any]:
    """G-0463: map exported Docker volume metadata to referencing services."""
    records = _volume_records(volumes)
    by_name = {item["name"]: item for item in records}
    if isinstance(services, Mapping):
        service_doc = services if isinstance(services.get("services"), Mapping) else {"<export>": services}
    else:
        service_doc = {}
        for index, item in enumerate(_list(services, "services")):
            if isinstance(item, Mapping):
                service_doc[_obj_name(item) or f"service[{index}]"] = item
    references = _service_volume_refs(service_doc)
    for record in records:
        record["used_by"] = []
    unresolved: list[dict[str, str]] = []
    for ref in references:
        if ref["type"] == "bind":
            continue
        if ref["source"] in by_name:
            by_name[ref["source"]]["used_by"].append({"service": ref["service"], "target": ref["target"]})
        else:
            unresolved.append(ref)
    for record in records:
        record["used_by"].sort(key=lambda item: (item["service"], item["target"]))
        record["used"] = bool(record["used_by"])
    unresolved.sort(key=lambda item: (item["service"], item["source"]))
    return {
        "volumes": records,
        "unresolved": unresolved,
        "counts": {"volumes": len(records), "used": sum(item["used"] for item in records),
                   "unused": sum(not item["used"] for item in records), "unresolved": len(unresolved)},
    }


def _host_mounts_from_record(record: Mapping[str, Any]) -> list[dict[str, Any]]:
    obj = record["raw"]
    source = record["source"]
    results: list[dict[str, Any]] = []

    def add(path: str, target: str, read_only: bool, scope: str) -> None:
        if not path:
            return
        risk = "none"
        lowered = path.lower()
        for level, needles in _SENSITIVE_MOUNT_RULES:
            if any(needle == "/" and lowered == "/" or needle != "/" and needle in lowered for needle in needles):
                risk = level
                break
        results.append({
            "workload": record["name"], "source": source, "scope": scope,
            "host_path": path, "mount_path": target, "read_only": read_only, "risk": risk,
        })

    if source == "docker-inspect":
        host = obj.get("HostConfig") if isinstance(obj.get("HostConfig"), Mapping) else {}
        for bind in _string_list(host.get("Binds"), "Binds"):
            parts = bind.split(":")
            add(parts[0], parts[1] if len(parts) > 1 else "", len(parts) > 2 and "ro" in parts[2], "container")
        for mount in _list(host.get("Mounts"), "Mounts"):
            item = _mount_record(mount, "mount")
            if item["type"] == "bind":
                add(item["source"] or "", item["target"] or "", item["read_only"], "container")
    elif source == "oci-runtime":
        linux = obj.get("linux") if isinstance(obj.get("linux"), Mapping) else {}
        mount_values = _list(obj.get("mounts"), "mounts") or _list(linux.get("mounts"), "linux.mounts")
        for mount in mount_values:
            item = _mount_record(mount, "mount")
            if item["type"] == "bind":
                add(item["source"] or "", item["target"] or "", item["read_only"], "runtime")
    elif source == "compose":
        for entry in _service_volume_refs({"services": {record["name"]: obj}}):
            if entry["type"] == "bind":
                add(entry["source"], entry["target"], False, "service")
    elif source == "kubernetes":
        pod = record.get("pod") or {}
        spec = pod.get("spec") if isinstance(pod.get("spec"), Mapping) else {}
        volume_mounts: dict[str, bool] = {}
        for _, container in record.get("containers", []):
            for mount in _list(container.get("volumeMounts"), "volumeMounts"):
                if isinstance(mount, Mapping) and mount.get("name"):
                    volume_mounts[_text(mount["name"])] = mount.get("readOnly") is True
        for volume in _list(spec.get("volumes"), "volumes"):
            if isinstance(volume, Mapping) and isinstance(volume.get("hostPath"), Mapping):
                path = _text(volume["hostPath"].get("path"))
                name = _text(volume.get("name"))
                add(path, name, volume_mounts.get(name, False), "pod")
    return results


def detect_host_mounts(configs: Any) -> dict[str, Any]:
    """G-0464: list host mounts declared in exported container configurations."""
    findings: list[dict[str, Any]] = []
    for record in _config_records(configs):
        findings.extend(_host_mounts_from_record(record))
    findings.sort(key=lambda item: (item["workload"], item["host_path"], item["mount_path"]))
    counts = Counter(item["risk"] for item in findings)
    return {
        "findings": findings,
        "mounts": len(findings),
        "counts": {key: counts[key] for key in ("high", "medium", "low", "none")},
    }


# ---------------------------------------------------------------------------
# G-0465..G-0468: runtime isolation metadata
# ---------------------------------------------------------------------------

def _cap_name(value: Any) -> str:
    name = _text(value).strip().upper()
    if not name:
        return ""
    return name if name.startswith("CAP_") else "CAP_" + name


def _capabilities_from_record(record: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    obj = record["raw"]
    source = record["source"]
    added: set[str] = set()
    dropped: set[str] = set()
    if source == "kubernetes":
        for _, container in record.get("containers", []):
            context = container.get("securityContext")
            caps = context.get("capabilities") if isinstance(context, Mapping) else None
            if isinstance(caps, Mapping):
                added.update(_cap_name(item) for item in _list(caps.get("add"), "capabilities.add"))
                dropped.update(_cap_name(item) for item in _list(caps.get("drop"), "capabilities.drop"))
    elif source == "docker-inspect":
        host = obj.get("HostConfig") if isinstance(obj.get("HostConfig"), Mapping) else {}
        added.update(_cap_name(item) for item in _list(host.get("CapAdd"), "CapAdd"))
        dropped.update(_cap_name(item) for item in _list(host.get("CapDrop"), "CapDrop"))
    elif source == "oci-runtime":
        process = obj.get("process") if isinstance(obj.get("process"), Mapping) else {}
        caps = process.get("capabilities") if isinstance(process.get("capabilities"), Mapping) else {}
        for key, values in caps.items():
            target = dropped if key == "drop" else added
            target.update(_cap_name(item) for item in _list(values, f"capabilities.{key}"))
    else:
        added.update(_cap_name(item) for item in _list(obj.get("cap_add"), "cap_add"))
        dropped.update(_cap_name(item) for item in _list(obj.get("cap_drop"), "cap_drop"))
    return sorted(name for name in added if name), sorted(name for name in dropped if name)


def capability_report(configs: Any) -> dict[str, Any]:
    """G-0465: list Linux capabilities declared in exported configurations."""
    records: list[dict[str, Any]] = []
    dangerous: set[str] = set()
    added_total: Counter[str] = Counter()
    for record in _config_records(configs):
        add, drop = _capabilities_from_record(record)
        effective = sorted(set(add) - set(drop))
        dangerous_names = {
            name if name.startswith("CAP_") else "CAP_" + name for name in _DANGEROUS_CAPABILITIES
        }
        hits = sorted(set(effective) & dangerous_names)
        for name in hits:
            dangerous.add(name)
        added_total.update(add)
        records.append({"workload": record["name"], "namespace": record["namespace"],
                        "source": record["source"], "add": add, "drop": drop,
                        "effective": effective, "dangerous": hits})
    records.sort(key=lambda item: (item["namespace"], item["workload"], item["source"]))
    return {
        "workloads": records,
        "dangerous_capabilities": sorted(dangerous),
        "counts": {"workloads": len(records), "additions": sum(added_total.values()),
                   "dangerous": len(dangerous)},
    }


def _isolation_from_record(record: Mapping[str, Any]) -> dict[str, Any]:
    obj = record["raw"]
    source = record["source"]
    modes: dict[str, Any] = {
        "host_network": False, "host_pid": False, "host_ipc": False,
        "share_process_namespace": False, "privileged": False, "readonly_rootfs": False,
        "network_mode": None, "pid_mode": None, "ipc_mode": None, "uts_mode": None,
        "namespaces": [],
    }
    if source == "kubernetes":
        pod = record.get("pod") or {}
        spec = pod.get("spec") if isinstance(pod.get("spec"), Mapping) else {}
        modes["host_network"] = spec.get("hostNetwork") is True
        modes["host_pid"] = spec.get("hostPID") is True
        modes["host_ipc"] = spec.get("hostIPC") is True
        modes["share_process_namespace"] = spec.get("shareProcessNamespace") is True
        modes["privileged"] = any(
            isinstance(container.get("securityContext"), Mapping)
            and container["securityContext"].get("privileged") is True
            for _, container in record.get("containers", [])
        )
    elif source == "docker-inspect":
        host = obj.get("HostConfig") if isinstance(obj.get("HostConfig"), Mapping) else {}
        modes.update({
            "privileged": host.get("Privileged") is True,
            "readonly_rootfs": host.get("ReadonlyRootfs") is True,
            "network_mode": _text(host.get("NetworkMode")) or None,
            "pid_mode": _text(host.get("PidMode")) or None,
            "ipc_mode": _text(host.get("IpcMode")) or None,
            "uts_mode": _text(host.get("UTSMode")) or None,
        })
        modes["host_network"] = modes["network_mode"] == "host"
        modes["host_pid"] = modes["pid_mode"] == "host"
        modes["host_ipc"] = modes["ipc_mode"] == "host"
    elif source == "oci-runtime":
        linux = obj.get("linux") if isinstance(obj.get("linux"), Mapping) else {}
        for namespace in _list(linux.get("namespaces"), "linux.namespaces"):
            if isinstance(namespace, Mapping):
                modes["namespaces"].append({
                    "type": _text(namespace.get("type")) or None,
                    "path": _text(namespace.get("path")) or None,
                })
        modes["namespaces"].sort(key=lambda item: (item["type"] or "", item["path"] or ""))
        modes["privileged"] = obj.get("privileged") is True
    else:
        modes.update({
            "privileged": obj.get("privileged") is True,
            "readonly_rootfs": obj.get("read_only") is True,
            "network_mode": _text(obj.get("network_mode")) or None,
            "pid_mode": _text(obj.get("pid")) or None,
            "ipc_mode": _text(obj.get("ipc")) or None,
            "uts_mode": _text(obj.get("uts")) or None,
        })
        modes["host_network"] = modes["network_mode"] == "host"
        modes["host_pid"] = modes["pid_mode"] == "host"
        modes["host_ipc"] = modes["ipc_mode"] == "host"
    return modes


def _isolation_signature(modes: Mapping[str, Any]) -> str:
    return _stable(modes)


def isolation_modes(configs: Any) -> dict[str, Any]:
    """G-0466: show namespace/isolation modes per workload and group equals."""
    records: list[dict[str, Any]] = []
    for record in _config_records(configs):
        modes = _isolation_from_record(record)
        records.append({"workload": record["name"], "namespace": record["namespace"],
                        "source": record["source"], "modes": modes,
                        "signature": _isolation_signature(modes)})
    records.sort(key=lambda item: (item["namespace"], item["workload"], item["source"]))
    groups: dict[str, list[str]] = defaultdict(list)
    for item in records:
        groups[item["signature"]].append(item["workload"])
    matrix = [{"workloads": sorted(names), "modes": next(
        item["modes"] for item in records if item["signature"] == signature)}
        for signature, names in sorted(groups.items())]
    return {"workloads": records, "matrix": matrix, "counts": {"workloads": len(records),
                                                                "distinct_modes": len(matrix)}}


def compare_isolation(before: Any, after: Any) -> dict[str, Any]:
    """G-0466: diff isolation modes of two exported configuration sets."""
    def index(source: Any) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for record in _config_records(source):
            key = (record["namespace"] + "/" + record["name"]).strip("/") or "<unnamed>"
            result[key] = _isolation_from_record(record)
        return result

    old, new = index(before), index(after)
    differences: list[dict[str, Any]] = []
    for name in sorted(set(old) & set(new)):
        for field in sorted(set(old[name]) | set(new[name])):
            if _stable(old[name].get(field)) == _stable(new[name].get(field)):
                continue
            differences.append({"workload": name, "field": field,
                                "before": old[name].get(field), "after": new[name].get(field)})
    return {
        "added": sorted(set(new) - set(old)),
        "removed": sorted(set(old) - set(new)),
        "differences": differences,
        "counts": {"added": len(set(new) - set(old)), "removed": len(set(old) - set(new)),
                   "differences": len(differences)},
    }


def _seccomp_from_record(record: Mapping[str, Any]) -> list[dict[str, Any]]:
    obj = record["raw"]
    source = record["source"]
    results: list[dict[str, Any]] = []

    def add(container: str, profile: str | None, *, origin: str,
            default_action: str | None = None, architectures: list[str] | None = None,
            syscalls: int | None = None, actions: list[str] | None = None) -> None:
        if profile is None and default_action is None:
            return
        lowered = (profile or "").lower()
        if lowered in ("unconfined", "localhost/unconfined"):
            level = "unconfined"
        elif lowered in ("runtime/default", "runtime-default", "runtimedefault", "runtime/default.json"):
            level = "runtime-default"
        elif lowered.startswith("localhost/"):
            level = "localhost"
        elif profile is None:
            level = "declared"
        else:
            level = "invalid"
        results.append({
            "workload": record["name"], "container": container, "profile": profile,
            "level": level, "origin": origin, "default_action": default_action,
            "architectures": sorted(architectures or []),
            "syscall_count": syscalls, "actions": sorted(set(actions or [])),
        })

    if source == "kubernetes":
        pod = record.get("pod") or {}
        spec = pod.get("spec") if isinstance(pod.get("spec"), Mapping) else {}
        context = spec.get("securityContext") if isinstance(spec.get("securityContext"), Mapping) else {}
        profile = context.get("seccompProfile")
        if isinstance(profile, Mapping):
            kind = _text(profile.get("type")) or None
            location = _text(profile.get("localhostProfile")) or None
            value = f"localhost/{location}" if kind == "Localhost" and location else kind
            add("<pod>", value, origin="securityContext.seccompProfile")
        metadata = pod.get("metadata") if isinstance(pod.get("metadata"), Mapping) else {}
        annotations = metadata.get("annotations") if isinstance(metadata.get("annotations"), Mapping) else {}
        for key, value in annotations.items():
            if key == "seccomp.security.alpha.kubernetes.io/pod":
                add("<pod>", _text(value), origin="annotation")
            elif key.startswith("container.seccomp.security.alpha.kubernetes.io/"):
                add(key.rsplit("/", 1)[-1], _text(value), origin="annotation")
        for name, container in record.get("containers", []):
            context = container.get("securityContext") if isinstance(container.get("securityContext"), Mapping) else {}
            profile = context.get("seccompProfile")
            if isinstance(profile, Mapping):
                kind = _text(profile.get("type")) or None
                location = _text(profile.get("localhostProfile")) or None
                add(name, f"localhost/{location}" if kind == "Localhost" and location else kind,
                    origin="container.securityContext.seccompProfile")
    elif source == "oci-runtime":
        linux = obj.get("linux") if isinstance(obj.get("linux"), Mapping) else {}
        seccomp = linux.get("seccomp") if isinstance(linux.get("seccomp"), Mapping) else None
        if seccomp:
            syscalls = _list(seccomp.get("syscalls"), "seccomp.syscalls")
            actions = [_text(item.get("action")) for item in syscalls if isinstance(item, Mapping)]
            add("<runtime>", None, origin="linux.seccomp",
                default_action=_text(seccomp.get("defaultAction")) or None,
                architectures=_string_list(seccomp.get("architectures"), "seccomp.architectures"),
                syscalls=len(syscalls), actions=actions)
    else:
        options = obj.get("security_opt", obj.get("SecurityOpt"))
        host = obj.get("HostConfig") if isinstance(obj.get("HostConfig"), Mapping) else {}
        if not options:
            options = host.get("SecurityOpt")
        for option in _string_list(options, "security_opt"):
            if "=" not in option:
                continue
            key, value = option.split("=", 1)
            if key.strip().lower() in ("seccomp", "seccompprofile"):
                add("<container>", value.strip(), origin="security_opt")
    return results


def seccomp_report(configs: Any) -> dict[str, Any]:
    """G-0467: interpret seccomp metadata attached to exported workloads."""
    references: list[dict[str, Any]] = []
    for record in _config_records(configs):
        references.extend(_seccomp_from_record(record))
    findings: list[dict[str, str]] = []
    for item in references:
        target = f"{item['workload']}/{item['container']}"
        if item["level"] == "unconfined":
            findings.append({"level": "warning", "workload": target,
                             "message": "seccomp is explicitly unconfined"})
        elif item["level"] == "invalid":
            findings.append({"level": "warning", "workload": target,
                             "message": f"unrecognised seccomp profile {item['profile']!r}"})
        elif item["level"] == "localhost":
            location = (item["profile"] or "").split("/", 1)[-1]
            if not location or ".." in location or "\\" in location:
                findings.append({"level": "warning", "workload": target,
                                 "message": f"invalid localhost seccomp profile {item['profile']!r}"})
    references.sort(key=lambda item: (item["workload"], item["container"], item["origin"]))
    counts = Counter(item["level"] for item in references)
    return {
        "references": references,
        "findings": findings,
        "counts": {"references": len(references),
                   "runtime_default": counts["runtime-default"], "localhost": counts["localhost"],
                   "unconfined": counts["unconfined"], "invalid": counts["invalid"]},
    }


_APPARMOR_ANNOTATION = "container.apparmor.security.beta.kubernetes.io/"


def _apparmor_from_record(record: Mapping[str, Any]) -> list[dict[str, Any]]:
    obj = record["raw"]
    source = record["source"]
    references: list[dict[str, Any]] = []
    if source == "kubernetes":
        pod = record.get("pod") or {}
        metadata = pod.get("metadata") if isinstance(pod.get("metadata"), Mapping) else {}
        annotations = metadata.get("annotations") if isinstance(metadata.get("annotations"), Mapping) else {}
        for key, value in annotations.items():
            if _text(key).startswith(_APPARMOR_ANNOTATION):
                references.append({"workload": record["name"],
                                   "container": _text(key)[len(_APPARMOR_ANNOTATION):],
                                   "profile": _text(value), "origin": "annotation"})
    elif source == "oci-runtime":
        linux = obj.get("linux") if isinstance(obj.get("linux"), Mapping) else {}
        if linux.get("apparmorProfile"):
            references.append({"workload": record["name"], "container": "<runtime>",
                               "profile": _text(linux["apparmorProfile"]), "origin": "linux.apparmorProfile"})
    else:
        options = obj.get("security_opt", obj.get("SecurityOpt"))
        host = obj.get("HostConfig") if isinstance(obj.get("HostConfig"), Mapping) else {}
        if not options:
            options = host.get("SecurityOpt")
        for option in _string_list(options, "security_opt"):
            if "=" in option:
                key, value = option.split("=", 1)
                if key.strip().lower() == "apparmor":
                    references.append({"workload": record["name"], "container": "<container>",
                                       "profile": value.strip(), "origin": "security_opt"})
    return references


def validate_apparmor(configs: Any, known_profiles: Iterable[str] | None = None) -> dict[str, Any]:
    """G-0468: validate declared AppArmor profile references (no file reads)."""
    available: set[str] = set()
    if known_profiles is not None:
        for item in known_profiles:
            value = _text(item)
            available.add(value)
            if value.startswith("localhost/"):
                available.add(value[len("localhost/"):])
    references: list[dict[str, Any]] = []
    problems: list[dict[str, str]] = []
    for record in _config_records(configs):
        for reference in _apparmor_from_record(record):
            profile = reference["profile"]
            lowered = profile.lower()
            target = f"{reference['workload']}/{reference['container']}"
            if lowered in ("runtime/default", "unconfined"):
                status = "unconfined" if lowered == "unconfined" else "runtime-default"
            elif lowered.startswith("localhost/"):
                name = profile[len("localhost/"):]
                if not re.fullmatch(r"[A-Za-z0-9._-]+", name) or ".." in name:
                    status = "invalid"
                elif known_profiles is not None and name not in available:
                    status = "unknown"
                else:
                    status = "localhost"
            else:
                status = "invalid"
            item = dict(reference)
            item["status"] = status
            references.append(item)
            if status in ("invalid", "unknown", "unconfined"):
                problems.append({
                    "level": "warning", "workload": target, "profile": profile,
                    "message": {"invalid": "malformed AppArmor profile reference",
                                "unknown": "localhost profile is not in known_profiles",
                                "unconfined": "AppArmor is explicitly unconfined"}[status],
                })
    references.sort(key=lambda item: (item["workload"], item["container"], item["profile"]))
    counts = Counter(item["status"] for item in references)
    return {
        "references": references,
        "problems": problems,
        "valid": not any(item["status"] in ("invalid", "unknown") for item in references),
        "counts": {"references": len(references),
                   "runtime_default": counts["runtime-default"], "localhost": counts["localhost"],
                   "unconfined": counts["unconfined"], "invalid": counts["invalid"],
                   "unknown": counts["unknown"]},
    }


# ---------------------------------------------------------------------------
# G-0469..G-0472: Kubernetes audit events and RBAC
# ---------------------------------------------------------------------------

def _audit_events_from_doc(doc: Any) -> list[dict[str, Any]]:
    if isinstance(doc, list):
        return [dict(item) for item in doc if isinstance(item, Mapping)]
    if isinstance(doc, Mapping):
        for key in ("items", "Items", "events", "Events", "Records", "records"):
            value = doc.get(key)
            if isinstance(value, list):
                return [dict(item) for item in value if isinstance(item, Mapping)]
        if "verb" in doc and "objectRef" in doc:
            return [dict(doc)]
    return []


def load_kubernetes_audit(source: Any) -> list[dict[str, Any]]:
    """G-0469: load audit events from a local JSON/gzip file, directory or object.

    Only local paths are accepted and each file is capped at 8 MiB after
    decompression. Usernames and source IPs are not part of the report.
    """
    if isinstance(source, (str, os.PathLike)):
        raw_path = os.fspath(source)
        if "://" in str(raw_path) or str(raw_path).startswith("\\\\"):
            raise ValidationError("only local Kubernetes audit exports are accepted")
        path = Path(raw_path)
        try:
            exists = path.exists()
        except OSError as exc:
            raise ValidationError(f"cannot access {path}: {exc}") from exc
        if not exists:
            raise ValidationError(f"audit export not found: {path}")
        if path.is_dir():
            files = sorted(item for item in path.rglob("*")
                           if item.is_file() and not item.is_symlink()
                           and item.suffix.lower() in (".json", ".gz"))
            if len(files) > MAX_ITEMS:
                raise ValidationError(f"too many audit files (limit {MAX_ITEMS})")
            events: list[dict[str, Any]] = []
            for file in files:
                events.extend(_audit_events_from_doc(json.loads(_read_local_bytes(file).decode("utf-8-sig"))))
            return events[:MAX_ITEMS]
        return _audit_events_from_doc(json.loads(_read_local_bytes(path).decode("utf-8-sig")))[:MAX_ITEMS]
    events = []
    for doc in yaml_documents(source):
        events.extend(_audit_events_from_doc(doc))
    if len(events) > MAX_ITEMS:
        raise ValidationError(f"too many audit events (limit {MAX_ITEMS})")
    return events


def _audit_fields(event: Mapping[str, Any]) -> tuple[str, str, str, str]:
    reference = event.get("objectRef") if isinstance(event.get("objectRef"), Mapping) else {}
    verb = _text(event.get("verb")).lower() or "unknown"
    resource = _text(reference.get("resource")) or "unknown"
    if reference.get("subresource"):
        resource += "/" + _text(reference["subresource"])
    namespace = _text(reference.get("namespace")) or "<cluster>"
    api_group = _text(reference.get("apiGroup")) or "core"
    return verb, resource, namespace, api_group


def group_audit_events(events: Any) -> dict[str, Any]:
    """G-0469: group audit events by verb, resource and namespace."""
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    total = 0
    for event in _coerce_events(events):
        verb, resource, namespace, group = _audit_fields(event)
        key = (verb, resource, namespace)
        item = groups.setdefault(key, {
            "verb": verb, "resource": resource, "namespace": namespace,
            "api_groups": set(), "count": 0, "stages": Counter(), "response_codes": Counter(),
        })
        item["count"] += 1
        item["api_groups"].add(group)
        item["stages"][_text(event.get("stage")) or "<unspecified>"] += 1
        response = event.get("responseStatus")
        code = response.get("code") if isinstance(response, Mapping) else None
        item["response_codes"][_text(code) if code is not None else "<unspecified>"] += 1
        total += 1
    result: list[dict[str, Any]] = []
    for key in sorted(groups):
        item = groups[key]
        result.append({
            "verb": item["verb"], "resource": item["resource"], "namespace": item["namespace"],
            "api_groups": sorted(item["api_groups"]), "count": item["count"],
            "stages": {name: item["stages"][name] for name in sorted(item["stages"])},
            "response_codes": {code: item["response_codes"][code] for code in sorted(item["response_codes"])},
        })
    return {
        "groups": result, "total": total,
        "verbs": sorted({item["verb"] for item in result}),
        "resources": sorted({item["resource"] for item in result}),
        "namespaces": sorted({item["namespace"] for item in result}),
    }


def _subjects(role_object: Mapping[str, Any]) -> list[dict[str, str]]:
    subjects: list[dict[str, str]] = []
    for item in _list(role_object.get("subjects"), "subjects"):
        if not isinstance(item, Mapping):
            continue
        kind = _text(item.get("kind"))
        name = _text(item.get("name"))
        # Human identities are recorded as a kind, never as a person profile.
        if kind.lower() == "user":
            name = "<redacted>"
        subjects.append({"kind": kind, "name": name,
                         "namespace": _text(item.get("namespace")) or None})
    return sorted(subjects, key=lambda item: (item["kind"], item["name"], item["namespace"] or ""))


def _role_ref(role_object: Mapping[str, Any]) -> dict[str, str | None]:
    ref = role_object.get("roleRef")
    if not isinstance(ref, Mapping):
        return {"kind": None, "name": None}
    return {"kind": _text(ref.get("kind")) or None, "name": _text(ref.get("name")) or None}


def _sorted_rules(role_object: Mapping[str, Any]) -> list[str]:
    return sorted(_stable(rule) for rule in _list(role_object.get("rules"), "rules") if isinstance(rule, Mapping))


def rbac_changes(events: Any) -> dict[str, Any]:
    """G-0470: reconstruct a sequence of RBAC changes from audit events."""
    selected: list[tuple[tuple[int, datetime], int, dict[str, Any]]] = []
    for index, event in enumerate(_coerce_events(events)):
        verb, resource, _, _ = _audit_fields(event)
        if resource.split("/", 1)[0] not in _RBAC_RESOURCES or verb not in _MUTATING_VERBS:
            continue
        reference = event.get("objectRef") if isinstance(event.get("objectRef"), Mapping) else {}
        timestamp = _text(event.get("requestReceivedTimestamp") or event.get("stageTimestamp")
                          or event.get("time"))
        moment = None
        if timestamp:
            try:
                moment = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            except ValueError:
                moment = None
            else:
                if moment.tzinfo is None:
                    moment = moment.replace(tzinfo=timezone.utc)
                moment = moment.astimezone(timezone.utc)
        key = (0, moment) if moment is not None else (1, datetime.max.replace(tzinfo=timezone.utc))
        request = event.get("requestObject")
        response = event.get("responseObject")
        detail = request if isinstance(request, Mapping) else response if isinstance(response, Mapping) else {}
        response_status = event.get("responseStatus")
        selected.append((key, index, {
            "time": timestamp or None,
            "verb": verb, "resource": resource,
            "namespace": _text(reference.get("namespace")) or None,
            "name": _text(reference.get("name")) or None,
            "stage": _text(event.get("stage")) or None,
            "status": _text(response_status.get("code")) if isinstance(response_status, Mapping) else None,
            "role_ref": _role_ref(detail),
            "subjects": _subjects(detail),
            "rules": _sorted_rules(detail),
            "details_available": bool(detail),
        }))
    selected.sort(key=lambda item: (item[0], item[1]))
    changes = [item[2] for item in selected]
    return {"changes": changes, "count": len(changes),
            "warnings": ["events without requestObject/responseObject cannot include field-level changes"]}


def _rbac_index(snapshot: Any) -> dict[str, dict[tuple[str, str], dict[str, Any]]]:
    index: dict[str, dict[tuple[str, str], dict[str, Any]]] = {
        "roles": {}, "clusterroles": {}, "rolebindings": {}, "clusterrolebindings": {},
    }
    plural = {"Role": "roles", "ClusterRole": "clusterroles", "RoleBinding": "rolebindings",
              "ClusterRoleBinding": "clusterrolebindings"}
    for obj in _flatten_items(yaml_documents(snapshot)):
        kind = _text(obj.get("kind"))
        if kind not in plural:
            continue
        key = (_obj_namespace(obj), _obj_name(obj))
        index[plural[kind]][key] = obj
    return index


def _is_broad_role(role: Mapping[str, Any]) -> str | None:
    for rule in _list(role.get("rules"), "rules"):
        if not isinstance(rule, Mapping):
            continue
        if "*" in _string_list(rule.get("verbs"), "verbs"):
            return "rules allow verb '*'"
        if "*" in _string_list(rule.get("resources"), "resources"):
            return "rules allow resource '*'"
        if "*" in _string_list(rule.get("apiGroups"), "apiGroups"):
            return "rules allow apiGroup '*'"
    return None


def broad_cluster_bindings(bindings: Any, *, known_roles: Any = None) -> dict[str, Any]:
    """G-0471: list ClusterRoleBindings that assign wide roles.

    ``known_roles`` accepts a name-to-role mapping or a list of ClusterRole
    objects; role objects inside the same snapshot are used automatically.
    Subject names of human users are redacted.
    """
    index = _rbac_index(bindings)
    roles: dict[str, dict[str, Any]] = {}
    for (_, name), role in index["clusterroles"].items():
        roles[name] = role
    if known_roles is not None:
        if isinstance(known_roles, Mapping):
            for name, role in known_roles.items():
                if isinstance(role, Mapping):
                    roles[_text(name)] = dict(role)
        else:
            for role in _flatten_items(yaml_documents(known_roles)):
                if _text(role.get("kind")) == "ClusterRole":
                    roles[_obj_name(role)] = role
    findings: list[dict[str, Any]] = []
    for (_, name), binding in index["clusterrolebindings"].items():
        ref = _role_ref(binding)
        reasons: list[str] = []
        role_name = ref["name"] or ""
        if role_name in _BROAD_ROLE_NAMES:
            reasons.append(_BROAD_ROLE_NAMES[role_name])
        if role_name in roles:
            reason = _is_broad_role(roles[role_name])
            if reason:
                reasons.append(reason)
        if reasons:
            findings.append({
                "binding": name,
                "role_ref": ref,
                "reasons": sorted(reasons),
                "subjects": _subjects(binding),
                "subject_kinds": sorted({item["kind"] for item in _subjects(binding) if item["kind"]}),
            })
    findings.sort(key=lambda item: item["binding"])
    return {"bindings": len(index["clusterrolebindings"]), "findings": findings,
            "warnings": ["human subject names are redacted; review the binding in the export"]}


def _rbac_snapshot(source: Any) -> dict[str, Any]:
    index = _rbac_index(source)
    result: dict[str, Any] = {}
    for category, items in index.items():
        result[category] = {}
        for key, obj in items.items():
            if category.endswith("bindings"):
                result[category][key] = {"role_ref": _role_ref(obj), "subjects": _subjects(obj),
                                         "rules": _sorted_rules(obj)}
            else:
                result[category][key] = {"rules": _sorted_rules(obj)}
    return result


def compare_rbac(before: Any, after: Any) -> dict[str, Any]:
    """G-0472: diff two exported RBAC snapshots, including changed rules."""
    old, new = _rbac_snapshot(before), _rbac_snapshot(after)
    changes: list[dict[str, Any]] = []
    for category in sorted(old):
        old_items, new_items = old[category], new[category]
        for key in sorted(set(old_items) - set(new_items)):
            changes.append({"category": category, "name": key[1], "namespace": key[0],
                            "status": "removed", "details": old_items[key]})
        for key in sorted(set(new_items) - set(old_items)):
            changes.append({"category": category, "name": key[1], "namespace": key[0],
                            "status": "added", "details": new_items[key]})
        for key in sorted(set(old_items) & set(new_items)):
            differences = {}
            for field in sorted(set(old_items[key]) | set(new_items[key])):
                previous, current = old_items[key].get(field), new_items[key].get(field)
                if _stable(previous) != _stable(current):
                    differences[field] = {"before": previous, "after": current}
            if differences:
                changes.append({"category": category, "name": key[1], "namespace": key[0],
                                "status": "changed", "details": differences})
    return {
        "changes": changes,
        "counts": {"added": sum(item["status"] == "added" for item in changes),
                   "removed": sum(item["status"] == "removed" for item in changes),
                   "changed": sum(item["status"] == "changed" for item in changes)},
    }


# ---------------------------------------------------------------------------
# G-0473/G-0474: NetworkPolicy coverage
# ---------------------------------------------------------------------------

def _selector_text(value: Any) -> str:
    if not isinstance(value, Mapping):
        return ""
    parts: list[str] = []
    labels = value.get("matchLabels")
    if isinstance(labels, Mapping):
        parts.extend(f"{key}={_text(labels[key])}" for key in sorted(labels))
    for expression in _list(value.get("matchExpressions"), "matchExpressions"):
        if not isinstance(expression, Mapping):
            continue
        key = _text(expression.get("key"))
        operator = _text(expression.get("operator"))
        values = sorted(_text(item) for item in _list(expression.get("values"), "values"))
        if operator == "Exists":
            parts.append(f"{key} Exists")
        elif operator == "DoesNotExist":
            parts.append(f"{key} DoesNotExist")
        else:
            parts.append(f"{key} {operator} ({','.join(values)})")
    return ",".join(parts)


def _peer_text(value: Any) -> str:
    if not isinstance(value, Mapping):
        return ""
    parts: list[str] = []
    for key in ("namespaceSelector", "podSelector"):
        if key in value:
            selector = _selector_text(value[key])
            parts.append(f"{key}: {selector or '<all>'}")
    ip_block = value.get("ipBlock")
    if isinstance(ip_block, Mapping):
        parts.append(f"ipBlock: {_text(ip_block.get('cidr'))}")
    return "; ".join(parts)


def network_policy_map(policies: Any, *, namespaces: Any = None) -> dict[str, Any]:
    """G-0473: summarise NetworkPolicies and render their declared coverage."""
    objects = _flatten_items(yaml_documents(policies))
    policy_objects = [
        obj for obj in objects
        if _text(obj.get("kind")) == "NetworkPolicy"
        or ("podSelector" in obj and any(key in obj for key in ("policyTypes", "ingress", "egress")))
    ]
    records: list[dict[str, Any]] = []
    for obj in policy_objects:
        spec = obj.get("spec") if isinstance(obj.get("spec"), Mapping) else obj
        ingress = _list(spec.get("ingress"), "ingress")
        egress = _list(spec.get("egress"), "egress")
        types = [item for item in _string_list(spec.get("policyTypes"), "policyTypes") if item]
        if not types:
            types = [name for name, rules in (("Ingress", ingress), ("Egress", egress)) if rules]
        if not types:
            types = ["Ingress"]
        peers = {"Ingress": [], "Egress": []}
        for direction, rules in (("Ingress", ingress), ("Egress", egress)):
            for rule in rules:
                if not isinstance(rule, Mapping):
                    continue
                key = "from" if direction == "Ingress" else "to"
                entries = _list(rule.get(key), key) or [{}]
                for entry in entries:
                    text = _peer_text(entry)
                    if text and text not in peers[direction]:
                        peers[direction].append(text)
        records.append({
            "name": _obj_name(obj), "namespace": _obj_namespace(obj) or "<cluster>",
            "pod_selector": _selector_text(spec.get("podSelector")) or "<all pods>",
            "policy_types": sorted(set(types)),
            "ingress_peers": sorted(peers["Ingress"]),
            "egress_peers": sorted(peers["Egress"]),
            "rule_count": len(ingress) + len(egress),
        })
    records.sort(key=lambda item: (item["namespace"], item["name"]))
    covered_namespaces = sorted({item["namespace"] for item in records})
    if namespaces is not None:
        covered_namespaces = sorted(set(covered_namespaces) | set(_namespace_names(namespaces)))
    summary: list[dict[str, Any]] = []
    for namespace in covered_namespaces:
        group = [item for item in records if item["namespace"] == namespace]
        summary.append({
            "namespace": namespace,
            "policies": len(group),
            "ingress_default_deny": any("Ingress" in item["policy_types"] for item in group),
            "egress_default_deny": any("Egress" in item["policy_types"] for item in group),
            "pod_selectors": sorted(item["pod_selector"] for item in group),
        })
    lines: list[str] = []
    for namespace in covered_namespaces:
        group = [item for item in records if item["namespace"] == namespace]
        lines.append(f"{namespace} ({len(group)} policy/policies)")
        if not group:
            lines.append("  (no NetworkPolicy declared)")
        for item in group:
            lines.append(f"  [{','.join(item['policy_types'])}] {item['name']}")
            lines.append(f"    podSelector: {item['pod_selector']}")
            for direction in ("Ingress", "Egress"):
                peers = item["ingress_peers" if direction == "Ingress" else "egress_peers"]
                lines.append(f"    {direction.lower()} from/to: {', '.join(peers) if peers else '-'}")
    return {
        "policies": records,
        "namespaces": summary,
        "diagram": "\n".join(lines),
        "counts": {"policies": len(records), "namespaces": len(covered_namespaces)},
    }


def _namespace_names(source: Any) -> list[str]:
    if isinstance(source, Mapping):
        for key in ("namespaces", "items", "Namespaces"):
            if isinstance(source.get(key), list):
                source = source[key]
                break
    documents = yaml_documents(source)
    names: set[str] = set()
    for item in documents:
        if isinstance(item, (str, int, float)):
            names.add(_text(item))
            continue
        for obj in _flatten_items([item]):
            kind = _text(obj.get("kind"))
            name = _obj_name(obj)
            if kind and kind != "Namespace" and not name:
                continue
            if name:
                names.add(name)
    return sorted(name for name in names if name)


def namespaces_without_policy(namespaces: Any, policies: Any) -> dict[str, Any]:
    """G-0474: find namespaces without a NetworkPolicy in a *complete* inventory.

    An explicit namespace inventory is required; without one the result is
    ``complete=False`` with a warning instead of an unsupported guess.
    """
    warnings: list[str] = []
    if namespaces is None:
        return {
            "complete": False, "namespaces": [], "covered": [], "without_policy": [],
            "warnings": ["no complete namespace inventory was supplied; coverage cannot be asserted"],
        }
    complete = True
    if isinstance(namespaces, Mapping) and namespaces.get("complete") is False:
        complete = False
        warnings.append("inventory is explicitly marked incomplete; coverage cannot be asserted")
    names = _namespace_names(namespaces)
    if not names:
        complete = False
        warnings.append("namespace inventory is empty; coverage cannot be asserted")
    report = network_policy_map(policies)
    covered = sorted(item["namespace"] for item in report["policies"])
    uncovered = sorted(name for name in names if name not in covered)
    return {
        "complete": complete,
        "namespaces": names,
        "covered": [name for name in covered if name in names],
        "without_policy": uncovered,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# G-0475: Pod Security Admission labels
# ---------------------------------------------------------------------------

_PSA_PREFIX = "pod-security.kubernetes.io/"
_PSA_MODES = ("enforce", "audit", "warn")
_PSA_LEVELS = frozenset({"privileged", "baseline", "restricted"})
_PSA_VERSION = re.compile(r"v1\.[0-9]{1,2}\Z")


def pod_security_admission(resources: Any) -> dict[str, Any]:
    """G-0475: interpret Pod Security Admission labels and declared policies."""
    namespaces: dict[str, dict[str, Any]] = {}
    policies: list[dict[str, Any]] = []
    findings: list[dict[str, str]] = []
    for obj in _flatten_items(yaml_documents(resources)):
        kind = _text(obj.get("kind"))
        if "PodSecurity" in kind or "PodSecurityConfiguration" in kind:
            policies.append({
                "name": _obj_name(obj), "kind": kind,
                "defaults": copy.deepcopy(obj.get("defaults")) if isinstance(obj.get("defaults"), Mapping) else {},
                "exemptions": copy.deepcopy(obj.get("exemptions")) if isinstance(obj.get("exemptions"), Mapping) else {},
            })
        metadata = obj.get("metadata") if isinstance(obj.get("metadata"), Mapping) else {}
        labels = metadata.get("labels") if isinstance(metadata.get("labels"), Mapping) else {}
        psa_labels = {key: value for key, value in labels.items() if _text(key).startswith(_PSA_PREFIX)}
        if kind == "Namespace":
            entry = {"name": _obj_name(obj) or "<unnamed>"}
            for mode in _PSA_MODES:
                level_key = _PSA_PREFIX + mode
                version_key = level_key + "-version"
                level = labels.get(level_key)
                version = labels.get(version_key)
                entry[mode] = {
                    "level": _text(level) if level is not None else None,
                    "version": _text(version) if version is not None else None,
                    "declared": level is not None,
                }
                if level is not None and _text(level) not in _PSA_LEVELS:
                    findings.append({"level": "warning", "workload": entry["name"],
                                     "message": f"invalid PSA {mode} level {level!r}"})
                if version is not None and not _PSA_VERSION.fullmatch(_text(version)):
                    findings.append({"level": "warning", "workload": entry["name"],
                                     "message": f"invalid PSA {mode} version {version!r}"})
            namespaces[entry["name"]] = entry
        elif psa_labels:
            findings.append({
                "level": "warning", "workload": f"{kind or '<object>'}/{_obj_name(obj)}",
                "message": "Pod Security Admission labels belong to Namespace objects",
            })
        for key in psa_labels:
            suffix = _text(key)[len(_PSA_PREFIX):]
            if suffix not in {mode for mode in _PSA_MODES} | {mode + "-version" for mode in _PSA_MODES}:
                findings.append({"level": "warning", "workload": _obj_name(obj) or kind,
                                 "message": f"unrecognised PSA label {key!r}"})
    entries = [namespaces[name] for name in sorted(namespaces)]
    for entry in entries:
        if not entry["enforce"]["declared"]:
            findings.append({"level": "info", "workload": entry["name"],
                             "message": "no enforce label declared; the cluster default applies"})
    levels = Counter(entry[mode]["level"] for entry in entries for mode in _PSA_MODES if entry[mode]["level"])
    policies.sort(key=lambda item: (item["kind"], item["name"]))
    return {
        "namespaces": entries,
        "policies": policies,
        "findings": findings,
        "counts": {"namespaces": len(entries), "policies": len(policies),
                   "labels": sum(levels.values()),
                   "restricted": levels["restricted"], "baseline": levels["baseline"],
                   "privileged": levels["privileged"]},
    }

