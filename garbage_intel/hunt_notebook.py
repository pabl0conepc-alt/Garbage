"""Local hunting notebook: hypothesis, queries, dataset and conclusion.

G-0901 caderno, G-0902 replay sobre os mesmos bytes e G-0903 hash/tamanho
dos logs: a API pública de cada ID cita o identificador correspondente.

The notebook records *what* was asked and *which bytes* were available when it
was asked. It never evaluates a query: ``statement`` is inert text handed to a
callable supplied by the operator by :func:`replay_query`. That callable may
read the local files listed in the dataset, but the notebook itself does no
I/O beyond hashing files when they are added, starts no process and opens no
network connection.

A replay first checks that the dataset digest still matches the snapshot taken
when the query was recorded. If any file, hash or size changed, the executor is
not called and the mismatch is recorded, so two runs are only called repeats
when they really saw the same bytes.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

VERSION = 1
MAX_TITLE = 200
MAX_HYPOTHESIS = 8000
MAX_STATEMENT = 4000
MAX_NOTE = 4000
MAX_CONCLUSION = 20000
MAX_NAME = 500
MAX_ERROR = 500
MAX_RESULT_BYTES = 1024 * 1024  # serialized replay result cap

Executor = Callable[["HuntQuery", Sequence["HuntFile"]], Any]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _text(value: Any, label: str, *, limit: int, required: bool = False) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string")
    result = value.strip()
    if required and not result:
        raise ValueError(f"{label} is required")
    if len(result) > limit:
        raise ValueError(f"{label} exceeds {limit} characters")
    return result


def _digest(files: Sequence["HuntFile"]) -> str:
    canonical = [
        {"path": item.path, "sha256": item.sha256, "size": item.size}
        for item in sorted(files, key=lambda item: (item.path, item.sha256, item.size))
    ]
    payload = json.dumps(canonical, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class HuntFile:
    """G-0903: one local log in the dataset: path, SHA-256 and byte size."""

    path: str
    sha256: str
    size: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", _text(self.path, "path", limit=MAX_NAME, required=True))
        digest = _text(self.sha256, "sha256", limit=64, required=True).lower()
        if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            raise ValueError("sha256 must be 64 hexadecimal characters")
        object.__setattr__(self, "sha256", digest)
        if isinstance(self.size, bool) or not isinstance(self.size, int) or self.size < 0:
            raise ValueError("size must be a non-negative integer")


@dataclass(frozen=True)
class HuntQuery:
    """Inert query text plus the dataset digest it was written against."""

    query_id: str
    statement: str
    dataset_digest: str
    note: str = ""
    created_at: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "query_id", _text(self.query_id, "query_id", limit=MAX_NAME, required=True))
        object.__setattr__(self, "statement", _text(self.statement, "statement", limit=MAX_STATEMENT, required=True))
        object.__setattr__(self, "note", _text(self.note, "note", limit=MAX_NOTE))
        object.__setattr__(self, "dataset_digest", _text(self.dataset_digest, "dataset_digest", limit=64, required=True))
        if len(self.dataset_digest) != 64 or any(char not in "0123456789abcdef" for char in self.dataset_digest):
            raise ValueError("dataset_digest must be 64 hexadecimal characters")


@dataclass(frozen=True)
class HuntReplay:
    """G-0902: outcome of one re-execution requested by the operator."""

    query_id: str
    executed_at: str
    dataset_digest: str
    same_dataset: bool
    ok: bool
    result: Any = None
    error: str = ""


@dataclass
class HuntSession:
    """G-0901: hypothesis, dataset, queries, replays and conclusion."""

    session_id: str
    title: str
    hypothesis: str
    created_at: str
    dataset: list[HuntFile] = field(default_factory=list)
    queries: list[HuntQuery] = field(default_factory=list)
    replays: list[HuntReplay] = field(default_factory=list)
    conclusion: str = ""

    def to_json(self) -> str:
        payload = asdict(self)
        payload["version"] = VERSION
        return json.dumps(payload, sort_keys=True, ensure_ascii=False, indent=2)

    @classmethod
    def from_json(cls, raw: str | bytes) -> "HuntSession":
        if isinstance(raw, bytes):
            try:
                raw = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("notebook JSON is not UTF-8") from exc
        if not isinstance(raw, str):
            raise TypeError("notebook JSON must be a string")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError("invalid notebook JSON") from exc
        if not isinstance(payload, dict) or payload.get("version") != VERSION:
            raise ValueError(f"unsupported notebook version: {payload.get('version') if isinstance(payload, dict) else None}")
        session_id = _text(payload.get("session_id"), "session_id", limit=MAX_NAME, required=True)
        title = _text(payload.get("title"), "title", limit=MAX_TITLE, required=True)
        hypothesis = _text(payload.get("hypothesis"), "hypothesis", limit=MAX_HYPOTHESIS, required=True)
        created_at = _text(payload.get("created_at"), "created_at", limit=MAX_NAME, required=True)
        conclusion = _text(payload.get("conclusion", ""), "conclusion", limit=MAX_CONCLUSION)
        session = cls(session_id, title, hypothesis, created_at, conclusion=conclusion)
        for item in _list(payload, "dataset"):
            session.dataset.append(_file_from_dict(item))
        for item in _list(payload, "queries"):
            session.queries.append(_query_from_dict(item))
        for item in _list(payload, "replays"):
            session.replays.append(_replay_from_dict(item))
        return session


def _list(payload: dict[str, Any], key: str) -> list[dict[str, Any]]:
    value = payload.get(key, [])
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValueError(f"{key} must be a list of objects")
    return value


def _file_from_dict(item: dict[str, Any]) -> HuntFile:
    path = item.get("path", item.get("name"))
    return HuntFile(path=path, sha256=item.get("sha256"), size=item.get("size"))


def _query_from_dict(item: dict[str, Any]) -> HuntQuery:
    return HuntQuery(
        query_id=item.get("query_id"),
        statement=item.get("statement"),
        dataset_digest=item.get("dataset_digest"),
        note=item.get("note", ""),
        created_at=item.get("created_at", ""),
    )


def _replay_from_dict(item: dict[str, Any]) -> HuntReplay:
    return HuntReplay(
        query_id=item.get("query_id"),
        executed_at=item.get("executed_at"),
        dataset_digest=item.get("dataset_digest"),
        same_dataset=bool(item.get("same_dataset")),
        ok=bool(item.get("ok")),
        result=item.get("result"),
        error=item.get("error", ""),
    )


def hash_file(path: str | Path) -> HuntFile:
    """G-0903: hash and measure one local file without keeping its bytes."""
    value = str(path)
    sha = hashlib.sha256()
    size = 0
    with open(value, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            sha.update(chunk)
            size += len(chunk)
    return HuntFile(path=value, sha256=sha.hexdigest(), size=size)


def _coerce_dataset(dataset: Iterable[Any]) -> list[HuntFile]:
    result: list[HuntFile] = []
    for item in dataset:
        if isinstance(item, HuntFile):
            result.append(item)
        elif isinstance(item, dict):
            result.append(_file_from_dict(item))
        elif isinstance(item, (str, Path)):
            result.append(hash_file(item))
        else:
            raise TypeError("dataset entries must be HuntFile, dicts or local paths")
    return result


def new_session(
    title: str,
    hypothesis: str,
    *,
    dataset: Iterable[Any] = (),
    conclusion: str = "",
    session_id: str | None = None,
    created_at: str | None = None,
) -> HuntSession:
    """G-0901: start a notebook. Paths in ``dataset`` are hashed immediately."""
    return HuntSession(
        session_id=session_id or secrets.token_hex(8),
        title=_text(title, "title", limit=MAX_TITLE, required=True),
        hypothesis=_text(hypothesis, "hypothesis", limit=MAX_HYPOTHESIS, required=True),
        created_at=created_at or utc_now(),
        dataset=_coerce_dataset(dataset),
        conclusion=_text(conclusion, "conclusion", limit=MAX_CONCLUSION),
    )


def add_dataset_file(session: HuntSession, path: str | Path) -> HuntFile:
    """G-0903: add one local log to the dataset, recording hash and size."""
    item = hash_file(path)
    session.dataset.append(item)
    return item


def add_query(
    session: HuntSession,
    statement: str,
    note: str = "",
    *,
    query_id: str | None = None,
    created_at: str | None = None,
) -> HuntQuery:
    """G-0901: record inert query text against a dataset snapshot."""
    query = HuntQuery(
        query_id=query_id or secrets.token_hex(6),
        statement=statement,
        dataset_digest=_digest(session.dataset),
        note=note,
        created_at=created_at or utc_now(),
    )
    session.queries.append(query)
    return query


def dataset_manifest(session: HuntSession) -> dict[str, Any]:
    """G-0903: hashes, sizes and the digest frozen into recorded queries."""
    files = [
        {"path": item.path, "sha256": item.sha256, "size": item.size}
        for item in session.dataset
    ]
    return {
        "files": files,
        "count": len(files),
        "total_size": sum(item.size for item in session.dataset),
        "digest": _digest(session.dataset),
        "note": "SHA-256 and byte sizes captured when each file was added; no bytes are stored here.",
    }


def replay_query(session: HuntSession, query_id: str, executor: Executor) -> HuntReplay:
    """G-0902: re-run a recorded query with a local callable, never the text.

    ``executor(query, dataset)`` receives the immutable :class:`HuntQuery` and
    the current list of :class:`HuntFile`. Its return value must be
    JSON-serializable and is bounded by ``MAX_RESULT_BYTES``. The operator owns
    whatever the callable does; this module only passes it those arguments.
    """
    query = next((item for item in session.queries if item.query_id == query_id), None)
    if query is None:
        raise ValueError(f"query not found: {query_id}")
    if not callable(executor):
        raise TypeError("executor must be a callable supplied by the operator")

    manifest = dataset_manifest(session)
    digest = manifest["digest"]
    same_dataset = digest == query.dataset_digest
    if not same_dataset:
        replay = HuntReplay(
            query_id=query.query_id,
            executed_at=utc_now(),
            dataset_digest=digest,
            same_dataset=False,
            ok=False,
            error=(
                "dataset changed since the query was recorded; executor was not called "
                f"(expected {query.dataset_digest}, found {digest})"
            )[:MAX_ERROR],
        )
        session.replays.append(replay)
        return replay

    result: Any = None
    error = ""
    try:
        raw = executor(query, tuple(session.dataset))
        encoded = json.dumps(raw, sort_keys=True, ensure_ascii=False, allow_nan=False)
        if len(encoded.encode("utf-8")) > MAX_RESULT_BYTES:
            raise ValueError(f"replay result exceeds {MAX_RESULT_BYTES} bytes")
        result = json.loads(encoded)
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"[:MAX_ERROR]
    replay = HuntReplay(
        query_id=query.query_id,
        executed_at=utc_now(),
        dataset_digest=digest,
        same_dataset=True,
        ok=not error,
        result=result if not error else None,
        error=error,
    )
    session.replays.append(replay)
    return replay
