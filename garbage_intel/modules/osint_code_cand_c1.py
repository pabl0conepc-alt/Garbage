"""Código público e repositórios — lote C04, grupo C (candidatas).

Análise passiva de repositórios públicos (GitHub, GitLab, Bitbucket,
SourceHut, Codeberg e instâncias Gitea), de pacotes em registries
públicos (PyPI, npm, crates.io) e de textos fornecidos pelo operador
(README, diffs, listas de commits e de dependências). Nada aqui burla
autenticação nem acessa dado restrito: só a API pública dos serviços e
o material que o operador já tem em mãos.

Limitação LGPD: nomes, e-mails e identificadores de autores de commits
são dados pessoais que aparecem em repositórios públicos. As funções
deste módulo só tratam o que já é público ou o que o operador forneceu,
nunca correlacionam autores entre plataformas para identificar pessoas
fora do contexto do repositório e nunca servem para doxxing. Os testes
usam apenas fixtures sintéticas inventadas.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from difflib import SequenceMatcher
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "code_repo_language_profile",
    "code_repo_file_tree_profile",
    "code_repo_license_detect",
    "code_repo_readme_link_extract",
    "code_repo_readme_contact_extract",
    "code_repo_commit_message_profile",
    "code_repo_commit_hour_heatmap",
    "code_repo_commit_weekday_profile",
    "code_repo_author_alias_cluster",
    "code_repo_author_timezone_infer",
    "code_repo_first_commit_date",
    "code_repo_activity_gaps",
    "code_repo_fork_network_public",
    "code_repo_stargazer_list_public",
    "code_repo_issue_label_profile",
    "code_repo_issue_response_time",
    "code_repo_pr_merge_pattern",
    "code_repo_release_timeline",
    "code_repo_tag_list_public",
    "code_repo_branch_list_public",
    "code_repo_default_branch_detect",
    "code_repo_workflow_file_list",
    "code_repo_secret_history_signals",
    "code_repo_dependency_outdated_signals",
    "code_repo_dependency_license_profile",
    "code_repo_dependency_typosquat_hint",
    "code_repo_package_registry_info",
    "code_package_version_timeline",
    "code_package_maintainer_list",
    "code_gist_fork_list_public",
    "code_gist_file_language_profile",
    "code_gitlab_snippet_public",
    "code_bitbucket_repo_public",
    "code_sourcehut_repo_public",
    "code_codeberg_repo_public",
    "code_gitea_instance_repo_search_url",
    "code_github_org_member_list_public",
    "code_github_org_repos_public",
    "code_github_user_starred_public",
    "code_github_user_following_public",
    "code_github_commit_patch_extract",
    "code_git_commit_gpg_key_info",
    "code_git_history_file_blame_signals",
    "code_repo_readme_language_detect",
    "code_repo_security_policy_detect",
]

_GITHUB_API = "https://api.github.com"
_GITHUB_HOSTS = ("api.github.com",)
_PYPI_HOSTS = ("pypi.org",)
_NPM_HOSTS = ("registry.npmjs.org",)
_CRATES_HOSTS = ("crates.io",)
_GITLAB_HOSTS = ("gitlab.com",)
_BITBUCKET_HOSTS = ("api.bitbucket.org",)
_SOURCEHUT_HOSTS = ("git.sr.ht",)
_CODEBERG_HOSTS = ("codeberg.org",)

_MAX_ITEMS = 10000
_MAX_TEXT = 1_000_000
_MAX_DEPS = 500
_WEEKDAYS_PT = (
    "segunda-feira",
    "terça-feira",
    "quarta-feira",
    "quinta-feira",
    "sexta-feira",
    "sábado",
    "domingo",
)

_EXTENSION_LANGUAGES: dict[str, str] = {
    ".py": "Python", ".pyw": "Python", ".pyi": "Python",
    ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".jsx": "JavaScript",
    ".rs": "Rust", ".go": "Go", ".java": "Java", ".kt": "Kotlin",
    ".kts": "Kotlin", ".c": "C", ".h": "C", ".cpp": "C++",
    ".cc": "C++", ".cxx": "C++", ".hpp": "C++", ".cs": "C#",
    ".rb": "Ruby", ".php": "PHP", ".swift": "Swift", ".scala": "Scala",
    ".hs": "Haskell", ".ml": "OCaml", ".lua": "Lua", ".pl": "Perl",
    ".pm": "Perl", ".r": "R", ".jl": "Julia", ".sh": "Shell",
    ".bash": "Shell", ".zsh": "Shell", ".fish": "Shell", ".ps1": "PowerShell",
    ".html": "HTML", ".htm": "HTML", ".css": "CSS", ".scss": "SCSS",
    ".sass": "Sass", ".less": "Less", ".vue": "Vue", ".svelte": "Svelte",
    ".sql": "SQL", ".md": "Markdown", ".rst": "reStructuredText",
    ".txt": "Texto", ".json": "JSON", ".yaml": "YAML", ".yml": "YAML",
    ".toml": "TOML", ".xml": "XML", ".ini": "INI", ".cfg": "INI",
    ".dockerfile": "Dockerfile", ".tf": "Terraform", ".nix": "Nix",
    ".zig": "Zig", ".nim": "Nim", ".d": "D", ".erl": "Erlang",
    ".ex": "Elixir", ".exs": "Elixir", ".clj": "Clojure",
    ".dart": "Dart", ".groovy": "Groovy", ".asm": "Assembly",
    ".s": "Assembly", ".vim": "Vim script", ".el": "Emacs Lisp",
}

# SPDX mais comuns, por palavras-chave do texto da licença.
_LICENSE_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("MIT", ("mit license", "permission is hereby granted, free of charge")),
    ("Apache-2.0", ("apache license", "version 2.0, january 2004")),
    ("GPL-3.0", ("gnu general public license", "version 3, 29 june 2007")),
    ("GPL-2.0", ("gnu general public license", "version 2, june 1991")),
    ("BSD-3-Clause", ("redistribution and use in source and binary forms", "neither the name")),
    ("BSD-2-Clause", ("redistribution and use in source and binary forms",)),
    ("ISC", ("isc license", "permission to use, copy, modify")),
    ("MPL-2.0", ("mozilla public license version 2.0",)),
    ("LGPL-3.0", ("gnu lesser general public license", "version 3, 29 june 2007")),
    ("AGPL-3.0", ("gnu affero general public license", "version 3, 19 november 2007")),
    ("Unlicense", ("this is free and unencumbered software released into the public domain",)),
    ("CC0-1.0", ("cc0 1.0 universal",)),
)

_STOPWORDS: dict[str, tuple[str, ...]] = {
    "pt": ("de", "que", "para", "com", "uma", "este", "esta", "você", "como", "mais", "não", "são", "seu", "sua", "dos", "das", "pelo", "pela", "sobre", "também", "quando", "onde", "aqui", "muito", "entre"),
    "en": ("the", "and", "for", "with", "this", "that", "from", "have", "will", "your", "more", "about", "which", "when", "there", "their", "been", "also", "into", "using", "used", "your", "only", "such"),
    "es": ("los", "las", "una", "para", "con", "este", "esta", "como", "pero", "más", "son", "sus", "del", "por", "qué", "cuando", "donde", "también", "entre", "sobre", "puede", "hace"),
    "fr": ("les", "des", "une", "pour", "avec", "être", "plus", "dans", "sur", "qui", "que", "aux", "une", "pas", "vous", "nous", "mais", "comme", "aussi", "leur", "tous"),
    "de": ("die", "der", "und", "den", "von", "mit", "für", "ist", "ein", "eine", "nicht", "auch", "sich", "das", "des", "dem", "auf", "wie", "bei", "nach", "oder", "sind", "wird"),
}

_POPULAR_PACKAGES: tuple[str, ...] = (
    # PyPI
    "requests", "numpy", "pandas", "django", "flask", "fastapi", "boto3",
    "pillow", "matplotlib", "tensorflow", "torch", "scikit-learn", "pytest",
    "sqlalchemy", "celery", "redis", "pyyaml", "beautifulsoup4", "lxml",
    "cryptography", "urllib3", "click", "typer", "pydantic", "uvicorn",
    "gunicorn", "aiohttp", "httpx", "selenium", "opencv-python", "nltk",
    "transformers", "langchain", "openai", "anthropic", "scipy", "tqdm",
    "python-dotenv", "jinja2", "setuptools", "wheel", "pip", "black",
    # npm
    "express", "react", "lodash", "axios", "typescript", "webpack", "babel",
    "jest", "eslint", "moment", "chalk", "commander", "debug", "dotenv",
    "mongoose", "next", "vue", "angular", "jquery", "underscore", "async",
    "fs-extra", "semver", "yargs", "nodemon", "pm2", "socket.io", "three",
    "d3", "tailwindcss", "react-dom", "vue-router", "body-parser", "cors",
    "nodemailer", "multer", "passport", "bcrypt", "jsonwebtoken", "winston",
)

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}[A-Za-z0-9])?$")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL_RE = re.compile(r"https?://[^\s<>\")\]]+")
_MARKDOWN_LINK_RE = re.compile(r"!?\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_SECRET_PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("aws_access_key", r"AKIA[0-9A-Z]{16}", "alta"),
    ("github_token", r"(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{10,}", "alta"),
    ("gitlab_token", r"glpat-[A-Za-z0-9_\-]{10,}", "alta"),
    ("slack_token", r"xox[baprs]-[A-Za-z0-9-]{10,}", "alta"),
    ("google_api_key", r"AIza[0-9A-Za-z\-_]{35}", "alta"),
    ("stripe_secret_key", r"sk_live_[0-9a-zA-Z]{16,}", "alta"),
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----", "alta"),
    ("jwt", r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "média"),
    ("password_assignment", r"(?i)(?:password|passwd|pwd|api[_-]?key|secret|token)\s*[:=]\s*['\"][^'\"\s]{4,}['\"]", "média"),
    ("aws_secret_assignment", r"(?i)aws[_-]?secret[_-]?access[_-]?key['\"]?\s*[:=]\s*['\"][A-Za-z0-9/+=]{20,}['\"]", "alta"),
    ("generic_high_entropy", r"(?i)(?:secret|token|key)\s*[:=]\s*['\"][A-Za-z0-9/+=]{32,}['\"]", "baixa"),
)


def _require_text(value: Any, name: str) -> str:
    """Valida uma entrada de texto não vazia e devolve-a sem espaços."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    return value.strip()


def _require_list(value: Any, name: str) -> list[Any]:
    """Valida uma lista (ou tuplo) e devolve-a como lista."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{name} deve ser uma lista")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"{name} excede o limite de {_MAX_ITEMS} itens")
    return list(value)


def _require_bounded_text(value: Any, name: str) -> str:
    """Valida um texto e impõe o limite de tamanho do módulo."""
    text = _require_text(value, name)
    if len(text) > _MAX_TEXT:
        raise ValidationError(f"{name} excede o limite de {_MAX_TEXT} caracteres")
    return text


def _parse_repo(repo: Any) -> tuple[str, str]:
    """Valida ``owner/nome`` e devolve ``(owner, nome)``."""
    clean = _require_text(repo, "repo")
    if not _REPO_RE.match(clean):
        raise ValidationError("repo deve ter o formato 'dono/nome'")
    owner, name = clean.split("/", 1)
    return owner, name


def _parse_username(value: Any, name: str = "username") -> str:
    """Valida um nome de utilizador/organização de plataforma de código."""
    clean = _require_text(value, name)
    if not _USERNAME_RE.match(clean):
        raise ValidationError(f"{name} inválido")
    return clean


def _parse_iso(value: Any) -> datetime | None:
    """Converte uma data ISO 8601 (com ``Z``) em datetime UTC, ou None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _parse_offset(value: Any) -> str | None:
    """Extrai o offset ``±HH:MM`` de uma data ISO, ou None."""
    if not isinstance(value, str):
        return None
    match = re.search(r"([+-]\d{2}:\d{2})$", value.strip())
    if match:
        return match.group(1)
    if value.strip().endswith("Z"):
        return "+00:00"
    return None


def _fetch_json(
    url: str,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    *,
    accept: str = "application/vnd.github+json",
    max_bytes: int = 2 * 1024 * 1024,
) -> Any | None:
    """Busca JSON via ``fetcher``; ``None`` para HTTP 404."""
    result = fetcher(
        url,
        headers={"Accept": accept},
        allowed_hosts=hosts,
        max_bytes=max_bytes,
        timeout=20.0,
    )
    if result.status == 404:
        return None
    if result.status == 429:
        raise NetworkError("a fonte limitou as requisições (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"a fonte respondeu HTTP {result.status}")
    try:
        return json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("a fonte retornou JSON inválido") from exc


def _fetch_text(
    url: str,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    *,
    accept: str = "application/vnd.github.raw",
) -> str | None:
    """Busca texto via ``fetcher``; ``None`` para HTTP 404."""
    result = fetcher(
        url,
        headers={"Accept": accept},
        allowed_hosts=hosts,
        max_bytes=2 * 1024 * 1024,
        timeout=20.0,
    )
    if result.status == 404:
        return None
    if result.status == 429:
        raise NetworkError("a fonte limitou as requisições (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"a fonte respondeu HTTP {result.status}")
    return result.body.decode("utf-8", errors="replace")


def _version_key(version: Any) -> tuple[int, ...]:
    """Chave de comparação para uma versão (``v1.2.3`` -> ``(1, 2, 3)``)."""
    if not isinstance(version, str):
        return (0,)
    clean = version.strip().lstrip("vV")
    clean = re.split(r"[-+]", clean, maxsplit=1)[0]
    parts: list[int] = []
    for piece in clean.split("."):
        digits = re.match(r"\d+", piece)
        parts.append(int(digits.group(0)) if digits else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:4])


def _levenshtein(left: str, right: str) -> int:
    """Distância de Levenshtein entre duas strings curtas."""
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    previous = list(range(len(right) + 1))
    for i, char_left in enumerate(left, start=1):
        current = [i]
        for j, char_right in enumerate(right, start=1):
            cost = 0 if char_left == char_right else 1
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost))
        previous = current
    return previous[-1]


def _redact_secret(value: str) -> str:
    """Amostra censurada de um segredo: só os 4 primeiros caracteres."""
    value = value.strip()
    if len(value) <= 4:
        return "****"
    return f"{value[:4]}…({len(value)} caracteres)"


def _commit_date(commit: Any) -> datetime | None:
    """Data de um commit (tenta vários formatos de registo)."""
    if not isinstance(commit, dict):
        return None
    for key in ("date", "committed_date", "author_date", "commit_date"):
        parsed = _parse_iso(commit.get(key))
        if parsed is not None:
            return parsed
    nested = commit.get("commit") or {}
    if isinstance(nested, dict):
        for section in ("committer", "author"):
            inner = nested.get(section) or {}
            if isinstance(inner, dict):
                parsed = _parse_iso(inner.get("date"))
                if parsed is not None:
                    return parsed
    for section in ("committer", "author"):
        inner = commit.get(section) or {}
        if isinstance(inner, dict):
            parsed = _parse_iso(inner.get("date"))
            if parsed is not None:
                return parsed
    return None


def _commit_author(commit: Any) -> dict[str, str]:
    """Nome e e-mail do autor de um commit (tenta vários formatos)."""
    name = ""
    email = ""
    if isinstance(commit, dict):
        for section in ("author", "committer"):
            inner = commit.get(section) or {}
            if isinstance(inner, dict):
                name = name or str(inner.get("name") or "").strip()
                email = email or str(inner.get("email") or "").strip()
        nested = commit.get("commit") or {}
        if isinstance(nested, dict):
            for section in ("author", "committer"):
                inner = nested.get(section) or {}
                if isinstance(inner, dict):
                    name = name or str(inner.get("name") or "").strip()
                    email = email or str(inner.get("email") or "").strip()
    return {"name": name, "email": email}


def _commit_files(commit: Any) -> list[str]:
    """Caminhos de ficheiros tocados por um commit."""
    if not isinstance(commit, dict):
        return []
    raw = commit.get("files") or commit.get("paths") or []
    files: list[str] = []
    if isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, str):
                files.append(item)
            elif isinstance(item, dict) and item.get("filename"):
                files.append(str(item["filename"]))
            elif isinstance(item, dict) and item.get("path"):
                files.append(str(item["path"]))
    return files


def _extension_of(path: str) -> str:
    """Extensão em minúsculas de um caminho (``Dockerfile`` vira ``.dockerfile``)."""
    base = path.rsplit("/", 1)[-1].lower()
    if base in ("dockerfile", "makefile", "cmakelists.txt"):
        return ".dockerfile" if base == "dockerfile" else (".txt" if base == "cmakelists.txt" else "")
    if "." not in base or base.startswith(".") and base.count(".") == 1:
        return ""
    return "." + base.rsplit(".", 1)[-1]


# ---------------------------------------------------------------------------
# Perfil de repositório (árvore, licença, README)


def code_repo_language_profile(files: list[Any]) -> dict[str, Any]:
    """Perfil de linguagens de um repositório por extensão de ficheiro.

    ``files`` é a lista de caminhos (str) ou de registos ``{path, size}``
    da árvore do repositório. Devolve ``{languages, total_files,
    dominant_language, unknown_files}`` com contagem de ficheiros e
    bytes por linguagem. Extensões sem mapeamento caem em ``unknown``.
    """
    entries = _require_list(files, "files")
    counts: dict[str, dict[str, int]] = {}
    unknown = 0
    for entry in entries:
        if isinstance(entry, dict):
            path = str(entry.get("path") or entry.get("filename") or "")
            size = entry.get("size") or 0
            try:
                size = int(size)
            except (TypeError, ValueError):
                size = 0
        elif isinstance(entry, str):
            path, size = entry, 0
        else:
            continue
        if not path:
            continue
        language = _EXTENSION_LANGUAGES.get(_extension_of(path))
        if language is None:
            unknown += 1
            language = "unknown"
        bucket = counts.setdefault(language, {"files": 0, "bytes": 0})
        bucket["files"] += 1
        bucket["bytes"] += max(0, size)
    total = sum(bucket["files"] for bucket in counts.values())
    languages = {
        lang: {
            "files": bucket["files"],
            "bytes": bucket["bytes"],
            "share": round(bucket["files"] / total, 4) if total else 0.0,
        }
        for lang, bucket in sorted(counts.items(), key=lambda kv: -kv[1]["files"])
    }
    dominant = next(iter(languages), None)
    return {
        "languages": languages,
        "total_files": total,
        "dominant_language": dominant,
        "unknown_files": unknown,
    }


def code_repo_file_tree_profile(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Perfil da árvore de ficheiros de um repositório público (GitHub).

    Busca a branch padrão e depois a árvore recursiva. Devolve
    ``{repo, default_branch, total_files, total_bytes, max_depth,
    top_directories, extensions, largest_files}``.
    """
    owner, name = _parse_repo(repo)
    meta = _fetch_json(f"{_GITHUB_API}/repos/{owner}/{name}", _GITHUB_HOSTS, fetcher)
    if not isinstance(meta, dict):
        raise NetworkError("o repositório não foi encontrado ou não é público")
    branch = str(meta.get("default_branch") or "main")
    tree = _fetch_json(
        f"{_GITHUB_API}/repos/{owner}/{name}/git/trees/{quote(branch, safe='')}?recursive=1",
        _GITHUB_HOSTS,
        fetcher,
    )
    if not isinstance(tree, dict) or not isinstance(tree.get("tree"), list):
        raise NetworkError("a árvore do repositório não pôde ser lida")
    blobs = [item for item in tree["tree"] if item.get("type") == "blob"]
    dirs: dict[str, int] = {}
    extensions: dict[str, int] = {}
    total_bytes = 0
    max_depth = 0
    largest: list[dict[str, Any]] = []
    for item in blobs:
        path = str(item.get("path") or "")
        if not path:
            continue
        depth = path.count("/") + 1
        max_depth = max(max_depth, depth)
        total_bytes += int(item.get("size") or 0)
        top = path.split("/", 1)[0] if "/" in path else "(raiz)"
        dirs[top] = dirs.get(top, 0) + 1
        ext = _extension_of(path) or "(sem extensão)"
        extensions[ext] = extensions.get(ext, 0) + 1
        largest.append({"path": path, "size": int(item.get("size") or 0)})
    largest.sort(key=lambda item: -item["size"])
    return {
        "repo": f"{owner}/{name}",
        "default_branch": branch,
        "total_files": len(blobs),
        "total_bytes": total_bytes,
        "max_depth": max_depth,
        "top_directories": dict(sorted(dirs.items(), key=lambda kv: -kv[1])[:20]),
        "extensions": dict(sorted(extensions.items(), key=lambda kv: -kv[1])),
        "largest_files": largest[:10],
        "truncated": bool(tree.get("truncated")),
    }


def _detect_license_in_text(text: str) -> str | None:
    """Detecta o SPDX de uma licença pelo texto (palavras-chave)."""
    lowered = text.lower()
    for spdx, keywords in _LICENSE_KEYWORDS:
        if all(keyword in lowered for keyword in keywords):
            return spdx
    return None


def code_repo_license_detect(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Detecta a licença de um repositório público (GitHub).

    Usa primeiro o endpoint ``/license``; se não houver, lê o ficheiro
    ``LICENSE``/``LICENCE``/``COPYING`` e detecta por palavras-chave.
    Devolve ``{repo, license, spdx_id, source, detected}``.
    """
    owner, name = _parse_repo(repo)
    data = _fetch_json(f"{_GITHUB_API}/repos/{owner}/{name}/license", _GITHUB_HOSTS, fetcher)
    if isinstance(data, dict) and isinstance(data.get("license"), dict):
        license_info = data["license"]
        return {
            "repo": f"{owner}/{name}",
            "license": license_info.get("name"),
            "spdx_id": license_info.get("spdx_id"),
            "source": "api",
            "detected": True,
        }
    for filename in ("LICENSE", "LICENCE", "COPYING", "LICENSE.md", "LICENSE.txt"):
        text = _fetch_text(
            f"{_GITHUB_API}/repos/{owner}/{name}/contents/{filename}",
            _GITHUB_HOSTS,
            fetcher,
        )
        if text is None:
            continue
        # O endpoint /contents devolve JSON base64; aceitar também texto puro.
        try:
            payload = json.loads(text)
            if isinstance(payload, dict) and payload.get("content"):
                import base64

                text = base64.b64decode(payload["content"]).decode("utf-8", errors="replace")
        except (json.JSONDecodeError, ValueError):
            pass
        spdx = _detect_license_in_text(text)
        return {
            "repo": f"{owner}/{name}",
            "license": spdx,
            "spdx_id": spdx,
            "source": f"file:{filename}",
            "detected": spdx is not None,
        }
    return {
        "repo": f"{owner}/{name}",
        "license": None,
        "spdx_id": None,
        "source": None,
        "detected": False,
    }


def _fetch_readme_text(
    repo: str | None, readme: str | None, fetcher: Callable[..., FetchResult]
) -> str:
    """README a partir do texto dado ou da API pública do GitHub."""
    if readme is not None:
        return _require_bounded_text(readme, "readme")
    if repo is None:
        raise ValidationError("informe readme ou repo")
    owner, name = _parse_repo(repo)
    text = _fetch_text(f"{_GITHUB_API}/repos/{owner}/{name}/readme", _GITHUB_HOSTS, fetcher)
    if text is None:
        raise NetworkError("o repositório não tem README público")
    try:
        payload = json.loads(text)
        if isinstance(payload, dict) and payload.get("content"):
            import base64

            return base64.b64decode(payload["content"]).decode("utf-8", errors="replace")
    except (json.JSONDecodeError, ValueError):
        pass
    return text


def code_repo_readme_link_extract(
    readme: str | None = None,
    repo: str | None = None,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Extrai os links do README de um repositório público.

    Aceita o texto do README ou o ``repo`` (``dono/nome``) para buscar
    via API pública. Devolve ``{links, total, external, internal,
    domains}``; cada link tem ``text``, ``url`` e ``kind``
    (``markdown``, ``image``, ``bare`` ou ``anchor``).
    """
    text = _fetch_readme_text(repo, readme, fetcher)
    links: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for match in _MARKDOWN_LINK_RE.finditer(text):
        url = match.group(2).strip()
        kind = "image" if match.group(0).startswith("!") else "markdown"
        key = (match.group(1), url)
        if url and key not in seen:
            seen.add(key)
            links.append({"text": match.group(1), "url": url, "kind": kind})
    for match in _URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;")
        if not any(link["url"] == url for link in links):
            links.append({"text": "", "url": url, "kind": "bare"})
    external = 0
    internal = 0
    domains: dict[str, int] = {}
    for link in links:
        url = link["url"]
        if url.startswith("#"):
            link["kind"] = "anchor"
            internal += 1
        elif url.startswith(("http://", "https://")):
            external += 1
            host = url.split("/", 3)[2].lower() if "/" in url[8:] else ""
            if host:
                domains[host] = domains.get(host, 0) + 1
        else:
            internal += 1
    return {
        "links": links,
        "total": len(links),
        "external": external,
        "internal": internal,
        "domains": dict(sorted(domains.items(), key=lambda kv: -kv[1])),
    }


def code_repo_readme_contact_extract(
    readme: str | None = None,
    repo: str | None = None,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Extrai contatos públicos do README de um repositório.

    Só contatos que o próprio autor publicou no README: e-mails,
    perfis de GitHub/Twitter/X, Telegram e Discord. Aceita o texto do
    README ou o ``repo`` (``dono/nome``). Devolve os valores
    deduplicados por tipo.
    """
    text = _fetch_readme_text(repo, readme, fetcher)
    emails = sorted(set(match.group(0).lower() for match in _EMAIL_RE.finditer(text)))
    github = sorted(
        set(
            match.group(1)
            for match in re.finditer(r"github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}[A-Za-z0-9])?)", text)
        )
    )
    twitter = sorted(
        set(
            match.group(1)
            for match in re.finditer(r"(?:twitter\.com|x\.com)/([A-Za-z0-9_]{1,15})", text)
        )
    )
    telegram = sorted(
        set(match.group(1) for match in re.finditer(r"t\.me/([A-Za-z0-9_]{5,})", text))
    )
    discord = sorted(
        set(match.group(1) for match in re.finditer(r"discord\.gg/([A-Za-z0-9]+)", text))
    )
    return {
        "emails": emails,
        "github": github,
        "twitter": twitter,
        "telegram": telegram,
        "discord": discord,
        "total": len(emails) + len(github) + len(twitter) + len(telegram) + len(discord),
    }


# ---------------------------------------------------------------------------
# Commits (análise offline de listas fornecidas pelo operador)


_CONVENTIONAL_RE = re.compile(r"^(feat|fix|docs|style|refactor|test|chore|perf|ci|build|revert)(\([^)]*\))?(!)?:\s", re.IGNORECASE)


def code_repo_commit_message_profile(commits: list[Any]) -> dict[str, Any]:
    """Perfil das mensagens de commit de um repositório.

    ``commits`` é uma lista de registos com ``message`` (e opcionalmente
    ``sha``). Devolve estatísticas de tamanho, tipos de conventional
    commit, palavras-chave frequentes e contagem de merges/WIP.
    """
    entries = _require_list(commits, "commits")
    messages: list[str] = []
    for entry in entries:
        if isinstance(entry, dict):
            message = str(entry.get("message") or entry.get("subject") or "")
        elif isinstance(entry, str):
            message = entry
        else:
            continue
        messages.append(message.strip())
    if not messages:
        return {
            "total": 0, "mean_length": 0.0, "median_length": 0, "max_length": 0,
            "min_length": 0, "conventional_types": {}, "conventional_share": 0.0,
            "merge_commits": 0, "wip_commits": 0, "top_words": {},
        }
    lengths = sorted(len(message) for message in messages)
    middle = len(lengths) // 2
    median = lengths[middle] if len(lengths) % 2 else (lengths[middle - 1] + lengths[middle]) / 2
    types: dict[str, int] = {}
    conventional = 0
    merges = 0
    wip = 0
    words: dict[str, int] = {}
    for message in messages:
        first_line = message.split("\n", 1)[0]
        match = _CONVENTIONAL_RE.match(first_line)
        if match:
            conventional += 1
            kind = match.group(1).lower()
            types[kind] = types.get(kind, 0) + 1
        if first_line.lower().startswith("merge "):
            merges += 1
        if re.search(r"\bwip\b", first_line, re.IGNORECASE):
            wip += 1
        for word in re.findall(r"[a-z]{3,}", first_line.lower()):
            if word not in {"the", "and", "for", "with", "this", "that", "from"}:
                words[word] = words.get(word, 0) + 1
    top_words = dict(sorted(words.items(), key=lambda kv: -kv[1])[:15])
    return {
        "total": len(messages),
        "mean_length": round(sum(lengths) / len(lengths), 2),
        "median_length": median,
        "max_length": lengths[-1],
        "min_length": lengths[0],
        "conventional_types": dict(sorted(types.items(), key=lambda kv: -kv[1])),
        "conventional_share": round(conventional / len(messages), 4),
        "merge_commits": merges,
        "wip_commits": wip,
        "top_words": top_words,
    }


def code_repo_commit_hour_heatmap(commits: list[Any]) -> dict[str, Any]:
    """Mapa de calor das horas de commit de um repositório (UTC).

    ``commits`` é uma lista de registos com ``date`` ISO 8601. Devolve
    a contagem por hora (0-23), a hora de pico e o total. Horas sem
    commit aparecem com zero.
    """
    entries = _require_list(commits, "commits")
    hours = [0] * 24
    total = 0
    undated = 0
    for entry in entries:
        moment = _commit_date(entry)
        if moment is None:
            undated += 1
            continue
        hours[moment.hour] += 1
        total += 1
    peak = max(range(24), key=lambda hour: hours[hour])
    return {
        "hours": {str(hour): count for hour, count in enumerate(hours)},
        "peak_hour": peak,
        "peak_count": hours[peak],
        "total": total,
        "undated": undated,
    }


def code_repo_commit_weekday_profile(commits: list[Any]) -> dict[str, Any]:
    """Perfil dos dias da semana dos commits de um repositório.

    ``commits`` é uma lista de registos com ``date`` ISO 8601. Devolve
    a contagem por dia (segunda a domingo), o dia de pico e a quota de
    fim de semana.
    """
    entries = _require_list(commits, "commits")
    counts = [0] * 7
    total = 0
    undated = 0
    for entry in entries:
        moment = _commit_date(entry)
        if moment is None:
            undated += 1
            continue
        counts[moment.weekday()] += 1
        total += 1
    by_day = {_WEEKDAYS_PT[day]: counts[day] for day in range(7)}
    peak = max(range(7), key=lambda day: counts[day])
    weekend = counts[5] + counts[6]
    return {
        "weekdays": by_day,
        "peak_day": _WEEKDAYS_PT[peak],
        "peak_count": counts[peak],
        "weekend_share": round(weekend / total, 4) if total else 0.0,
        "total": total,
        "undated": undated,
    }


def _normalize_author_name(name: str) -> str:
    """Nome normalizado para comparação (minúsculas, sem acentos nem ruído)."""
    import unicodedata

    cleaned = unicodedata.normalize("NFKD", name.lower())
    cleaned = "".join(char for char in cleaned if not unicodedata.combining(char))
    cleaned = re.sub(r"[^a-z0-9 ]+", " ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def code_repo_author_alias_cluster(commits: list[Any]) -> dict[str, Any]:
    """Agrupa aliases do mesmo autor por nome e e-mail parecidos.

    ``commits`` é uma lista de registos com ``author``/``committer``
    (``name`` e ``email``). Dois registos entram no mesmo grupo quando
    partilham o e-mail ou quando os nomes são muito parecidos
    (similaridade >= 0,85 ou um nome é prefixo do outro com pelo menos
    3 caracteres). Devolve ``{clusters, total_authors}``; cada cluster
    tem ``names``, ``emails`` e ``commits``.
    """
    entries = _require_list(commits, "commits")
    identities: dict[tuple[str, str], int] = {}
    for entry in entries:
        author = _commit_author(entry)
        key = (author["name"], author["email"].lower())
        identities[key] = identities.get(key, 0) + 1
    keys = list(identities)
    parent = list(range(len(keys)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        left_root, right_root = find(left), find(right)
        if left_root != right_root:
            parent[left_root] = right_root

    for i in range(len(keys)):
        name_i, email_i = keys[i]
        norm_i = _normalize_author_name(name_i)
        for j in range(i + 1, len(keys)):
            name_j, email_j = keys[j]
            norm_j = _normalize_author_name(name_j)
            same_email = bool(email_i) and email_i == email_j
            similar_name = False
            if norm_i and norm_j:
                ratio = SequenceMatcher(None, norm_i, norm_j).ratio()
                prefix = norm_i.startswith(norm_j) or norm_j.startswith(norm_i)
                similar_name = ratio >= 0.85 or (prefix and min(len(norm_i), len(norm_j)) >= 3)
            if same_email or similar_name:
                union(i, j)
    groups: dict[int, dict[str, Any]] = {}
    for index, key in enumerate(keys):
        root = find(index)
        group = groups.setdefault(root, {"names": set(), "emails": set(), "commits": 0})
        if key[0]:
            group["names"].add(key[0])
        if key[1]:
            group["emails"].add(key[1])
        group["commits"] += identities[key]
    clusters = [
        {
            "names": sorted(group["names"]),
            "emails": sorted(group["emails"]),
            "commits": group["commits"],
        }
        for group in sorted(groups.values(), key=lambda item: -item["commits"])
    ]
    return {"clusters": clusters, "total_authors": len(clusters), "total_identities": len(keys)}


_OFFSET_TZ_HINTS: dict[str, tuple[str, ...]] = {
    "-03:00": ("America/Sao_Paulo", "America/Recife", "America/Bahia"),
    "-04:00": ("America/Manaus", "America/La_Paz"),
    "-05:00": ("America/New_York", "America/Bogota", "America/Lima"),
    "-06:00": ("America/Chicago", "America/Mexico_City"),
    "-07:00": ("America/Denver", "America/Phoenix"),
    "-08:00": ("America/Los_Angeles", "America/Vancouver"),
    "+00:00": ("Europe/London", "UTC", "Africa/Abidjan"),
    "+01:00": ("Europe/Lisbon", "Europe/Paris", "Europe/Berlin"),
    "+02:00": ("Europe/Berlin", "Europe/Athens", "Africa/Cairo"),
    "+03:00": ("Europe/Moscow", "Africa/Nairobi"),
    "+05:30": ("Asia/Kolkata",),
    "+08:00": ("Asia/Shanghai", "Asia/Singapore"),
    "+09:00": ("Asia/Tokyo", "Asia/Seoul"),
    "+10:00": ("Australia/Sydney",),
}


def code_repo_author_timezone_infer(commits: list[Any]) -> dict[str, Any]:
    """Infere o fuso horário do autor pelos offsets dos commits.

    ``commits`` é uma lista de registos com ``date`` ISO 8601 com
    offset. Devolve ``{offsets, dominant_offset, likely_timezones,
    total}``. É uma inferência: o offset pode vir da máquina ou do
    servidor, nunca é prova de localização.
    """
    entries = _require_list(commits, "commits")
    counts: dict[str, int] = {}
    total = 0
    undated = 0
    for entry in entries:
        if isinstance(entry, dict):
            raw = entry.get("date") or entry.get("committed_date") or entry.get("author_date")
        else:
            raw = None
        offset = _parse_offset(raw)
        if offset is None:
            undated += 1
            continue
        counts[offset] = counts.get(offset, 0) + 1
        total += 1
    if not counts:
        return {
            "offsets": {}, "dominant_offset": None, "likely_timezones": (),
            "total": 0, "undated": undated,
        }
    dominant = max(counts.items(), key=lambda kv: kv[1])[0]
    return {
        "offsets": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
        "dominant_offset": dominant,
        "likely_timezones": _OFFSET_TZ_HINTS.get(dominant, ()),
        "total": total,
        "undated": undated,
    }


def code_repo_first_commit_date(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Data do primeiro commit público de um repositório (GitHub).

    Busca a primeira página de commits (``per_page=1``) e segue o
    cabeçalho ``Link`` até à última página. Devolve ``{repo,
    first_commit_date, sha, author}``.
    """
    owner, name = _parse_repo(repo)
    base = f"{_GITHUB_API}/repos/{owner}/{name}/commits?per_page=1"
    result = fetcher(
        base,
        headers={"Accept": "application/vnd.github+json"},
        allowed_hosts=_GITHUB_HOSTS,
        max_bytes=2 * 1024 * 1024,
        timeout=20.0,
    )
    if result.status == 404:
        raise NetworkError("o repositório não foi encontrado ou não é público")
    if result.status >= 400:
        raise NetworkError(f"a fonte respondeu HTTP {result.status}")
    try:
        page = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("a fonte retornou JSON inválido") from exc
    if not isinstance(page, list) or not page:
        return {"repo": f"{owner}/{name}", "first_commit_date": None, "sha": None, "author": None}
    link = result.headers.get("link") or result.headers.get("Link") or ""
    last_page = None
    match = re.search(r'<[^>]*[?&]page=(\d+)[^>]*>;\s*rel="last"', link)
    if match:
        last_page = int(match.group(1))
    if last_page and last_page > 1:
        data = _fetch_json(f"{base}&page={last_page}", _GITHUB_HOSTS, fetcher)
        if isinstance(data, list) and data:
            page = data
    commit = page[-1]
    inner = commit.get("commit") or {}
    committer = inner.get("committer") or inner.get("author") or {}
    author = commit.get("author") or {}
    return {
        "repo": f"{owner}/{name}",
        "first_commit_date": committer.get("date"),
        "sha": commit.get("sha"),
        "author": author.get("login") or committer.get("name"),
    }


def code_repo_activity_gaps(
    commits: list[Any], min_gap_days: int = 30
) -> dict[str, Any]:
    """Períodos sem commit na história pública do repositório.

    ``commits`` é uma lista de registos com ``date`` ISO 8601.
    ``min_gap_days`` é o tamanho mínimo do intervalo a reportar
    (padrão 30). Devolve ``{gaps, total, longest_gap_days}``; cada gap
    tem ``start``, ``end`` e ``days``.
    """
    if isinstance(min_gap_days, bool) or not isinstance(min_gap_days, int) or min_gap_days < 1:
        raise ValidationError("min_gap_days deve ser um inteiro >= 1")
    entries = _require_list(commits, "commits")
    dates = sorted({moment for entry in entries if (moment := _commit_date(entry)) is not None})
    gaps: list[dict[str, Any]] = []
    for earlier, later in zip(dates, dates[1:]):
        days = (later.date() - earlier.date()).days
        if days >= min_gap_days:
            gaps.append(
                {
                    "start": earlier.date().isoformat(),
                    "end": later.date().isoformat(),
                    "days": days,
                }
            )
    longest = max((gap["days"] for gap in gaps), default=0)
    return {"gaps": gaps, "total": len(gaps), "longest_gap_days": longest}


def _github_list(
    url: str, fetcher: Callable[..., FetchResult]
) -> list[Any]:
    """Lista paginada simples da API do GitHub (primeira página, 100 itens)."""
    data = _fetch_json(url, _GITHUB_HOSTS, fetcher)
    if data is None:
        raise NetworkError("o recurso não foi encontrado ou não é público")
    if not isinstance(data, list):
        raise NetworkError("a API do GitHub retornou um formato inesperado")
    return data


def code_repo_fork_network_public(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Rede de forks públicos de um repositório (GitHub).

    Devolve ``{repo, total, forks}``; cada fork tem ``full_name``,
    ``owner``, ``created_at`` e ``stars``. Só a primeira página
    (até 100 forks) é lida.
    """
    owner, name = _parse_repo(repo)
    forks = _github_list(
        f"{_GITHUB_API}/repos/{owner}/{name}/forks?per_page=100", fetcher
    )
    return {
        "repo": f"{owner}/{name}",
        "total": len(forks),
        "forks": [
            {
                "full_name": item.get("full_name"),
                "owner": (item.get("owner") or {}).get("login"),
                "created_at": item.get("created_at"),
                "stars": item.get("stargazers_count"),
            }
            for item in forks
            if isinstance(item, dict)
        ],
    }


def code_repo_stargazer_list_public(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Lista utilizadores que deram estrela num repositório público (GitHub).

    Devolve ``{repo, total, stargazers}`` com os logins. Só a primeira
    página (até 100) é lida.
    """
    owner, name = _parse_repo(repo)
    users = _github_list(
        f"{_GITHUB_API}/repos/{owner}/{name}/stargazers?per_page=100", fetcher
    )
    return {
        "repo": f"{owner}/{name}",
        "total": len(users),
        "stargazers": [
            item.get("login") for item in users if isinstance(item, dict) and item.get("login")
        ],
    }


def code_repo_issue_label_profile(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Perfil de rótulos das issues públicas de um repositório (GitHub).

    Devolve ``{repo, total_issues, labels, unlabeled}`` com a contagem
    por rótulo. Só a primeira página (até 100 issues) é lida.
    """
    owner, name = _parse_repo(repo)
    issues = _github_list(
        f"{_GITHUB_API}/repos/{owner}/{name}/issues?state=all&per_page=100", fetcher
    )
    labels: dict[str, int] = {}
    unlabeled = 0
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        item_labels = issue.get("labels") or []
        if not item_labels:
            unlabeled += 1
        for label in item_labels:
            label_name = label.get("name") if isinstance(label, dict) else str(label)
            labels[label_name] = labels.get(label_name, 0) + 1
    return {
        "repo": f"{owner}/{name}",
        "total_issues": len(issues),
        "labels": dict(sorted(labels.items(), key=lambda kv: -kv[1])),
        "unlabeled": unlabeled,
    }


def code_repo_issue_response_time(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Tempo de resposta nas issues públicas de um repositório (GitHub).

    Para cada issue, compara ``created_at`` com o primeiro comentário.
    Devolve ``{repo, total_issues, answered, median_hours, mean_hours,
    max_hours, unanswered}``. Só a primeira página (até 100) é lida.
    """
    owner, name = _parse_repo(repo)
    issues = _github_list(
        f"{_GITHUB_API}/repos/{owner}/{name}/issues?state=all&per_page=100", fetcher
    )
    response_hours: list[float] = []
    unanswered = 0
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        created = _parse_iso(issue.get("created_at"))
        if created is None:
            continue
        if not issue.get("comments"):
            unanswered += 1
            continue
        comments = _fetch_json(
            f"{_GITHUB_API}/repos/{owner}/{name}/issues/{issue.get('number')}/comments?per_page=1",
            _GITHUB_HOSTS,
            fetcher,
        )
        if not isinstance(comments, list) or not comments:
            unanswered += 1
            continue
        first = _parse_iso(comments[0].get("created_at"))
        if first is None:
            unanswered += 1
            continue
        response_hours.append(max(0.0, (first - created).total_seconds() / 3600.0))
    response_hours.sort()
    total = len(response_hours)
    if total:
        middle = total // 2
        median = response_hours[middle] if total % 2 else (response_hours[middle - 1] + response_hours[middle]) / 2
        mean = sum(response_hours) / total
    else:
        median = mean = 0.0
    return {
        "repo": f"{owner}/{name}",
        "total_issues": len(issues),
        "answered": total,
        "median_hours": round(median, 2),
        "mean_hours": round(mean, 2),
        "max_hours": round(response_hours[-1], 2) if response_hours else 0.0,
        "unanswered": unanswered,
    }


def code_repo_pr_merge_pattern(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Padrão de merge de pull requests públicos (GitHub).

    Devolve ``{repo, total, merged, merge_rate, median_merge_hours,
    mean_merge_hours, by_author}``. Só a primeira página de PRs
    fechados (até 100) é lida.
    """
    owner, name = _parse_repo(repo)
    pulls = _github_list(
        f"{_GITHUB_API}/repos/{owner}/{name}/pulls?state=closed&per_page=100", fetcher
    )
    merge_hours: list[float] = []
    merged = 0
    by_author: dict[str, int] = {}
    for pull in pulls:
        if not isinstance(pull, dict):
            continue
        author = (pull.get("user") or {}).get("login")
        if author:
            by_author[author] = by_author.get(author, 0) + 1
        merged_at = _parse_iso(pull.get("merged_at"))
        created = _parse_iso(pull.get("created_at"))
        if merged_at is not None and created is not None:
            merged += 1
            merge_hours.append(max(0.0, (merged_at - created).total_seconds() / 3600.0))
    merge_hours.sort()
    total = len(merge_hours)
    if total:
        middle = total // 2
        median = merge_hours[middle] if total % 2 else (merge_hours[middle - 1] + merge_hours[middle]) / 2
        mean = sum(merge_hours) / total
    else:
        median = mean = 0.0
    return {
        "repo": f"{owner}/{name}",
        "total": len(pulls),
        "merged": merged,
        "merge_rate": round(merged / len(pulls), 4) if pulls else 0.0,
        "median_merge_hours": round(median, 2),
        "mean_merge_hours": round(mean, 2),
        "by_author": dict(sorted(by_author.items(), key=lambda kv: -kv[1])[:20]),
    }


def code_repo_release_timeline(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Linha do tempo de releases públicas de um repositório (GitHub).

    Devolve ``{repo, total, releases}``; cada release tem ``tag_name``,
    ``name``, ``published_at``, ``prerelease`` e ``draft``, ordenada da
    mais recente para a mais antiga.
    """
    owner, name = _parse_repo(repo)
    releases = _github_list(
        f"{_GITHUB_API}/repos/{owner}/{name}/releases?per_page=100", fetcher
    )
    items = [
        {
            "tag_name": item.get("tag_name"),
            "name": item.get("name"),
            "published_at": item.get("published_at"),
            "prerelease": bool(item.get("prerelease")),
            "draft": bool(item.get("draft")),
        }
        for item in releases
        if isinstance(item, dict)
    ]
    items.sort(key=lambda item: item["published_at"] or "", reverse=True)
    return {"repo": f"{owner}/{name}", "total": len(items), "releases": items}


def code_repo_tag_list_public(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Lista tags públicas de um repositório (GitHub).

    Devolve ``{repo, total, tags}``; cada tag tem ``name`` e o SHA do
    commit apontado.
    """
    owner, name = _parse_repo(repo)
    tags = _github_list(f"{_GITHUB_API}/repos/{owner}/{name}/tags?per_page=100", fetcher)
    return {
        "repo": f"{owner}/{name}",
        "total": len(tags),
        "tags": [
            {"name": item.get("name"), "sha": (item.get("commit") or {}).get("sha")}
            for item in tags
            if isinstance(item, dict)
        ],
    }


def code_repo_branch_list_public(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Lista branches públicas de um repositório (GitHub).

    Devolve ``{repo, total, branches}``; cada branch tem ``name``,
    ``protected`` e o SHA do último commit.
    """
    owner, name = _parse_repo(repo)
    branches = _github_list(
        f"{_GITHUB_API}/repos/{owner}/{name}/branches?per_page=100", fetcher
    )
    return {
        "repo": f"{owner}/{name}",
        "total": len(branches),
        "branches": [
            {
                "name": item.get("name"),
                "protected": bool(item.get("protected")),
                "sha": (item.get("commit") or {}).get("sha"),
            }
            for item in branches
            if isinstance(item, dict)
        ],
    }


def code_repo_default_branch_detect(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Detecta a branch padrão de um repositório público (GitHub).

    Devolve ``{repo, default_branch}`` a partir dos metadados públicos
    do repositório.
    """
    owner, name = _parse_repo(repo)
    meta = _fetch_json(f"{_GITHUB_API}/repos/{owner}/{name}", _GITHUB_HOSTS, fetcher)
    if not isinstance(meta, dict) or not meta.get("default_branch"):
        raise NetworkError("o repositório não foi encontrado ou não é público")
    return {"repo": f"{owner}/{name}", "default_branch": meta["default_branch"]}


def code_repo_workflow_file_list(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Lista ficheiros de CI públicos de um repositório (GitHub).

    Procura ``.github/workflows`` via API de conteúdos. Devolve
    ``{repo, found, workflows}`` com os nomes dos ficheiros YAML.
    """
    owner, name = _parse_repo(repo)
    data = _fetch_json(
        f"{_GITHUB_API}/repos/{owner}/{name}/contents/.github/workflows",
        _GITHUB_HOSTS,
        fetcher,
    )
    if data is None:
        return {"repo": f"{owner}/{name}", "found": False, "workflows": []}
    if not isinstance(data, list):
        raise NetworkError("a API do GitHub retornou um formato inesperado")
    workflows = [
        item.get("name")
        for item in data
        if isinstance(item, dict) and item.get("type") == "file" and item.get("name")
    ]
    return {"repo": f"{owner}/{name}", "found": True, "workflows": sorted(workflows)}


def code_repo_secret_history_signals(diff_text: str) -> dict[str, Any]:
    """Sinais de segredos num texto de diff público fornecido.

    Analisa só as linhas adicionadas (``+``) do diff e procura padrões
    de chaves de API, tokens, chaves privadas e atribuições de senha.
    Os valores nunca voltam inteiros: só uma amostra censurada e o
    tamanho. Devolve ``{findings, total, by_type}``.
    """
    text = _require_bounded_text(diff_text, "diff_text")
    findings: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.startswith("+") or line.startswith("+++"):
            continue
        content = line[1:]
        for kind, pattern, severity in _SECRET_PATTERNS:
            for match in re.finditer(pattern, content):
                findings.append(
                    {
                        "type": kind,
                        "line": lineno,
                        "severity": severity,
                        "preview": _redact_secret(match.group(0)),
                    }
                )
    by_type: dict[str, int] = {}
    for finding in findings:
        by_type[finding["type"]] = by_type.get(finding["type"], 0) + 1
    return {"findings": findings, "total": len(findings), "by_type": by_type}


# ---------------------------------------------------------------------------
# Dependências e registries públicos


def _validate_dependency(dep: Any) -> dict[str, str]:
    """Valida um registo de dependência ``{name, ecosystem, version}``."""
    if not isinstance(dep, dict):
        raise ValidationError("cada dependência deve ser um dicionário")
    name = _require_text(dep.get("name"), "name")
    ecosystem = str(dep.get("ecosystem") or "pypi").strip().lower()
    if ecosystem not in ("pypi", "npm", "crates"):
        raise ValidationError("ecosystem deve ser 'pypi', 'npm' ou 'crates'")
    version = str(dep.get("version") or "").strip()
    return {"name": name, "ecosystem": ecosystem, "version": version}


def _registry_info(
    name: str, ecosystem: str, fetcher: Callable[..., FetchResult]
) -> dict[str, Any] | None:
    """Metadados públicos de um pacote no registry do ecossistema."""
    if ecosystem == "pypi":
        data = _fetch_json(
            f"https://pypi.org/pypi/{quote(name, safe='')}/json", _PYPI_HOSTS, fetcher
        )
        if not isinstance(data, dict):
            return None
        info = data.get("info") or {}
        releases = data.get("releases") or {}
        versions = sorted(releases, key=_version_key)
        return {
            "name": info.get("name") or name,
            "latest_version": info.get("version"),
            "license": info.get("license"),
            "homepage": info.get("home_page") or info.get("project_url"),
            "summary": info.get("summary"),
            "author": info.get("author"),
            "maintainer": info.get("maintainer"),
            "versions": versions,
            "release_dates": {
                version: (releases[version][0].get("upload_time_iso_8601") if releases[version] else None)
                for version in versions
            },
        }
    if ecosystem == "npm":
        data = _fetch_json(
            f"https://registry.npmjs.org/{quote(name, safe='')}",
            _NPM_HOSTS,
            fetcher,
        )
        if not isinstance(data, dict):
            return None
        dist_tags = data.get("dist-tags") or {}
        time_map = data.get("time") or {}
        versions = sorted(
            (version for version in (data.get("versions") or {}) if version != "created"),
            key=_version_key,
        )
        latest = dist_tags.get("latest")
        latest_info = (data.get("versions") or {}).get(latest) or {}
        maintainers = data.get("maintainers") or []
        return {
            "name": data.get("name") or name,
            "latest_version": latest,
            "license": latest_info.get("license"),
            "homepage": latest_info.get("homepage"),
            "summary": latest_info.get("description"),
            "author": (latest_info.get("author") or {}).get("name") if isinstance(latest_info.get("author"), dict) else latest_info.get("author"),
            "maintainers": [item.get("name") for item in maintainers if isinstance(item, dict)],
            "versions": versions,
            "release_dates": {version: time_map.get(version) for version in versions},
        }
    data = _fetch_json(
        f"https://crates.io/api/v1/crates/{quote(name, safe='')}",
        _CRATES_HOSTS,
        fetcher,
        accept="application/json",
    )
    if not isinstance(data, dict):
        return None
    crate = data.get("crate") or {}
    versions = sorted(
        (item.get("num") for item in data.get("versions") or [] if item.get("num")),
        key=_version_key,
    )
    return {
        "name": crate.get("name") or name,
        "latest_version": crate.get("max_version"),
        "license": crate.get("license"),
        "homepage": crate.get("homepage"),
        "summary": crate.get("description"),
        "author": None,
        "maintainers": [],
        "versions": versions,
        "release_dates": {
            item.get("num"): item.get("created_at")
            for item in data.get("versions") or []
            if item.get("num")
        },
    }


def code_repo_dependency_outdated_signals(
    dependencies: list[Any], fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Sinaliza dependências com versão fixada abaixo da atual pública.

    ``dependencies`` é uma lista de ``{name, ecosystem, version}``
    (ecossistema ``pypi``, ``npm`` ou ``crates``). Compara a versão
    fixada com a última versão pública do registry. Devolve
    ``{total, outdated, up_to_date, unknown}``.
    """
    deps = _require_list(dependencies, "dependencies")
    if len(deps) > _MAX_DEPS:
        raise ValidationError(f"dependencies excede o limite de {_MAX_DEPS} itens")
    outdated: list[dict[str, Any]] = []
    up_to_date: list[str] = []
    unknown: list[str] = []
    for raw in deps:
        dep = _validate_dependency(raw)
        if not dep["version"]:
            unknown.append(dep["name"])
            continue
        info = _registry_info(dep["name"], dep["ecosystem"], fetcher)
        if info is None or not info.get("latest_version"):
            unknown.append(dep["name"])
            continue
        pinned = _version_key(dep["version"])
        latest = _version_key(str(info["latest_version"]))
        if pinned < latest:
            outdated.append(
                {
                    "name": dep["name"],
                    "ecosystem": dep["ecosystem"],
                    "pinned_version": dep["version"],
                    "latest_version": str(info["latest_version"]),
                }
            )
        else:
            up_to_date.append(dep["name"])
    return {
        "total": len(deps),
        "outdated": outdated,
        "outdated_count": len(outdated),
        "up_to_date": up_to_date,
        "unknown": unknown,
    }


def code_repo_dependency_license_profile(
    dependencies: list[Any], fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Perfil de licenças das dependências de um repositório.

    ``dependencies`` é uma lista de ``{name, ecosystem}``. Busca a
    licença de cada pacote no registry público. Devolve ``{total,
    licenses, unknown, copyleft}``; licenças copyleft (GPL/AGPL/LGPL)
    são sinalizadas à parte.
    """
    deps = _require_list(dependencies, "dependencies")
    if len(deps) > _MAX_DEPS:
        raise ValidationError(f"dependencies excede o limite de {_MAX_DEPS} itens")
    licenses: dict[str, int] = {}
    unknown: list[str] = []
    copyleft: list[str] = []
    for raw in deps:
        dep = _validate_dependency(raw)
        info = _registry_info(dep["name"], dep["ecosystem"], fetcher)
        license_name = (info or {}).get("license") if info else None
        license_name = str(license_name).strip() if license_name else ""
        if not license_name:
            unknown.append(dep["name"])
            continue
        licenses[license_name] = licenses.get(license_name, 0) + 1
        upper = license_name.upper()
        if any(token in upper for token in ("GPL", "AGPL", "LGPL")):
            copyleft.append(dep["name"])
    return {
        "total": len(deps),
        "licenses": dict(sorted(licenses.items(), key=lambda kv: -kv[1])),
        "unknown": unknown,
        "copyleft": copyleft,
    }


def code_repo_dependency_typosquat_hint(
    dependencies: list[Any], popular: list[str] | None = None
) -> dict[str, Any]:
    """Indica dependências com nome próximo de pacotes populares.

    Compara cada nome com uma lista curada de pacotes populares (ou com
    a lista dada em ``popular``) por distância de edição e similaridade.
    Sinaliza nomes a 1-2 edições de distância, com troca de hífen/
    sublinhado ou com prefixo/sufixo extra. Devolve ``{total, hints}``.
    """
    deps = _require_list(dependencies, "dependencies")
    if len(deps) > _MAX_DEPS:
        raise ValidationError(f"dependencies excede o limite de {_MAX_DEPS} itens")
    reference = [str(item).strip().lower() for item in (popular if popular is not None else _POPULAR_PACKAGES)]
    reference = [item for item in reference if item]
    hints: list[dict[str, Any]] = []
    for raw in deps:
        dep = _validate_dependency(raw)
        name = dep["name"].lower()
        if name in reference:
            continue
        best: dict[str, Any] | None = None
        for target in reference:
            distance = _levenshtein(name, target)
            ratio = SequenceMatcher(None, name, target).ratio()
            swapped = name.replace("-", "_") == target.replace("-", "_")
            affix = (name.startswith(target) or target.startswith(name)) and abs(len(name) - len(target)) <= 3
            score = 0.0
            reason = ""
            if distance <= 2 and len(name) >= 4:
                score = max(score, 0.9 if distance == 1 else 0.8)
                reason = f"distância de edição {distance}"
            if swapped and name != target:
                score = max(score, 0.85)
                reason = "troca de hífen/sublinhado"
            if affix and ratio >= 0.8:
                score = max(score, 0.75)
                reason = "prefixo/sufixo extra"
            if ratio >= 0.92 and distance <= 3:
                score = max(score, 0.85)
                reason = "nome muito parecido"
            if score and (best is None or score > best["similarity"]):
                best = {"popular": target, "similarity": round(score, 2), "reason": reason}
        if best is not None:
            hints.append({"name": dep["name"], "ecosystem": dep["ecosystem"], **best})
    hints.sort(key=lambda item: -item["similarity"])
    return {"total": len(deps), "hints": hints, "hint_count": len(hints)}


def code_repo_package_registry_info(
    package: str, ecosystem: str = "pypi", fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Informações públicas de um pacote no PyPI, npm ou crates.io.

    Devolve ``{name, ecosystem, latest_version, license, homepage,
    summary, author, versions_count}``. Levanta ``NetworkError`` se o
    pacote não existir no registry.
    """
    name = _require_text(package, "package")
    ecosystem = _require_text(ecosystem, "ecosystem").lower()
    if ecosystem not in ("pypi", "npm", "crates"):
        raise ValidationError("ecosystem deve ser 'pypi', 'npm' ou 'crates'")
    info = _registry_info(name, ecosystem, fetcher)
    if info is None:
        raise NetworkError(f"o pacote {name!r} não foi encontrado em {ecosystem}")
    return {
        "name": info["name"],
        "ecosystem": ecosystem,
        "latest_version": info.get("latest_version"),
        "license": info.get("license"),
        "homepage": info.get("homepage"),
        "summary": info.get("summary"),
        "author": info.get("author"),
        "versions_count": len(info.get("versions") or []),
    }


def code_package_version_timeline(
    package: str, ecosystem: str = "pypi", fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Linha do tempo de versões publicadas de um pacote (registry público).

    Devolve ``{name, ecosystem, total, versions}``; cada versão tem
    ``version`` e ``released_at``, ordenada da mais antiga para a mais
    recente.
    """
    name = _require_text(package, "package")
    ecosystem = _require_text(ecosystem, "ecosystem").lower()
    if ecosystem not in ("pypi", "npm", "crates"):
        raise ValidationError("ecosystem deve ser 'pypi', 'npm' ou 'crates'")
    info = _registry_info(name, ecosystem, fetcher)
    if info is None:
        raise NetworkError(f"o pacote {name!r} não foi encontrado em {ecosystem}")
    dates = info.get("release_dates") or {}
    versions = [
        {"version": version, "released_at": dates.get(version)}
        for version in (info.get("versions") or [])
    ]
    versions.sort(key=lambda item: item["released_at"] or "")
    return {
        "name": info["name"],
        "ecosystem": ecosystem,
        "total": len(versions),
        "versions": versions,
    }


def code_package_maintainer_list(
    package: str, ecosystem: str = "pypi", fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Lista mantenedores públicos de um pacote (registry público).

    PyPI devolve autor/mantenedor do projeto; npm devolve a lista de
    ``maintainers``; crates.io consulta o endpoint de ``owners``.
    Devolve ``{name, ecosystem, maintainers}``.
    """
    name = _require_text(package, "package")
    ecosystem = _require_text(ecosystem, "ecosystem").lower()
    if ecosystem not in ("pypi", "npm", "crates"):
        raise ValidationError("ecosystem deve ser 'pypi', 'npm' ou 'crates'")
    info = _registry_info(name, ecosystem, fetcher)
    if info is None:
        raise NetworkError(f"o pacote {name!r} não foi encontrado em {ecosystem}")
    maintainers: list[str] = []
    if ecosystem == "crates":
        data = _fetch_json(
            f"https://crates.io/api/v1/crates/{quote(name, safe='')}/owners",
            _CRATES_HOSTS,
            fetcher,
            accept="application/json",
        )
        if isinstance(data, dict):
            maintainers = [
                str(user.get("login") or user.get("name") or "")
                for user in data.get("users") or []
                if isinstance(user, dict) and (user.get("login") or user.get("name"))
            ]
    else:
        for value in (info.get("author"), info.get("maintainer")):
            if value:
                maintainers.append(str(value))
        maintainers.extend(str(item) for item in (info.get("maintainers") or []))
    return {
        "name": info["name"],
        "ecosystem": ecosystem,
        "maintainers": sorted(set(maintainers)),
    }


# ---------------------------------------------------------------------------
# Outras plataformas de código


def code_gist_fork_list_public(
    gist_id: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Lista forks públicos de um gist (GitHub).

    Devolve ``{gist_id, total, forks}``; cada fork tem ``owner``,
    ``created_at`` e ``url``.
    """
    clean = _require_text(gist_id, "gist_id")
    if not re.fullmatch(r"[A-Za-z0-9]+", clean):
        raise ValidationError("gist_id inválido")
    forks = _github_list(f"{_GITHUB_API}/gists/{clean}/forks?per_page=100", fetcher)
    return {
        "gist_id": clean,
        "total": len(forks),
        "forks": [
            {
                "owner": (item.get("owner") or {}).get("login"),
                "created_at": item.get("created_at"),
                "url": item.get("html_url"),
            }
            for item in forks
            if isinstance(item, dict)
        ],
    }


def code_gist_file_language_profile(
    gist_id: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Perfil de linguagens dos ficheiros de um gist público (GitHub).

    Devolve ``{gist_id, total_files, languages, files}`` com a contagem
    por linguagem e o tamanho de cada ficheiro.
    """
    clean = _require_text(gist_id, "gist_id")
    if not re.fullmatch(r"[A-Za-z0-9]+", clean):
        raise ValidationError("gist_id inválido")
    data = _fetch_json(f"{_GITHUB_API}/gists/{clean}", _GITHUB_HOSTS, fetcher)
    if not isinstance(data, dict):
        raise NetworkError("o gist não foi encontrado ou não é público")
    files = data.get("files") or {}
    languages: dict[str, int] = {}
    items: list[dict[str, Any]] = []
    for filename, info in files.items():
        if not isinstance(info, dict):
            continue
        language = info.get("language") or _EXTENSION_LANGUAGES.get(_extension_of(str(filename)), "unknown")
        languages[language] = languages.get(language, 0) + 1
        items.append({"filename": filename, "language": language, "size": info.get("size")})
    return {
        "gist_id": clean,
        "total_files": len(items),
        "languages": dict(sorted(languages.items(), key=lambda kv: -kv[1])),
        "files": items,
    }


def code_gitlab_snippet_public(
    username: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Lista snippets públicos de um utilizador no GitLab.

    Resolve o utilizador por nome e lista os snippets públicos.
    Devolve ``{username, user_id, total, snippets}``.
    """
    clean = _parse_username(username)
    users = _fetch_json(
        f"https://gitlab.com/api/v4/users?username={quote(clean, safe='')}",
        _GITLAB_HOSTS,
        fetcher,
        accept="application/json",
    )
    if not isinstance(users, list) or not users:
        raise NetworkError(f"o utilizador {clean!r} não foi encontrado no GitLab")
    user_id = users[0].get("id")
    snippets = _fetch_json(
        f"https://gitlab.com/api/v4/users/{user_id}/snippets?per_page=100",
        _GITLAB_HOSTS,
        fetcher,
        accept="application/json",
    )
    if not isinstance(snippets, list):
        raise NetworkError("os snippets não puderam ser lidos")
    return {
        "username": clean,
        "user_id": user_id,
        "total": len(snippets),
        "snippets": [
            {
                "title": item.get("title"),
                "file_name": item.get("file_name"),
                "visibility": item.get("visibility"),
                "created_at": item.get("created_at"),
                "web_url": item.get("web_url"),
            }
            for item in snippets
            if isinstance(item, dict)
        ],
    }


def code_bitbucket_repo_public(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Metadados públicos de um repositório no Bitbucket.

    ``repo`` tem o formato ``workspace/slug``. Devolve nome, descrição,
    linguagem, tamanho, datas e contagem de forks/watchers.
    """
    workspace, slug = _parse_repo(repo)
    data = _fetch_json(
        f"https://api.bitbucket.org/2.0/repositories/{quote(workspace, safe='')}/{quote(slug, safe='')}",
        _BITBUCKET_HOSTS,
        fetcher,
        accept="application/json",
    )
    if not isinstance(data, dict):
        raise NetworkError("o repositório não foi encontrado ou não é público")
    return {
        "repo": f"{workspace}/{slug}",
        "name": data.get("name"),
        "full_name": data.get("full_name"),
        "description": data.get("description"),
        "language": data.get("language"),
        "size": data.get("size"),
        "created_on": data.get("created_on"),
        "updated_on": data.get("updated_on"),
        "is_private": bool(data.get("is_private")),
        "links": (data.get("links") or {}).get("html", {}).get("href"),
    }


def code_sourcehut_repo_public(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Metadados públicos de um repositório no SourceHut (git.sr.ht).

    ``repo`` tem o formato ``utilizador/nome``. Lista os repositórios
    públicos do utilizador e filtra pelo nome. Devolve os metadados do
    repositório encontrado.
    """
    owner, name = _parse_repo(repo)
    data = _fetch_json(
        f"https://git.sr.ht/api/user/{quote(owner, safe='')}/repos",
        _SOURCEHUT_HOSTS,
        fetcher,
        accept="application/json",
    )
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise NetworkError("os repositórios do utilizador não puderam ser lidos")
    for item in data["results"]:
        if isinstance(item, dict) and item.get("name") == name:
            return {
                "repo": f"{owner}/{name}",
                "name": item.get("name"),
                "description": item.get("description"),
                "visibility": item.get("visibility"),
                "created": item.get("created"),
                "updated": item.get("updated"),
            }
    raise NetworkError(f"o repositório {owner}/{name!r} não foi encontrado no SourceHut")


def code_codeberg_repo_public(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Metadados públicos de um repositório no Codeberg.

    ``repo`` tem o formato ``dono/nome``. Devolve nome, descrição,
    linguagem, estrelas, forks, datas e branch padrão.
    """
    owner, name = _parse_repo(repo)
    data = _fetch_json(
        f"https://codeberg.org/api/v1/repos/{quote(owner, safe='')}/{quote(name, safe='')}",
        _CODEBERG_HOSTS,
        fetcher,
        accept="application/json",
    )
    if not isinstance(data, dict):
        raise NetworkError("o repositório não foi encontrado ou não é público")
    return {
        "repo": f"{owner}/{name}",
        "name": data.get("name"),
        "full_name": data.get("full_name"),
        "description": data.get("description"),
        "language": data.get("language"),
        "stars": data.get("stars_count"),
        "forks": data.get("forks_count"),
        "created_at": data.get("created_at"),
        "updated_at": data.get("updated_at"),
        "default_branch": data.get("default_branch"),
        "private": bool(data.get("private")),
    }


def code_gitea_instance_repo_search_url(instance: str, query: str) -> dict[str, str]:
    """Monta a URL de busca pública de repositório numa instância Gitea.

    Só monta as URLs — não faz nenhuma requisição. ``instance`` é o
    host da instância (ex.: ``gitea.example.org``). Devolve a URL da
    API de busca e a URL da busca na interface web.
    """
    host = _require_text(instance, "instance").lower()
    host = re.sub(r"^https?://", "", host).rstrip("/")
    if not re.fullmatch(r"[a-z0-9.-]+(?::\d{1,5})?", host):
        raise ValidationError("instance deve ser um host válido (ex.: gitea.example.org)")
    clean_query = _require_text(query, "query")
    encoded = urlencode({"q": clean_query})
    return {
        "api_url": f"https://{host}/api/v1/repos/search?{encoded}",
        "web_url": f"https://{host}/explore/repos?{encoded}",
    }


def code_github_org_member_list_public(
    org: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Lista membros públicos de uma organização no GitHub.

    Devolve ``{org, total, members}`` com os logins. Só a primeira
    página (até 100) é lida.
    """
    clean = _parse_username(org, "org")
    members = _github_list(f"{_GITHUB_API}/orgs/{clean}/members?per_page=100", fetcher)
    return {
        "org": clean,
        "total": len(members),
        "members": [
            item.get("login") for item in members if isinstance(item, dict) and item.get("login")
        ],
    }


def code_github_org_repos_public(
    org: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Lista repositórios públicos de uma organização no GitHub.

    Devolve ``{org, total, repos}``; cada repo tem ``name``,
    ``full_name``, ``language``, ``stars`` e ``description``.
    """
    clean = _parse_username(org, "org")
    repos = _github_list(f"{_GITHUB_API}/orgs/{clean}/repos?per_page=100&type=public", fetcher)
    return {
        "org": clean,
        "total": len(repos),
        "repos": [
            {
                "name": item.get("name"),
                "full_name": item.get("full_name"),
                "language": item.get("language"),
                "stars": item.get("stargazers_count"),
                "description": item.get("description"),
            }
            for item in repos
            if isinstance(item, dict)
        ],
    }


def code_github_user_starred_public(
    username: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Lista repositórios com estrela de um utilizador público (GitHub).

    Devolve ``{username, total, starred}`` com ``full_name``,
    ``language`` e ``stars`` de cada repositório. Só a primeira página
    (até 100) é lida.
    """
    clean = _parse_username(username)
    repos = _github_list(f"{_GITHUB_API}/users/{clean}/starred?per_page=100", fetcher)
    return {
        "username": clean,
        "total": len(repos),
        "starred": [
            {
                "full_name": item.get("full_name"),
                "language": item.get("language"),
                "stars": item.get("stargazers_count"),
            }
            for item in repos
            if isinstance(item, dict)
        ],
    }


def code_github_user_following_public(
    username: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Lista utilizadores seguidos por um utilizador público no GitHub.

    Devolve ``{username, total, following}`` com os logins. Só a
    primeira página (até 100) é lida.
    """
    clean = _parse_username(username)
    users = _github_list(f"{_GITHUB_API}/users/{clean}/following?per_page=100", fetcher)
    return {
        "username": clean,
        "total": len(users),
        "following": [
            item.get("login") for item in users if isinstance(item, dict) and item.get("login")
        ],
    }


def code_github_commit_patch_extract(
    repo: str, sha: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Extrai o diff público de um commit no GitHub.

    Busca o commit com ``Accept: application/vnd.github.diff`` e
    devolve ``{repo, sha, patch}`` com o texto do diff. O SHA deve ser
    hexadecimal (7 a 40 caracteres).
    """
    owner, name = _parse_repo(repo)
    clean_sha = _require_text(sha, "sha").lower()
    if not re.fullmatch(r"[0-9a-f]{7,40}", clean_sha):
        raise ValidationError("sha deve ser hexadecimal com 7 a 40 caracteres")
    result = fetcher(
        f"{_GITHUB_API}/repos/{owner}/{name}/commits/{clean_sha}",
        headers={"Accept": "application/vnd.github.diff"},
        allowed_hosts=_GITHUB_HOSTS,
        max_bytes=2 * 1024 * 1024,
        timeout=20.0,
    )
    if result.status == 404:
        raise NetworkError("o commit não foi encontrado ou não é público")
    if result.status >= 400:
        raise NetworkError(f"a fonte respondeu HTTP {result.status}")
    return {
        "repo": f"{owner}/{name}",
        "sha": clean_sha,
        "patch": result.body.decode("utf-8", errors="replace"),
    }


def code_git_commit_gpg_key_info(commit: dict[str, Any]) -> dict[str, Any]:
    """Informações da chave GPG de assinatura de um commit público.

    ``commit`` é o registo do commit (formato da API do GitHub ou
    ``{verification: {...}}``). Devolve ``{verified, reason,
    signature_present, payload_present}``. Não revela o conteúdo da
    assinatura.
    """
    if not isinstance(commit, dict):
        raise ValidationError("commit deve ser um dicionário")
    verification: dict[str, Any] = {}
    nested = commit.get("commit") or {}
    if isinstance(nested, dict):
        verification = nested.get("verification") or {}
    if not verification:
        verification = commit.get("verification") or {}
    if not isinstance(verification, dict):
        verification = {}
    return {
        "verified": bool(verification.get("verified")),
        "reason": verification.get("reason"),
        "signature_present": bool(verification.get("signature")),
        "payload_present": bool(verification.get("payload")),
    }


def code_git_history_file_blame_signals(commits: list[Any]) -> dict[str, Any]:
    """Autores por ficheiro a partir do histórico público de commits.

    ``commits`` é uma lista de registos com ``author`` (``name``/``email``)
    e ``files`` (caminhos). Devolve ``{files, total_files, total_commits}``;
    cada ficheiro tem ``authors`` (contagem por autor), ``top_author``
    e ``commits``.
    """
    entries = _require_list(commits, "commits")
    per_file: dict[str, dict[str, Any]] = {}
    total = 0
    for entry in entries:
        author = _commit_author(entry)
        label = author["name"] or author["email"] or "desconhecido"
        files = _commit_files(entry)
        if not files:
            continue
        total += 1
        for path in files:
            bucket = per_file.setdefault(path, {"authors": {}, "commits": 0})
            bucket["authors"][label] = bucket["authors"].get(label, 0) + 1
            bucket["commits"] += 1
    files = [
        {
            "path": path,
            "authors": dict(sorted(bucket["authors"].items(), key=lambda kv: -kv[1])),
            "top_author": max(bucket["authors"].items(), key=lambda kv: kv[1])[0],
            "commits": bucket["commits"],
        }
        for path, bucket in sorted(per_file.items())
    ]
    return {"files": files, "total_files": len(files), "total_commits": total}


def code_repo_readme_language_detect(
    readme: str | None = None,
    repo: str | None = None,
    fetcher: Callable[..., FetchResult] = FETCH,
) -> dict[str, Any]:
    """Detecta o idioma do README de um repositório público.

    Usa a frequência de stopwords (pt, en, es, fr, de) no texto do
    README. Aceita o texto ou o ``repo`` (``dono/nome``). Devolve
    ``{language, confidence, scores}``; ``language`` é ``unknown``
    quando o texto é demasiado curto.
    """
    text = _fetch_readme_text(repo, readme, fetcher)
    words = re.findall(r"[a-zà-öø-ÿ]{2,}", text.lower())
    if len(words) < 10:
        return {"language": "unknown", "confidence": 0.0, "scores": {}}
    scores: dict[str, float] = {}
    for language, stopwords in _STOPWORDS.items():
        hits = sum(1 for word in words if word in stopwords)
        scores[language] = round(hits / len(words), 4)
    best = max(scores.items(), key=lambda kv: kv[1])
    language = best[0] if best[1] > 0 else "unknown"
    return {"language": language, "confidence": best[1], "scores": scores}


def code_repo_security_policy_detect(
    repo: str, fetcher: Callable[..., FetchResult] = FETCH
) -> dict[str, Any]:
    """Detecta política de segurança e advisories públicos do repositório.

    Verifica a existência de ``SECURITY.md`` (raiz ou ``.github/``) e
    lista os security advisories públicos da API do GitHub. Devolve
    ``{repo, has_security_policy, policy_path, advisories, total_advisories}``.
    """
    owner, name = _parse_repo(repo)
    policy_path = None
    for candidate in ("SECURITY.md", ".github/SECURITY.md", "SECURITY.rst"):
        data = _fetch_json(
            f"{_GITHUB_API}/repos/{owner}/{name}/contents/{candidate}",
            _GITHUB_HOSTS,
            fetcher,
        )
        if isinstance(data, dict) and data.get("type") == "file":
            policy_path = candidate
            break
    advisories = _github_list(
        f"{_GITHUB_API}/repos/{owner}/{name}/security-advisories?per_page=100", fetcher
    )
    return {
        "repo": f"{owner}/{name}",
        "has_security_policy": policy_path is not None,
        "policy_path": policy_path,
        "advisories": [
            {
                "ghsa_id": item.get("ghsa_id"),
                "summary": item.get("summary"),
                "severity": item.get("severity"),
                "published_at": item.get("published_at"),
            }
            for item in advisories
            if isinstance(item, dict)
        ],
        "total_advisories": len(advisories),
    }
