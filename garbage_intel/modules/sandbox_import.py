"""Importação de relatórios de sandbox para o esquema comum do Garbeige.

Cada função lê o JSON de uma sandbox (Cuckoo, CAPE, Joe Sandbox, Hybrid
Analysis, ANY.RUN, Hatching Triage, Unpac.me ou YARAify) — como texto,
bytes ou dicionário já decodificado — e normaliza para o mesmo esquema:
``sandbox``, ``verdict``, ``score``, ``processes``, ``network``,
``files``, ``registry``, ``signatures``, ``mitre``, ``config`` e
``samples``.

Tudo é offline: só parseia o relatório fornecido pelo operador. Um
relatório importado descreve uma execução isolada; não é veredito final.
"""

from __future__ import annotations

from typing import Any

from ..errors import ValidationError
from ..offline_common import load_json

__all__ = [
    "import_cuckoo_json",
    "import_cape_json",
    "import_joe_sandbox_json",
    "import_hybrid_analysis_json",
    "import_anyrun_json",
    "import_triage_json",
    "import_unpacme_json",
    "import_yaraify_json",
]

MAX_REPORT_BYTES = 64 * 1024 * 1024


def _load(report: Any, name: str) -> dict:
    """Decodifica o JSON do relatório e valida que é um dicionário."""
    if isinstance(report, (str, bytes, bytearray)):
        raw = bytes(report) if isinstance(report, bytearray) else report
        if isinstance(raw, (bytes, bytearray)) and len(raw) > MAX_REPORT_BYTES:
            raise ValidationError(f"{name}: relatório excede {MAX_REPORT_BYTES} bytes")
    try:
        value = load_json(report, MAX_REPORT_BYTES, error=ValidationError)
    except ValidationError:
        raise
    except Exception as exc:  # load_json levanta OfflineError/ValidationError
        raise ValidationError(f"{name}: JSON inválido: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{name}: relatório deve ser um objeto JSON")
    return value


def _base(sandbox: str) -> dict[str, Any]:
    """Esquema comum vazio de um relatório importado."""
    return {"sandbox": sandbox, "verdict": "unknown", "score": None,
            "processes": [], "network": {"connections": [], "dns": [], "http": []},
            "files": [], "registry": [], "signatures": [], "mitre": [],
            "config": {}, "samples": [], "raw_keys": []}


def _verdict_from(value: Any) -> str:
    """Normaliza veredito para benign/suspicious/malicious/unknown."""
    text = str(value or "").lower()
    if any(word in text for word in ("malic", "malware", "infected", "threat")):
        return "malicious"
    if any(word in text for word in ("suspicious", "suspect", "risky")):
        return "suspicious"
    if any(word in text for word in ("benign", "clean", "no threat", "harmless")):
        return "benign"
    return "unknown"


def _processes_from(raw: Any) -> list[dict[str, Any]]:
    """Normaliza processos de vários formatos para {pid, ppid, name, cmdline, calls}."""
    out: list[dict[str, Any]] = []
    if not isinstance(raw, (list, tuple)):
        return out
    for proc in raw:
        if not isinstance(proc, dict):
            continue
        calls = proc.get("calls", proc.get("api_calls", []))
        out.append({
            "pid": proc.get("pid", proc.get("process_id", proc.get("ProcessId"))),
            "ppid": proc.get("ppid", proc.get("parent_id", proc.get("ParentId"))),
            "name": proc.get("name", proc.get("process_name", proc.get("ProcessName", ""))),
            "cmdline": proc.get("cmdline", proc.get("command_line", proc.get("CommandLine", ""))),
            "calls": [str(c.get("api", c.get("name", c))) if isinstance(c, dict) else str(c)
                      for c in calls] if isinstance(calls, (list, tuple)) else [],
        })
    return out


def _network_from(raw: Any) -> dict[str, list]:
    """Normaliza rede para {connections, dns, http}."""
    network: dict[str, list] = {"connections": [], "dns": [], "http": []}
    if not isinstance(raw, dict):
        return network
    hosts = raw.get("hosts", raw.get("connections", raw.get("tcp", [])))
    if isinstance(hosts, (list, tuple)):
        network["connections"] = list(hosts)
    dns = raw.get("dns", raw.get("dns_requests", raw.get("domains", [])))
    if isinstance(dns, (list, tuple)):
        network["dns"] = [d.get("request", d.get("domain", d)) if isinstance(d, dict) else d
                          for d in dns]
    http = raw.get("http", raw.get("http_requests", raw.get("requests", [])))
    if isinstance(http, (list, tuple)):
        network["http"] = [h.get("uri", h.get("url", h)) if isinstance(h, dict) else h
                           for h in http]
    return network


def _signatures_from(raw: Any) -> list[str]:
    """Normaliza assinaturas para lista de nomes."""
    out: list[str] = []
    if not isinstance(raw, (list, tuple)):
        return out
    for sig in raw:
        if isinstance(sig, str):
            out.append(sig)
        elif isinstance(sig, dict):
            out.append(str(sig.get("name", sig.get("description", sig.get("id", "")))))
    return [name for name in out if name]


def _mitre_from(raw: Any) -> list[str]:
    """Normaliza técnicas MITRE para lista de IDs (Txxxx)."""
    out: list[str] = []
    if isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict):
                out.append(str(item.get("technique_id", item.get("id", item.get("technique", "")))))
    elif isinstance(raw, dict):
        for key in raw:
            out.append(str(key))
    return sorted({name for name in out if name})


def _finalize(result: dict[str, Any], raw: dict) -> dict[str, Any]:
    """Preenche raw_keys e devolve o relatório normalizado."""
    result["raw_keys"] = sorted(raw.keys())
    return result


def import_cuckoo_json(report: Any) -> dict[str, Any]:
    """Importa relatório JSON do Cuckoo Sandbox.

    Lê ``info``/``target``, ``signatures``, ``behavior.processes``,
    ``network``, ``virustotal`` e ``info.score``/``malscore``.
    """
    raw = _load(report, "cuckoo")
    result = _base("cuckoo")
    info = raw.get("info", {}) if isinstance(raw.get("info"), dict) else {}
    result["score"] = info.get("score", raw.get("malscore", raw.get("score")))
    result["verdict"] = _verdict_from(info.get("verdict", raw.get("verdict", "")))
    if result["score"] is not None:
        try:
            score = float(result["score"])
            result["verdict"] = "malicious" if score >= 7 else \
                "suspicious" if score >= 4 else "benign"
        except (TypeError, ValueError):
            pass
    behavior = raw.get("behavior", {}) if isinstance(raw.get("behavior"), dict) else {}
    result["processes"] = _processes_from(behavior.get("processes", raw.get("processes", [])))
    result["network"] = _network_from(raw.get("network", behavior.get("network", {})))
    result["signatures"] = _signatures_from(raw.get("signatures", []))
    target = raw.get("target", {}) if isinstance(raw.get("target"), dict) else {}
    if target.get("file"):
        result["samples"] = [{"file": target.get("file"),
                              "sha256": target.get("sha256"),
                              "md5": target.get("md5")}]
    return _finalize(result, raw)


def import_cape_json(report: Any) -> dict[str, Any]:
    """Importa relatório JSON do CAPE Sandbox.

    Lê ``info``, ``signatures``, ``behavior``, ``network``, ``static`` e
    a configuração extraída em ``CAPE``/``configs``/``extracted``.
    """
    raw = _load(report, "cape")
    result = _base("cape")
    info = raw.get("info", {}) if isinstance(raw.get("info"), dict) else {}
    result["score"] = info.get("score", raw.get("malscore", raw.get("score")))
    result["verdict"] = _verdict_from(info.get("verdict", raw.get("verdict", "")))
    behavior = raw.get("behavior", {}) if isinstance(raw.get("behavior"), dict) else {}
    result["processes"] = _processes_from(behavior.get("processes", raw.get("processes", [])))
    result["network"] = _network_from(raw.get("network", behavior.get("network", {})))
    result["signatures"] = _signatures_from(raw.get("signatures", []))
    config: dict[str, Any] = {}
    for key in ("CAPE", "configs", "extracted", "config"):
        value = raw.get(key)
        if isinstance(value, dict):
            config.update(value)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    config.update(item)
    result["config"] = config
    static = raw.get("static", {}) if isinstance(raw.get("static"), dict) else {}
    if static.get("sha256") or static.get("md5"):
        result["samples"] = [{"sha256": static.get("sha256"), "md5": static.get("md5")}]
    return _finalize(result, raw)


def import_joe_sandbox_json(report: Any) -> dict[str, Any]:
    """Importa relatório JSON do Joe Sandbox.

    Lê ``analysis`` (veredito e pontuação), ``signaturedetections``,
    ``behavior`` e ``network``/``domain``.
    """
    raw = _load(report, "joe_sandbox")
    result = _base("joe_sandbox")
    analysis = raw.get("analysis", {}) if isinstance(raw.get("analysis"), dict) else {}
    result["score"] = analysis.get("score", analysis.get("detection", raw.get("score")))
    result["verdict"] = _verdict_from(analysis.get("verdict", analysis.get("detection", "")))
    behavior = raw.get("behavior", {}) if isinstance(raw.get("behavior"), dict) else {}
    result["processes"] = _processes_from(behavior.get("processes", raw.get("processes", [])))
    result["network"] = _network_from(raw.get("network", behavior.get("network", {})))
    sigs = raw.get("signaturedetections", raw.get("signatures", []))
    if isinstance(sigs, dict):
        sigs = list(sigs.values())
    result["signatures"] = _signatures_from(sigs)
    result["mitre"] = _mitre_from(raw.get("mitre", analysis.get("mitre", [])))
    return _finalize(result, raw)


def import_hybrid_analysis_json(report: Any) -> dict[str, Any]:
    """Importa relatório JSON do Hybrid Analysis (VxStream).

    Lê ``verdict``, ``threat_score``, ``mitre_attcks``,
    ``processes``, ``network``, ``signatures`` e ``extracted_files``.
    """
    raw = _load(report, "hybrid_analysis")
    result = _base("hybrid_analysis")
    result["score"] = raw.get("threat_score", raw.get("score"))
    result["verdict"] = _verdict_from(raw.get("verdict", ""))
    if result["score"] is not None:
        try:
            score = float(result["score"])
            result["verdict"] = "malicious" if score >= 70 else \
                "suspicious" if score >= 30 else "benign"
        except (TypeError, ValueError):
            pass
    result["processes"] = _processes_from(raw.get("processes", []))
    result["network"] = _network_from(raw.get("network", {}))
    result["signatures"] = _signatures_from(raw.get("signatures", []))
    result["mitre"] = _mitre_from(raw.get("mitre_attcks", raw.get("mitre", [])))
    result["samples"] = [{"sha256": f.get("sha256"), "name": f.get("name")}
                         for f in raw.get("extracted_files", [])
                         if isinstance(f, dict)]
    return _finalize(result, raw)


def import_anyrun_json(report: Any) -> dict[str, Any]:
    """Importa relatório JSON do ANY.RUN.

    Lê ``data.verdict``/``data.threatScore``, ``data.processes``,
    ``data.network`` (connections/dns/http), ``data.mitre`` e
    ``data.signatures``.
    """
    raw = _load(report, "anyrun")
    result = _base("anyrun")
    data = raw.get("data", raw) if isinstance(raw.get("data"), dict) else raw
    result["score"] = data.get("threatScore", data.get("score"))
    result["verdict"] = _verdict_from(data.get("verdict", data.get("verdictText", "")))
    result["processes"] = _processes_from(data.get("processes", []))
    result["network"] = _network_from(data.get("network", {}))
    result["signatures"] = _signatures_from(data.get("signatures", []))
    result["mitre"] = _mitre_from(data.get("mitre", data.get("mitreAttacks", [])))
    return _finalize(result, raw)


def import_triage_json(report: Any) -> dict[str, Any]:
    """Importa relatório JSON do Hatching Triage.

    Lê ``analysis.targets``, ``analysis.signatures``, ``analysis.network``,
    ``analysis.extracted`` e o veredito de ``analysis.score``.
    """
    raw = _load(report, "triage")
    result = _base("triage")
    analysis = raw.get("analysis", raw) if isinstance(raw.get("analysis"), dict) else raw
    result["score"] = analysis.get("score", raw.get("score"))
    result["verdict"] = _verdict_from(analysis.get("verdict", raw.get("verdict", "")))
    result["processes"] = _processes_from(analysis.get("processes", analysis.get("targets", [])))
    result["network"] = _network_from(analysis.get("network", {}))
    result["signatures"] = _signatures_from(analysis.get("signatures", []))
    result["mitre"] = _mitre_from(analysis.get("mitre", []))
    result["samples"] = [{"sha256": f.get("sha256"), "name": f.get("name")}
                         for f in analysis.get("extracted", [])
                         if isinstance(f, dict)]
    return _finalize(result, raw)


def import_unpacme_json(report: Any) -> dict[str, Any]:
    """Importa relatório JSON do Unpac.me.

    Lê as amostras desempacotadas (``unpacked``/``samples``) com hashes,
    nomes e regras YARA que casaram.
    """
    raw = _load(report, "unpacme")
    result = _base("unpacme")
    samples = raw.get("unpacked", raw.get("samples", []))
    if isinstance(samples, (list, tuple)):
        for item in samples:
            if isinstance(item, dict):
                result["samples"].append({
                    "sha256": item.get("sha256"), "md5": item.get("md5"),
                    "name": item.get("name", item.get("filename")),
                    "yara": item.get("yara", item.get("yara_matches", [])),
                })
    result["signatures"] = _signatures_from(raw.get("yara_matches", raw.get("signatures", [])))
    result["verdict"] = "suspicious" if result["samples"] else "unknown"
    return _finalize(result, raw)


def import_yaraify_json(report: Any) -> dict[str, Any]:
    """Importa relatório JSON do YARAify.

    Lê ``metadata`` (hashes, tipo), ``yara_matches`` (regras que
    casaram) e ``unpacked`` (amostras desempacotadas).
    """
    raw = _load(report, "yaraify")
    result = _base("yaraify")
    metadata = raw.get("metadata", {}) if isinstance(raw.get("metadata"), dict) else {}
    result["samples"] = [{"sha256": metadata.get("sha256"), "md5": metadata.get("md5"),
                          "type": metadata.get("type", metadata.get("file_type"))}]
    matches = raw.get("yara_matches", raw.get("matches", []))
    result["signatures"] = _signatures_from(matches)
    result["samples"].extend([{"sha256": f.get("sha256"), "name": f.get("name")}
                              for f in raw.get("unpacked", [])
                              if isinstance(f, dict)])
    result["verdict"] = "suspicious" if result["signatures"] else "unknown"
    return _finalize(result, raw)
