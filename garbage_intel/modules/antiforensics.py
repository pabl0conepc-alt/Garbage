"""Detecção de antiforense — lote D02, grupo D (candidatas).

Detectores offline e somente leitura de timestomping, adulteração
de logs, truncamento de históricos, exclusão segura, arquivos/
usuários/processos/conexões ocultos, ADS, containers
criptografados, esteganografia LSB, rootkit, bootkit, LD_PRELOAD e
hooks de kernel.

Tudo aqui trabalha sobre registros, listas ou bytes já extraídos
e fornecidos pelo próprio operador, por comparação entre fontes
(cross-view) ou análise estatística. Nenhuma função acessa o
sistema, a rede ou dado restrito por conta própria, nada burla
autenticação e nenhum dado pessoal é coletado: os resultados são
indicadores e pontuações, nunca provas definitivas.

Limitação LGPD: nomes de usuário, processos, conexões e caminhos
podem ser dados pessoais. As funções tratam apenas o material que
o operador forneceu no âmbito de uma investigação legítima; nada
aqui faz doxxing e nenhum dado restrito é acessado. Os testes
usam apenas fixtures sintéticas inventadas.
"""

from __future__ import annotations

import math
import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "detect_timestomping",
    "detect_log_tampering",
    "detect_history_truncation",
    "detect_secure_deletion",
    "detect_hidden_files",
    "detect_hidden_users",
    "detect_hidden_processes",
    "detect_hidden_network",
    "detect_ads_hidden_data",
    "detect_encrypted_containers",
    "detect_steganography_lsb",
    "detect_rootkit_indicators",
    "detect_bootkit_indicators",
    "detect_ld_preload",
    "detect_kernel_hooks",
]

_WIPING_TOOLS = (
    "shred", "sdelete", "cipher", "wipe", "eraser", "ccleaner",
    "bleachbit", "secure-delete", "srm", "dd", "shred.exe",
    "sdelete.exe", "cipher.exe",
)
_KNOWN_CONTAINER_MAGICS = {
    b"LUKS\xba\xbe": "LUKS1",
    b"SKUL": "LUKS2",
    b"VeraCrypt": "VeraCrypt",
    b"\x00\x00\x00\x00\x00\x00\x00\x00": None,
}
_CONTAINER_EXTENSIONS = (".hc", ".tc", ".veracrypt", ".luks", ".bitlocker", ".dmg", ".vhd", ".vhdx")
_KNOWN_BOOT_FILES = (
    "bootmgfw.efi", "bootmgr", "winload.efi", "winload.exe",
    "grubx64.efi", "shimx64.efi", "systemd-bootx64.efi", "vmlinuz",
)
_ENTROPY_THRESHOLD = 7.5


def _require_records(value: Any, name: str) -> list[dict[str, Any]]:
    """Valida uma lista de registros (dicionários)."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{name} deve ser uma lista de registros")
    records: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            raise ValidationError(f"{name} deve conter só dicionários")
        records.append(dict(item))
    return records


def _require_text(value: Any, name: str) -> str:
    """Valida um texto não vazio."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    return value.strip()


def _shannon_entropy(data: bytes) -> float:
    """Entropia de Shannon (bits por byte) de um blob."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    entropy = 0.0
    size = len(data)
    for count in counts:
        if count:
            p = count / size
            entropy -= p * math.log2(p)
    return entropy


def detect_timestomping(entries: list[dict[str, Any]], tolerance_seconds: float = 1.0) -> dict[str, Any]:
    """Detecta timestomping por inconsistência de metadados.

    Cada entrada traz timestamps de duas fontes (ex.: ``si_*`` de
    $STANDARD_INFORMATION e ``fn_*`` de $FILE_NAME, ou ``stat`` de
    ext). Sinaliza criação posterior à modificação, criação após
    acesso, tempos zerados num lado e divergências além da
    tolerância, com severidade por quantidade de anomalias.
    """
    if tolerance_seconds < 0:
        raise ValidationError("tolerance_seconds não pode ser negativo")
    items = _require_records(entries, "entries")
    flagged: list[dict[str, Any]] = []
    for item in items:
        name = item.get("file_name") or item.get("name") or item.get("path")
        reasons: list[str] = []
        si_c = item.get("si_creation", item.get("creation"))
        fn_c = item.get("fn_creation")
        si_m = item.get("si_modification", item.get("modification"))
        fn_m = item.get("fn_modification")
        si_a = item.get("si_access", item.get("access"))
        # Criação posterior à modificação na mesma fonte.
        for prefix, created, modified in (("si", si_c, si_m), ("fn", fn_c, fn_m)):
            if created is not None and modified is not None and created > modified:
                reasons.append(f"{prefix}_creation_after_modification")
        # Criação posterior ao acesso.
        if si_c is not None and si_a is not None and si_c > si_a:
            reasons.append("si_creation_after_access")
        # Divergência entre as duas fontes.
        for field, a, b in (("creation", si_c, fn_c), ("modification", si_m, fn_m)):
            if a is None or b is None:
                if (a is None) != (b is None):
                    reasons.append(f"{field}_missing_in_one_source")
                continue
            if abs(float(a) - float(b)) > tolerance_seconds:
                reasons.append(f"{field}_diverges_between_sources")
        # Tempos zerados com outros presentes.
        times = [t for t in (si_c, si_m, si_a, fn_c, fn_m) if t is not None]
        if times and any(t == 0 for t in times) and any(t != 0 for t in times):
            reasons.append("zeroed_timestamp")
        if reasons:
            flagged.append({
                "file_name": str(name) if name else None,
                "reasons": sorted(set(reasons)),
                "severity": "high" if len(set(reasons)) >= 2 else "medium",
            })
    return {"flagged": flagged, "count": len(flagged), "total_entries": len(items)}


def detect_log_tampering(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Detecta adulteração de logs (lacunas, sequências quebradas).

    Cada evento traz ``sequence`` (número sequencial) e
    ``timestamp`` (segundos Unix). Sinaliza lacunas na sequência,
    números duplicados, ordem decrescente e saltos de tempo
    maiores que o limite informado (padrão: 1 hora).
    """
    items = _require_records(events, "events")
    sequences: list[int] = []
    for item in items:
        seq = item.get("sequence", item.get("record_number"))
        if seq is None or not isinstance(seq, int) or isinstance(seq, bool):
            raise ValidationError("cada evento precisa de sequence inteiro")
        sequences.append(seq)
    findings: list[dict[str, Any]] = []
    seen: set[int] = set()
    for seq in sequences:
        if seq in seen:
            findings.append({"type": "duplicate_sequence", "sequence": seq})
        seen.add(seq)
    ordered = sorted(seen)
    for prev, current in zip(ordered, ordered[1:]):
        if current - prev > 1:
            findings.append({
                "type": "sequence_gap",
                "from": prev,
                "to": current,
                "missing": current - prev - 1,
            })
    if sequences != sorted(sequences):
        findings.append({"type": "out_of_order", "detail": "sequência fora de ordem"})
    timestamps = [e.get("timestamp") for e in items if isinstance(e.get("timestamp"), (int, float))]
    if len(timestamps) >= 2:
        for prev, current in zip(timestamps, timestamps[1:]):
            if current - prev > 3600:
                findings.append({
                    "type": "time_jump",
                    "from": prev,
                    "to": current,
                    "gap_seconds": current - prev,
                })
            elif current < prev:
                findings.append({"type": "time_regression", "from": prev, "to": current})
    return {
        "findings": findings,
        "count": len(findings),
        "total_events": len(items),
        "tampered": bool(findings),
    }


def detect_history_truncation(histories: list[dict[str, Any]]) -> dict[str, Any]:
    """Detecta truncamento de históricos (shell, navegador).

    Cada histórico traz ``source``, ``entries`` (quantidade),
    ``size_bytes`` e, opcionalmente, ``expected_entries`` e
    ``modified_at``. Sinaliza históricos vazios ou muito menores
    que o esperado, e arquivos pequenos demais para a quantidade
    declarada.
    """
    items = _require_records(histories, "histories")
    flagged: list[dict[str, Any]] = []
    for item in items:
        source = item.get("source")
        entries = item.get("entries")
        size = item.get("size_bytes", 0)
        if not source or entries is None or not isinstance(entries, int) or isinstance(entries, bool):
            raise ValidationError("cada histórico precisa de source e entries inteiro")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValidationError("size_bytes deve ser inteiro >= 0")
        reasons: list[str] = []
        expected = item.get("expected_entries")
        if entries == 0:
            reasons.append("empty_history")
        elif isinstance(expected, int) and expected > 0 and entries < expected * 0.1:
            reasons.append("far_below_expected")
        if entries > 0 and size > 0 and size / entries < 4:
            reasons.append("implausibly_small_entries")
        if reasons:
            flagged.append({
                "source": str(source),
                "entries": entries,
                "size_bytes": size,
                "expected_entries": expected,
                "reasons": reasons,
            })
    return {"flagged": flagged, "count": len(flagged), "total_histories": len(items)}


def detect_secure_deletion(artifacts: list[dict[str, Any]]) -> dict[str, Any]:
    """Detecta indícios de exclusão segura (shred, sdelete).

    Cada artefato traz ``kind`` (``tool``, ``prefetch``,
    ``usn_burst`` ou ``command``) e ``name``/``detail``. Sinaliza
    ferramentas de limpeza conhecidas, comandos de sobrescrita e
    rajadas de exclusão no USN.
    """
    items = _require_records(artifacts, "artifacts")
    flagged: list[dict[str, Any]] = []
    for item in items:
        kind = str(item.get("kind", "")).lower()
        name = str(item.get("name", "")).lower()
        detail = str(item.get("detail", "")).lower()
        text = f"{name} {detail}"
        reasons: list[str] = []
        if any(tool in text for tool in _WIPING_TOOLS):
            reasons.append("wiping_tool")
        if re.search(r"\b(shred|sdelete|cipher\s+/w|wipe)\b", text):
            reasons.append("wiping_command")
        if kind == "usn_burst":
            count = item.get("delete_count", item.get("count", 0))
            if isinstance(count, int) and count >= 100:
                reasons.append("mass_delete_burst")
        if reasons:
            flagged.append({
                "kind": kind or None,
                "name": item.get("name"),
                "detail": item.get("detail"),
                "reasons": sorted(set(reasons)),
            })
    return {"flagged": flagged, "count": len(flagged), "total_artifacts": len(items)}


def detect_hidden_files(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Detecta arquivos ocultos por atributo ou nome.

    Cada entrada traz ``name`` e, opcionalmente, ``hidden``,
    ``system`` e ``has_ads``. Sinaliza atributo oculto/sistema,
    dotfiles, nomes com espaço ou ponto final e ADS associado.
    """
    items = _require_records(entries, "entries")
    flagged: list[dict[str, Any]] = []
    for item in items:
        name = item.get("name") or item.get("file_name")
        if not name:
            raise ValidationError("cada entrada precisa de name")
        name = str(name)
        reasons: list[str] = []
        if item.get("hidden"):
            reasons.append("hidden_attribute")
        if item.get("system"):
            reasons.append("system_attribute")
        base = name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        if base.startswith(".") and base not in (".", ".."):
            reasons.append("dotfile")
        if base.endswith(" ") or base.endswith("."):
            reasons.append("trailing_space_or_dot")
        if item.get("has_ads"):
            reasons.append("has_alternate_data_stream")
        if reasons:
            flagged.append({"name": name, "reasons": reasons})
    return {"flagged": flagged, "count": len(flagged), "total_entries": len(items)}


def detect_hidden_users(registry_users: list[dict[str, Any]], sam_users: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Detecta contas ocultas (RID, registro, shadow).

    Compara a lista do registro/SAM com uma segunda fonte
    (``sam_users``). Sinaliza RIDs fora da faixa normal, nomes
    terminados em ``$``, contas presentes numa fonte e ausentes
    na outra e contas desabilitadas que seguem com login.
    """
    reg = _require_records(registry_users, "registry_users")
    sam = _require_records(sam_users, "sam_users") if sam_users is not None else None
    flagged: list[dict[str, Any]] = []
    reg_names = {str(u.get("name", "")).lower() for u in reg if u.get("name")}
    for user in reg:
        name = user.get("name")
        if not name:
            raise ValidationError("cada usuário precisa de name")
        name = str(name)
        rid = user.get("rid")
        reasons: list[str] = []
        if isinstance(rid, int) and rid > 100000:
            reasons.append("unusual_rid")
        if name.endswith("$"):
            reasons.append("dollar_suffix_account")
        if user.get("hidden"):
            reasons.append("hidden_flag")
        if user.get("disabled") and user.get("last_logon"):
            reasons.append("disabled_with_logon")
        if sam is not None and name.lower() not in {str(u.get("name", "")).lower() for u in sam if u.get("name")}:
            reasons.append("missing_from_sam")
        if reasons:
            flagged.append({"name": name, "rid": rid, "reasons": reasons})
    if sam is not None:
        sam_names = {str(u.get("name", "")).lower() for u in sam if u.get("name")}
        for user in sam:
            name = str(user.get("name", ""))
            if name and name.lower() not in reg_names:
                flagged.append({"name": name, "rid": user.get("rid"), "reasons": ["missing_from_registry"]})
    return {"flagged": flagged, "count": len(flagged), "total_users": len(reg)}


def detect_hidden_processes(sources: dict[str, Any]) -> dict[str, Any]:
    """Detecta processos ocultos (comparação de fontes).

    ``sources`` mapeia o nome da fonte (ex.: ``ps``, ``proc``,
    ``syscalls``) para a lista de PIDs observada. Um PID visto
    em apenas uma fonte é suspeito de ocultação (cross-view).
    """
    if not isinstance(sources, dict) or not sources:
        raise ValidationError("sources deve ser um dicionário não vazio de fonte -> PIDs")
    parsed: dict[str, set[int]] = {}
    for source, pids in sources.items():
        if not isinstance(pids, (list, tuple, set)):
            raise ValidationError(f"fonte {source!r} deve ser lista de PIDs")
        clean: set[int] = set()
        for pid in pids:
            if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
                raise ValidationError(f"PID inválido na fonte {source!r}: {pid!r}")
            clean.add(pid)
        parsed[str(source)] = clean
    all_pids = set().union(*parsed.values()) if parsed else set()
    hidden: list[dict[str, Any]] = []
    for pid in sorted(all_pids):
        seen_in = sorted(s for s, pids in parsed.items() if pid in pids)
        if len(seen_in) < len(parsed):
            hidden.append({
                "pid": pid,
                "seen_in": seen_in,
                "missing_from": sorted(s for s in parsed if s not in seen_in),
            })
    return {
        "hidden": hidden,
        "count": len(hidden),
        "total_pids": len(all_pids),
        "sources": sorted(parsed),
    }


def detect_hidden_network(sources: dict[str, Any]) -> dict[str, Any]:
    """Detecta conexões ocultas (comparação de fontes).

    ``sources`` mapeia o nome da fonte (ex.: ``ss``, ``proc_net``,
    ``pcap``) para a lista de conexões (``{local, remote, proto}``
    ou strings ``"local->remote/proto"``). Uma conexão vista em
    apenas uma fonte é suspeita de ocultação.
    """
    if not isinstance(sources, dict) or not sources:
        raise ValidationError("sources deve ser um dicionário não vazio de fonte -> conexões")
    parsed: dict[str, set[str]] = {}
    for source, conns in sources.items():
        if not isinstance(conns, (list, tuple, set)):
            raise ValidationError(f"fonte {source!r} deve ser lista de conexões")
        clean: set[str] = set()
        for conn in conns:
            if isinstance(conn, dict):
                local = conn.get("local", "")
                remote = conn.get("remote", "")
                proto = conn.get("proto", conn.get("protocol", ""))
                clean.add(f"{local}->{remote}/{proto}")
            elif isinstance(conn, str) and conn.strip():
                clean.add(conn.strip())
            else:
                raise ValidationError(f"conexão inválida na fonte {source!r}: {conn!r}")
        parsed[str(source)] = clean
    all_conns = set().union(*parsed.values()) if parsed else set()
    hidden: list[dict[str, Any]] = []
    for conn in sorted(all_conns):
        seen_in = sorted(s for s, conns in parsed.items() if conn in conns)
        if len(seen_in) < len(parsed):
            hidden.append({
                "connection": conn,
                "seen_in": seen_in,
                "missing_from": sorted(s for s in parsed if s not in seen_in),
            })
    return {
        "hidden": hidden,
        "count": len(hidden),
        "total_connections": len(all_conns),
        "sources": sorted(parsed),
    }


def detect_ads_hidden_data(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Detecta dados ocultos em fluxos alternativos (ADS).

    Cada entrada traz ``path``, ``stream`` e ``size_bytes``.
    Sinaliza fluxos que não são ``$DATA`` nem ``Zone.Identifier``,
    fluxos grandes e fluxos com extensão executável.
    """
    items = _require_records(entries, "entries")
    flagged: list[dict[str, Any]] = []
    for item in items:
        path = item.get("path")
        stream = item.get("stream") or item.get("stream_name")
        size = item.get("size_bytes", item.get("size", 0))
        if not path or not stream:
            raise ValidationError("cada ADS precisa de path e stream")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValidationError("size_bytes deve ser inteiro >= 0")
        reasons: list[str] = []
        if stream not in ("$DATA", "Zone.Identifier"):
            reasons.append("non_standard_stream")
        if str(stream).lower().endswith((".exe", ".dll", ".ps1", ".bat", ".vbs", ".js", ".scr")):
            reasons.append("executable_stream")
        if size > 1024 * 1024:
            reasons.append("large_stream")
        if reasons:
            flagged.append({
                "path": str(path),
                "stream": str(stream),
                "size_bytes": size,
                "reasons": reasons,
            })
    return {"flagged": flagged, "count": len(flagged), "total_entries": len(items)}


def detect_encrypted_containers(files: list[dict[str, Any]]) -> dict[str, Any]:
    """Detecta containers criptografados por assinatura/entropia.

    Cada arquivo traz ``name``, ``size_bytes`` e, opcionalmente,
    ``entropy`` ou ``header`` (bytes iniciais). Sinaliza magics
    conhecidos (LUKS, VeraCrypt), extensões típicas e entropia
    alta (>= 7.5) em arquivos grandes sem assinatura conhecida.
    """
    items = _require_records(files, "files")
    flagged: list[dict[str, Any]] = []
    for item in items:
        name = item.get("name") or item.get("path")
        size = item.get("size_bytes", item.get("size", 0))
        if not name:
            raise ValidationError("cada arquivo precisa de name")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ValidationError("size_bytes deve ser inteiro >= 0")
        reasons: list[str] = []
        header = item.get("header")
        if isinstance(header, (bytes, bytearray)):
            for magic, label in _KNOWN_CONTAINER_MAGICS.items():
                if label and bytes(header).startswith(magic):
                    reasons.append(f"magic:{label}")
        lowered = str(name).lower()
        if lowered.endswith(_CONTAINER_EXTENSIONS):
            reasons.append("container_extension")
        entropy = item.get("entropy")
        if entropy is None and isinstance(header, (bytes, bytearray)) and len(header) >= 256:
            entropy = _shannon_entropy(bytes(header))
        if isinstance(entropy, (int, float)) and entropy >= _ENTROPY_THRESHOLD and size >= 1024 * 1024:
            reasons.append("high_entropy")
        if reasons:
            flagged.append({
                "name": str(name),
                "size_bytes": size,
                "entropy": entropy,
                "reasons": reasons,
            })
    return {"flagged": flagged, "count": len(flagged), "total_files": len(items)}


def detect_steganography_lsb(data: bytes, channels: int = 1) -> dict[str, Any]:
    """Detecta esteganografia LSB em imagens.

    Analisa os bits menos significativos dos bytes (dados de
    pixel já extraídos): payload embutido tende a deixar a
    proporção de 0/1 próxima de 50% e reduz a correlação entre
    bits vizinhos. Devolve as estatísticas e um veredito
    heurístico — indicador, não prova.
    """
    blob = data if isinstance(data, bytearray) else data
    if not isinstance(blob, bytes) or len(blob) < 64:
        raise ValidationError("data precisa de ao menos 64 bytes")
    if channels not in (1, 3, 4):
        raise ValidationError("channels deve ser 1, 3 ou 4")
    bits = [byte & 1 for byte in blob]
    ones = sum(bits)
    ratio = ones / len(bits)
    # Correlação entre bits LSB vizinhos (payload aleatório ~0).
    same = sum(1 for a, b in zip(bits, bits[1:]) if a == b)
    correlation = same / (len(bits) - 1) if len(bits) > 1 else 0.0
    suspicious = abs(ratio - 0.5) < 0.05 and correlation < 0.55
    return {
        "bytes_analyzed": len(blob),
        "lsb_one_ratio": round(ratio, 4),
        "lsb_adjacent_correlation": round(correlation, 4),
        "suspicious": suspicious,
        "verdict": "possible_lsb_payload" if suspicious else "no_lsb_anomaly",
    }


def detect_rootkit_indicators(indicators: list[dict[str, Any]]) -> dict[str, Any]:
    """Sinaliza indicadores de rootkit (hooks, arquivos ocultos).

    Cada indicador traz ``type`` (``hidden_file``,
    ``hidden_process``, ``hidden_connection``, ``kernel_hook``,
    ``ssdt_hook``, ``suspicious_module`` ou ``mismatched_view``)
    e ``detail``. Pontua por categoria e devolve severidade.
    """
    items = _require_records(indicators, "indicators")
    weights = {
        "hidden_process": 3,
        "hidden_file": 2,
        "hidden_connection": 2,
        "kernel_hook": 3,
        "ssdt_hook": 3,
        "suspicious_module": 2,
        "mismatched_view": 2,
    }
    scored: list[dict[str, Any]] = []
    total = 0
    for item in items:
        kind = item.get("type")
        if not kind:
            raise ValidationError("cada indicador precisa de type")
        weight = weights.get(str(kind), 1)
        total += weight
        scored.append({"type": str(kind), "detail": item.get("detail"), "weight": weight})
    if total >= 8:
        severity = "high"
    elif total >= 4:
        severity = "medium"
    elif total > 0:
        severity = "low"
    else:
        severity = "none"
    return {
        "indicators": scored,
        "count": len(scored),
        "score": total,
        "severity": severity,
    }


def detect_bootkit_indicators(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Sinaliza indicadores de bootkit (MBR, EFI, boot).

    Cada entrada traz ``kind`` (``mbr``, ``efi_file``,
    ``boot_entry`` ou ``secure_boot``) e detalhes. Sinaliza MBR
    com assinatura desconhecida, binários EFI fora da lista
    conhecida, entradas de boot desconhecidas e Secure Boot
    desabilitado.
    """
    items = _require_records(entries, "entries")
    flagged: list[dict[str, Any]] = []
    for item in items:
        kind = str(item.get("kind", "")).lower()
        if not kind:
            raise ValidationError("cada entrada precisa de kind")
        reasons: list[str] = []
        if kind == "mbr":
            signature = str(item.get("signature", "")).lower()
            if item.get("unknown_signature") or (signature and signature not in ("windows", "grub", "syslinux")):
                reasons.append("unknown_mbr_signature")
            if item.get("code_hash") and item.get("expected_hash") and item["code_hash"] != item["expected_hash"]:
                reasons.append("mbr_code_mismatch")
        elif kind == "efi_file":
            name = str(item.get("name", "")).lower()
            if name and not any(known in name for known in _KNOWN_BOOT_FILES):
                reasons.append("unknown_efi_binary")
            if item.get("signed") is False:
                reasons.append("unsigned_efi_binary")
        elif kind == "boot_entry":
            loader = str(item.get("loader", "")).lower()
            if loader and not any(known in loader for known in _KNOWN_BOOT_FILES):
                reasons.append("unknown_boot_loader")
        elif kind == "secure_boot":
            if item.get("enabled") is False:
                reasons.append("secure_boot_disabled")
        else:
            reasons.append("unknown_kind")
        if reasons:
            flagged.append({"kind": kind, "name": item.get("name"), "detail": item.get("detail"), "reasons": reasons})
    return {"flagged": flagged, "count": len(flagged), "total_entries": len(items)}


def detect_ld_preload(env: Any) -> dict[str, Any]:
    """Detecta LD_PRELOAD e DYLD_INSERT_LIBRARIES.

    Aceita dicionário de variáveis de ambiente ou lista de
    strings ``"VAR=valor"``. Sinaliza bibliotecas pré-carregadas
    e ``LD_LIBRARY_PATH`` apontando para diretórios graváveis
    pelo usuário.
    """
    if isinstance(env, dict):
        variables = {str(k): str(v) for k, v in env.items()}
    elif isinstance(env, (list, tuple)):
        variables = {}
        for item in env:
            if not isinstance(item, str) or "=" not in item:
                raise ValidationError("cada variável deve ser string 'NOME=valor'")
            key, _, value = item.partition("=")
            variables[key.strip()] = value.strip()
    else:
        raise ValidationError("env deve ser dicionário ou lista de 'NOME=valor'")
    flagged: list[dict[str, Any]] = []
    for var in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES"):
        value = variables.get(var)
        if value:
            flagged.append({
                "variable": var,
                "value": value,
                "reason": "preload_library",
            })
    lib_path = variables.get("LD_LIBRARY_PATH", "")
    for directory in lib_path.split(":"):
        directory = directory.strip()
        if directory in ("/tmp", "/dev/shm") or directory.startswith(("/home/", "/tmp/")):
            flagged.append({
                "variable": "LD_LIBRARY_PATH",
                "value": directory,
                "reason": "writable_library_path",
            })
    return {
        "flagged": flagged,
        "count": len(flagged),
        "ld_preload_set": "LD_PRELOAD" in variables and bool(variables["LD_PRELOAD"]),
        "dyld_insert_set": "DYLD_INSERT_LIBRARIES" in variables and bool(variables["DYLD_INSERT_LIBRARIES"]),
    }


def detect_kernel_hooks(hooks: list[dict[str, Any]]) -> dict[str, Any]:
    """Detecta hooks em tabelas do kernel.

    Cada entrada traz ``table`` (ex.: ``syscall``), ``entry``,
    ``address`` e ``expected_module``/``module``. Sinaliza
    endereços fora do módulo esperado ou com módulo desconhecido.
    """
    items = _require_records(hooks, "hooks")
    flagged: list[dict[str, Any]] = []
    for item in items:
        table = item.get("table")
        entry = item.get("entry")
        if not table or not entry:
            raise ValidationError("cada hook precisa de table e entry")
        address = item.get("address")
        module = item.get("module")
        expected = item.get("expected_module")
        reasons: list[str] = []
        if expected and module and str(module) != str(expected):
            reasons.append("module_mismatch")
        if expected and not module:
            reasons.append("unknown_module")
        if isinstance(address, int) and address == 0:
            reasons.append("null_address")
        if reasons:
            flagged.append({
                "table": str(table),
                "entry": str(entry),
                "address": address,
                "module": module,
                "expected_module": expected,
                "reasons": reasons,
            })
    return {"flagged": flagged, "count": len(flagged), "total_hooks": len(items)}
