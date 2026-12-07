"""Registro do Windows — lote D05 (grupo D).

Parsers offline e somente leitura de exports do Registro do Windows
(formato ``.reg`` de ``reg export``) e de exports de texto do
``netsh`` fornecidos pelo operador: programas instalados, MUICache,
TypedPaths, WordWheelQuery, RecentDocs, MRU de diálogos Abrir/Salvar,
MountPoints2, perfis de rede e Wi-Fi, fusos horários, TypedURLs,
classes de dispositivo, USBSTOR e operações de renome pendentes.

Limitação LGPD: este módulo só normaliza artefatos já coletados pelo
próprio operador em hosts sob sua responsabilidade. O Registro
contém dados pessoais (documentos recentes, termos pesquisados,
redes conhecidas, dispositivos USB); nada aqui busca dados de
terceiros, nada sai do host e nada serve para doxxing. As senhas de
Wi-Fi, quando presentes no export, nunca são devolvidas — apenas se
existe uma chave salva. As funções recebem texto já exportado —
nenhuma lê arquivo do disco por conta própria e nenhuma faz rede.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

_MAX_TEXT = 50_000_000
_MAX_LINES = 200_000


def _require_text(text: Any, what: str) -> str:
    """Valida que a entrada é texto não vazio e dentro do limite."""
    if not isinstance(text, str):
        raise ValidationError(f"{what} precisa ser texto")
    if not text.strip():
        raise ValidationError(f"{what} está vazio")
    if len(text) > _MAX_TEXT:
        raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} caracteres")
    return text


def _lines(text: str) -> list[str]:
    """Divide o texto em linhas, respeitando o limite de linhas."""
    lines = text.splitlines()
    if len(lines) > _MAX_LINES:
        raise ValidationError(f"o texto excede o limite de {_MAX_LINES} linhas")
    return lines


def _hex_to_bytes(hex_text: str) -> bytes:
    """Converte ``41,00,00,00`` em bytes."""
    parts = [p.strip() for p in hex_text.split(",") if p.strip()]
    try:
        return bytes(int(p, 16) for p in parts)
    except ValueError as exc:
        raise ValidationError(f"valor hexadecimal inválido: {hex_text!r}") from exc


def _utf16le_text(raw: bytes) -> str:
    """Decodifica UTF-16LE removendo NULs finais."""
    try:
        text = raw.decode("utf-16-le", errors="ignore")
    except UnicodeDecodeError:
        return ""
    return text.rstrip("\x00")


def _multi_sz(raw: bytes) -> list[str]:
    """Decodifica um REG_MULTI_SZ em lista de strings."""
    text = _utf16le_text(raw)
    return [part for part in text.split("\x00") if part]


def _filetime_to_iso(raw: bytes) -> str | None:
    """Converte FILETIME (8 bytes LE) para ISO 8601 UTC."""
    if len(raw) < 8:
        return None
    value = int.from_bytes(raw[:8], "little")
    if value == 0:
        return None
    epoch_seconds = (value - 116444736000000000) / 10_000_000
    try:
        return datetime.fromtimestamp(epoch_seconds, timezone.utc).isoformat().replace("+00:00", "Z")
    except (ValueError, OverflowError, OSError):
        return None


def _strings_from_bytes(raw: bytes) -> list[str]:
    """Extrai strings ASCII e UTF-16LE de um valor binário."""
    found: list[str] = []
    ascii_run: list[str] = []
    for byte in raw:
        if 32 <= byte < 127:
            ascii_run.append(chr(byte))
        else:
            if len(ascii_run) >= 4:
                found.append("".join(ascii_run))
            ascii_run = []
    if len(ascii_run) >= 4:
        found.append("".join(ascii_run))
    text = _utf16le_text(raw)
    for part in text.split("\x00"):
        cleaned = part.strip()
        if len(cleaned) >= 4 and cleaned not in found:
            found.append(cleaned)
    return found


def _parse_reg_value(raw: str) -> tuple[str, Any]:
    """Interpreta um valor de .reg: devolve (tipo, valor)."""
    raw = raw.strip()
    if raw.startswith('"'):
        string_match = re.match(r'^"((?:[^"\\]|\\.)*)"', raw)
        if not string_match:
            raise ValidationError(f"string de registro inválida: {raw!r}")
        value = string_match.group(1)
        value = value.replace('\\"', '"').replace("\\\\", "\\")
        return "sz", value
    if raw.startswith("dword:"):
        try:
            return "dword", int(raw[len("dword:"):], 16)
        except ValueError as exc:
            raise ValidationError(f"dword inválido: {raw!r}") from exc
    if raw.startswith("qword:"):
        try:
            return "qword", int(raw[len("qword:"):], 16)
        except ValueError as exc:
            raise ValidationError(f"qword inválido: {raw!r}") from exc
    hex_match = re.match(r"^hex(?:\((\w+)\))?:(.*)$", raw, re.DOTALL)
    if hex_match:
        kind = hex_match.group(1)
        payload = _hex_to_bytes(hex_match.group(2))
        if kind == "2":
            return "expand_sz", _utf16le_text(payload)
        if kind == "7":
            return "multi_sz", _multi_sz(payload)
        if kind == "b":
            return "qword", int.from_bytes(payload[:8], "little") if len(payload) >= 8 else 0
        return "binary", payload
    if raw == "-":
        return "deleted", None
    raise ValidationError(f"valor de registro não reconhecido: {raw!r}")


def _parse_reg_export(text: str) -> dict[str, dict[str, tuple[str, Any]]]:
    """Interpreta um arquivo .reg em {caminho: {nome: (tipo, valor)}}.

    Suporta o cabeçalho ``Windows Registry Editor Version 5.00``,
    seções ``[CHAVE]``, valores padrão (``@=``), strings, dword,
    qword, hex (binário), hex(2) (expand_sz) e hex(7) (multi_sz),
    e continuação de linha com ``\\`` no fim. Linhas fora de uma
    seção são ignoradas.
    """
    text = _require_text(text, "o export do Registro")
    registry: dict[str, dict[str, tuple[str, Any]]] = {}
    current_key: str | None = None
    logical_lines: list[str] = []
    buffer = ""
    for line in _lines(text):
        if line.rstrip().endswith("\\") and not line.strip().startswith("["):
            buffer += line.rstrip()[:-1]
            continue
        logical_lines.append(buffer + line)
        buffer = ""
    if buffer:
        logical_lines.append(buffer)
    for line in logical_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(";"):
            continue
        if stripped.lower().startswith("windows registry editor"):
            continue
        key_match = re.match(r"^\[(.+)\]$", stripped)
        if key_match:
            current_key = key_match.group(1)
            registry.setdefault(current_key, {})
            continue
        if current_key is None or "=" not in stripped:
            continue
        if stripped.startswith("@="):
            name = "@"
            raw_value = stripped[2:]
        else:
            name_match = re.match(r'^"((?:[^"\\]|\\.)*)"=(.*)$', stripped, re.DOTALL)
            if not name_match:
                continue
            name = name_match.group(1).replace('\\"', '"').replace("\\\\", "\\")
            raw_value = name_match.group(2)
        try:
            registry[current_key][name] = _parse_reg_value(raw_value)
        except ValidationError:
            continue
    return registry


def _value(registry: dict[str, dict[str, tuple[str, Any]]], key: str, name: str) -> Any:
    """Devolve o valor de um nome numa chave, ou None."""
    entry = registry.get(key, {}).get(name)
    return entry[1] if entry else None


def _keys_with(registry: dict[str, dict[str, tuple[str, Any]]], fragment: str) -> list[str]:
    """Devolve as chaves cujo caminho contém o fragmento."""
    return [key for key in registry if fragment.lower() in key.lower()]


# ---------------------------------------------------------------------------
# Programas e execução


def parse_uninstall_inventory(text: str) -> dict[str, Any]:
    """Inventaria programas instalados via chaves Uninstall.

    Percorre as chaves ``...\\Uninstall\\<nome>`` (incluindo
    ``Wow6432Node``) e devolve, por programa, nome de exibição,
    versão, editor, data de instalação (``yyyymmdd`` convertida
    para ``aaaa-mm-dd``), local de instalação e comando de
    desinstalação. Entradas sem ``DisplayName`` são ignoradas.
    """
    registry = _parse_reg_export(text)
    programs: list[dict[str, Any]] = []
    for key in _keys_with(registry, "\\Uninstall\\"):
        name = _value(registry, key, "DisplayName")
        if not name:
            continue
        install_date = _value(registry, key, "InstallDate")
        install_iso: str | None = None
        if isinstance(install_date, str) and re.match(r"^\d{8}$", install_date):
            install_iso = (
                f"{install_date[0:4]}-{install_date[4:6]}-{install_date[6:8]}"
            )
        programs.append({
            "name": name,
            "version": _value(registry, key, "DisplayVersion"),
            "publisher": _value(registry, key, "Publisher"),
            "install_date": install_iso,
            "install_location": _value(registry, key, "InstallLocation"),
            "uninstall_string": _value(registry, key, "UninstallString"),
            "key": key,
        })
    programs.sort(key=lambda p: str(p["name"]).lower())
    return {"programs": programs, "program_count": len(programs)}


def parse_muicache_entries(text: str) -> dict[str, Any]:
    """Lista executáveis já rodados via MUICache.

    Percorre as chaves ``...\\Shell\\MuiCache``: cada valor tem
    como nome o caminho do executável e como valor o nome amigável
    do aplicativo. Devolve caminho e nome do aplicativo.
    """
    registry = _parse_reg_export(text)
    entries: list[dict[str, Any]] = []
    for key in _keys_with(registry, "MuiCache"):
        for name, (_kind, value) in sorted(registry[key].items()):
            if not name or name == "@":
                continue
            entries.append({
                "path": name,
                "application_name": value if isinstance(value, str) else None,
            })
    return {"entries": entries, "entry_count": len(entries)}


def parse_typed_paths(text: str) -> dict[str, Any]:
    """Extrai caminhos digitados no Explorer (TypedPaths).

    Lê a chave ``...\\Explorer\\TypedPaths``: valores ``url1``,
    ``url2``, ... em ordem numérica. Devolve os caminhos na ordem
    em que foram digitados.
    """
    registry = _parse_reg_export(text)
    paths: list[str] = []
    for key in _keys_with(registry, "Explorer\\TypedPaths"):
        numbered: list[tuple[int, str]] = []
        for name, (_kind, value) in registry[key].items():
            match = re.match(r"^url(\d+)$", name, re.IGNORECASE)
            if match and isinstance(value, str):
                numbered.append((int(match.group(1)), value))
        numbered.sort()
        paths.extend(value for _index, value in numbered)
    return {"paths": paths, "path_count": len(paths)}


def parse_wordwheel_query(text: str) -> dict[str, Any]:
    """Extrai termos pesquisados no Explorer (WordWheelQuery).

    Lê a chave ``...\\Explorer\\WordWheelQuery``: valores ``0``,
    ``1``, ... em binário UTF-16LE com o termo pesquisado. Devolve
    os termos em ordem.
    """
    registry = _parse_reg_export(text)
    terms: list[str] = []
    for key in _keys_with(registry, "Explorer\\WordWheelQuery"):
        numbered: list[tuple[int, str]] = []
        for name, (kind, value) in registry[key].items():
            if not name.isdigit():
                continue
            if kind == "binary" and isinstance(value, bytes):
                decoded = _utf16le_text(value)
            elif isinstance(value, str):
                decoded = value
            else:
                continue
            if decoded:
                numbered.append((int(name), decoded))
        numbered.sort()
        terms.extend(term for _index, term in numbered)
    return {"terms": terms, "term_count": len(terms)}


# ---------------------------------------------------------------------------
# Documentos recentes e diálogos


def _filename_from_binary(value: Any) -> str | None:
    """Extrai o nome de arquivo mais plausível de um valor binário."""
    if isinstance(value, str):
        return value or None
    if not isinstance(value, bytes):
        return None
    candidates = _strings_from_bytes(value)
    with_dot = [c for c in candidates if "." in c and not c.startswith(" ")]
    if with_dot:
        return max(with_dot, key=len)
    return candidates[-1] if candidates else None


def parse_recent_docs(text: str) -> dict[str, Any]:
    """Lista documentos recentes por extensão (RecentDocs).

    Percorre ``...\\Explorer\\RecentDocs`` e suas subchaves por
    extensão (``.txt``, ``.pdf``...): cada valor numerado é binário
    e contém o nome do arquivo em UTF-16LE. Devolve os documentos
    com extensão, nome e a chave de origem.
    """
    registry = _parse_reg_export(text)
    documents: list[dict[str, Any]] = []
    for key in _keys_with(registry, "Explorer\\RecentDocs"):
        suffix = key.rsplit("RecentDocs", 1)[-1].lstrip("\\")
        extension = suffix if suffix.startswith(".") else None
        for name, (_kind, value) in registry[key].items():
            if name.lower() == "mrulistex":
                continue
            filename = _filename_from_binary(value)
            if not filename:
                continue
            ext = extension
            if ext is None:
                dot = filename.rfind(".")
                ext = filename[dot:] if dot > 0 else None
            documents.append({
                "name": filename,
                "extension": ext,
                "key": key,
            })
    return {"documents": documents, "document_count": len(documents)}


def parse_open_save_mru(text: str) -> dict[str, Any]:
    """Lista arquivos abertos/salvos recentemente (OpenSavePidlMRU).

    Percorre ``...\\ComDlg32\\OpenSavePidlMRU`` e suas subchaves
    por extensão: cada valor binário (PIDL) contém o caminho do
    arquivo. Devolve extensão, caminho e chave de origem.
    """
    registry = _parse_reg_export(text)
    entries: list[dict[str, Any]] = []
    for key in _keys_with(registry, "ComDlg32\\OpenSavePidlMRU"):
        suffix = key.rsplit("OpenSavePidlMRU", 1)[-1].lstrip("\\")
        extension = suffix if suffix.startswith(".") else None
        for name, (_kind, value) in registry[key].items():
            if name.lower() == "mrulistex":
                continue
            path = _filename_from_binary(value)
            if not path:
                continue
            entries.append({
                "name": name,
                "path": path,
                "extension": extension,
                "key": key,
            })
    return {"entries": entries, "entry_count": len(entries)}


def parse_comdlg32_mru(text: str) -> dict[str, Any]:
    """Lista MRU de diálogos Abrir/Salvar (ComDlg32).

    Percorre ``LastVisitedPidlMRU`` (o valor tem o nome do
    executável e o binário traz o último caminho visitado por ele)
    e ``OpenSavePidlMRU``. Devolve a origem (``last_visited`` ou
    ``open_save``), o nome e o caminho.
    """
    registry = _parse_reg_export(text)
    entries: list[dict[str, Any]] = []
    for key in _keys_with(registry, "ComDlg32\\LastVisitedPidlMRU"):
        for name, (_kind, value) in registry[key].items():
            if name.lower() == "mrulistex":
                continue
            path = _filename_from_binary(value)
            entries.append({
                "source": "last_visited",
                "name": name,
                "path": path,
                "key": key,
            })
    for key in _keys_with(registry, "ComDlg32\\OpenSavePidlMRU"):
        suffix = key.rsplit("OpenSavePidlMRU", 1)[-1].lstrip("\\")
        for name, (_kind, value) in registry[key].items():
            if name.lower() == "mrulistex":
                continue
            path = _filename_from_binary(value)
            entries.append({
                "source": "open_save",
                "name": name,
                "path": path,
                "extension": suffix if suffix.startswith(".") else None,
                "key": key,
            })
    return {"entries": entries, "entry_count": len(entries)}


def parse_mountpoints2(text: str) -> dict[str, Any]:
    """Lista dispositivos montados e letras de unidade (MountPoints2).

    Percorre ``...\\Explorer\\MountPoints2``: cada subchave é um
    GUID de volume, uma letra de unidade (``C``) ou um caminho UNC
    (``##servidor#compartilhamento``). Valores ``_LabelFromReg`` e
    ``_CommentFromReg`` trazem o rótulo do volume.
    """
    registry = _parse_reg_export(text)
    mounts: list[dict[str, Any]] = []
    for key in _keys_with(registry, "Explorer\\MountPoints2\\"):
        suffix = key.rsplit("MountPoints2\\", 1)[-1]
        if not suffix or "\\" in suffix:
            continue
        if re.match(r"^\{[0-9a-fA-F-]+\}$", suffix):
            kind = "volume_guid"
        elif re.match(r"^[A-Za-z]$", suffix):
            kind = "drive_letter"
        elif suffix.startswith("##"):
            kind = "unc"
        else:
            kind = "other"
        mounts.append({
            "key": suffix,
            "kind": kind,
            "label": _value(registry, key, "_LabelFromReg"),
            "comment": _value(registry, key, "_CommentFromReg"),
        })
    return {"mounts": mounts, "mount_count": len(mounts)}


# ---------------------------------------------------------------------------
# Rede, Wi-Fi e sistema


def parse_network_profiles(text: str) -> dict[str, Any]:
    """Lista perfis de rede conhecidos (NetworkList).

    Percorre ``...\\NetworkList\\Profiles\\{GUID}``: ``ProfileName``,
    ``Description``, ``DateCreated`` e ``DateLastConnected``
    (FILETIME), ``Managed`` e ``Category`` (0 = pública, 1 =
    privada, 2 = domínio). Devolve os perfis com primeiro e último
    uso em ISO 8601.
    """
    registry = _parse_reg_export(text)
    categories = {0: "public", 1: "private", 2: "domain"}
    profiles: list[dict[str, Any]] = []
    for key in _keys_with(registry, "NetworkList\\Profiles\\"):
        guid = key.rsplit("\\", 1)[-1]
        if not re.match(r"^\{[0-9a-fA-F-]+\}$", guid):
            continue
        created_raw = registry[key].get("DateCreated", (None, None))[1]
        last_raw = registry[key].get("DateLastConnected", (None, None))[1]
        category = _value(registry, key, "Category")
        profiles.append({
            "guid": guid,
            "name": _value(registry, key, "ProfileName"),
            "description": _value(registry, key, "Description"),
            "date_created": _filetime_to_iso(created_raw) if isinstance(created_raw, bytes) else None,
            "date_last_connected": _filetime_to_iso(last_raw) if isinstance(last_raw, bytes) else None,
            "managed": bool(_value(registry, key, "Managed")),
            "category": categories.get(category, category) if isinstance(category, int) else category,
        })
    return {"profiles": profiles, "profile_count": len(profiles)}


def parse_wlan_profiles(text: str) -> dict[str, Any]:
    """Lista perfis Wi-Fi com SSID, segurança e data de conexão.

    Interpreta a saída de ``netsh wlan show profiles`` (lista de
    perfis) e de ``netsh wlan show profile name="..." key=clear``
    (detalhes: SSID, autenticação, cifra e presença de chave). Os
    rótulos em português e em inglês são aceitos. O conteúdo da
    chave nunca é devolvido — apenas ``has_key`` indica se há uma
    chave salva.
    """
    text = _require_text(text, "os perfis WLAN")
    profiles: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None

    def flush() -> None:
        nonlocal current
        if current is not None and current not in profiles:
            profiles.append(current)
        current = None

    list_labels = ("Perfil de usuário", "All User Profile", "User Profile")
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        listed = False
        for label in list_labels:
            if stripped.startswith(label) and ":" in stripped:
                ssid = stripped.split(":", 1)[1].strip()
                if ssid:
                    flush()
                    current = {
                        "ssid": ssid,
                        "authentication": None,
                        "cipher": None,
                        "has_key": False,
                        "connection": None,
                    }
                    listed = True
                break
        if listed:
            continue
        # Cabeçalho de detalhe ("Perfil <SSID> no computador"):
        # aponta o perfil corrente para o SSID correspondente,
        # criando-o se a lista não o trouxe.
        header_match = re.match(
            r"^(?:Perfil|Profile)\s+(.+?)\s+(?:no computador|on interface)\b.*$",
            stripped,
            re.IGNORECASE,
        )
        if header_match:
            ssid = header_match.group(1).strip().rstrip(":")
            flush()
            existing = next((p for p in profiles if p["ssid"] == ssid), None)
            if existing is not None:
                current = existing
            else:
                current = {
                    "ssid": ssid,
                    "authentication": None,
                    "cipher": None,
                    "has_key": False,
                    "connection": None,
                }
            continue
        if ":" in stripped:
            key, value = stripped.split(":", 1)
            key = key.strip().lower()
            value = value.strip()
            if current is None:
                continue
            if key in ("ssid", "nome ssid"):
                current["ssid"] = value
            elif key in ("autenticação", "authentication"):
                current["authentication"] = value
            elif key in ("cifra", "cipher"):
                current["cipher"] = value
            elif key in ("conteúdo da chave", "key content"):
                current["has_key"] = bool(value)
            elif key in ("tipo de conexão", "connection type"):
                current["connection"] = value
    flush()
    return {"profiles": profiles, "profile_count": len(profiles)}


def parse_timezone_history(text: str) -> dict[str, Any]:
    """Reconstrói histórico de fusos horários configurados.

    Lê as chaves ``...\\Control\\TimeZoneInformation`` de todos os
    ControlSets presentes no export: ``TimeZoneKeyName``,
    ``StandardName``, ``DaylightName``, ``Bias``,
    ``ActiveTimeBias`` e ``DynamicDaylightTimeDisabled``. O
    primeiro ControlSet é o fuso atual; os demais entram no
    histórico.
    """
    registry = _parse_reg_export(text)
    entries: list[dict[str, Any]] = []
    for key in _keys_with(registry, "Control\\TimeZoneInformation"):
        entries.append({
            "key": key,
            "timezone_key_name": _value(registry, key, "TimeZoneKeyName"),
            "standard_name": _value(registry, key, "StandardName"),
            "daylight_name": _value(registry, key, "DaylightName"),
            "bias_minutes": _value(registry, key, "Bias"),
            "active_time_bias_minutes": _value(registry, key, "ActiveTimeBias"),
            "dynamic_daylight_disabled": bool(_value(registry, key, "DynamicDaylightTimeDisabled")),
        })
    entries.sort(key=lambda e: e["key"])
    current = entries[0] if entries else None
    seen: list[str] = []
    for entry in entries:
        name = entry["timezone_key_name"]
        if name and name not in seen:
            seen.append(name)
    return {
        "current": current,
        "history": entries,
        "history_count": len(entries),
        "timezone_names": seen,
    }


def parse_typed_urls(text: str) -> dict[str, Any]:
    """Lista URLs digitadas no IE/Edge legado (TypedURLs).

    Lê a chave ``...\\Internet Explorer\\TypedURLs``: valores
    ``url1``, ``url2``, ... em ordem numérica. Devolve as URLs na
    ordem em que foram digitadas.
    """
    registry = _parse_reg_export(text)
    urls: list[str] = []
    for key in _keys_with(registry, "Internet Explorer\\TypedURLs"):
        numbered: list[tuple[int, str]] = []
        for name, (_kind, value) in registry[key].items():
            match = re.match(r"^url(\d+)$", name, re.IGNORECASE)
            if match and isinstance(value, str):
                numbered.append((int(match.group(1)), value))
        numbered.sort()
        urls.extend(value for _index, value in numbered)
    return {"urls": urls, "url_count": len(urls)}


def parse_device_classes(text: str) -> dict[str, Any]:
    """Inventaria classes de dispositivos e drivers associados.

    Percorre ``...\\Control\\Class\\{GUID}``: ``Class``,
    ``ClassDesc`` e as subchaves numeradas (``0000``, ``0001``...)
    com ``DriverDesc``, ``ProviderName``, ``DriverVersion`` e
    ``DriverDate``. Devolve as classes com seus dispositivos.
    """
    registry = _parse_reg_export(text)
    classes: list[dict[str, Any]] = []
    for key in _keys_with(registry, "Control\\Class\\{"):
        suffix = key.rsplit("Control\\Class\\", 1)[-1]
        if "\\" in suffix:
            continue
        devices: list[dict[str, Any]] = []
        for subkey in sorted(registry):
            if not subkey.startswith(key + "\\"):
                continue
            leaf = subkey.rsplit("\\", 1)[-1]
            if not re.match(r"^\d{4}$", leaf):
                continue
            devices.append({
                "instance": leaf,
                "driver_desc": _value(registry, subkey, "DriverDesc"),
                "provider": _value(registry, subkey, "ProviderName"),
                "driver_version": _value(registry, subkey, "DriverVersion"),
                "driver_date": _value(registry, subkey, "DriverDate"),
            })
        classes.append({
            "guid": suffix,
            "class": _value(registry, key, "Class"),
            "class_desc": _value(registry, key, "ClassDesc"),
            "devices": devices,
            "device_count": len(devices),
        })
    return {"classes": classes, "class_count": len(classes)}


def parse_usb_stor_details(text: str) -> dict[str, Any]:
    """Detalha dispositivos USBSTOR com serial e fabricante.

    Percorre ``...\\Enum\\USBSTOR\\Disk&Ven_<fab>&Prod_<prod>
    &Rev_<rev>\\<serial>``: o caminho traz fabricante, produto,
    revisão e serial; os valores trazem ``FriendlyName``,
    ``DeviceDesc``, ``Service`` e ``ClassGUID``. Devolve um
    dispositivo por serial.
    """
    registry = _parse_reg_export(text)
    devices: list[dict[str, Any]] = []
    for key in _keys_with(registry, "Enum\\USBSTOR\\"):
        tail = key.rsplit("Enum\\USBSTOR\\", 1)[-1]
        parts = tail.split("\\")
        if len(parts) != 2:
            continue
        device_part, serial = parts
        match = re.match(
            r"^Disk&Ven_([^&]*)&Prod_([^&]*)&Rev_([^&]*)$", device_part
        )
        if not match:
            continue
        devices.append({
            "vendor": match.group(1).replace("_", " ").strip(),
            "product": match.group(2).replace("_", " ").strip(),
            "revision": match.group(3),
            "serial": serial,
            "friendly_name": _value(registry, key, "FriendlyName"),
            "device_desc": _value(registry, key, "DeviceDesc"),
            "service": _value(registry, key, "Service"),
            "class_guid": _value(registry, key, "ClassGUID"),
        })
    return {"devices": devices, "device_count": len(devices)}


def parse_pending_rename_operations(text: str) -> dict[str, Any]:
    """Lista operações de renomear/excluir pendentes para o boot.

    Lê ``PendingFileRenameOperations`` em
    ``...\\Control\\Session Manager`` (REG_MULTI_SZ): as entradas
    vêm em pares (origem, destino); destino vazio significa
    exclusão. O prefixo ``\\??\\`` é removido dos caminhos.
    """
    registry = _parse_reg_export(text)
    operations: list[dict[str, Any]] = []
    for key in _keys_with(registry, "Control\\Session Manager"):
        entry = registry[key].get("PendingFileRenameOperations")
        if not entry:
            continue
        _kind, value = entry
        if isinstance(value, list):
            items = value
        elif isinstance(value, str):
            items = [value]
        elif isinstance(value, bytes):
            items = _multi_sz(value)
        else:
            continue
        index = 0
        while index < len(items):
            source = items[index].replace("\\??\\", "")
            target = items[index + 1].replace("\\??\\", "") if index + 1 < len(items) else ""
            operations.append({
                "source": source,
                "target": target or None,
                "action": "delete" if not target else "rename",
            })
            index += 2
    return {"operations": operations, "operation_count": len(operations)}


__all__ = [
    "parse_uninstall_inventory",
    "parse_muicache_entries",
    "parse_typed_paths",
    "parse_wordwheel_query",
    "parse_recent_docs",
    "parse_open_save_mru",
    "parse_comdlg32_mru",
    "parse_mountpoints2",
    "parse_network_profiles",
    "parse_wlan_profiles",
    "parse_timezone_history",
    "parse_typed_urls",
    "parse_device_classes",
    "parse_usb_stor_details",
    "parse_pending_rename_operations",
]
