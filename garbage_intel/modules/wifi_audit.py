"""Auditoria offline de Wi-Fi (grupo H, lote H03) — candidatas.

Lê exports já fornecidos pelo operador: ``iw dev scan``, perfis do
NetworkManager, ``wpa_supplicant.conf``, ``hostapd.conf``, CSV de
levantamento e inventário de estações. Detecta APs invasores/evil twin,
audita segurança, canais, PMF, WPS, isolamento e higiene de redes salvas.

Tudo aqui é offline e só biblioteca padrão: nenhuma função faz requisição
de rede nem executa conteúdo de entrada. A entrada nunca é mutada.

Segurança de segredos: senhas (PSK) e certificados nunca aparecem na
saída — no máximo um booleano ``has_psk``/``has_ca_cert``.

Limitação LGPD: este módulo só analisa exports da própria rede do
operador, já fornecidos por ele. BSSIDs e SSIDs aqui são identificadores
de infraestrutura; não há correlação com pessoas nem doxxing.
"""

from __future__ import annotations

import configparser
import csv
import io
import re
from collections import Counter, defaultdict
from typing import Any, Iterable

from ..errors import ValidationError

__all__ = [
    "parse_iw_scan_export",
    "parse_nm_wifi_profiles",
    "parse_wpa_supplicant_config",
    "parse_hostapd_config_audit",
    "parse_wifi_survey_csv",
    "rogue_ap_detect",
    "evil_twin_indicator",
    "wifi_channel_utilization_report",
    "wifi_channel_overlap_audit",
    "wifi_security_census",
    "wifi_open_network_report",
    "wifi_pmf_audit",
    "wifi_wps_status_audit",
    "wifi_guest_isolation_audit",
    "wifi_bssid_history_report",
    "wifi_signal_heatmap",
    "wifi_client_inventory",
    "wifi_deauth_detect",
    "wifi_hidden_ssid_report",
    "wifi_known_network_hygiene",
    "wifi_enterprise_config_audit",
    "wifi_band_steering_audit",
    "wifi_tx_power_audit",
    "wifi_mac_filter_audit",
    "wifi_captive_portal_detect",
]

_MAX_TEXT = 5 * 1024 * 1024
_MAX_NETWORKS = 20_000
_MAX_PROFILES = 10_000
_BSSID_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
_CHANNEL_24 = (1, 6, 11)
_SECURITY_RANK = {"open": 0, "WEP": 1, "WPA": 2, "WPA2": 3, "WPA2/WPA3": 4, "WPA3": 5}


def _clean(text: Any, limit: int = 4096) -> str:
    """Texto sem caracteres de controle, cortado em ``limit``."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(text or ""))[:limit]


def _require_text(source: Any, name: str = "source") -> str:
    """Texto de entrada (str ou bytes) com limite de tamanho."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)
        if len(data) > _MAX_TEXT:
            raise ValidationError(f"{name} too large: max {_MAX_TEXT} bytes")
        return data.decode("utf-8", "replace")
    if isinstance(source, str):
        if len(source.encode("utf-8", "replace")) > _MAX_TEXT:
            raise ValidationError(f"{name} too large: max {_MAX_TEXT} bytes")
        return source
    raise TypeError(f"{name} must be str or bytes")


def _to_int(value: Any) -> int | None:
    """Inteiro de ``value`` ou None quando não for número."""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _to_float(value: Any) -> float | None:
    """Float de ``value`` ou None quando não for número."""
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def _norm_bssid(value: Any) -> str:
    """BSSID em maiúsculas ou string vazia quando inválido."""
    text = str(value or "").strip().upper()
    return text if _BSSID_RE.match(text) else ""


def _band_of(freq_mhz: int | None, channel: int | None) -> str:
    """Banda (2.4GHz/5GHz/6GHz) a partir da frequência ou do canal."""
    if freq_mhz:
        if freq_mhz < 3000:
            return "2.4GHz"
        if freq_mhz < 6000:
            return "5GHz"
        return "6GHz"
    if channel:
        if channel <= 14:
            return "2.4GHz"
        return "5GHz"
    return ""


def _channel_of(freq_mhz: int | None) -> int | None:
    """Canal a partir da frequência (2.4/5 GHz)."""
    if not freq_mhz:
        return None
    if 2412 <= freq_mhz <= 2472:
        return (freq_mhz - 2407) // 5
    if freq_mhz == 2484:
        return 14
    if 5180 <= freq_mhz <= 5825:
        return (freq_mhz - 5000) // 5
    return None


def _classify_security(key_mgmt: Iterable[str], ciphers: Iterable[str],
                       privacy: bool, has_rsn: bool, has_wpa: bool) -> str:
    """Classe de segurança a partir de key-mgmt/cifras/RSN/WPA."""
    mgmt = {str(m).upper() for m in key_mgmt}
    if "SAE" in mgmt and "PSK" in mgmt:
        return "WPA2/WPA3"
    if "SAE" in mgmt:
        return "WPA3"
    if "PSK" in mgmt and has_rsn:
        return "WPA2"
    if "PSK" in mgmt and has_wpa:
        return "WPA"
    if "PSK" in mgmt:
        return "WPA2"
    if "WEP" in mgmt or ("TKIP" in {str(c).upper() for c in ciphers} and not has_rsn):
        return "WEP"
    if privacy:
        return "WEP"
    return "open"


def _network_record(**overrides: Any) -> dict[str, Any]:
    """Registro de rede com defaults; ``overrides`` preenchem os campos."""
    record: dict[str, Any] = {
        "bssid": "", "ssid": "", "ssid_hidden": False, "frequency_mhz": None,
        "channel": None, "band": "", "signal_dbm": None, "security": "open",
        "ciphers": [], "key_mgmt": [], "pmf": "unknown", "wps": False,
        "vendor": "",
    }
    record.update(overrides)
    return record


def _networks_of(source: Any) -> list[dict[str, Any]]:
    """Redes de qualquer forma aceita: lista de dicts ou export ``iw``."""
    if isinstance(source, list):
        if not all(isinstance(item, dict) for item in source):
            raise TypeError("networks must be a list of dicts")
        if len(source) > _MAX_NETWORKS:
            raise ValidationError(f"too many networks: max {_MAX_NETWORKS}")
        return [dict(item) for item in source]
    if isinstance(source, dict):
        networks = source.get("networks")
        if isinstance(networks, list) and all(isinstance(n, dict) for n in networks):
            return [dict(n) for n in networks]
        raise ValidationError("scan dict must contain a 'networks' list of dicts")
    text = _require_text(source)
    if "BSS " in text:
        return parse_iw_scan_export(text)["networks"]
    if "bssid" in text.lower() and "," in text:
        return parse_wifi_survey_csv(text)["networks"]
    raise ValidationError("unrecognized Wi-Fi export: expected 'iw scan' text or a networks list")


def _own_networks(networks: list[dict[str, Any]],
                  own_ssids: Iterable[str] | None) -> list[dict[str, Any]]:
    """Filtra redes próprias por SSID, ou devolve todas quando sem filtro."""
    if own_ssids is None:
        return networks
    wanted = {str(s) for s in own_ssids}
    return [n for n in networks if str(n.get("ssid", "") or "") in wanted]


# ---------------------------------------------------------------------------
# Parsers de export
# ---------------------------------------------------------------------------

def parse_iw_scan_export(source: Any) -> dict[str, Any]:
    """Lê export de ``iw dev scan`` e inventaria redes visíveis.

    Aceita texto ou bytes. Extrai BSSID, SSID, frequência/canal, sinal,
    cifras RSN/WPA, key-mgmt, PMF (MFP) e WPS de cada BSS.
    """
    text = _require_text(source, "iw scan export")
    networks: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    in_rsn = in_wpa = False

    def flush() -> None:
        nonlocal current
        if current is not None:
            freq = current["frequency_mhz"]
            if current["channel"] is None:
                current["channel"] = _channel_of(freq)
            current["band"] = _band_of(freq, current["channel"])
            current["security"] = _classify_security(
                current["key_mgmt"], current["ciphers"],
                current.pop("_privacy", False),
                current.pop("_has_rsn", False), current.pop("_has_wpa", False))
            current["ciphers"] = sorted(set(current["ciphers"]))
            current["key_mgmt"] = sorted(set(current["key_mgmt"]))
            networks.append(current)
            current = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip("\n")
        bss = re.match(r"^BSS\s+([0-9A-Fa-f:]{17})", line)
        if bss:
            flush()
            current = _network_record(bssid=bss.group(1).upper())
            current["_privacy"] = False
            current["_has_rsn"] = False
            current["_has_wpa"] = False
            in_rsn = in_wpa = False
            continue
        if current is None:
            continue
        stripped = line.strip()
        if stripped.startswith("freq:"):
            current["frequency_mhz"] = _to_int(stripped.split(":", 1)[1])
        elif stripped.startswith("signal:"):
            current["signal_dbm"] = _to_float(
                stripped.split(":", 1)[1].replace("dBm", ""))
        elif stripped.startswith("SSID:"):
            ssid = stripped[5:].strip()
            current["ssid"] = ssid
            current["ssid_hidden"] = ssid in ("", "\\x00" * 8) or set(ssid) <= {"\x00"}
        elif stripped.startswith("DS Parameter set: channel"):
            current["channel"] = _to_int(stripped.rsplit(" ", 1)[-1])
        elif stripped.startswith("capability:"):
            current["_privacy"] = "Privacy" in stripped
        elif stripped.startswith("RSN:"):
            in_rsn, in_wpa = True, False
            current["_has_rsn"] = True
        elif stripped.startswith("WPA:"):
            in_wpa, in_rsn = True, False
            current["_has_wpa"] = True
        elif stripped.startswith("WPS:"):
            current["wps"] = True
            in_rsn = in_wpa = False
        elif stripped.startswith("* Group cipher:"):
            current["ciphers"].append(stripped.split(":", 1)[1].strip())
        elif stripped.startswith("* Pairwise ciphers:"):
            for cipher in stripped.split(":", 1)[1].split():
                current["ciphers"].append(cipher.strip())
        elif stripped.startswith("* Authentication suites:"):
            for suite in stripped.split(":", 1)[1].split():
                current["key_mgmt"].append(suite.strip())
        elif stripped.startswith("* Capabilities:"):
            caps = stripped.split(":", 1)[1]
            if "MFP required" in caps:
                current["pmf"] = "required"
            elif "MFP capable" in caps:
                current["pmf"] = "capable"
        elif re.match(r"^[A-Z][\w ]+:", stripped) and not stripped.startswith("*"):
            in_rsn = in_wpa = False
    flush()
    if not networks and text.strip():
        raise ValidationError("no BSS entries found in iw scan export")
    return {"networks": networks,
            "totals": {"networks": len(networks),
                       "ssids": len({n["ssid"] for n in networks if n["ssid"]})}}

def parse_nm_wifi_profiles(source: Any) -> dict[str, Any]:
    """Lê perfis Wi-Fi do NetworkManager e resume segurança.

    Aceita texto com um ou mais keyfiles ``.nmconnection`` concatenados
    (separados por linha em branco ou por ``[connection]``) ou lista de
    dicts. A saída nunca inclui o PSK: só ``has_psk``.
    """
    if isinstance(source, list):
        if not all(isinstance(item, dict) for item in source):
            raise TypeError("profiles must be a list of dicts")
        profiles = [dict(p) for p in source]
    elif isinstance(source, dict):
        profiles = source.get("profiles")
        if not isinstance(profiles, list):
            raise ValidationError("profiles dict must contain a 'profiles' list")
        profiles = [dict(p) for p in profiles]
    else:
        text = _require_text(source, "NetworkManager profiles")
        chunks = re.split(r"(?m)^(?=\[connection\])", text)
        profiles = []
        for chunk in chunks:
            if "[connection]" not in chunk:
                continue
            parser = configparser.ConfigParser(interpolation=None)
            parser.optionxform = str  # type: ignore[method-assign]
            try:
                parser.read_string(chunk)
            except configparser.Error as exc:
                raise ValidationError(f"invalid keyfile: {exc}") from exc
            conn = dict(parser["connection"]) if parser.has_section("connection") else {}
            wifi = dict(parser["wifi"]) if parser.has_section("wifi") else {}
            sec = dict(parser["wifi-security"]) if parser.has_section("wifi-security") else {}
            eap = dict(parser["802-1x"]) if parser.has_section("802-1x") else {}
            key_mgmt = sec.get("key-mgmt", "")
            profiles.append({
                "id": conn.get("id", ""),
                "uuid": conn.get("uuid", ""),
                "ssid": wifi.get("ssid", ""),
                "mode": wifi.get("mode", "infrastructure"),
                "key_mgmt": key_mgmt,
                "auth_alg": sec.get("auth-alg", ""),
                "proto": sec.get("proto", ""),
                "pairwise": sec.get("pairwise", ""),
                "group": sec.get("group", ""),
                "has_psk": bool(sec.get("psk")),
                "eap": eap.get("eap", ""),
                "phase2_auth": eap.get("phase2-auth", ""),
                "has_ca_cert": bool(eap.get("ca-cert")),
                "identity": eap.get("identity", ""),
            })
    if len(profiles) > _MAX_PROFILES:
        raise ValidationError(f"too many profiles: max {_MAX_PROFILES}")
    for profile in profiles:
        key_mgmt = str(profile.get("key_mgmt", "") or "")
        mgmt = key_mgmt.upper()
        if "SAE" in mgmt:
            security = "WPA3"
        elif "WPA-EAP" in mgmt or "IEEE8021X" in mgmt:
            security = "WPA2-Enterprise"
        elif "WPA-PSK" in mgmt:
            security = "WPA2"
        elif "NONE" in mgmt or not mgmt:
            security = "open"
        elif "WEP" in mgmt:
            security = "WEP"
        else:
            security = key_mgmt or "unknown"
        profile["security"] = security
        issues: list[str] = []
        if security == "open":
            issues.append("OPEN_NETWORK")
        if security == "WEP":
            issues.append("WEP_INSECURE")
        if "TKIP" in str(profile.get("pairwise", "") or "").upper():
            issues.append("TKIP_DEPRECATED")
        if profile.get("eap") and not profile.get("has_ca_cert"):
            issues.append("EAP_NO_CA_CERT")
        profile["issues"] = issues
    return {"profiles": profiles, "totals": {"profiles": len(profiles),
                                             "with_issues": sum(1 for p in profiles if p["issues"])}}


def parse_wpa_supplicant_config(source: Any) -> dict[str, Any]:
    """Lê wpa_supplicant.conf e audita redes configuradas.

    Aceita texto ou bytes. Cada bloco ``network={...}`` vira uma rede com
    SSID, key-mgmt, EAP e problemas. O PSK nunca aparece na saída.
    """
    text = _require_text(source, "wpa_supplicant config")
    networks: list[dict[str, Any]] = []
    for block in re.finditer(r"network\s*=\s*\{(.*?)\}", text, re.DOTALL):
        fields: dict[str, str] = {}
        for line in block.group(1).splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            match = re.match(r"(\w+)\s*=\s*(.+?)\s*$", line)
            if match:
                key, value = match.groups()
                fields[key] = value.strip('"')
        ssid = fields.get("ssid", "")
        key_mgmt = fields.get("key_mgmt", "WPA-PSK")
        eap = fields.get("eap", "")
        mgmt = key_mgmt.upper()
        if "SAE" in mgmt:
            security = "WPA3"
        elif "WPA-EAP" in mgmt or "IEEE8021X" in mgmt or eap:
            security = "WPA2-Enterprise"
        elif "WPA-PSK" in mgmt:
            security = "WPA2"
        elif "NONE" in mgmt:
            security = "open"
        elif "WEP" in mgmt:
            security = "WEP"
        else:
            security = key_mgmt or "unknown"
        issues: list[str] = []
        if security == "open":
            issues.append("OPEN_NETWORK")
        if security == "WEP":
            issues.append("WEP_INSECURE")
        if "TKIP" in fields.get("pairwise", "").upper():
            issues.append("TKIP_DEPRECATED")
        if eap and not fields.get("ca_cert"):
            issues.append("EAP_NO_CA_CERT")
        if fields.get("disabled") == "1":
            issues.append("DISABLED_PROFILE")
        networks.append({
            "ssid": ssid,
            "key_mgmt": key_mgmt,
            "security": security,
            "eap": eap,
            "phase2": fields.get("phase2", ""),
            "has_psk": bool(fields.get("psk")),
            "has_ca_cert": bool(fields.get("ca_cert")),
            "priority": _to_int(fields.get("priority")),
            "disabled": fields.get("disabled") == "1",
            "issues": issues,
        })
    if not networks and text.strip():
        raise ValidationError("no network={...} blocks found in wpa_supplicant config")
    return {"networks": networks, "totals": {"networks": len(networks),
                                             "with_issues": sum(1 for n in networks if n["issues"])}}


def parse_hostapd_config_audit(source: Any) -> dict[str, Any]:
    """Audita hostapd.conf do AP próprio (cifra, isolamento).

    Aceita texto (``chave=valor``) ou dict. Avalia WPA, key-mgmt, cifras,
    PMF (``ieee80211w``), isolamento de cliente (``ap_isolate``), WPS,
    filtro de MAC e banda. Devolve as configurações e a lista de achados.
    """
    if isinstance(source, dict):
        config = {str(k): str(v) for k, v in source.items()}
    else:
        text = _require_text(source, "hostapd config")
        config = {}
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            config[key.strip()] = value.strip()
    if not config:
        raise ValidationError("hostapd config is empty")
    findings: list[dict[str, str]] = []

    def flag(code: str, detail: str, severity: str = "medium") -> None:
        findings.append({"code": code, "detail": detail, "severity": severity})

    wpa = config.get("wpa", "0")
    key_mgmt = config.get("wpa_key_mgmt", "")
    if wpa == "0":
        flag("NO_ENCRYPTION", "AP aberto: wpa=0", "high")
    elif wpa == "1":
        flag("WPA1_ONLY", "somente WPA1 (TKIP)", "high")
    if "TKIP" in config.get("wpa_pairwise", "") + config.get("rsn_pairwise", ""):
        flag("TKIP_ENABLED", "cifra TKIP habilitada", "medium")
    if "SAE" not in key_mgmt and "WPA-PSK" in key_mgmt:
        flag("NO_WPA3", "sem SAE/WPA3; considere WPA3 ou transição", "low")
    pmf = config.get("ieee80211w", "0")
    if pmf == "0":
        flag("PMF_DISABLED", "Protected Management Frames desabilitado", "medium")
    elif pmf == "1":
        flag("PMF_OPTIONAL", "PMF opcional; prefira obrigatório (2)", "low")
    if config.get("ap_isolate", "0") != "1":
        flag("NO_CLIENT_ISOLATION", "clientes podem se comunicar (ap_isolate=0)", "medium")
    if config.get("wps_state", "0") not in ("0", ""):
        flag("WPS_ENABLED", "WPS habilitado no AP", "high")
    if config.get("auth_algs", "1") == "2":
        flag("SHARED_KEY_AUTH", "autenticação shared-key (WEP) habilitada", "high")
    mac_acl = config.get("macaddr_acl", "0")
    if mac_acl == "0":
        flag("NO_MAC_FILTER", "sem filtro de MAC (não é proteção forte)", "low")
    return {
        "config": {k: v for k, v in sorted(config.items())},
        "ssid": config.get("ssid", ""),
        "channel": _to_int(config.get("channel")),
        "hw_mode": config.get("hw_mode", ""),
        "wpa": wpa,
        "key_mgmt": key_mgmt,
        "pmf": pmf,
        "findings": findings,
        "totals": {"findings": len(findings),
                   "high": sum(1 for f in findings if f["severity"] == "high")},
    }


def parse_wifi_survey_csv(source: Any) -> dict[str, Any]:
    """Lê CSV de levantamento Wi-Fi (Kismet/auditoria) e normaliza.

    Colunas reconhecidas (case-insensitive): bssid, ssid, channel,
    frequency, signal, security, vendor, latitude, longitude, location,
    first_seen, last_seen. Linhas sem BSSID válido são descartadas e
    contadas em ``skipped``.
    """
    text = _require_text(source, "survey CSV")
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        raise ValidationError("survey CSV has no header")
    columns = {str(name).strip().lower(): name for name in reader.fieldnames if name}
    required = {"bssid"}
    if not required <= set(columns):
        raise ValidationError("survey CSV must have a 'bssid' column")
    networks: list[dict[str, Any]] = []
    skipped = 0
    for row in reader:
        if len(networks) >= _MAX_NETWORKS:
            break
        raw = {key.lower(): (row.get(name) or "") for key, name in columns.items()}
        bssid = _norm_bssid(raw.get("bssid", ""))
        if not bssid:
            skipped += 1
            continue
        freq = _to_int(raw.get("frequency", ""))
        channel = _to_int(raw.get("channel", "")) or _channel_of(freq)
        security = (raw.get("security", "") or "open").strip() or "open"
        record = _network_record(
            bssid=bssid, ssid=_clean(raw.get("ssid", "")),
            ssid_hidden=not (raw.get("ssid") or "").strip(),
            frequency_mhz=freq, channel=channel,
            band=_band_of(freq, channel),
            signal_dbm=_to_float(raw.get("signal", "")),
            security=security, vendor=_clean(raw.get("vendor", "")),
        )
        record["latitude"] = _to_float(raw.get("latitude", ""))
        record["longitude"] = _to_float(raw.get("longitude", ""))
        record["location"] = _clean(raw.get("location", ""))
        record["first_seen"] = _clean(raw.get("first_seen", ""))
        record["last_seen"] = _clean(raw.get("last_seen", ""))
        networks.append(record)
    return {"networks": networks, "skipped": skipped,
            "totals": {"networks": len(networks)}}

# ---------------------------------------------------------------------------
# Detecção e auditoria sobre levantamentos
# ---------------------------------------------------------------------------

def rogue_ap_detect(source: Any, known_bssids: Any) -> dict[str, Any]:
    """Detecta APs com BSSID fora da lista conhecida do operador.

    ``known_bssids`` é uma lista de BSSIDs (ou dicts com chave ``bssid``).
    Devolve os APs desconhecidos e os conhecidos vistos.
    """
    networks = _networks_of(source)
    known: set[str] = set()
    if isinstance(known_bssids, (str, bytes)):
        known = {_norm_bssid(b) for b in _require_text(known_bssids).splitlines()}
    elif isinstance(known_bssids, (list, tuple, set)):
        for item in known_bssids:
            if isinstance(item, str):
                known.add(_norm_bssid(item))
            elif isinstance(item, dict) and item.get("bssid"):
                known.add(_norm_bssid(item["bssid"]))
            else:
                raise TypeError("known_bssids items must be str or dicts with 'bssid'")
    else:
        raise TypeError("known_bssids must be text or a list")
    known.discard("")
    if not known:
        raise ValidationError("known_bssids is empty")
    rogue = [n for n in networks if _norm_bssid(n.get("bssid", "")) not in known]
    seen_known = [n for n in networks if _norm_bssid(n.get("bssid", "")) in known]
    return {
        "rogue": rogue,
        "known_seen": seen_known,
        "totals": {"networks": len(networks), "rogue": len(rogue),
                   "known_seen": len(seen_known)},
    }


def evil_twin_indicator(source: Any) -> dict[str, Any]:
    """Sinaliza mesmo SSID com BSSID/segurança divergente.

    Agrupa por SSID (ignora ocultos): mais de um BSSID distinto, ou
    seguranças diferentes para o mesmo SSID, é sinal de possível evil twin.
    """
    networks = [n for n in _networks_of(source) if not n.get("ssid_hidden")
                and str(n.get("ssid", "") or "")]
    by_ssid: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for network in networks:
        by_ssid[str(network.get("ssid", "") or "")].append(network)
    flagged: list[dict[str, Any]] = []
    for ssid in sorted(by_ssid):
        group = by_ssid[ssid]
        bssids = sorted({_norm_bssid(n.get("bssid", "")) for n in group} - {""})
        securities = sorted({str(n.get("security", "") or "") for n in group})
        if len(bssids) > 1 or len(securities) > 1:
            flagged.append({
                "ssid": ssid,
                "bssids": bssids,
                "securities": securities,
                "count": len(group),
                "reason": "multiple_bssid" if len(bssids) > 1 else "security_mismatch",
            })
    return {"suspects": flagged, "totals": {"ssids": len(by_ssid),
                                            "suspects": len(flagged)}}


def wifi_channel_utilization_report(source: Any) -> dict[str, Any]:
    """Resume uso e congestionamento por canal a partir do scan."""
    networks = _networks_of(source)
    by_channel: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for network in networks:
        channel = _to_int(network.get("channel"))
        if channel is not None:
            by_channel[channel].append(network)
    channels: list[dict[str, Any]] = []
    for channel in sorted(by_channel):
        group = by_channel[channel]
        signals = [_to_float(n.get("signal_dbm")) for n in group]
        signals = [s for s in signals if s is not None]
        count = len(group)
        channels.append({
            "channel": channel,
            "band": _band_of(None, channel),
            "networks": count,
            "avg_signal_dbm": round(sum(signals) / len(signals), 1) if signals else None,
            "congestion": "high" if count >= 5 else "medium" if count >= 3 else "low",
        })
    return {"channels": channels,
            "totals": {"networks": len(networks), "channels": len(channels)}}


def wifi_channel_overlap_audit(source: Any, own_ssids: Any = None) -> dict[str, Any]:
    """Aponta sobreposição de canais 2.4 GHz entre APs próprios.

    Em 2.4 GHz só 1, 6 e 11 não se sobrepõem. Aponta APs próprios fora
    desses canais e pares de APs próprios com canais a menos de 5 de
    distância (sobreposição parcial).
    """
    networks = _own_networks(_networks_of(source), own_ssids)
    own_24 = [n for n in networks if _band_of(n.get("frequency_mhz"), n.get("channel")) == "2.4GHz"
              and _to_int(n.get("channel")) is not None]
    off_standard = [n for n in own_24 if _to_int(n.get("channel")) not in _CHANNEL_24]
    overlapping: list[dict[str, Any]] = []
    for i, left in enumerate(own_24):
        for right in own_24[i + 1:]:
            delta = abs((_to_int(left.get("channel")) or 0) - (_to_int(right.get("channel")) or 0))
            if 0 < delta < 5:
                overlapping.append({
                    "left": {"ssid": str(left.get("ssid", "") or ""), "bssid": _norm_bssid(left.get("bssid", "")),
                             "channel": _to_int(left.get("channel"))},
                    "right": {"ssid": str(right.get("ssid", "") or ""), "bssid": _norm_bssid(right.get("bssid", "")),
                              "channel": _to_int(right.get("channel"))},
                    "channel_delta": delta,
                })
    return {
        "off_standard_channels": [{"ssid": str(n.get("ssid", "") or ""),
                                   "bssid": _norm_bssid(n.get("bssid", "")),
                                   "channel": _to_int(n.get("channel"))} for n in off_standard],
        "overlapping_pairs": overlapping,
        "totals": {"own_2ghz": len(own_24), "off_standard": len(off_standard),
                   "overlapping_pairs": len(overlapping)},
    }


def wifi_security_census(source: Any) -> dict[str, Any]:
    """Censo de segurança (WPA3/WPA2/WEP/aberta) das redes vistas."""
    networks = _networks_of(source)
    counts = Counter(str(n.get("security", "") or "unknown") for n in networks)
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    weak = sum(counts.get(s, 0) for s in ("open", "WEP", "WPA"))
    return {
        "census": [{"security": name, "count": count} for name, count in ranked],
        "totals": {"networks": len(networks), "weak": weak,
                   "weak_pct": round(100.0 * weak / len(networks), 2) if networks else 0.0},
    }


def wifi_open_network_report(source: Any) -> dict[str, Any]:
    """Lista redes abertas vistas no levantamento."""
    networks = [n for n in _networks_of(source)
                if str(n.get("security", "") or "").lower() == "open"]
    return {"open_networks": networks,
            "totals": {"open": len(networks)}}


def wifi_pmf_audit(source: Any, own_ssids: Any = None) -> dict[str, Any]:
    """Verifica Protected Management Frames nos APs próprios.

    Classifica cada AP próprio como ``required``, ``capable``,
    ``disabled`` ou ``unknown`` (campo ``pmf`` do registro).
    """
    networks = _own_networks(_networks_of(source), own_ssids)
    entries: list[dict[str, Any]] = []
    for network in networks:
        pmf = str(network.get("pmf", "") or "unknown").lower()
        if pmf not in ("required", "capable", "disabled", "unknown"):
            pmf = "unknown"
        entries.append({
            "ssid": str(network.get("ssid", "") or ""),
            "bssid": _norm_bssid(network.get("bssid", "")),
            "pmf": pmf,
            "ok": pmf in ("required", "capable"),
        })
    return {
        "aps": sorted(entries, key=lambda e: (e["ssid"], e["bssid"])),
        "totals": {"aps": len(entries),
                   "required": sum(1 for e in entries if e["pmf"] == "required"),
                   "capable": sum(1 for e in entries if e["pmf"] == "capable"),
                   "disabled": sum(1 for e in entries if e["pmf"] == "disabled"),
                   "unknown": sum(1 for e in entries if e["pmf"] == "unknown")},
    }


def wifi_wps_status_audit(source: Any, own_ssids: Any = None) -> dict[str, Any]:
    """Verifica WPS habilitado nos APs próprios."""
    networks = _own_networks(_networks_of(source), own_ssids)
    enabled = [n for n in networks if n.get("wps")]
    return {
        "wps_enabled": [{"ssid": str(n.get("ssid", "") or ""),
                         "bssid": _norm_bssid(n.get("bssid", "")),
                         "channel": _to_int(n.get("channel"))} for n in enabled],
        "totals": {"aps": len(networks), "wps_enabled": len(enabled)},
    }


def wifi_guest_isolation_audit(source: Any) -> dict[str, Any]:
    """Verifica isolamento da rede de convidados do AP próprio.

    Aceita config hostapd (texto ou dict) ou dict com chaves
    ``ap_isolate``, ``guest_ssid`` e ``guest_vlan``. Considera isolado
    quando ``ap_isolate`` é 1 e a rede de convidados tem SSID/VLAN
    próprios.
    """
    if isinstance(source, dict) and "config" in source:
        config = {str(k): str(v) for k, v in source["config"].items()}
    elif isinstance(source, dict):
        config = {str(k): str(v) for k, v in source.items()}
    else:
        config = parse_hostapd_config_audit(source)["config"]
    checks = {
        "ap_isolate": config.get("ap_isolate", "0") == "1",
        "guest_ssid_separate": bool(config.get("guest_ssid") or config.get("ssid_guest")),
        "guest_vlan": bool(config.get("guest_vlan") or config.get("vlan_guest")),
    }
    isolated = checks["ap_isolate"] and (checks["guest_ssid_separate"] or checks["guest_vlan"])
    issues: list[str] = []
    if not checks["ap_isolate"]:
        issues.append("AP_ISOLATE_OFF")
    if not (checks["guest_ssid_separate"] or checks["guest_vlan"]):
        issues.append("NO_GUEST_SEPARATION")
    return {"isolated": isolated, "checks": checks, "issues": issues}


def wifi_bssid_history_report(surveys: Any) -> dict[str, Any]:
    """Rastreia mudanças de BSSID por SSID entre levantamentos.

    ``surveys`` é uma lista de ``(rótulo, levantamento)``; cada
    levantamento aceita as formas de ``_networks_of``.
    """
    if not isinstance(surveys, (list, tuple)) or not surveys:
        raise ValidationError("surveys must be a non-empty list of (label, networks) pairs")
    per_ssid: dict[str, dict[str, list[str]]] = defaultdict(dict)
    labels: list[str] = []
    for item in surveys:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValidationError("each survey must be a (label, networks) pair")
        label, survey = item
        labels.append(str(label))
        seen: dict[str, set[str]] = defaultdict(set)
        for network in _networks_of(survey):
            ssid = str(network.get("ssid", "") or "")
            if not ssid or network.get("ssid_hidden"):
                continue
            bssid = _norm_bssid(network.get("bssid", ""))
            if bssid:
                seen[ssid].add(bssid)
        for ssid, bssids in seen.items():
            per_ssid[ssid][str(label)] = sorted(bssids)
    entries: list[dict[str, Any]] = []
    for ssid in sorted(per_ssid):
        history = per_ssid[ssid]
        all_bssids = sorted({b for bssids in history.values() for b in bssids})
        entries.append({
            "ssid": ssid,
            "history": {label: history.get(label, []) for label in labels},
            "bssids_seen": all_bssids,
            "changed": len(all_bssids) > 1,
        })
    return {
        "surveys": labels,
        "ssids": entries,
        "totals": {"ssids": len(entries),
                   "changed": sum(1 for e in entries if e["changed"])},
    }


def wifi_signal_heatmap(source: Any) -> dict[str, Any]:
    """Gera mapa de intensidade de sinal a partir do levantamento.

    Agrupa por local (campo ``location``) ou por célula de coordenadas
    (latitude/longitude arredondadas a 3 casas). Cada célula tem média,
    mínimo, máximo e contagem de medições.
    """
    networks = _networks_of(source)
    cells: dict[str, list[float]] = defaultdict(list)
    for network in networks:
        signal = _to_float(network.get("signal_dbm"))
        if signal is None:
            continue
        location = str(network.get("location", "") or "").strip()
        if location:
            key = f"loc:{location}"
        elif network.get("latitude") is not None and network.get("longitude") is not None:
            key = f"geo:{float(network['latitude']):.3f},{float(network['longitude']):.3f}"
        else:
            key = f"bssid:{_norm_bssid(network.get('bssid', '')) or 'unknown'}"
        cells[key].append(signal)
    heatmap = [{
        "cell": key,
        "avg_signal_dbm": round(sum(values) / len(values), 1),
        "min_signal_dbm": min(values),
        "max_signal_dbm": max(values),
        "samples": len(values),
    } for key, values in sorted(cells.items())]
    return {"cells": heatmap, "totals": {"cells": len(heatmap),
                                         "samples": sum(c["samples"] for c in heatmap)}}


def wifi_client_inventory(source: Any) -> dict[str, Any]:
    """Inventaria estações associadas a partir de export hostapd/iw.

    Aceita saída de ``iw dev ... station dump``, de ``hostapd_cli all_sta``
    ou lista de dicts. Cada estação tem MAC, sinal, bytes RX/TX e tempo
    conectado quando disponíveis.
    """
    if isinstance(source, list):
        if not all(isinstance(item, dict) for item in source):
            raise TypeError("stations must be a list of dicts")
        stations = [dict(s) for s in source]
    elif isinstance(source, dict):
        stations = source.get("stations")
        if not isinstance(stations, list):
            raise ValidationError("stations dict must contain a 'stations' list")
        stations = [dict(s) for s in stations]
    else:
        text = _require_text(source, "station export")
        stations = []
        current: dict[str, Any] | None = None

        def flush() -> None:
            nonlocal current
            if current is not None:
                stations.append(current)
                current = None

        for line in text.splitlines():
            stripped = line.strip()
            station = re.match(r"^Station\s+([0-9A-Fa-f:]{17})", stripped)
            if station:
                flush()
                current = {"mac": station.group(1).upper(), "signal_dbm": None,
                           "rx_bytes": None, "tx_bytes": None,
                           "connected_seconds": None, "authorized": None}
                continue
            all_sta = re.match(r"^([0-9A-Fa-f:]{17})\s*$", stripped)
            if all_sta and current is None:
                flush()
                current = {"mac": all_sta.group(1).upper(), "signal_dbm": None,
                           "rx_bytes": None, "tx_bytes": None,
                           "connected_seconds": None, "authorized": None}
                continue
            if current is None:
                continue
            if stripped.startswith("signal:"):
                current["signal_dbm"] = _to_float(stripped.split(":", 1)[1].replace("dBm", ""))
            elif stripped.startswith("rx bytes:"):
                current["rx_bytes"] = _to_int(stripped.split(":", 1)[1])
            elif stripped.startswith("tx bytes:"):
                current["tx_bytes"] = _to_int(stripped.split(":", 1)[1])
            elif stripped.startswith("connected time:"):
                current["connected_seconds"] = _to_int(stripped.split(":", 1)[1].replace("seconds", ""))
            elif stripped.startswith("authorized:"):
                current["authorized"] = stripped.split(":", 1)[1].strip().lower() == "yes"
            elif "=" in stripped:
                key, value = stripped.split("=", 1)
                key = key.strip()
                if key == "rx_bytes":
                    current["rx_bytes"] = _to_int(value)
                elif key == "tx_bytes":
                    current["tx_bytes"] = _to_int(value)
                elif key == "connected_time":
                    current["connected_seconds"] = _to_int(value)
                elif key == "signal":
                    current["signal_dbm"] = _to_float(value)
        flush()
        if not stations and text.strip():
            raise ValidationError("no stations found in export")
    return {"stations": stations, "totals": {"stations": len(stations)}}


def wifi_deauth_detect(frames: Any, burst_threshold: int = 10,
                       window_seconds: int = 60) -> dict[str, Any]:
    """Detecta frames de deautenticação em captura Wi-Fi própria.

    ``frames`` é uma lista de dicts (``type``/``subtype``/``src``/``dst``/
    ``reason``/``ts``) ou linhas de texto ``ts src -> dst Deauthentication
    reason=N``. Aponta rajadas: ao menos ``burst_threshold`` frames do
    mesmo emissor dentro de ``window_seconds``.
    """
    if not isinstance(burst_threshold, int) or burst_threshold < 1:
        raise ValidationError("burst_threshold must be a positive int")
    if not isinstance(window_seconds, (int, float)) or window_seconds <= 0:
        raise ValidationError("window_seconds must be positive")
    events: list[dict[str, Any]] = []
    if isinstance(frames, (str, bytes)):
        for line in _require_text(frames).splitlines():
            match = re.match(
                r"^\s*([\d.]+)\s+(\S+)\s+->\s+(\S+)\s+Deauth\w*\s*(?:reason=(\d+))?",
                line, re.IGNORECASE)
            if match:
                ts, src, dst, reason = match.groups()
                events.append({"ts": float(ts), "src": src.upper(), "dst": dst.upper(),
                               "reason": _to_int(reason)})
    elif isinstance(frames, (list, tuple)):
        for item in frames:
            if not isinstance(item, dict):
                raise TypeError("frames must be dicts or text lines")
            subtype = str(item.get("subtype", "") or "").lower()
            ftype = str(item.get("type", "") or "").lower()
            if subtype in ("deauth", "deauthentication") or ftype in ("deauth", "deauthentication"):
                events.append({
                    "ts": _to_float(item.get("ts")) or 0.0,
                    "src": str(item.get("src", "") or "").upper(),
                    "dst": str(item.get("dst", "") or "").upper(),
                    "reason": _to_int(item.get("reason")),
                })
    else:
        raise TypeError("frames must be a list of dicts or text")
    by_src: dict[str, list[float]] = defaultdict(list)
    for event in events:
        by_src[event["src"]].append(event["ts"])
    bursts: list[dict[str, Any]] = []
    for src in sorted(by_src):
        times = sorted(by_src[src])
        start = 0
        for end, ts in enumerate(times):
            while ts - times[start] > window_seconds:
                start += 1
            if end - start + 1 >= burst_threshold:
                bursts.append({
                    "src": src, "count": end - start + 1,
                    "window_start": times[start], "window_end": ts,
                })
                break
    return {
        "events": events,
        "bursts": bursts,
        "totals": {"deauth_frames": len(events), "sources": len(by_src),
                   "bursts": len(bursts)},
    }

def wifi_hidden_ssid_report(source: Any) -> dict[str, Any]:
    """Lista SSIDs ocultos detectados no levantamento."""
    networks = [n for n in _networks_of(source)
                if n.get("ssid_hidden") or not str(n.get("ssid", "") or "").strip()]
    return {"hidden": networks, "totals": {"hidden": len(networks)}}


def _profiles_of(source: Any) -> list[dict[str, Any]]:
    """Perfis de rede salva de qualquer forma aceita (NM ou wpa)."""
    if isinstance(source, list):
        if not all(isinstance(item, dict) for item in source):
            raise TypeError("profiles must be a list of dicts")
        return [dict(p) for p in source]
    if isinstance(source, dict):
        for key in ("profiles", "networks"):
            value = source.get(key)
            if isinstance(value, list) and all(isinstance(p, dict) for p in value):
                return [dict(p) for p in value]
        raise ValidationError("profiles dict must contain a 'profiles' or 'networks' list")
    text = _require_text(source)
    if "network=" in text or "network =" in text:
        return parse_wpa_supplicant_config(text)["networks"]
    return parse_nm_wifi_profiles(text)["profiles"]


def wifi_known_network_hygiene(source: Any) -> dict[str, Any]:
    """Aponta redes conhecidas antigas ou inseguras salvas no sistema.

    Aceita perfis do NetworkManager, do wpa_supplicant ou listas de
    dicts. Sinaliza rede aberta, WEP, WPA/TKIP e perfis desabilitados.
    """
    profiles = _profiles_of(source)
    flagged: list[dict[str, Any]] = []
    for profile in profiles:
        security = str(profile.get("security", "") or "")
        issues = list(profile.get("issues", []) or [])
        if security == "open" and "OPEN_NETWORK" not in issues:
            issues.append("OPEN_NETWORK")
        if security == "WEP" and "WEP_INSECURE" not in issues:
            issues.append("WEP_INSECURE")
        if "TKIP" in str(profile.get("pairwise", "") or "").upper() \
                and "TKIP_DEPRECATED" not in issues:
            issues.append("TKIP_DEPRECATED")
        if profile.get("disabled"):
            issues.append("DISABLED_PROFILE")
        if issues:
            flagged.append({
                "ssid": str(profile.get("ssid", "") or ""),
                "id": str(profile.get("id", "") or ""),
                "security": security,
                "issues": sorted(set(issues)),
            })
    return {"flagged": flagged,
            "totals": {"profiles": len(profiles), "flagged": len(flagged)}}


def wifi_enterprise_config_audit(source: Any) -> dict[str, Any]:
    """Audita config EAP/802.1X das redes corporativas salvas.

    Verifica método EAP, presença de CA (validação do servidor),
    phase2 e identidade anônima. Perfis sem EAP são ignorados.
    """
    profiles = [p for p in _profiles_of(source)
                if str(p.get("eap", "") or "") or "Enterprise" in str(p.get("security", "") or "")]
    entries: list[dict[str, Any]] = []
    for profile in profiles:
        eap = str(profile.get("eap", "") or "").upper()
        issues: list[str] = []
        if not profile.get("has_ca_cert"):
            issues.append("EAP_NO_CA_CERT")
        if eap in ("PEAP", "TTLS") and not profile.get("phase2_auth") \
                and not profile.get("phase2"):
            issues.append("EAP_NO_PHASE2")
        if eap in ("LEAP", "MD5"):
            issues.append("EAP_WEAK_METHOD")
        if not str(profile.get("identity", "") or ""):
            issues.append("EAP_NO_IDENTITY")
        entries.append({
            "ssid": str(profile.get("ssid", "") or ""),
            "id": str(profile.get("id", "") or ""),
            "eap": eap,
            "phase2": str(profile.get("phase2_auth", "") or profile.get("phase2", "") or ""),
            "has_ca_cert": bool(profile.get("has_ca_cert")),
            "issues": issues,
        })
    return {"profiles": entries,
            "totals": {"enterprise": len(entries),
                       "with_issues": sum(1 for e in entries if e["issues"])}}


def wifi_band_steering_audit(source: Any) -> dict[str, Any]:
    """Avalia distribuição 2.4 vs 5 GHz dos APs próprios."""
    networks = _networks_of(source)
    by_ssid: dict[str, dict[str, int]] = defaultdict(lambda: {"2.4GHz": 0, "5GHz": 0, "6GHz": 0})
    for network in networks:
        ssid = str(network.get("ssid", "") or "")
        if not ssid:
            continue
        band = str(network.get("band", "") or "")
        if band in by_ssid[ssid]:
            by_ssid[ssid][band] += 1
    entries: list[dict[str, Any]] = []
    for ssid in sorted(by_ssid):
        counts = by_ssid[ssid]
        entries.append({
            "ssid": ssid,
            "bands": dict(counts),
            "dual_band": counts["2.4GHz"] > 0 and counts["5GHz"] > 0,
            "only_2ghz": counts["2.4GHz"] > 0 and counts["5GHz"] == 0,
        })
    return {
        "ssids": entries,
        "totals": {"ssids": len(entries),
                   "dual_band": sum(1 for e in entries if e["dual_band"]),
                   "only_2ghz": sum(1 for e in entries if e["only_2ghz"])},
    }


def wifi_tx_power_audit(configs: Any, max_dbm: int = 20) -> dict[str, Any]:
    """Audita potência de transmissão configurada nos APs próprios.

    ``configs`` é uma lista de dicts (``ssid``/``interface`` e
    ``txpower_dbm``) ou texto ``interface txpower=N dBm``. Potências
    acima de ``max_dbm`` (padrão 20 dBm) são sinalizadas.
    """
    if not isinstance(max_dbm, int):
        raise ValidationError("max_dbm must be an int")
    entries: list[dict[str, Any]] = []
    if isinstance(configs, (str, bytes)):
        for line in _require_text(configs).splitlines():
            match = re.match(r"^\s*(\S+)\s+txpower=(-?\d+)", line)
            if match:
                entries.append({"interface": match.group(1),
                                "ssid": "", "txpower_dbm": int(match.group(2))})
    elif isinstance(configs, (list, tuple)):
        for item in configs:
            if not isinstance(item, dict):
                raise TypeError("txpower configs must be dicts")
            power = _to_int(item.get("txpower_dbm"))
            entries.append({
                "interface": str(item.get("interface", "") or ""),
                "ssid": str(item.get("ssid", "") or ""),
                "txpower_dbm": power,
            })
    else:
        raise TypeError("configs must be text or a list of dicts")
    flagged: list[dict[str, Any]] = []
    for entry in entries:
        power = entry["txpower_dbm"]
        entry["above_limit"] = power is not None and power > max_dbm
        entry["missing"] = power is None
        if entry["above_limit"] or entry["missing"]:
            flagged.append(entry)
    return {"aps": entries, "flagged": flagged,
            "totals": {"aps": len(entries), "flagged": len(flagged),
                       "max_dbm": max_dbm}}


def wifi_mac_filter_audit(source: Any) -> dict[str, Any]:
    """Audita filtros de MAC do AP próprio e sua efetividade.

    Aceita config hostapd (texto ou dict). O filtro de MAC é sempre
    relatado como proteção fraca (MAC é falsificável); o relatório diz
    se está ativo, em qual modo e quantas entradas tem a lista.
    """
    if isinstance(source, dict) and "config" in source:
        config = {str(k): str(v) for k, v in source["config"].items()}
    elif isinstance(source, dict):
        config = {str(k): str(v) for k, v in source.items()}
    else:
        config = parse_hostapd_config_audit(source)["config"]
    acl = config.get("macaddr_acl", "0")
    mode = {"0": "disabled", "1": "accept_unless_denied", "2": "deny_unless_accepted"}.get(acl, "unknown")
    accept_list = [line.strip() for line in str(config.get("accept_mac_file_contents", "") or "").splitlines()
                   if line.strip() and not line.strip().startswith("#")]
    deny_list = [line.strip() for line in str(config.get("deny_mac_file_contents", "") or "").splitlines()
                 if line.strip() and not line.strip().startswith("#")]
    notes = ["MAC filtering is weak: MAC addresses are easily spoofed",
             "use WPA2/WPA3 with a strong passphrase instead"]
    return {
        "enabled": acl != "0",
        "mode": mode,
        "accept_mac_file": config.get("accept_mac_file", ""),
        "deny_mac_file": config.get("deny_mac_file", ""),
        "accept_entries": len(accept_list),
        "deny_entries": len(deny_list),
        "notes": notes,
    }


def wifi_captive_portal_detect(probes: Any) -> dict[str, Any]:
    """Detecta portais cativos nas redes levantadas.

    ``probes`` é uma lista de dicts com ``ssid``, ``bssid``, ``security``
    e ``probe`` (``http_status``, ``redirect_url``, ``expected_url``,
    ``dns_answer``). Portal cativo é sinalizado por redirecionamento
    HTTP para outro host, status 511 ou resposta DNS divergente. Sem
    dados de sonda, o resultado é ``unknown``.
    """
    if not isinstance(probes, (list, tuple)):
        raise TypeError("probes must be a list of dicts")
    entries: list[dict[str, Any]] = []
    for item in probes:
        if not isinstance(item, dict):
            raise TypeError("probes must be dicts")
        probe = item.get("probe") or {}
        if not isinstance(probe, dict):
            raise TypeError("probe must be a dict")
        reasons: list[str] = []
        redirect = str(probe.get("redirect_url", "") or "")
        expected = str(probe.get("expected_url", "") or "")
        if redirect and expected:
            redirect_host = re.sub(r"^https?://", "", redirect).split("/")[0].lower()
            expected_host = re.sub(r"^https?://", "", expected).split("/")[0].lower()
            if redirect_host and redirect_host != expected_host:
                reasons.append("HTTP_REDIRECT")
        status = _to_int(probe.get("http_status"))
        if status == 511:
            reasons.append("HTTP_511")
        if probe.get("dns_answer") and probe.get("expected_dns") \
                and str(probe["dns_answer"]) != str(probe["expected_dns"]):
            reasons.append("DNS_HIJACK")
        entries.append({
            "ssid": str(item.get("ssid", "") or ""),
            "bssid": _norm_bssid(item.get("bssid", "")),
            "security": str(item.get("security", "") or ""),
            "captive": bool(reasons),
            "unknown": not probe,
            "reasons": reasons,
        })
    return {
        "networks": entries,
        "totals": {"probed": len(entries),
                   "captive": sum(1 for e in entries if e["captive"]),
                   "unknown": sum(1 for e in entries if e["unknown"])},
    }
