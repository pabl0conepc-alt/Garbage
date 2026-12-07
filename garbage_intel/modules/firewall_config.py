"""Configuração de firewall — lote H01 (grupo H — rede e segurança operacional).

Parsers e auditorias offline sobre exports fornecidos pelo operador
(iptables-save, nftables, UFW, firewalld, pf, pfSense, OPNsense,
RouterOS, netsh, OpenWrt/UCI) e sobre regras normalizadas.

Tudo é somente leitura e offline: nenhuma rede é acessada, nada é
executado e nada é alterado no host. As funções recebem texto de
export, dicts normalizados ou listas de regras e devolvem dicts.

Regra normalizada (dict) usada pelas auditorias:

- ``chain`` / ``table``: cadeia e tabela de origem;
- ``action``: ``accept``/``allow``/``drop``/``deny``/``reject``/``log``;
- ``protocol``: ``tcp``/``udp``/``icmp``/``any``/``None``;
- ``source`` / ``destination``: CIDR, IP ou ``any``;
- ``source_port`` / ``destination_port``: int, lista de ints ou ``any``;
- ``in_interface`` / ``out_interface``: interface ou ``None``;
- ``comment``: texto livre; ``log``: bool; ``packets``/``bytes``: contadores.

Limitação LGPD: este módulo só analisa configurações do próprio
ambiente do operador (hosts e redes sob sua responsabilidade). Não
coleta dados de terceiros, não identifica pessoas e nada aqui serve
para doxxing.
"""

from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET
from datetime import date
from typing import Any

from ..errors import ValidationError

_MAX_TEXT = 8 * 1024 * 1024
_MAX_ITEMS = 10000

_ADMIN_PORTS = {22, 23, 3389, 5900, 8006, 8080, 8443, 9090, 10000}
_WEAK_CIPHER_HINTS = ("RC4", "3DES", "DES", "EXPORT", "NULL", "MD5")

__all__ = [
    "iptables_save_diff_report",
    "parse_nftables_export",
    "parse_ufw_status",
    "parse_firewalld_config",
    "pf_table_inventory",
    "parse_pfsense_config",
    "parse_opnsense_config",
    "parse_mikrotik_export",
    "parse_windows_firewall_export",
    "parse_openwrt_firewall_config",
    "firewall_default_policy_audit",
    "firewall_rule_shadow_detect",
    "firewall_rule_redundancy_detect",
    "firewall_rule_order_audit",
    "firewall_wide_open_rule_detect",
    "firewall_rule_hit_count_report",
    "firewall_unused_rule_report",
    "firewall_egress_audit",
    "firewall_ingress_audit",
    "firewall_nat_rule_inventory",
    "firewall_port_forward_audit",
    "firewall_dmz_detect",
    "firewall_logging_gap_audit",
    "firewall_zone_audit",
    "firewall_service_exposure_report",
    "firewall_config_drift_report",
    "firewall_rule_expiry_report",
    "firewall_ipv6_rule_audit",
    "firewall_admin_access_audit",
]


# ---------------------------------------------------------------------------
# Validação e normalização


def _require_text(value: Any, what: str = "o texto") -> str:
    """Valida que a entrada é texto dentro do limite."""
    if not isinstance(value, str):
        raise ValidationError(f"{what} precisa ser texto")
    if len(value) > _MAX_TEXT:
        raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} bytes")
    return value


def _require_list(value: Any, what: str = "a lista") -> list:
    """Valida que a entrada é uma lista dentro do limite."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{what} precisa ser uma lista")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"{what} excede o limite de {_MAX_ITEMS} itens")
    return list(value)


def _require_dict(value: Any, what: str = "a configuração") -> dict:
    """Valida que a entrada é um dicionário."""
    if not isinstance(value, dict):
        raise ValidationError(f"{what} precisa ser um dicionário")
    return value


def _normalize_action(value: Any) -> str | None:
    """Normaliza a ação de uma regra para o vocabulário canônico."""
    if value is None:
        return None
    text = str(value).strip().lower()
    mapping = {
        "accept": "accept", "allow": "accept", "permit": "accept",
        "pass": "accept", "drop": "drop", "deny": "drop",
        "block": "drop", "reject": "reject", "log": "log",
        "return": "return", "masquerade": "masquerade",
        "snat": "snat", "dnat": "dnat", "redirect": "redirect",
    }
    return mapping.get(text, text)


def _is_any(value: Any) -> bool:
    """Diz se um endereço/porta significa 'qualquer'."""
    if value is None:
        return True
    text = str(value).strip().lower()
    return text in ("", "any", "all", "0.0.0.0/0", "::/0", "0.0.0.0", "*")


def _network(value: Any) -> ipaddress._BaseNetwork | None:
    """Converte endereço/CIDR em rede, ou None quando 'any'/inválido."""
    if _is_any(value):
        return None
    text = str(value).strip()
    try:
        if "/" in text:
            return ipaddress.ip_network(text, strict=False)
        return ipaddress.ip_network(f"{text}/32" if "." in text else f"{text}/128",
                                    strict=False)
    except ValueError:
        return None


def _ports(value: Any) -> set[int] | None:
    """Converte porta(s) em conjunto de ints, ou None quando 'any'."""
    if value is None:
        return None
    if isinstance(value, int):
        return {value}
    if isinstance(value, (list, tuple, set)):
        out: set[int] = set()
        for item in value:
            try:
                out.add(int(item))
            except (TypeError, ValueError):
                continue
        return out or None
    text = str(value).strip().lower()
    if _is_any(text):
        return None
    out = set()
    for part in re.split(r"[,\s]+", text):
        if not part:
            continue
        if "-" in part:
            try:
                start, end = part.split("-", 1)
                out.update(range(int(start), int(end) + 1))
            except ValueError:
                continue
        else:
            try:
                out.add(int(part))
            except ValueError:
                continue
    return out or None


def _rule_key(rule: dict[str, Any]) -> tuple:
    """Chave de identidade de uma regra (sem ação, comentário e contadores)."""
    return (
        str(rule.get("table") or ""),
        str(rule.get("chain") or ""),
        str(rule.get("protocol") or "any").lower(),
        str(rule.get("source") or "any"),
        str(rule.get("destination") or "any"),
        str(rule.get("source_port") or "any"),
        str(rule.get("destination_port") or "any"),
        str(rule.get("in_interface") or ""),
        str(rule.get("out_interface") or ""),
    )


def _rules_from_config(config: Any) -> list[dict[str, Any]]:
    """Extrai a lista plana de regras de uma config normalizada.

    Aceita uma lista de regras, um dict com ``rules`` ou um dict com
    ``chains`` (cada cadeia com ``rules``) e/ou ``zones``.
    """
    if isinstance(config, (list, tuple)):
        return [r for r in config if isinstance(r, dict)]
    config = _require_dict(config, "a configuração")
    rules: list[dict[str, Any]] = []
    if isinstance(config.get("rules"), list):
        rules.extend(r for r in config["rules"] if isinstance(r, dict))
    for chain in config.get("chains") or []:
        if isinstance(chain, dict):
            for rule in chain.get("rules") or []:
                if isinstance(rule, dict):
                    merged = dict(rule)
                    merged.setdefault("chain", chain.get("name"))
                    merged.setdefault("table", chain.get("table"))
                    rules.append(merged)
    for zone in config.get("zones") or []:
        if isinstance(zone, dict):
            for rule in zone.get("rules") or []:
                if isinstance(rule, dict):
                    merged = dict(rule)
                    merged.setdefault("zone", zone.get("name"))
                    rules.append(merged)
    return rules


def _matches_superset(outer: dict[str, Any], inner: dict[str, Any]) -> bool:
    """Diz se a regra ``outer`` casa com todo pacote que ``inner`` casa."""
    for field in ("source", "destination"):
        outer_net = _network(outer.get(field))
        inner_net = _network(inner.get(field))
        if outer_net is None:
            continue  # outer é 'any': cobre tudo
        if inner_net is None:
            return False  # inner é 'any' e outer é restrito
        if outer_net.version != inner_net.version:
            return False
        if not inner_net.subnet_of(outer_net):
            return False
    outer_proto = str(outer.get("protocol") or "any").lower()
    inner_proto = str(inner.get("protocol") or "any").lower()
    if outer_proto != "any" and outer_proto != inner_proto:
        return False
    for field in ("source_port", "destination_port"):
        outer_ports = _ports(outer.get(field))
        inner_ports = _ports(inner.get(field))
        if outer_ports is None:
            continue
        if inner_ports is None:
            return False
        if not inner_ports.issubset(outer_ports):
            return False
    for field in ("in_interface", "out_interface"):
        outer_if = outer.get(field)
        inner_if = inner.get(field)
        if outer_if and inner_if and str(outer_if) != str(inner_if):
            return False
    return True


def _is_ipv6_rule(rule: dict[str, Any]) -> bool:
    """Diz se a regra é IPv6 (família, tabela ou endereços v6)."""
    if str(rule.get("family") or "").lower() in ("inet6", "ip6", "ipv6"):
        return True
    if str(rule.get("table") or "").lower() in ("ip6", "ip6table"):
        return True
    for field in ("source", "destination"):
        value = str(rule.get(field) or "")
        if ":" in value and not _is_any(value):
            return True
    return False


# ---------------------------------------------------------------------------
# Parsers de exports


_IPT_CHAIN_RE = re.compile(r"^:(\S+)\s+(\S+)\s+\[(\d+):(\d+)\]\s*$")
_IPT_COUNTER_RE = re.compile(r"^\[(\d+):(\d+)\]\s+(.*)$")


def _parse_iptables_save(text: str) -> dict[str, Any]:
    """Parser interno de iptables-save: tabelas, cadeias e regras."""
    tables: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("*"):
            current = {"name": line[1:].strip(), "chains": []}
            tables.append(current)
            continue
        if line == "COMMIT":
            current = None
            continue
        if current is None:
            continue
        match = _IPT_CHAIN_RE.match(line)
        if match:
            current["chains"].append({
                "name": match.group(1),
                "table": current["name"],
                "policy": match.group(2),
                "packets": int(match.group(3)),
                "bytes": int(match.group(4)),
                "rules": [],
            })
            continue
        if line.startswith("-A ") or line.startswith("["):
            packets = 0
            nbytes = 0
            counter = _IPT_COUNTER_RE.match(line)
            if counter:
                packets = int(counter.group(1))
                nbytes = int(counter.group(2))
                line = counter.group(3)
            if not line.startswith("-A "):
                continue
            rule = _parse_iptables_rule(line)
            rule["packets"] = packets
            rule["bytes"] = nbytes
            rule["table"] = current["name"]
            chain_name = rule.get("chain")
            chain = next((c for c in current["chains"]
                          if c["name"] == chain_name), None)
            if chain is None:
                chain = {"name": chain_name, "table": current["name"],
                         "policy": None, "packets": 0, "bytes": 0,
                         "rules": []}
                current["chains"].append(chain)
            chain["rules"].append(rule)
    return {"tables": tables,
            "chains": [c for t in tables for c in t["chains"]],
            "rules": [r for t in tables for c in t["chains"]
                      for r in c["rules"]]}


def _parse_iptables_rule(line: str) -> dict[str, Any]:
    """Converte uma linha ``-A ...`` do iptables-save em regra normalizada."""
    tokens = line.split()
    rule: dict[str, Any] = {"raw": line, "log": False}
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        nxt = tokens[i + 1] if i + 1 < len(tokens) else None

        def take() -> str | None:
            nonlocal i
            i += 1
            return tokens[i] if i < len(tokens) else None

        if tok == "-A" and nxt:
            rule["chain"] = take()
        elif tok == "-p" and nxt:
            rule["protocol"] = take()
        elif tok == "-s" and nxt:
            rule["source"] = take()
        elif tok == "-d" and nxt:
            rule["destination"] = take()
        elif tok == "-i" and nxt:
            rule["in_interface"] = take()
        elif tok == "-o" and nxt:
            rule["out_interface"] = take()
        elif tok in ("--dport", "--dports") and nxt:
            rule["destination_port"] = take()
        elif tok in ("--sport", "--sports") and nxt:
            rule["source_port"] = take()
        elif tok == "-j" and nxt:
            target = take()
            rule["action"] = _normalize_action(target)
            rule["target"] = target
            if target and target.upper() == "LOG":
                rule["log"] = True
        elif tok == "--comment" and nxt:
            rule["comment"] = take().strip('"')
        elif tok == "--to-destination" and nxt:
            rule["nat_target"] = take()
        elif tok == "--to-source" and nxt:
            rule["nat_target"] = take()
        elif tok == "--to-ports" and nxt:
            rule["nat_target"] = take()
        i += 1
    return rule


def iptables_save_diff_report(old_text: Any, new_text: Any) -> dict[str, Any]:
    """Compara dois exports iptables-save.

    Relata regras adicionadas, removidas e alteradas (mesma
    identidade — cadeia, protocolo, endereços, portas e interfaces —
    mas ação diferente). Devolve também o resumo por tabela.
    """
    old = _parse_iptables_save(_require_text(old_text, "o export antigo"))
    new = _parse_iptables_save(_require_text(new_text, "o export novo"))

    def index(parsed: dict[str, Any]) -> dict[tuple, dict[str, Any]]:
        out: dict[tuple, dict[str, Any]] = {}
        for rule in parsed["rules"]:
            out.setdefault(_rule_key(rule), rule)
        return out

    old_index = index(old)
    new_index = index(new)
    added = [new_index[k] for k in new_index if k not in old_index]
    removed = [old_index[k] for k in old_index if k not in new_index]
    changed: list[dict[str, Any]] = []
    for key in old_index:
        if key in new_index:
            old_action = _normalize_action(old_index[key].get("action"))
            new_action = _normalize_action(new_index[key].get("action"))
            if old_action != new_action:
                changed.append({
                    "rule": new_index[key], "old_action": old_action,
                    "new_action": new_action,
                })
    by_table: dict[str, dict[str, int]] = {}
    for rule in added:
        by_table.setdefault(str(rule.get("table") or ""), {"added": 0, "removed": 0})
        by_table[str(rule.get("table") or "")]["added"] += 1
    for rule in removed:
        by_table.setdefault(str(rule.get("table") or ""), {"added": 0, "removed": 0})
        by_table[str(rule.get("table") or "")]["removed"] += 1
    return {"added": added, "removed": removed, "changed": changed,
            "added_count": len(added), "removed_count": len(removed),
            "changed_count": len(changed),
            "old_rule_count": len(old["rules"]),
            "new_rule_count": len(new["rules"]), "by_table": by_table}


def parse_nftables_export(text: Any) -> dict[str, Any]:
    """Lê `nft list ruleset` e normaliza tabelas e cadeias.

    Entende blocos ``table <fam> <nome> { chain <nome> { ... } }``,
    a diretiva ``type ... hook ... priority ...; policy ...;`` e
    regras terminadas por ``;`` com ação, protocolo, portas e
    endereços.
    """
    text = _require_text(text, "o export nftables")
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    tables: list[dict[str, Any]] = []
    current_table: dict[str, Any] | None = None
    current_chain: dict[str, Any] | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        table_match = re.match(r"table\s+(\S+)\s+(\S+)\s*\{", line)
        if table_match:
            current_table = {"family": table_match.group(1),
                             "name": table_match.group(2), "chains": []}
            tables.append(current_table)
            current_chain = None
            continue
        chain_match = re.match(r"chain\s+(\S+)\s*\{", line)
        if chain_match and current_table is not None:
            current_chain = {"name": chain_match.group(1),
                             "family": current_table["family"],
                             "table": current_table["name"],
                             "policy": None, "hook": None,
                             "priority": None, "type": None, "rules": []}
            current_table["chains"].append(current_chain)
            continue
        if line == "}":
            if current_chain is not None:
                current_chain = None
            elif current_table is not None:
                current_table = None
            continue
        if current_chain is None:
            continue
        if line.startswith("type "):
            type_match = re.match(
                r"type\s+(\S+)\s+hook\s+(\S+)\s+priority\s+(-?\d+)"
                r"(?:\s*;\s*policy\s+(\S+))?", line)
            if type_match:
                current_chain["type"] = type_match.group(1)
                current_chain["hook"] = type_match.group(2)
                current_chain["priority"] = int(type_match.group(3))
                if type_match.group(4):
                    current_chain["policy"] = type_match.group(4).rstrip(";")
            continue
        if line.startswith("policy "):
            policy_match = re.match(r"policy\s+(\S+)", line)
            if policy_match:
                current_chain["policy"] = policy_match.group(1)
            continue
        rule_text = line.rstrip(";").strip()
        if not rule_text:
            continue
        rule = _parse_nft_rule(rule_text, current_chain)
        current_chain["rules"].append(rule)
    return {"tables": tables,
            "chains": [c for t in tables for c in t["chains"]],
            "rules": [r for t in tables for c in t["chains"]
                      for r in c["rules"]]}


def _parse_nft_rule(text: str, chain: dict[str, Any]) -> dict[str, Any]:
    """Converte uma regra nft em regra normalizada."""
    rule: dict[str, Any] = {"raw": text, "chain": chain["name"],
                            "table": chain["table"],
                            "family": chain["family"], "log": False}
    for keyword, field in (("tcp", "protocol"), ("udp", "protocol"),
                           ("icmp", "protocol"), ("sctp", "protocol")):
        if re.search(rf"\b{keyword}\b", text):
            rule["protocol"] = keyword
            break
    for pattern, field in (
            (r"\bdport\s+\{?([\d,\s\-]+)\}?", "destination_port"),
            (r"\bsport\s+\{?([\d,\s\-]+)\}?", "source_port"),
            (r"\bsaddr\s+(\S+)", "source"),
            (r"\bdaddr\s+(\S+)", "destination"),
            (r"\biifname\s+\"?([\w.\-]+)\"?", "in_interface"),
            (r"\boifname\s+\"?([\w.\-]+)\"?", "out_interface"),
            (r"\biif\s+(\S+)", "in_interface"),
            (r"\boif\s+(\S+)", "out_interface")):
        match = re.search(pattern, text)
        if match:
            value = match.group(1).strip().strip("{}").strip()
            if field in ("destination_port", "source_port"):
                ports = [int(p) for p in re.split(r"[,\s]+", value)
                         if p.isdigit()]
                rule[field] = ports[0] if len(ports) == 1 else ports
            else:
                rule[field] = value
    for action in ("accept", "drop", "reject", "log", "return",
                   "queue", "jump", "goto", "masquerade", "snat", "dnat"):
        if re.search(rf"\b{action}\b", text):
            rule["action"] = _normalize_action(action)
            if action == "log":
                rule["log"] = True
            if action in ("jump", "goto"):
                jump = re.search(rf"\b{action}\s+(\S+)", text)
                if jump:
                    rule["target"] = jump.group(1)
            break
    comment = re.search(r"comment\s+\"([^\"]*)\"", text)
    if comment:
        rule["comment"] = comment.group(1)
    return rule


_UFW_RULE_RE = re.compile(
    r"^(\S+)(?:\s+\(v6\))?\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+IN|\s+OUT)?"
    r"\s+(.+?)\s*$", re.IGNORECASE)


def parse_ufw_status(text: Any) -> dict[str, Any]:
    """Lê `ufw status verbose` e inventaria regras e política.

    Extrai o status (ativo/inativo), a política padrão por
    direção e cada regra (porta/protocolo, ação, direção e origem).
    """
    text = _require_text(text, "o status do UFW")
    status = "unknown"
    defaults: dict[str, str] = {}
    rules: list[dict[str, Any]] = []
    in_rules = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.lower().startswith("status:"):
            status = line.split(":", 1)[1].strip().lower()
            continue
        if line.lower().startswith("default:"):
            for part in line.split(":", 1)[1].split(","):
                part = part.strip()
                match = re.match(r"(\w+)\s+\((\w+)\)", part)
                if match:
                    defaults[match.group(2).lower()] = match.group(1).lower()
            continue
        if line.startswith("To") and "Action" in line and "From" in line:
            in_rules = True
            continue
        if line.startswith("--"):
            continue
        if in_rules:
            match = _UFW_RULE_RE.match(line)
            if not match:
                continue
            target, action, source = match.groups()
            rule: dict[str, Any] = {
                "action": _normalize_action(action),
                "source": source.strip(),
                "raw": line, "log": False,
            }
            direction = "in"
            if re.search(r"\bOUT\b", line, re.IGNORECASE):
                direction = "out"
            rule["direction"] = direction
            if "/" in target:
                port, proto = target.split("/", 1)
                rule["protocol"] = proto.lower()
                try:
                    rule["destination_port"] = int(port)
                except ValueError:
                    rule["destination_port"] = port
            elif target.isdigit():
                rule["destination_port"] = int(target)
            else:
                rule["service"] = target
            if "(v6)" in raw_line:
                rule["family"] = "ipv6"
            rules.append(rule)
    return {"status": status, "defaults": defaults, "rules": rules,
            "rule_count": len(rules),
            "chains": [{"name": "incoming", "policy": defaults.get("incoming")},
                       {"name": "outgoing", "policy": defaults.get("outgoing")},
                       {"name": "routed", "policy": defaults.get("routed")}]}


def parse_firewalld_config(text: Any) -> dict[str, Any]:
    """Lê zonas e serviços do firewalld (XML).

    Aceita um documento ``<zone>`` ou um agregado com várias
    zonas. Extrai serviços, portas, protocolos, interfaces,
    fontes, redirecionamentos, mascaramento e alvo da zona.
    """
    text = _require_text(text, "a configuração do firewalld")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValidationError(f"XML do firewalld inválido: {exc}") from exc
    zones: list[dict[str, Any]] = []
    zone_elements = [root] if root.tag == "zone" else list(root.iter("zone"))
    for element in zone_elements:
        zone: dict[str, Any] = {
            "name": element.get("name"), "target": element.get("target"),
            "version": element.get("version"),
            "services": [], "ports": [], "protocols": [],
            "interfaces": [], "sources": [], "forward_ports": [],
            "masquerade": False, "rules": [],
        }
        short = element.find("short")
        if short is not None and short.text:
            zone["short"] = short.text.strip()
        description = element.find("description")
        if description is not None and description.text:
            zone["description"] = description.text.strip()
        for child in element:
            if child.tag == "service":
                zone["services"].append(child.get("name"))
            elif child.tag == "port":
                zone["ports"].append({
                    "port": child.get("port"), "protocol": child.get("protocol"),
                })
                zone["rules"].append({
                    "zone": zone["name"], "action": "accept",
                    "protocol": child.get("protocol"),
                    "destination_port": child.get("port"),
                })
            elif child.tag == "protocol":
                zone["protocols"].append(child.get("value"))
            elif child.tag == "interface":
                zone["interfaces"].append(child.get("name"))
            elif child.tag == "source":
                zone["sources"].append(child.get("address"))
            elif child.tag == "forward-port":
                zone["forward_ports"].append({
                    "port": child.get("port"),
                    "protocol": child.get("protocol"),
                    "to_port": child.get("to-port"),
                    "to_address": child.get("to-addr"),
                })
            elif child.tag == "masquerade":
                zone["masquerade"] = True
        zones.append(zone)
    if not zones:
        raise ValidationError("nenhuma zona encontrada no XML do firewalld")
    return {"zones": zones, "zone_count": len(zones),
            "rules": [r for z in zones for r in z["rules"]]}


_PF_TABLE_RE = re.compile(
    r"^table\s+<([^>]+)>(.*)$")
_PF_INLINE_RE = re.compile(r"\{([^}]*)\}")


def pf_table_inventory(text: Any) -> dict[str, Any]:
    """Inventaria tabelas de IPs do pf.conf e seu tamanho.

    Para cada ``table <nome>`` extrai o arquivo de origem (quando
    há ``file "..."``), entradas inline entre chaves e os
    sinalizadores (``persist``, ``const``). Redes CIDR contam
    como uma entrada cada.
    """
    text = _require_text(text, "o pf.conf")
    tables: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _PF_TABLE_RE.match(line)
        if not match:
            continue
        name, rest = match.groups()
        table: dict[str, Any] = {"name": name, "entries": [],
                                 "entry_count": 0, "file": None,
                                 "persist": "persist" in rest,
                                 "const": "const" in rest, "raw": line}
        file_match = re.search(r'file\s+"([^"]+)"', rest)
        if file_match:
            table["file"] = file_match.group(1)
        inline = _PF_INLINE_RE.search(rest)
        if inline:
            entries = [e.strip().strip(",") for e in
                       inline.group(1).split(",")]
            table["entries"] = [e for e in entries if e]
            table["entry_count"] = len(table["entries"])
        tables.append(table)
    return {"tables": tables, "table_count": len(tables),
            "total_entries": sum(t["entry_count"] for t in tables)}


def _parse_xml_config(text: Any, what: str) -> ET.Element:
    """Lê um config.xml e devolve a raiz, ou erro de validação."""
    text = _require_text(text, f"o config.xml do {what}")
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValidationError(f"XML do {what} inválido: {exc}") from exc


def _xml_text(element: ET.Element | None, tag: str) -> str | None:
    """Texto de um filho XML, ou None."""
    if element is None:
        return None
    child = element.find(tag)
    if child is None or child.text is None:
        return None
    return child.text.strip()


def _xml_address(element: ET.Element | None, tag: str) -> dict[str, Any]:
    """Normaliza um bloco <source>/<destination> com address e port."""
    if element is None:
        return {}
    block = element.find(tag)
    if block is None:
        return {}
    address = _xml_text(block, "address")
    port = _xml_text(block, "port")
    return {"address": address or "any", "port": port}


def parse_pfsense_config(text: Any) -> dict[str, Any]:
    """Lê `config.xml` do pfSense e extrai regras e NAT.

    Regras de ``<filter><rule>`` (interface, protocolo, origem,
    destino, ação, descrição) e regras de ``<nat><rule>`` (alvo,
    porta local, protocolo, interface).
    """
    root = _parse_xml_config(text, "pfSense")
    rules: list[dict[str, Any]] = []
    filter_block = root.find("filter")
    if filter_block is not None:
        for element in filter_block.findall("rule"):
            source = _xml_address(element, "source")
            destination = _xml_address(element, "destination")
            rules.append({
                "action": _normalize_action(_xml_text(element, "type") or "pass"),
                "interface": _xml_text(element, "interface"),
                "protocol": _xml_text(element, "protocol") or "any",
                "source": source.get("address", "any"),
                "source_port": source.get("port"),
                "destination": destination.get("address", "any"),
                "destination_port": destination.get("port"),
                "description": _xml_text(element, "descr"),
                "log": _xml_text(element, "log") == "1",
                "disabled": _xml_text(element, "disabled") == "1",
            })
    nat: list[dict[str, Any]] = []
    nat_block = root.find("nat")
    if nat_block is not None:
        for element in nat_block.findall("rule"):
            nat.append({
                "interface": _xml_text(element, "interface"),
                "protocol": _xml_text(element, "protocol") or "any",
                "source": _xml_address(element, "source").get("address", "any"),
                "destination": _xml_address(element, "destination").get("address", "any"),
                "destination_port": _xml_address(element, "destination").get("port"),
                "target": _xml_text(element, "target"),
                "local_port": _xml_text(element, "local-port"),
                "description": _xml_text(element, "descr"),
                "disabled": _xml_text(element, "disabled") == "1",
                "kind": "dnat" if _xml_text(element, "target") else "nat",
            })
    interfaces = [iface.tag for iface in root.find("interfaces")] \
        if root.find("interfaces") is not None else []
    return {"rules": rules, "rule_count": len(rules),
            "nat": nat, "nat_count": len(nat), "interfaces": interfaces}


def parse_opnsense_config(text: Any) -> dict[str, Any]:
    """Lê `config.xml` do OPNsense e extrai regras e NAT.

    Regras de ``<filter><rule>`` e regras de ``<nat><rule>`` e
    ``<nat><outbound>``. O formato é próximo ao do pfSense, com
    campos próprios como ``<log>``, ``<disabled>`` e ``<nat>``.
    """
    root = _parse_xml_config(text, "OPNsense")
    rules: list[dict[str, Any]] = []
    filter_block = root.find("filter")
    if filter_block is not None:
        for element in filter_block.findall("rule"):
            source = _xml_address(element, "source")
            destination = _xml_address(element, "destination")
            rules.append({
                "action": _normalize_action(_xml_text(element, "action") or "pass"),
                "interface": _xml_text(element, "interface"),
                "protocol": _xml_text(element, "protocol") or "any",
                "source": source.get("address", "any"),
                "source_port": source.get("port"),
                "destination": destination.get("address", "any"),
                "destination_port": destination.get("port"),
                "description": _xml_text(element, "descr"),
                "log": bool(_xml_text(element, "log")),
                "disabled": bool(_xml_text(element, "disabled")),
                "direction": _xml_text(element, "direction"),
            })
    nat: list[dict[str, Any]] = []
    nat_block = root.find("nat")
    if nat_block is not None:
        for element in nat_block.findall("rule"):
            nat.append({
                "interface": _xml_text(element, "interface"),
                "protocol": _xml_text(element, "protocol") or "any",
                "source": _xml_address(element, "source").get("address", "any"),
                "destination": _xml_address(element, "destination").get("address", "any"),
                "destination_port": _xml_address(element, "destination").get("port"),
                "target": _xml_text(element, "target"),
                "local_port": _xml_text(element, "local-port"),
                "description": _xml_text(element, "descr"),
                "disabled": bool(_xml_text(element, "disabled")),
                "kind": "dnat" if _xml_text(element, "target") else "nat",
            })
        for element in nat_block.findall("outbound"):
            nat.append({
                "interface": _xml_text(element, "interface"),
                "protocol": "any",
                "source": _xml_address(element, "source").get("address", "any"),
                "destination": _xml_address(element, "destination").get("address", "any"),
                "target": _xml_text(element, "target"),
                "description": "outbound nat",
                "kind": "snat",
            })
    return {"rules": rules, "rule_count": len(rules),
            "nat": nat, "nat_count": len(nat)}


_MIKROTIK_SECTION_RE = re.compile(r"^/([\w /-]+)\s*$")


def parse_mikrotik_export(text: Any) -> dict[str, Any]:
    """Lê export do RouterOS e extrai regras de firewall e NAT.

    Entende linhas ``/ip firewall filter add chain=... action=...
    protocol=... dst-port=...`` e ``/ip firewall nat add ...``,
    além de ``/ip firewall address-list add ...``.
    """
    text = _require_text(text, "o export do RouterOS")
    rules: list[dict[str, Any]] = []
    nat: list[dict[str, Any]] = []
    address_lists: list[dict[str, Any]] = []
    section = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        section_match = _MIKROTIK_SECTION_RE.match(line)
        if section_match and not line.startswith("add "):
            section = section_match.group(1).strip().replace(" ", "/")
            continue
        if not line.startswith("add "):
            continue
        fields = _parse_mikrotik_fields(line[4:])
        if section in ("ip/firewall/filter", "ipv6/firewall/filter"):
            rules.append({
                "chain": fields.get("chain"),
                "action": _normalize_action(fields.get("action")),
                "protocol": fields.get("protocol", "any"),
                "source": fields.get("src-address", "any"),
                "destination": fields.get("dst-address", "any"),
                "source_port": fields.get("src-port"),
                "destination_port": fields.get("dst-port"),
                "in_interface": fields.get("in-interface"),
                "out_interface": fields.get("out-interface"),
                "comment": fields.get("comment"),
                "log": fields.get("log") == "yes",
                "disabled": fields.get("disabled") == "yes",
                "family": "ipv6" if section.startswith("ipv6") else "ipv4",
            })
        elif section in ("ip/firewall/nat", "ipv6/firewall/nat"):
            nat.append({
                "chain": fields.get("chain"),
                "action": _normalize_action(fields.get("action")),
                "protocol": fields.get("protocol", "any"),
                "source": fields.get("src-address", "any"),
                "destination": fields.get("dst-address", "any"),
                "destination_port": fields.get("dst-port"),
                "to_addresses": fields.get("to-addresses"),
                "to_ports": fields.get("to-ports"),
                "comment": fields.get("comment"),
                "disabled": fields.get("disabled") == "yes",
                "kind": "dnat" if fields.get("action") == "dst-nat"
                        else "snat" if fields.get("action") == "src-nat"
                        else "nat",
            })
        elif section == "ip/firewall/address-list":
            address_lists.append({
                "list": fields.get("list"), "address": fields.get("address"),
                "comment": fields.get("comment"),
                "disabled": fields.get("disabled") == "yes",
            })
    return {"rules": rules, "rule_count": len(rules),
            "nat": nat, "nat_count": len(nat),
            "address_lists": address_lists}


def _parse_mikrotik_fields(text: str) -> dict[str, str]:
    """Extrai pares ``chave=valor`` (valor pode vir entre aspas)."""
    fields: dict[str, str] = {}
    for match in re.finditer(r'([\w\-]+)=("(?:[^"\\]|\\.)*"|\S+)', text):
        value = match.group(2)
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        fields[match.group(1)] = value
    return fields


def parse_windows_firewall_export(text: Any) -> dict[str, Any]:
    """Lê export do `netsh advfirewall` e inventaria regras.

    Cada bloco começa com ``Rule Name:`` e traz ``Enabled``,
    ``Direction``, ``Profiles``, ``LocalIP``, ``RemoteIP``,
    ``Protocol``, ``LocalPort``, ``RemotePort`` e ``Action``.
    """
    text = _require_text(text, "o export do netsh")
    rules: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            if current is not None:
                rules.append(current)
                current = None
            continue
        if line.startswith("Rule Name:"):
            if current is not None:
                rules.append(current)
            current = {"name": line.split(":", 1)[1].strip(),
                       "log": False}
            continue
        if current is None:
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "enabled":
            current["enabled"] = value.lower() == "yes"
        elif key == "direction":
            current["direction"] = value.lower()
        elif key == "profiles":
            current["profiles"] = [p.strip() for p in value.split(",")]
        elif key == "localip":
            current["source"] = "any" if value.lower() == "any" else value
        elif key == "remoteip":
            current["destination"] = "any" if value.lower() == "any" else value
        elif key == "protocol":
            current["protocol"] = value.lower()
        elif key == "localport":
            current["destination_port"] = value
        elif key == "remoteport":
            current["source_port"] = value
        elif key == "action":
            current["action"] = _normalize_action(value)
        elif key == "program":
            current["program"] = value
        elif key == "service":
            current["service"] = value
    if current is not None:
        rules.append(current)
    return {"rules": rules, "rule_count": len(rules),
            "enabled_count": sum(1 for r in rules if r.get("enabled"))}


def parse_openwrt_firewall_config(text: Any) -> dict[str, Any]:
    """Lê configuração UCI de firewall do OpenWrt.

    Entende blocos ``config defaults|zone|rule|forwarding|redirect``
    com ``option`` e ``list``. Devolve padrões, zonas, regras,
    encaminhamentos e redirecionamentos (DNAT).
    """
    text = _require_text(text, "a configuração UCI")
    defaults: dict[str, Any] = {}
    zones: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    forwardings: list[dict[str, Any]] = []
    redirects: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    current_kind: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        config_match = re.match(r"config\s+(\S+)(?:\s+'([^']+)')?", line)
        if config_match:
            current_kind = config_match.group(1)
            name = config_match.group(2)
            current = {"name": name, "options": {}, "lists": {}}
            if current_kind == "defaults":
                defaults = current["options"]
            elif current_kind == "zone":
                zones.append(current)
            elif current_kind == "rule":
                rules.append(current)
            elif current_kind == "forwarding":
                forwardings.append(current)
            elif current_kind == "redirect":
                redirects.append(current)
            else:
                current = None
            continue
        if current is None:
            continue
        option_match = re.match(r"option\s+(\S+)\s+'([^']*)'", line)
        if option_match:
            current["options"][option_match.group(1)] = option_match.group(2)
            continue
        list_match = re.match(r"list\s+(\S+)\s+'([^']*)'", line)
        if list_match:
            current["lists"].setdefault(list_match.group(1), []).append(
                list_match.group(2))
    norm_rules: list[dict[str, Any]] = []
    for block in rules:
        opts = block["options"]
        norm_rules.append({
            "name": block["name"], "action": _normalize_action(opts.get("target")),
            "source": opts.get("src", "any"),
            "destination": opts.get("dest", "any"),
            "protocol": opts.get("proto", "any"),
            "source_port": opts.get("src_port"),
            "destination_port": opts.get("dest_port"),
            "comment": block["name"],
        })
    norm_nat: list[dict[str, Any]] = []
    for block in redirects:
        opts = block["options"]
        norm_nat.append({
            "name": block["name"], "kind": "dnat",
            "source": opts.get("src", "any"),
            "destination_port": opts.get("src_dport"),
            "target": opts.get("dest_ip"),
            "local_port": opts.get("dest_port"),
            "protocol": opts.get("proto", "any"),
        })
    return {"defaults": defaults, "zones": zones, "rules": norm_rules,
            "rule_count": len(norm_rules), "forwardings": forwardings,
            "redirects": norm_nat, "nat": norm_nat,
            "chains": [{"name": "input", "policy": defaults.get("input")},
                       {"name": "output", "policy": defaults.get("output")},
                       {"name": "forward", "policy": defaults.get("forward")}]}


# ---------------------------------------------------------------------------
# Auditorias sobre regras e configs normalizadas


def firewall_default_policy_audit(config: Any) -> dict[str, Any]:
    """Audita política padrão (DROP vs ACCEPT) por cadeia/zona.

    Recebe uma config normalizada (dict com ``chains`` e/ou
    ``zones``, como devolvem os parsers). Política padrão ACCEPT
    é achado de severidade alta; DROP/REJECT é seguro.
    """
    config = _require_dict(config, "a configuração")
    policies: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for chain in config.get("chains") or []:
        if not isinstance(chain, dict):
            continue
        policy = str(chain.get("policy") or "").upper()
        if not policy:
            continue
        entry = {"kind": "chain", "name": chain.get("name"),
                 "policy": policy}
        policies.append(entry)
        if policy in ("ACCEPT", "ALLOW"):
            findings.append({**entry, "severity": "alta",
                             "issue": "política padrão permissiva (ACCEPT)"})
    for zone in config.get("zones") or []:
        if not isinstance(zone, dict):
            continue
        target = str(zone.get("target") or "").upper()
        if not target:
            continue
        entry = {"kind": "zone", "name": zone.get("name"), "policy": target}
        policies.append(entry)
        if target in ("ACCEPT", "ALLOW"):
            findings.append({**entry, "severity": "alta",
                             "issue": "zona com alvo permissivo (ACCEPT)"})
    for direction, policy in (config.get("defaults") or {}).items():
        if isinstance(policy, str) and policy:
            entry = {"kind": "default", "name": direction,
                     "policy": policy.upper()}
            policies.append(entry)
            if policy.upper() in ("ACCEPT", "ALLOW"):
                findings.append({**entry, "severity": "alta",
                                 "issue": "política padrão permissiva (ACCEPT)"})
    return {"policies": policies, "findings": findings,
            "insecure_count": len(findings)}


def firewall_rule_shadow_detect(rules: Any) -> dict[str, Any]:
    """Detecta regras inalcançáveis por regra anterior mais genérica.

    Uma regra é sombra quando uma regra anterior casa com todo
    pacote que ela casaria (origem/destino contidos, protocolo
    igual ou 'any', portas contidas). A regra anterior é relatada
    como a que faz sombra.
    """
    rules = _require_list(rules, "as regras")
    shadowed: list[dict[str, Any]] = []
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise ValidationError("cada regra precisa ser um dicionário")
        for earlier_index, earlier in enumerate(rules[:index]):
            if not isinstance(earlier, dict):
                continue
            if _matches_superset(earlier, rule):
                shadowed.append({
                    "rule_index": index, "rule": rule,
                    "shadowed_by_index": earlier_index,
                    "shadowed_by": earlier,
                })
                break
    return {"shadowed": shadowed, "shadowed_count": len(shadowed),
            "rule_count": len(rules)}


def firewall_rule_redundancy_detect(rules: Any) -> dict[str, Any]:
    """Detecta regras duplicadas ou subsumidas por outras.

    Duplicata é a mesma identidade de regra repetida. Subsumida é
    uma regra totalmente coberta por outra com a mesma ação (em
    qualquer posição).
    """
    rules = _require_list(rules, "as regras")
    seen: dict[tuple, int] = {}
    duplicates: list[dict[str, Any]] = []
    subsumed: list[dict[str, Any]] = []
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise ValidationError("cada regra precisa ser um dicionário")
        key = (_rule_key(rule), _normalize_action(rule.get("action")))
        if key in seen:
            duplicates.append({"rule_index": index, "rule": rule,
                               "first_index": seen[key]})
        else:
            seen[key] = index
    for index, rule in enumerate(rules):
        if any(d["rule_index"] == index for d in duplicates):
            continue
        for other_index, other in enumerate(rules):
            if other_index == index or not isinstance(other, dict):
                continue
            if _normalize_action(other.get("action")) != _normalize_action(rule.get("action")):
                continue
            if _matches_superset(other, rule):
                subsumed.append({"rule_index": index, "rule": rule,
                                 "subsumed_by_index": other_index,
                                 "subsumed_by": other})
                break
    return {"duplicates": duplicates, "subsumed": subsumed,
            "duplicate_count": len(duplicates),
            "subsumed_count": len(subsumed),
            "rule_count": len(rules)}


def firewall_rule_order_audit(rules: Any) -> dict[str, Any]:
    """Avalia ordem das regras (específicas antes de genéricas).

    Sinaliza pares em que uma regra genérica aparece antes de uma
    regra mais específica com ação diferente: a específica pode
    nunca ser alcançada.
    """
    rules = _require_list(rules, "as regras")
    findings: list[dict[str, Any]] = []
    for i, generic in enumerate(rules):
        if not isinstance(generic, dict):
            raise ValidationError("cada regra precisa ser um dicionário")
        for j, specific in enumerate(rules[i + 1:], start=i + 1):
            if not isinstance(specific, dict):
                continue
            if _normalize_action(generic.get("action")) == _normalize_action(specific.get("action")):
                continue
            if _matches_superset(generic, specific) and not _matches_superset(specific, generic):
                findings.append({
                    "generic_index": i, "generic_rule": generic,
                    "specific_index": j, "specific_rule": specific,
                    "issue": "regra genérica antes de regra específica com ação diferente",
                })
    return {"findings": findings, "finding_count": len(findings),
            "rule_count": len(rules)}


def firewall_wide_open_rule_detect(rules: Any) -> dict[str, Any]:
    """Sinaliza regras any-any ou 0.0.0.0/0 irrestritas.

    Regra permissiva (accept/allow) com origem 'any', destino
    'any' e portas 'any' (ou porta de destino 'any') é achado de
    severidade alta.
    """
    rules = _require_list(rules, "as regras")
    findings: list[dict[str, Any]] = []
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise ValidationError("cada regra precisa ser um dicionário")
        action = _normalize_action(rule.get("action"))
        if action not in ("accept", "allow"):
            continue
        source_open = _is_any(rule.get("source"))
        dest_open = _is_any(rule.get("destination"))
        ports_open = _ports(rule.get("destination_port")) is None
        if source_open and dest_open and ports_open:
            findings.append({"rule_index": index, "rule": rule,
                             "severity": "alta",
                             "issue": "regra any-any irrestrita"})
        elif source_open and ports_open:
            findings.append({"rule_index": index, "rule": rule,
                             "severity": "média",
                             "issue": "origem irrestrita com porta irrestrita"})
    return {"findings": findings, "finding_count": len(findings),
            "rule_count": len(rules)}


def firewall_rule_hit_count_report(text: Any) -> dict[str, Any]:
    """Resume contadores de uso por regra a partir do export.

    Lê um iptables-save com contadores ``[pacotes:bytes]`` e
    devolve cada regra com seus contadores e os totais.
    """
    parsed = _parse_iptables_save(_require_text(text, "o export"))
    entries: list[dict[str, Any]] = []
    for rule in parsed["rules"]:
        entries.append({**rule, "hits": rule.get("packets", 0)})
    total_packets = sum(e["packets"] for e in entries)
    total_bytes = sum(e["bytes"] for e in entries)
    entries.sort(key=lambda e: e["packets"], reverse=True)
    return {"rules": entries, "rule_count": len(entries),
            "total_packets": total_packets, "total_bytes": total_bytes}


def firewall_unused_rule_report(text: Any) -> dict[str, Any]:
    """Lista regras com zero hits em export com contadores.

    Reaproveita o relatório de contadores e filtra as regras com
    ``packets == 0``; regras sem contador no export contam como
    sem dados, não como sem uso.
    """
    parsed = _parse_iptables_save(_require_text(text, "o export"))
    has_counters = "[" in text
    unused = [rule for rule in parsed["rules"]
              if rule.get("packets", 0) == 0]
    return {"unused": unused, "unused_count": len(unused),
            "rule_count": len(parsed["rules"]),
            "has_counters": has_counters}


def firewall_egress_audit(config: Any) -> dict[str, Any]:
    """Audita filtragem de saída e portas permitidas para fora.

    Usa as regras da cadeia OUTPUT (ou direção ``out``) da config
    normalizada. Relata as portas de destino permitidas e sinaliza
    saída irrestrita (allow any-any na saída).
    """
    rules = _rules_from_config(config)
    egress = [r for r in rules
              if str(r.get("chain") or "").upper() == "OUTPUT"
              or str(r.get("direction") or "").lower() == "out"]
    allowed_ports: set[int] = set()
    unrestricted = False
    for rule in egress:
        if _normalize_action(rule.get("action")) not in ("accept", "allow"):
            continue
        ports = _ports(rule.get("destination_port"))
        if ports is None:
            if _is_any(rule.get("destination")) and _is_any(rule.get("source")):
                unrestricted = True
        else:
            allowed_ports.update(ports)
    findings: list[dict[str, Any]] = []
    if unrestricted:
        findings.append({"severity": "alta",
                         "issue": "saída irrestrita (allow any-any na cadeia OUTPUT)"})
    if not egress:
        findings.append({"severity": "média",
                         "issue": "nenhuma regra de saída encontrada"})
    return {"egress_rules": egress, "egress_rule_count": len(egress),
            "allowed_destination_ports": sorted(allowed_ports),
            "unrestricted_egress": unrestricted, "findings": findings}


def firewall_ingress_audit(config: Any) -> dict[str, Any]:
    """Audita portas expostas para entrada por zona/interface.

    Usa as regras da cadeia INPUT (ou direção ``in``) e as zonas
    da config normalizada. Relata portas de destino permitidas
    por cadeia/zona.
    """
    config = _require_dict(config, "a configuração")
    rules = _rules_from_config(config)
    ingress = [r for r in rules
               if str(r.get("chain") or "").upper() == "INPUT"
               or str(r.get("direction") or "").lower() == "in"
               or r.get("zone")]
    by_scope: dict[str, set[int]] = {}
    for rule in ingress:
        if _normalize_action(rule.get("action")) not in ("accept", "allow"):
            continue
        scope = str(rule.get("zone") or rule.get("chain") or
                    rule.get("in_interface") or "default")
        ports = _ports(rule.get("destination_port"))
        if ports is None:
            by_scope.setdefault(scope, set()).add(-1)  # -1 = todas
        else:
            by_scope.setdefault(scope, set()).update(ports)
    exposed = {scope: sorted(ports) for scope, ports in by_scope.items()}
    findings: list[dict[str, Any]] = []
    for scope, ports in exposed.items():
        if -1 in ports:
            findings.append({"scope": scope, "severity": "alta",
                             "issue": "todas as portas expostas para entrada"})
    return {"ingress_rules": ingress, "ingress_rule_count": len(ingress),
            "exposed_ports": exposed, "findings": findings}


def firewall_nat_rule_inventory(config: Any) -> dict[str, Any]:
    """Inventaria regras NAT (SNAT/DNAT) e seus alvos.

    Aceita uma config normalizada com lista ``nat`` ou um texto
    iptables-save (usa a tabela ``nat``).
    """
    if isinstance(config, str):
        parsed = _parse_iptables_save(_require_text(config, "o export"))
        nat = [r for r in parsed["rules"]
               if str(r.get("table") or "") == "nat"]
        return {"nat": nat, "nat_count": len(nat),
                "snat_count": sum(1 for r in nat
                                  if _normalize_action(r.get("action")) in ("snat", "masquerade")),
                "dnat_count": sum(1 for r in nat
                                  if _normalize_action(r.get("action")) in ("dnat", "redirect"))}
    config = _require_dict(config, "a configuração")
    nat = [n for n in config.get("nat") or [] if isinstance(n, dict)]
    kinds: dict[str, int] = {}
    for entry in nat:
        kind = str(entry.get("kind") or entry.get("action") or "nat").lower()
        kinds[kind] = kinds.get(kind, 0) + 1
    return {"nat": nat, "nat_count": len(nat), "by_kind": kinds,
            "snat_count": kinds.get("snat", 0) + kinds.get("masquerade", 0),
            "dnat_count": kinds.get("dnat", 0) + kinds.get("redirect", 0)}


def firewall_port_forward_audit(config: Any) -> dict[str, Any]:
    """Audita redirecionamentos de porta e serviços expostos.

    A partir das regras DNAT/redirect do inventário NAT, relata
    porta externa, alvo interno e sinaliza encaminhamentos para
    portas de administração ou com origem irrestrita.
    """
    inventory = firewall_nat_rule_inventory(config)
    forwards: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for entry in inventory["nat"]:
        kind = str(entry.get("kind") or entry.get("action") or "").lower()
        if kind not in ("dnat", "redirect"):
            continue
        target_port = entry.get("local_port") or entry.get("to_ports")
        try:
            target_port_int = int(str(target_port).split("-")[0]) \
                if target_port is not None else None
        except ValueError:
            target_port_int = None
        forward = {
            "external_port": entry.get("destination_port"),
            "internal_target": entry.get("target") or entry.get("to_addresses"),
            "internal_port": target_port,
            "protocol": entry.get("protocol", "any"),
            "source": entry.get("source", "any"),
            "comment": entry.get("description") or entry.get("comment"),
        }
        forwards.append(forward)
        if target_port_int in _ADMIN_PORTS:
            findings.append({**forward, "severity": "alta",
                             "issue": "redirecionamento para porta de administração"})
        elif _is_any(entry.get("source")):
            findings.append({**forward, "severity": "média",
                             "issue": "redirecionamento com origem irrestrita"})
    return {"forwards": forwards, "forward_count": len(forwards),
            "findings": findings}


def firewall_dmz_detect(config: Any) -> dict[str, Any]:
    """Detecta host em DMZ e serviços liberados para ele.

    Procura zona chamada ``dmz`` (ou interface/endereço com esse
    nome) na config normalizada e lista os serviços/portas que a
    zona permite.
    """
    config = _require_dict(config, "a configuração")
    dmz_zones: list[dict[str, Any]] = []
    for zone in config.get("zones") or []:
        if not isinstance(zone, dict):
            continue
        name = str(zone.get("name") or "").lower()
        if "dmz" in name:
            services = list(zone.get("services") or [])
            ports = [p.get("port") for p in zone.get("ports") or []
                     if isinstance(p, dict)]
            dmz_zones.append({"zone": zone.get("name"),
                              "interfaces": zone.get("interfaces") or [],
                              "services": services, "ports": ports,
                              "target": zone.get("target")})
    rules = _rules_from_config(config)
    dmz_rules = [r for r in rules
                 if "dmz" in str(r.get("zone") or r.get("in_interface")
                                 or r.get("destination") or "").lower()]
    return {"dmz_detected": bool(dmz_zones or dmz_rules),
            "dmz_zones": dmz_zones, "dmz_rules": dmz_rules,
            "dmz_rule_count": len(dmz_rules)}


def firewall_logging_gap_audit(rules: Any) -> dict[str, Any]:
    """Aponta regras de bloqueio sem log associado.

    Regras drop/deny/reject sem ``log`` verdadeiro são lacunas:
    o bloqueio acontece sem registro para investigação.
    """
    rules = _require_list(rules, "as regras")
    gaps: list[dict[str, Any]] = []
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise ValidationError("cada regra precisa ser um dicionário")
        if _normalize_action(rule.get("action")) in ("drop", "deny", "reject") \
                and not rule.get("log"):
            gaps.append({"rule_index": index, "rule": rule,
                         "issue": "regra de bloqueio sem log"})
    return {"gaps": gaps, "gap_count": len(gaps), "rule_count": len(rules)}


def firewall_zone_audit(config: Any) -> dict[str, Any]:
    """Audita atribuição de interfaces a zonas e políticas.

    Sinaliza interface em mais de uma zona, zona sem interface e
    zona sem alvo/política definidos.
    """
    config = _require_dict(config, "a configuração")
    zones = [z for z in config.get("zones") or [] if isinstance(z, dict)]
    interface_zones: dict[str, list[str]] = {}
    findings: list[dict[str, Any]] = []
    for zone in zones:
        name = str(zone.get("name") or "")
        interfaces = zone.get("interfaces") or []
        if not interfaces:
            findings.append({"zone": name, "severity": "baixa",
                             "issue": "zona sem interface atribuída"})
        if not zone.get("target"):
            findings.append({"zone": name, "severity": "baixa",
                             "issue": "zona sem alvo/política"})
        for iface in interfaces:
            interface_zones.setdefault(str(iface), []).append(name)
    for iface, zone_names in interface_zones.items():
        if len(zone_names) > 1:
            findings.append({"interface": iface, "zones": zone_names,
                             "severity": "alta",
                             "issue": "interface atribuída a várias zonas"})
    return {"zones": zones, "zone_count": len(zones),
            "interface_zones": interface_zones, "findings": findings}


def firewall_service_exposure_report(config: Any) -> dict[str, Any]:
    """Resume serviços alcançáveis por zona/interface.

    Combina serviços e portas das zonas com as regras de entrada
    da config normalizada, agrupando por zona/interface.
    """
    config = _require_dict(config, "a configuração")
    exposure: dict[str, dict[str, Any]] = {}
    for zone in config.get("zones") or []:
        if not isinstance(zone, dict):
            continue
        name = str(zone.get("name") or "default")
        entry = exposure.setdefault(name, {"services": set(), "ports": set(),
                                           "interfaces": set()})
        entry["services"].update(zone.get("services") or [])
        for port in zone.get("ports") or []:
            if isinstance(port, dict) and port.get("port"):
                entry["ports"].add(str(port["port"]))
        entry["interfaces"].update(zone.get("interfaces") or [])
    for rule in _rules_from_config(config):
        if _normalize_action(rule.get("action")) not in ("accept", "allow"):
            continue
        scope = str(rule.get("zone") or rule.get("in_interface")
                    or rule.get("chain") or "default")
        entry = exposure.setdefault(scope, {"services": set(), "ports": set(),
                                            "interfaces": set()})
        ports = _ports(rule.get("destination_port"))
        if ports:
            entry["ports"].update(str(p) for p in ports)
        if rule.get("service"):
            entry["services"].add(str(rule["service"]))
    result = {scope: {"services": sorted(v["services"]),
                      "ports": sorted(v["ports"], key=lambda p: (len(p), p)),
                      "interfaces": sorted(v["interfaces"])}
              for scope, v in exposure.items()}
    return {"exposure": result, "scope_count": len(result)}


def _flatten(value: Any, prefix: str, out: dict[str, Any]) -> None:
    """Achata dict/lista em caminhos pontilhados -> valor escalar."""
    if isinstance(value, dict):
        for key, item in value.items():
            _flatten(item, f"{prefix}.{key}" if prefix else str(key), out)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _flatten(item, f"{prefix}[{index}]", out)
    else:
        out[prefix] = value


def firewall_config_drift_report(old: Any, new: Any) -> dict[str, Any]:
    """Compara duas versões da config de firewall e lista mudanças.

    Aceita dois textos (diff por linha) ou dois dicts (diff por
    caminho achatado). Mudança é um valor diferente no mesmo
    caminho; adição/remoção é caminho presente só num lado.
    """
    if isinstance(old, str) and isinstance(new, str):
        old_lines = {line.strip() for line in
                     _require_text(old, "a config antiga").splitlines()
                     if line.strip() and not line.strip().startswith("#")}
        new_lines = {line.strip() for line in
                     _require_text(new, "a config nova").splitlines()
                     if line.strip() and not line.strip().startswith("#")}
        return {"added": sorted(new_lines - old_lines),
                "removed": sorted(old_lines - new_lines),
                "changed": [],
                "added_count": len(new_lines - old_lines),
                "removed_count": len(old_lines - new_lines),
                "changed_count": 0}
    old = _require_dict(old, "a config antiga")
    new = _require_dict(new, "a config nova")
    old_flat: dict[str, Any] = {}
    new_flat: dict[str, Any] = {}
    _flatten(old, "", old_flat)
    _flatten(new, "", new_flat)
    added = [k for k in new_flat if k not in old_flat]
    removed = [k for k in old_flat if k not in new_flat]
    changed = [{"path": k, "old": old_flat[k], "new": new_flat[k]}
               for k in old_flat
               if k in new_flat and old_flat[k] != new_flat[k]]
    return {"added": sorted(added), "removed": sorted(removed),
            "changed": changed,
            "added_count": len(added), "removed_count": len(removed),
            "changed_count": len(changed)}


_EXPIRY_RE = re.compile(
    r"(?:expir\w*|until|validade|v[aá]lido\s+at[eé]|remove\s+(?:after|em))"
    r"\s*:?\s*(\d{4}-\d{2}-\d{2})", re.IGNORECASE)


def firewall_rule_expiry_report(rules: Any,
                                reference_date: Any = None) -> dict[str, Any]:
    """Lista regras com comentários de expiração vencida.

    Procura no comentário datas ``AAAA-MM-DD`` após palavras como
    ``expires``, ``until`` ou ``validade``. ``reference_date``
    aceita ``date`` ou string ``AAAA-MM-DD``; sem ela, usa hoje.
    """
    rules = _require_list(rules, "as regras")
    if reference_date is None:
        reference = date.today()
    elif isinstance(reference_date, date):
        reference = reference_date
    elif isinstance(reference_date, str):
        try:
            parts = [int(p) for p in reference_date.split("-")]
            reference = date(parts[0], parts[1], parts[2])
        except (ValueError, IndexError) as exc:
            raise ValidationError(
                "reference_date precisa ser AAAA-MM-DD") from exc
    else:
        raise ValidationError("reference_date precisa ser date ou AAAA-MM-DD")
    expired: list[dict[str, Any]] = []
    upcoming: list[dict[str, Any]] = []
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise ValidationError("cada regra precisa ser um dicionário")
        comment = str(rule.get("comment") or "")
        match = _EXPIRY_RE.search(comment)
        if not match:
            continue
        try:
            parts = [int(p) for p in match.group(1).split("-")]
            expiry = date(parts[0], parts[1], parts[2])
        except ValueError:
            continue
        entry = {"rule_index": index, "rule": rule,
                 "expires": match.group(1)}
        if expiry < reference:
            expired.append(entry)
        else:
            upcoming.append(entry)
    return {"expired": expired, "expired_count": len(expired),
            "upcoming": upcoming, "upcoming_count": len(upcoming),
            "reference_date": reference.isoformat()}


def firewall_ipv6_rule_audit(config: Any) -> dict[str, Any]:
    """Audita regras IPv6 (ip6tables/nft inet) separadas das IPv4.

    Conta regras v4 e v6, verifica a política padrão das cadeias
    v6 e sinaliza ausência de regras v6 quando há regras v4, ou
    política padrão ACCEPT em cadeia v6.
    """
    rules = _rules_from_config(config)
    v4 = [r for r in rules if not _is_ipv6_rule(r)]
    v6 = [r for r in rules if _is_ipv6_rule(r)]
    findings: list[dict[str, Any]] = []
    if v4 and not v6:
        findings.append({"severity": "alta",
                         "issue": "há regras IPv4 mas nenhuma regra IPv6"})
    config_dict = config if isinstance(config, dict) else {}
    for chain in config_dict.get("chains") or []:
        if not isinstance(chain, dict):
            continue
        family = str(chain.get("family") or chain.get("table") or "").lower()
        if family in ("inet6", "ip6", "ipv6", "inet") and \
                str(chain.get("policy") or "").upper() in ("ACCEPT", "ALLOW"):
            findings.append({"chain": chain.get("name"), "severity": "alta",
                             "issue": "cadeia IPv6 com política padrão ACCEPT"})
    return {"ipv4_rule_count": len(v4), "ipv6_rule_count": len(v6),
            "ipv6_rules": v6, "findings": findings}


def firewall_admin_access_audit(config: Any) -> dict[str, Any]:
    """Verifica quem pode alcançar interfaces de administração.

    Regras permissivas para portas de administração (22, 23, 3389,
    5900, 8080, 8443, 9090, 10000, 8006) com origem irrestrita
    são achados de severidade alta; com origem restrita, de
    severidade baixa (informativo).
    """
    rules = _rules_from_config(config)
    findings: list[dict[str, Any]] = []
    for index, rule in enumerate(rules):
        if _normalize_action(rule.get("action")) not in ("accept", "allow"):
            continue
        ports = _ports(rule.get("destination_port"))
        if not ports:
            continue
        admin_ports = sorted(ports & _ADMIN_PORTS)
        if not admin_ports:
            continue
        if _is_any(rule.get("source")):
            severity = "alta"
            issue = "acesso administrativo a partir de qualquer origem"
        else:
            severity = "baixa"
            issue = "acesso administrativo restrito a origem específica"
        findings.append({"rule_index": index, "rule": rule,
                         "admin_ports": admin_ports, "severity": severity,
                         "issue": issue})
    return {"findings": findings, "finding_count": len(findings),
            "rule_count": len(rules)}
