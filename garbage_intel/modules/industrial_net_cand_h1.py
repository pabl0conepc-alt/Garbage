"""Rede industrial — lote H01 (grupo H).

Parser offline de `running-config` do Cisco IOS: interfaces, ACLs,
NAT, rotas e serviços de acesso, com sinalização de práticas
inseguras (Telnet, segredos expostos no texto).

Tudo é somente leitura e offline: a função recebe o texto da
configuração fornecida pelo operador e devolve dicts. Nenhuma
rede é acessada e nada é executado.

Segurança: valores de segredos e comunidades SNMP nunca são
devolvidos — apenas a presença deles é registrada. Nada aqui
coleta dados de terceiros nem serve para doxxing; só analisa a
configuração do próprio equipamento do operador (LGPD: fontes
próprias, sem dados pessoais de terceiros).
"""

from __future__ import annotations

import re
from typing import Any

from ..errors import ValidationError

_MAX_TEXT = 8 * 1024 * 1024

__all__ = ["parse_cisco_ios_config"]


def _require_text(value: Any, what: str = "o texto") -> str:
    """Valida que a entrada é texto dentro do limite."""
    if not isinstance(value, str):
        raise ValidationError(f"{what} precisa ser texto")
    if len(value) > _MAX_TEXT:
        raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} bytes")
    return value


def parse_cisco_ios_config(text: Any) -> dict[str, Any]:
    """Lê `running-config` Cisco IOS e extrai ACLs, NAT e interfaces.

    Extrai hostname, interfaces (descrição, IP, shutdown, grupo
    de acesso), ACLs numeradas e nomeadas, regras NAT, rotas
    estáticas e serviços de linha (vty/console). Valores de
    segredos (``enable secret``, senhas de usuário, comunidades
    SNMP) nunca são devolvidos: só a presença é registrada em
    ``secrets_present``. Telnet habilitado e ACL sem regra
    explícita de negação final são sinalizados como achados.
    """
    text = _require_text(text, "a running-config")
    hostname: str | None = None
    interfaces: list[dict[str, Any]] = []
    access_lists: list[dict[str, Any]] = []
    nat_rules: list[dict[str, Any]] = []
    routes: list[dict[str, Any]] = []
    secrets_present: list[str] = []
    line_services: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    current_interface: dict[str, Any] | None = None
    current_acl: dict[str, Any] | None = None
    current_line: dict[str, Any] | None = None

    def flush_interface() -> None:
        nonlocal current_interface
        if current_interface is not None:
            interfaces.append(current_interface)
            current_interface = None

    def flush_acl() -> None:
        nonlocal current_acl
        if current_acl is not None:
            access_lists.append(current_acl)
            current_acl = None

    def flush_line() -> None:
        nonlocal current_line
        if current_line is not None:
            line_services.append(current_line)
            current_line = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("!"):
            continue
        if line.startswith("hostname "):
            hostname = line.split(None, 1)[1].strip()
            continue
        if line.startswith("interface "):
            flush_interface()
            flush_acl()
            flush_line()
            current_interface = {
                "name": line.split(None, 1)[1].strip(),
                "description": None, "ip_address": None, "shutdown": False,
                "access_group_in": None, "access_group_out": None,
            }
            continue
        if line.startswith("ip access-list "):
            flush_interface()
            flush_acl()
            flush_line()
            parts = line.split()
            current_acl = {
                "type": parts[2] if len(parts) > 2 else None,
                "name": parts[3] if len(parts) > 3 else None,
                "entries": [],
            }
            continue
        if line.startswith("access-list "):
            flush_interface()
            flush_line()
            parts = line.split()
            number = parts[1] if len(parts) > 1 else None
            acl = next((a for a in access_lists
                        if a.get("number") == number), None)
            if acl is None:
                acl = {"number": number, "type": None, "entries": []}
                access_lists.append(acl)
            acl["entries"].append({"raw": line,
                                   "action": parts[2] if len(parts) > 2 else None})
            continue
        if line.startswith("line "):
            flush_interface()
            flush_acl()
            flush_line()
            current_line = {"name": line, "transport_input": [],
                            "transport_output": []}
            continue
        if line.startswith("enable secret"):
            if "enable secret" not in secrets_present:
                secrets_present.append("enable secret")
            continue
        if line.startswith("enable password"):
            if "enable password" not in secrets_present:
                secrets_present.append("enable password")
            continue
        if re.match(r"username\s+\S+\s+.*\b(secret|password)\b", line):
            if "username secret/password" not in secrets_present:
                secrets_present.append("username secret/password")
            continue
        if line.startswith("snmp-server community"):
            if "snmp community" not in secrets_present:
                secrets_present.append("snmp community")
            continue
        if line.startswith("ip nat "):
            nat_rules.append(_parse_ios_nat(line))
            continue
        if line.startswith("ip route "):
            route = _parse_ios_route(line)
            if route:
                routes.append(route)
            continue
        if current_interface is not None:
            if line.startswith("description "):
                current_interface["description"] = line.split(None, 1)[1]
            elif line.startswith("ip address "):
                parts = line.split()
                if len(parts) >= 4:
                    current_interface["ip_address"] = parts[2]
                    current_interface["netmask"] = parts[3]
            elif line == "shutdown":
                current_interface["shutdown"] = True
            elif line == "no shutdown":
                current_interface["shutdown"] = False
            elif line.startswith("ip access-group "):
                parts = line.split()
                if len(parts) >= 4:
                    direction = parts[3].lower()
                    if direction == "in":
                        current_interface["access_group_in"] = parts[2]
                    elif direction == "out":
                        current_interface["access_group_out"] = parts[2]
            continue
        if current_acl is not None:
            parts = line.split()
            current_acl["entries"].append({
                "raw": line,
                "action": parts[0] if parts else None,
                "sequence": parts[0] if parts and parts[0].isdigit() else None,
            })
            continue
        if current_line is not None:
            if line.startswith("transport input "):
                current_line["transport_input"] = line.split()[2:]
            elif line.startswith("transport output "):
                current_line["transport_output"] = line.split()[2:]
            continue
    flush_interface()
    flush_acl()
    flush_line()

    for line_service in line_services:
        inputs = [t.lower() for t in line_service.get("transport_input") or []]
        if "telnet" in inputs:
            findings.append({"severity": "alta",
                             "issue": "Telnet habilitado em "
                                      f"{line_service['name']}"})
        if "ssh" not in inputs and inputs:
            findings.append({"severity": "média",
                             "issue": "SSH não habilitado em "
                                      f"{line_service['name']}"})
    for acl in access_lists:
        entries = acl.get("entries") or []
        if entries and not any(
                str(e.get("action") or "").lower() == "deny"
                for e in entries):
            findings.append({"severity": "baixa",
                             "issue": "ACL sem regra de negação explícita",
                             "acl": acl.get("name") or acl.get("number")})
    for interface in interfaces:
        if interface.get("ip_address") and not (
                interface.get("access_group_in")
                or interface.get("access_group_out")):
            findings.append({"severity": "baixa",
                             "issue": "interface com IP sem access-group",
                             "interface": interface["name"]})
    return {
        "hostname": hostname,
        "interfaces": interfaces,
        "interface_count": len(interfaces),
        "access_lists": access_lists,
        "access_list_count": len(access_lists),
        "nat_rules": nat_rules,
        "nat_rule_count": len(nat_rules),
        "routes": routes,
        "route_count": len(routes),
        "line_services": line_services,
        "secrets_present": secrets_present,
        "findings": findings,
        "finding_count": len(findings),
    }


def _parse_ios_nat(line: str) -> dict[str, Any]:
    """Converte uma linha `ip nat ...` em regra NAT normalizada."""
    rule: dict[str, Any] = {"raw": line}
    match = re.match(
        r"ip nat inside source static tcp (\S+) (\d+) (?:interface (\S+)|(\S+)) (\d+)",
        line)
    if match:
        rule.update({"kind": "static", "protocol": "tcp",
                     "local_ip": match.group(1),
                     "local_port": int(match.group(2)),
                     "global_interface": match.group(3),
                     "global_ip": match.group(4),
                     "global_port": int(match.group(5))})
        return rule
    match = re.match(
        r"ip nat inside source static (\S+) (\S+)", line)
    if match:
        rule.update({"kind": "static", "local_ip": match.group(1),
                     "global_ip": match.group(2)})
        return rule
    match = re.match(
        r"ip nat inside source list (\S+) (?:interface (\S+)|pool (\S+))"
        r"(?: overload)?", line)
    if match:
        rule.update({"kind": "dynamic", "acl": match.group(1),
                     "interface": match.group(2), "pool": match.group(3),
                     "overload": "overload" in line})
        return rule
    match = re.match(r"ip nat inside source list (\S+) (\S+)", line)
    if match:
        rule.update({"kind": "dynamic", "acl": match.group(1),
                     "target": match.group(2)})
        return rule
    match = re.match(
        r"ip nat (inside|outside) source .*", line)
    if match:
        rule.update({"kind": "other", "direction": match.group(1)})
        return rule
    rule["kind"] = "unknown"
    return rule


def _parse_ios_route(line: str) -> dict[str, Any] | None:
    """Converte uma linha `ip route ...` em rota normalizada."""
    parts = line.split()
    if len(parts) < 5:
        return None
    route: dict[str, Any] = {"network": parts[2], "mask": parts[3],
                             "next_hop": parts[4], "raw": line}
    if len(parts) > 5:
        try:
            route["metric"] = int(parts[5])
        except ValueError:
            route["extra"] = parts[5]
    return route
