"""Target detection and validation for the OSINT Investigation area.

Offline only: nothing here resolves a name or opens a socket. It decides
which of the accepted target types a value is, refuses what the area does
not investigate (a person search), flags values that
must never leave the machine (private, reserved and internal addresses) and
says how far a target may be queried:

* ``full``: the target itself is sent to the curated public sources;
* ``links``: nothing is queried; ready-made search links are offered;
* ``offline``: analysed locally, nothing is sent anywhere.

A CPF is accepted and checked offline only (check digits and fiscal
region); no source that returns who it belongs to is ever asked. A value
that could be two things (11 bare digits that are both a valid CPF and a
phone shape, or a free-text name that may be a person) is returned as
``ambiguous`` until the analyst picks the type.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .errors import ValidationError
from .modules.intel_br_connectors import (
    cnpj_is_alphanumeric,
    cpf_valid,
    normalize_cnpj,
    parse_phone,
)
from .modules.intel_posture_connectors import DISPOSABLE_DOMAINS
from .sniper.policy import is_role_address

TARGET_TYPES = (
    "domain", "url", "ipv4", "ipv6", "cidr", "asn", "email", "phone", "cpf", "cnpj", "organization",
    "username", "name",
)
TARGET_LABELS = {
    "domain": "Domínio", "url": "URL", "ipv4": "IPv4", "ipv6": "IPv6", "cidr": "Bloco CIDR",
    "asn": "ASN", "email": "E-mail", "phone": "Telefone", "cpf": "CPF", "cnpj": "CNPJ",
    "organization": "Organização", "username": "Nome de usuário", "name": "Nome (links de busca)",
}
MAX_INPUT = 500
# Largest blocks accepted. Blocks are only ever asked of registries and
# routing sources as a whole; no source is queried address by address.
MIN_IPV4_PREFIX = 8
MIN_IPV6_PREFIX = 19
INTERNAL_SUFFIXES = (
    ".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".intranet", ".home.arpa", ".test",
    ".invalid", ".example",
)
# Free webmail: a personal mailbox there says nothing about an organisation,
# so it is analysed offline only.
FREE_MAIL_DOMAINS = frozenset(
    """
    gmail.com googlemail.com hotmail.com hotmail.com.br outlook.com outlook.com.br live.com live.com.br
    msn.com yahoo.com yahoo.com.br ymail.com icloud.com me.com mac.com aol.com proton.me protonmail.com
    pm.me gmx.com gmx.net gmx.de mail.com yandex.com yandex.ru zoho.com zohomail.com tutanota.com
    tuta.io uol.com.br bol.com.br terra.com.br ig.com.br globo.com globomail.com r7.com zipmail.com.br
    """.split()
)
_ASN = re.compile(r"(?:AS|ASN)?\s*(\d{1,10})", re.IGNORECASE)
_DOMAIN = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+xn--[a-z0-9-]{1,59}")
_EMAIL_LOCAL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}")
_CPF_FORMATTED = re.compile(r"\d{3}\.\d{3}\.\d{3}-\d{2}")
_BARE_DIGITS = re.compile(r"\d{11}")
_PREFIX = re.compile(
    r"^(org|organization|organizacao|organização|empresa|cnpj|tel|telefone|phone|asn|cpf|pessoa|person"
    r"|user|username|usuario|usuário|nome|name)\s*:\s*",
    re.IGNORECASE,
)
_USERNAME = re.compile(r"@?([A-Za-z0-9_.-]{2,39})")
_PREFIX_TYPE = {
    "user": "username", "username": "username", "usuario": "username", "usuário": "username",
    "nome": "name", "name": "name",
    "org": "organization", "organization": "organization", "organizacao": "organization",
    "organização": "organization", "empresa": "organization", "cnpj": "cnpj", "tel": "phone",
    "telefone": "phone", "phone": "phone", "asn": "asn", "cpf": "cpf", "pessoa": "person", "person": "person",
}
PERSON_REFUSAL = (
    "Busca de pessoa física não é tipo de alvo nesta área. Para dados fornecidos pelo próprio "
    "titular use o Cadastro autorizado de pessoas."
)
CPF_NOTICE = (
    "CPF: só a análise local (dígitos verificadores e região fiscal de emissão). Nome, nascimento, "
    "endereço e situação cadastral não são consultados em nenhuma fonte."
)


def _result(kind: str, value: str, *, scope: str = "full", **extra: Any) -> dict[str, Any]:
    return {
        "type": kind,
        "value": value,
        "label": TARGET_LABELS.get(kind, kind),
        "scope": scope,
        "local_only": scope == "offline",
        "warnings": extra.pop("warnings", []),
        "facts": extra.pop("facts", {}),
        **extra,
    }


def _ambiguous(candidates: list[str], reason: str) -> dict[str, Any]:
    return {
        "type": "ambiguous",
        "value": "",
        "label": "Ambíguo",
        "scope": "offline",
        "local_only": True,
        "candidates": candidates,
        "warnings": [reason],
        "facts": {},
    }


# ---------------------------------------------------------------------------
# Addresses


def ip_category(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """'' for a globally routable address, else why it must stay local."""
    if address.version == 6 and address.ipv4_mapped is not None:
        return ip_category(address.ipv4_mapped)
    if address.is_loopback:
        return "loopback"
    if address.is_unspecified:
        return "não especificado"
    if address.is_link_local:
        return "link-local"
    if address.is_multicast:
        return "multicast"
    if address.version == 4 and address in ipaddress.ip_network("100.64.0.0/10"):
        return "CGNAT (RFC 6598)"
    documentation = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
    if any(address.version == ipaddress.ip_network(net).version and address in ipaddress.ip_network(net) for net in documentation):
        return "documentação (exemplo)"
    if address.version == 4 and address in ipaddress.ip_network("198.18.0.0/15"):
        return "teste de desempenho (RFC 2544)"
    if address.version == 6 and address in ipaddress.ip_network("fc00::/7"):
        return "privado (ULA)"
    if address.is_private:
        return "privado"
    if address.is_reserved or not address.is_global:
        return "reservado"
    return ""


def network_category(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> str:
    first = ip_category(network.network_address)
    if first:
        return first
    last = ip_category(network.broadcast_address)
    if last:
        return last
    special = (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
        "fc00::/7", "fe80::/10", "::1/128",
    )
    for item in special:
        candidate = ipaddress.ip_network(item)
        if candidate.version == network.version and network.overlaps(candidate):
            return "contém faixa privada ou reservada"
    return ""


def _ip(value: str) -> dict[str, Any] | None:
    try:
        address = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None
    kind = f"ipv{address.version}"
    category = ip_category(address)
    canonical = str(address)
    if category:
        return _result(kind, canonical, scope="offline", category=category, warnings=[
            f"Endereço {category}: não é enviado a nenhuma fonte externa; só análise local."
        ])
    return _result(kind, canonical, category="público")


def _cidr(value: str) -> dict[str, Any] | None:
    if "/" not in value:
        return None
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    limit = MIN_IPV4_PREFIX if network.version == 4 else MIN_IPV6_PREFIX
    if network.prefixlen < limit:
        raise ValidationError(
            f"Bloco /{network.prefixlen} grande demais: o limite é /{limit} para IPv{network.version}. "
            "Blocos são consultados inteiros em registros e fontes de roteamento, nunca endereço por endereço."
        )
    category = network_category(network)
    facts = {"prefix": network.prefixlen, "addresses": network.num_addresses, "version": network.version}
    if category:
        return _result("cidr", str(network), scope="offline", category=category, facts=facts, warnings=[
            f"Bloco {category}: não é enviado a nenhuma fonte externa."
        ])
    return _result("cidr", str(network), category="público", facts=facts, warnings=[
        "O bloco é consultado como um todo (RDAP, RIPEstat); nenhum endereço é consultado individualmente."
    ])


def _asn(value: str, forced: bool) -> dict[str, Any] | None:
    match = _ASN.fullmatch(value.replace(" ", ""))
    if not match or (not forced and not value.upper().startswith("AS")):
        return None
    number = int(match.group(1))
    if number > 4294967295:
        raise ValidationError("ASN fora do intervalo de 32 bits")
    private = number in (0, 23456, 65535, 4294967295) or 64496 <= number <= 65551 or 4200000000 <= number
    if private:
        return _result("asn", f"AS{number}", scope="offline", category="privado ou reservado", warnings=[
            "ASN privado, reservado ou de documentação: não é enviado a fontes externas."
        ])
    return _result("asn", f"AS{number}", category="público")


# ---------------------------------------------------------------------------
# Names


def normalize_domain(value: str) -> tuple[str, str]:
    """(ASCII/Punycode form, Unicode form) of a host name; ValidationError when invalid."""
    text = value.strip().rstrip(".").lower()
    if not text or len(text) > 253 or any(char.isspace() for char in text):
        raise ValidationError("nome de domínio inválido")
    try:
        ascii_name = text.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValidationError("nome de domínio internacionalizado inválido (IDNA)") from exc
    if not _DOMAIN.fullmatch(ascii_name):
        raise ValidationError("nome de domínio inválido")
    try:
        unicode_name = ascii_name.encode("ascii").decode("idna")
    except UnicodeError:
        unicode_name = text
    return ascii_name, unicode_name


def _internal(name: str) -> bool:
    return name in {"localhost"} or any(name.endswith(suffix) or name == suffix[1:] for suffix in INTERNAL_SUFFIXES)


def _domain(value: str) -> dict[str, Any] | None:
    if "." not in value or "/" in value or "@" in value or ":" in value:
        return None
    try:
        ascii_name, unicode_name = normalize_domain(value)
    except ValidationError:
        return None
    facts = {"ascii": ascii_name, "unicode": unicode_name, "idn": ascii_name != unicode_name}
    warnings = []
    if facts["idn"]:
        warnings.append(f"Domínio internacionalizado: consultado como {ascii_name} (Punycode), exibido como {unicode_name}.")
    if _internal(ascii_name):
        return _result("domain", ascii_name, scope="offline", facts=facts, category="interno", warnings=[
            *warnings, "Nome interno ou reservado: não é enviado a fontes externas."
        ])
    return _result("domain", ascii_name, facts=facts, warnings=warnings)


def _url(value: str) -> dict[str, Any] | None:
    from urllib.parse import urlsplit, urlunsplit

    if "://" not in value:
        return None
    parts = urlsplit(value)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValidationError("só URLs http:// e https:// são aceitas")
    if parts.username or parts.password:
        raise ValidationError("a URL contém usuário ou senha: remova as credenciais antes de consultar")
    host = parts.hostname or ""
    try:
        port = parts.port
    except ValueError as exc:
        raise ValidationError("porta inválida na URL") from exc
    if not host:
        raise ValidationError("URL sem host")
    inner = _ip(host)
    if inner is None:
        domain = _domain(host)
        if domain is None:
            raise ValidationError("host da URL inválido")
        host_ascii, local = domain["value"], domain["local_only"]
    else:
        host_ascii, local = (f"[{inner['value']}]" if inner["type"] == "ipv6" else inner["value"]), inner["local_only"]
    netloc = host_ascii + (f":{port}" if port else "")
    canonical = urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))
    warnings = []
    if port not in (None, 80, 443):
        warnings.append("Porta fora do padrão: fontes que acessam o site só usam 80 e 443.")
    if local:
        return _result("url", canonical, scope="offline", category="interno", warnings=[
            *warnings, "Host interno, privado ou reservado: a URL não é enviada a fontes externas."
        ])
    return _result("url", canonical, warnings=warnings, facts={"host": host_ascii})


def email_class(domain: str) -> str:
    if domain in DISPOSABLE_DOMAINS:
        return "descartável"
    if domain in FREE_MAIL_DOMAINS:
        return "provedor gratuito"
    return "corporativo"


def _email(value: str) -> dict[str, Any] | None:
    if value.count("@") != 1:
        return None
    local, _, host = value.partition("@")
    if not _EMAIL_LOCAL.fullmatch(local) or local.startswith(".") or local.endswith(".") or ".." in local:
        raise ValidationError("e-mail com parte local inválida")
    try:
        domain, unicode_domain = normalize_domain(host)
    except ValidationError as exc:
        raise ValidationError("e-mail com domínio inválido") from exc
    address = f"{local.lower()}@{domain}"
    if len(address) > 254:
        raise ValidationError("e-mail longo demais (limite de 254 caracteres)")
    kind = email_class(domain)
    generic = is_role_address(address)
    facts = {"domain": domain, "class": kind, "generic": generic, "unicode_domain": unicode_domain}
    notes = [
        "Registro MX válido indica que o domínio pode receber e-mail, não que esta caixa exista.",
        "A existência da caixa não é testada (sem SMTP, sem envio de mensagens).",
    ]
    if _internal(domain):
        return _result("email", address, scope="offline", facts=facts, warnings=["Domínio interno: nada é consultado.", *notes])
    return _result("email", address, facts=facts, warnings=[
        f"O domínio {domain} é consultado (DNS, MX, SPF, DKIM, DMARC, RDAP). O endereço vai ao Have I Been Pwned "
        "(com a sua chave) e, como hash SHA-256, ao Gravatar. O titular não é pesquisado.",
        *notes,
    ])


def _phone(value: str) -> dict[str, Any] | None:
    phone = parse_phone(value)
    if not phone:
        return None
    facts = {key: phone[key] for key in ("e164", "country", "country_code", "ddd", "state", "region", "line_type", "service", "service_meaning", "formatted") if phone.get(key)}
    warnings = ["Telefone é analisado só localmente: titular, endereço e operadora não são consultados."]
    if phone.get("ddd"):
        warnings.append("A região do DDD é onde o número foi emitido, não onde o aparelho está.")
        warnings.append("Por causa da portabilidade, a faixa numérica não confirma a operadora.")
    if phone.get("service"):
        warnings.append(f"Número de atendimento ({phone['service']}): só pode ser discado de dentro do Brasil; "
                        "a forma E.164 é apenas referência.")
    return _result("phone", phone["e164"], scope="offline", facts=facts, warnings=warnings)


def _cnpj(value: str) -> dict[str, Any] | None:
    normalized = normalize_cnpj(value)
    if not normalized:
        return None
    alphanumeric = cnpj_is_alphanumeric(normalized)
    warnings = []
    if alphanumeric:
        warnings.append(
            "CNPJ alfanumérico: dígitos verificadores conferidos localmente. As fontes públicas integradas "
            "ainda não foram validadas com esse formato e respondem 'não suportado'."
        )
    return _result("cnpj", normalized, facts={"alphanumeric": alphanumeric, "head_office": normalized[8:12] == "0001"}, warnings=warnings)


def _username(value: str) -> dict[str, Any] | None:
    match = _USERNAME.fullmatch(value.strip())
    if not match:
        return None
    return _result("username", match.group(1), warnings=[
        "Presença do nome em plataformas é marcada como 'possível': nome igual não prova que é a mesma pessoa ou organização.",
    ])


def _name(value: str) -> dict[str, Any]:
    name = " ".join(value.split())
    if not 2 <= len(name) <= 160 or not any(char.isalpha() for char in name):
        raise ValidationError("nome deve ter de 2 a 160 caracteres, com letras")
    return _result("name", name, scope="links", warnings=[
        "Nada é consultado automaticamente: são gerados links de busca para você abrir.",
    ])


def _organization(value: str) -> dict[str, Any]:
    name = " ".join(value.split())
    if not 2 <= len(name) <= 160:
        raise ValidationError("nome de organização deve ter de 2 a 160 caracteres")
    return _result("organization", name, warnings=[
        "Nome de organização: correspondências por nome são pistas e precisam de confirmação."
    ])


# ---------------------------------------------------------------------------
# Entry point


def _looks_like_cpf(value: str) -> bool:
    text = value.strip()
    if _CPF_FORMATTED.fullmatch(text):
        return True
    return False


def _cpf(value: str) -> dict[str, Any] | None:
    digits = re.sub(r"\D", "", value)
    if len(digits) != 11 or not (_CPF_FORMATTED.fullmatch(value.strip()) or _BARE_DIGITS.fullmatch(value.strip())):
        return None
    valid = cpf_valid(digits)
    return _result("cpf", digits, scope="offline", warnings=[CPF_NOTICE] + ([] if valid else ["Dígitos verificadores não conferem: CPF inválido."]),
                   facts={"valid": valid, "formatted": f"{digits[:3]}.{digits[3:6]}.{digits[6:9]}-{digits[9:]}"})


def detect_target(raw: object, forced_type: object = None) -> dict[str, Any]:
    """Classify one OSINT target. Raises ValidationError for refused values.

    ``forced_type`` is the analyst's correction of the detected type; it must
    still be valid for the value.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise ValidationError("informe um alvo")
    if len(raw) > MAX_INPUT:
        raise ValidationError(f"alvo longo demais (limite de {MAX_INPUT} caracteres)")
    if any(ord(char) < 32 for char in raw):
        raise ValidationError("o alvo contém caracteres de controle")
    value = raw.strip()
    if forced_type not in (None, ""):
        if forced_type in ("person", "pessoa"):
            raise ValidationError(PERSON_REFUSAL)
        if forced_type not in TARGET_TYPES:
            raise ValidationError(f"tipo deve ser um de: {', '.join(TARGET_TYPES)}")
    prefix = _PREFIX.match(value)
    if prefix:
        prefixed = _PREFIX_TYPE[prefix.group(1).lower()]
        value = value[prefix.end():].strip()
        if prefixed == "person":
            raise ValidationError(PERSON_REFUSAL)
        if forced_type in (None, ""):
            forced_type = prefixed
        elif forced_type != prefixed:
            raise ValidationError(f"o prefixo indica {prefixed}, não {forced_type}")
    if not value:
        raise ValidationError("informe um alvo")
    if forced_type in (None, "") and _looks_like_cpf(value):
        return _cpf(value)
    digits = re.sub(r"\D", "", value)
    if forced_type in (None, "") and _BARE_DIGITS.fullmatch(value) and cpf_valid(digits):
        # 11 bare digits with valid CPF check digits may be a CPF or a phone
        # number: the analyst picks which.
        return _ambiguous(["cpf", "phone"], "Onze dígitos que podem ser CPF ou telefone: escolha o tipo "
                                            "(ou escreva o CPF com pontos e traço, ou o telefone com +55).")
    if forced_type not in (None, ""):
        detector = {
            "domain": _domain, "url": _url, "ipv4": _ip, "ipv6": _ip, "cidr": _cidr,
            "asn": lambda item: _asn(item, True), "email": _email, "phone": _phone, "cpf": _cpf, "cnpj": _cnpj,
            "organization": _organization, "username": _username, "name": _name,
        }[str(forced_type)]
        found = detector(value)
        if found is None or found["type"] != forced_type:
            raise ValidationError(f"o valor não é um {TARGET_LABELS[str(forced_type)]} válido")
        return found
    for detector in (_url, _email, _cidr, _ip, lambda item: _asn(item, False), _cnpj, _domain):
        found = detector(value)
        if found is not None:
            return found
    if re.fullmatch(r"[+()\d\s.-]{8,24}", value) and any(char.isdigit() for char in value):
        found = _phone(value)
        if found is not None:
            return found
        raise ValidationError("número não reconhecido como telefone válido")
    if any(char.isalpha() for char in value) and not any(char in value for char in "@/\\:<>"):
        # A bare name may belong to a person; it is queried only as an
        # organisation the analyst confirms.
        return _ambiguous(["organization", "name", "username"],
                          "Texto livre pode ser nome de pessoa. Confirme o tipo: Organização (org:Nome) consulta "
                          "fontes de empresas; Nome (nome:...) só gera links de busca; Usuário (user:...) verifica plataformas.")
    raise ValidationError(
        "alvo não reconhecido: use domínio, URL, IPv4, IPv6, CIDR, ASN, e-mail, telefone, CNPJ ou org:Nome"
    )
