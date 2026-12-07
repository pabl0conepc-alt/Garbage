"""Artefatos Unix — lote D05 (grupo D).

Parsers offline e somente leitura de exports de boot, firmware,
hardware e armazenamento Unix/Linux fornecidos pelo operador:
grub.cfg, variáveis EFI, initramfs, taint do kernel, assinatura de
módulos, DKMS, dmidecode/SMBIOS, ACPI, lspci, lsusb, smartctl, LVM,
multipath e zram.

Limitação LGPD: este módulo só normaliza artefatos já coletados pelo
próprio operador em hosts sob sua responsabilidade. Os artefatos
podem conter nomes de host e de usuário; nada aqui busca dados de
terceiros, nada sai do host e nada serve para doxxing. As funções
recebem texto já exportado — nenhuma lê arquivo do disco por conta
própria e nenhuma faz rede.
"""

from __future__ import annotations

import re
from typing import Any

from ..errors import ValidationError

_MAX_TEXT = 50_000_000
_MAX_LINES = 200_000

_SUSPICIOUS_KERNEL_PARAMS = {
    "init=/bin/sh": "shell de emergência como init",
    "init=/bin/bash": "shell como init",
    "init=/bin/dash": "shell como init",
    "rd.break": "interrupção do boot no initramfs",
    "rd.shell": "shell no initramfs",
    "single": "modo single-user",
    "s": "modo single-user",
    "1": "runlevel 1 (single-user)",
    "selinux=0": "SELinux desativado",
    "enforcing=0": "SELinux em modo permissivo",
    "apparmor=0": "AppArmor desativado",
    "audit=0": "auditoria do kernel desativada",
    "nokaslr": "KASLR desativado",
    "nopti": "mitigação Meltdown desativada",
    "nospectre_v2": "mitigação Spectre v2 desativada",
    "nospec_store_bypass_disable": "mitigação SSB desativada",
    "nosmep": "SMEP desativado",
    "nosmap": "SMAP desativado",
    "iommu=off": "IOMMU desativado",
    "module.sig_enforce=0": "assinatura de módulos não exigida",
    "module.sig_unenforce": "assinatura de módulos não exigida",
    "efi=no": "EFI desativado",
    "secureboot=0": "Secure Boot ignorado",
    "debug": "modo debug do kernel",
    "rd.debug": "debug do initramfs",
}

_TAINT_FLAGS = {
    0: "proprietary_module",
    1: "forced_module",
    2: "forced_unload",
    3: "processor",
    4: "forced_rmmod",
    5: "machine_check",
    6: "bad_page",
    7: "user",
    8: "die",
    9: "override_acpi_table",
    10: "warn",
    11: "crash_loaded",
    12: "firmware_workaround",
    13: "out_of_tree_module",
    14: "unsigned_module",
    15: "softlockup",
    16: "live_patch",
    17: "auxiliary_taint",
    18: "struct_randomization",
}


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


def _parse_size(value: str) -> int | None:
    """Converte tamanho com sufixo (K/M/G/T) para bytes."""
    match = re.match(r"^([\d.]+)\s*([KMGTPE]?i?B?)?$", value.strip(), re.IGNORECASE)
    if not match:
        return None
    number = float(match.group(1))
    suffix = (match.group(2) or "").upper().rstrip("B").rstrip("I")
    multipliers = {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3,
                   "T": 1024 ** 4, "P": 1024 ** 5, "E": 1024 ** 6}
    return int(number * multipliers.get(suffix, 1))


# ---------------------------------------------------------------------------
# Boot: GRUB, EFI, initramfs, kernel


def parse_grub_config(text: str) -> dict[str, Any]:
    """Analisa grub.cfg (entradas, kernel, parâmetros suspeitos).

    Interpreta blocos ``menuentry "Título" { ... }`` com as linhas
    ``linux``/``linuxefi`` (kernel e parâmetros) e ``initrd``. Também
    lê ``set default=`` e ``set timeout=``. Parâmetros conhecidos por
    enfraquecer a segurança do boot (shell como init, ``rd.break``,
    SELinux/AppArmor desativados, mitigações desligadas) entram em
    ``suspicious_params`` com o motivo.
    """
    text = _require_text(text, "o grub.cfg")
    entries: list[dict[str, Any]] = []
    default: str | None = None
    timeout: int | None = None
    current: dict[str, Any] | None = None
    depth = 0
    for line in _lines(text):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        set_match = re.match(r"^set\s+(\w+)\s*=\s*(.+)$", stripped)
        if set_match and current is None:
            key, value = set_match.group(1), set_match.group(2).strip().strip("\"'")
            if key == "default":
                default = value
            elif key == "timeout":
                try:
                    timeout = int(value)
                except ValueError:
                    timeout = None
            continue
        entry_match = re.match(
            r"^menuentry\s+\"([^\"]+)\"(?:\s+--[^ {]+(?:\s+[^{]+)?)?\s*\{", stripped
        )
        if entry_match:
            current = {
                "title": entry_match.group(1),
                "kernel": None,
                "initrd": None,
                "params": [],
                "suspicious_params": [],
            }
            entries.append(current)
            depth = 1
            continue
        if current is not None:
            depth += stripped.count("{") - stripped.count("}")
            if stripped.startswith(("linux ", "linuxefi ")):
                parts = stripped.split()
                current["kernel"] = parts[1] if len(parts) > 1 else None
                current["params"] = parts[2:]
                for param in current["params"]:
                    base = param.split("=", 1)[0]
                    key = param if param in _SUSPICIOUS_KERNEL_PARAMS else base
                    if param in _SUSPICIOUS_KERNEL_PARAMS:
                        current["suspicious_params"].append({
                            "param": param,
                            "reason": _SUSPICIOUS_KERNEL_PARAMS[param],
                        })
                    elif base in _SUSPICIOUS_KERNEL_PARAMS and "=" not in param:
                        current["suspicious_params"].append({
                            "param": param,
                            "reason": _SUSPICIOUS_KERNEL_PARAMS[base],
                        })
            elif stripped.startswith(("initrd ", "initrdefi ")):
                parts = stripped.split()
                current["initrd"] = parts[1] if len(parts) > 1 else None
            if depth <= 0:
                current = None
    suspicious_count = sum(len(e["suspicious_params"]) for e in entries)
    return {
        "entries": entries,
        "entry_count": len(entries),
        "default": default,
        "timeout": timeout,
        "suspicious_count": suspicious_count,
    }


def parse_efi_variables(text: str) -> dict[str, Any]:
    """Lista variáveis EFI exportadas (boot order, Secure Boot).

    Aceita o formato de export do efivarfs/``efibootmgr -v``:
    ``Boot0001* Nome`` (``*`` marca a entrada ativa),
    ``BootOrder: 0001,0002`` e ``SecureBoot: enabled`` (ou a forma
    ``SecureBoot-<guid>: 01``). Também aceita linhas
    ``Nome-GUID: valor`` genéricas, que entram em ``variables``.
    """
    text = _require_text(text, "as variáveis EFI")
    variables: list[dict[str, Any]] = []
    boot_entries: list[dict[str, Any]] = []
    boot_order: list[str] = []
    secure_boot: str | None = None
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        boot_match = re.match(r"^Boot([0-9A-Fa-f]{4})(\*?)\s+(.*)$", stripped)
        if boot_match:
            boot_entries.append({
                "id": boot_match.group(1).upper(),
                "active": boot_match.group(2) == "*",
                "description": boot_match.group(3).strip(),
            })
            continue
        order_match = re.match(r"^BootOrder:\s*(.+)$", stripped, re.IGNORECASE)
        if order_match:
            boot_order = [p.strip().upper() for p in order_match.group(1).split(",") if p.strip()]
            continue
        secure_match = re.match(r"^SecureBoot:\s*(.+)$", stripped, re.IGNORECASE)
        if secure_match:
            secure_boot = secure_match.group(1).strip().lower()
            continue
        var_match = re.match(r"^([A-Za-z0-9_]+)-([0-9a-fA-F-]{36}):\s*(.*)$", stripped)
        if var_match:
            name = var_match.group(1)
            value = var_match.group(3).strip()
            variables.append({"name": name, "guid": var_match.group(2), "value": value})
            if name.lower() == "secureboot":
                secure_boot = "enabled" if value.strip("0x").lstrip("0") in ("1",) or value == "01" else "disabled"
            continue
        generic = re.match(r"^([A-Za-z0-9_]+):\s*(.*)$", stripped)
        if generic:
            variables.append({"name": generic.group(1), "guid": None, "value": generic.group(2).strip()})
    return {
        "variables": variables,
        "variable_count": len(variables),
        "boot_entries": boot_entries,
        "boot_entry_count": len(boot_entries),
        "boot_order": boot_order,
        "secure_boot": secure_boot,
    }


def parse_initramfs_inventory(text: str) -> dict[str, Any]:
    """Inventaria conteúdo do initramfs (binários, scripts).

    Aceita a saída de ``lsinitramfs``/``cpio -t``: uma entrada por
    linha, seja só o caminho (``/bin/busybox``) ou no formato de
    listagem longa (``-rwxr-xr-x 1 root root 1234 ... /bin/sh``).
    Classifica cada entrada como ``binary``, ``script``,
    ``config``, ``library``, ``device`` ou ``other`` e sinaliza
    itens dignos de atenção (``/bin/sh``, ``busybox``, chaves SSH,
    ``init`` fora do padrão).
    """
    text = _require_text(text, "o inventário do initramfs")
    entries: list[dict[str, Any]] = []
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        path = stripped
        size: int | None = None
        mode: str | None = None
        long_match = re.match(
            r"^([\-dlbcps][rwxst\-]{9})\s+\d+\s+\S+\s+\S+\s+(\d+)\s+\S+\s+\d+\s+[\d:]+\s+(.+)$",
            stripped,
        )
        if long_match:
            mode = long_match.group(1)
            size = int(long_match.group(2))
            path = long_match.group(3).strip()
        elif re.match(r"^[drwx\-]{10}\s", stripped):
            continue
        name = path.rsplit("/", 1)[-1]
        if mode and mode.startswith("d"):
            kind = "directory"
        elif mode and mode[0] in ("b", "c"):
            kind = "device"
        elif path.endswith((".ko", ".ko.zst", ".ko.gz", ".ko.xz")):
            kind = "module"
        elif path.endswith((".sh", ".pl", ".py")) or name in ("init",):
            kind = "script" if path.endswith((".sh", ".pl", ".py")) else "other"
            if name == "init":
                kind = "script"
        elif "/lib" in path or path.endswith((".so", ".so.6")) or ".so." in path:
            kind = "library"
        elif path.endswith((".conf", ".cfg", ".txt", ".rules", ".json", ".modprobe")):
            kind = "config"
        elif name in ("sh", "bash", "busybox", "dropbear", "sshd", "cryptsetup"):
            kind = "binary"
        elif path.startswith("/bin") or path.startswith("/sbin") or path.startswith("/usr/bin"):
            kind = "binary"
        else:
            kind = "other"
        interesting = None
        if name in ("sh", "bash", "busybox"):
            interesting = "shell embutido no initramfs"
        elif "id_rsa" in name or "id_ed25519" in name or name == "authorized_keys":
            interesting = "material de chave SSH no initramfs"
        elif name == "init":
            interesting = "script init do initramfs"
        entries.append({
            "path": path,
            "size_bytes": size,
            "mode": mode,
            "kind": kind,
            "interesting": interesting,
        })
    by_kind: dict[str, int] = {}
    for entry in entries:
        by_kind[entry["kind"]] = by_kind.get(entry["kind"], 0) + 1
    return {
        "entries": entries,
        "entry_count": len(entries),
        "by_kind": by_kind,
        "interesting": [e for e in entries if e["interesting"]],
    }


def parse_kernel_taint(text: str) -> dict[str, Any]:
    """Lê flags de taint do kernel.

    Interpreta ``/proc/sys/kernel/tainted`` (um inteiro decimal) ou
    a saída de ``cat /proc/sys/kernel/tainted`` com o valor por
    extenso. Decodifica cada bit segundo a tabela de taint do
    kernel Linux (0 = módulo proprietário, 13 = módulo fora da
    árvore, 14 = módulo não assinado, ...). ``tainted`` é falso só
    quando o valor é zero.
    """
    text = _require_text(text, "o taint do kernel")
    stripped = text.strip()
    match = re.search(r"(\d+)", stripped)
    if not match:
        raise ValidationError("valor de taint do kernel inválido")
    value = int(match.group(1))
    flags = [_TAINT_FLAGS[bit] for bit in sorted(_TAINT_FLAGS) if value & (1 << bit)]
    unknown_bits = [bit for bit in range(0, 64) if value & (1 << bit) and bit not in _TAINT_FLAGS]
    return {
        "value": value,
        "tainted": value != 0,
        "flags": flags,
        "unknown_bits": unknown_bits,
    }


def parse_module_signing(text: str) -> dict[str, Any]:
    """Verifica assinatura de módulos do kernel.

    Interpreta a saída de ``modinfo`` (um módulo por bloco separado
    por linha em branco, ou blocos iniciados por ``filename:``).
    Campos relevantes: ``filename``, ``name``, ``version``,
    ``license``, ``sig_id``, ``signer``, ``sig_key`` e
    ``sig_hashalgo``. Um módulo é ``signed`` quando tem ``signer``
    ou ``sig_key``; módulos sem assinatura entram em
    ``unsigned``.
    """
    text = _require_text(text, "a saída do modinfo")
    modules: list[dict[str, Any]] = []
    current: dict[str, Any] = {}
    for line in _lines(text):
        if not line.strip():
            if current:
                modules.append(current)
                current = {}
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if key == "filename" and current:
            modules.append(current)
            current = {}
        current[key] = value
    if current:
        modules.append(current)
    parsed: list[dict[str, Any]] = []
    for module in modules:
        name = module.get("name") or module.get("filename", "").rsplit("/", 1)[-1]
        signer = module.get("signer") or module.get("sig_key")
        parsed.append({
            "name": name,
            "filename": module.get("filename"),
            "version": module.get("version"),
            "license": module.get("license"),
            "sig_id": module.get("sig_id"),
            "signer": signer,
            "sig_hashalgo": module.get("sig_hashalgo"),
            "signed": bool(signer),
        })
    return {
        "modules": parsed,
        "module_count": len(parsed),
        "signed_count": sum(1 for m in parsed if m["signed"]),
        "unsigned": [m["name"] for m in parsed if not m["signed"]],
    }


def parse_dkms_inventory(text: str) -> dict[str, Any]:
    """Inventaria módulos DKMS instalados.

    Interpreta a saída de ``dkms status``:
    ``nome, versão, kernel: installed`` (ou ``built``/``added``).
    Linhas sem esse formato entram em ``unparsed``.
    """
    text = _require_text(text, "a saída do dkms status")
    modules: list[dict[str, Any]] = []
    unparsed: list[str] = []
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        match = re.match(
            r"^(\S+),\s*([^,]+),\s*([^:]+):\s*(\S+)\s*$", stripped
        )
        if not match:
            unparsed.append(stripped)
            continue
        modules.append({
            "name": match.group(1),
            "version": match.group(2).strip(),
            "kernel": match.group(3).strip(),
            "status": match.group(4),
        })
    by_status: dict[str, int] = {}
    for module in modules:
        by_status[module["status"]] = by_status.get(module["status"], 0) + 1
    return {
        "modules": modules,
        "module_count": len(modules),
        "by_status": by_status,
        "unparsed": unparsed,
        "unparsed_count": len(unparsed),
    }


# ---------------------------------------------------------------------------
# Firmware e hardware


def parse_dmidecode_export(text: str) -> dict[str, Any]:
    """Inventaria hardware e firmware via export dmidecode.

    Interpreta a saída de ``dmidecode``: blocos iniciados por
    ``Handle 0xXXXX, DMI type N, M bytes`` seguidos de linhas
    ``Chave: Valor`` (com subitens indentados agrupados em lista).
    Devolve os registros com tipo, handle e campos, e um resumo por
    tipo DMI.
    """
    text = _require_text(text, "o export do dmidecode")
    records: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    last_key: str | None = None
    for line in _lines(text):
        if not line.strip():
            continue
        handle_match = re.match(
            r"^Handle\s+(0x[0-9A-Fa-f]+),\s+DMI type\s+(\d+),\s+(\d+)\s+bytes",
            line,
        )
        if handle_match:
            if current is not None:
                records.append(current)
            current = {
                "handle": handle_match.group(1),
                "type": int(handle_match.group(2)),
                "size_bytes": int(handle_match.group(3)),
                "fields": {},
            }
            last_key = None
            continue
        if current is None:
            continue
        field_match = re.match(r"^\t([A-Za-z0-9 ()/._-]+):\s*(.*)$", line)
        if field_match:
            key = field_match.group(1).strip()
            value = field_match.group(2).strip()
            current["fields"][key] = value
            last_key = key
            continue
        sub_match = re.match(r"^\t\t(.+)$", line)
        if sub_match and last_key is not None:
            existing = current["fields"].get(last_key)
            if isinstance(existing, list):
                existing.append(sub_match.group(1).strip())
            elif isinstance(existing, str) and existing == "":
                current["fields"][last_key] = [sub_match.group(1).strip()]
            elif isinstance(existing, str):
                current["fields"][last_key] = [existing, sub_match.group(1).strip()]
            continue
        if line.startswith("\t") and last_key is None:
            current.setdefault("title", line.strip())
    if current is not None:
        records.append(current)
    by_type: dict[str, int] = {}
    for record in records:
        key = str(record["type"])
        by_type[key] = by_type.get(key, 0) + 1
    return {
        "records": records,
        "record_count": len(records),
        "by_type": by_type,
    }


def parse_smbios_tables(text: str) -> dict[str, Any]:
    """Decodifica tabelas SMBIOS (placa, BIOS, memória).

    Interpreta o mesmo formato do ``dmidecode`` (tipos 0 = BIOS,
    1 = sistema, 2 = placa-mãe, 3 = chassi, 4 = processador,
    17 = dispositivo de memória) e extrai um resumo decodificado:
    BIOS (fabricante/versão/data), sistema (fabricante/produto/
    serial), placa, processadores e módulos de memória com o total
    instalado em bytes.
    """
    parsed = parse_dmidecode_export(text)
    bios: dict[str, Any] | None = None
    system: dict[str, Any] | None = None
    board: dict[str, Any] | None = None
    processors: list[dict[str, Any]] = []
    memory_devices: list[dict[str, Any]] = []
    total_memory_bytes = 0
    for record in parsed["records"]:
        fields = record["fields"]
        if record["type"] == 0 and bios is None:
            bios = {
                "vendor": fields.get("Vendor"),
                "version": fields.get("Version"),
                "release_date": fields.get("Release Date"),
            }
        elif record["type"] == 1 and system is None:
            system = {
                "manufacturer": fields.get("Manufacturer"),
                "product_name": fields.get("Product Name"),
                "serial_number": fields.get("Serial Number"),
                "uuid": fields.get("UUID"),
            }
        elif record["type"] == 2 and board is None:
            board = {
                "manufacturer": fields.get("Manufacturer"),
                "product_name": fields.get("Product Name"),
                "serial_number": fields.get("Serial Number"),
            }
        elif record["type"] == 4:
            processors.append({
                "manufacturer": fields.get("Manufacturer"),
                "version": fields.get("Version"),
                "max_speed": fields.get("Max Speed"),
                "current_speed": fields.get("Current Speed"),
                "core_count": fields.get("Core Count"),
            })
        elif record["type"] == 17:
            size_raw = str(fields.get("Size", ""))
            size_bytes: int | None = None
            if "No Module Installed" not in size_raw:
                size_bytes = _parse_size(size_raw.replace("MB", "M").replace("GB", "G"))
                if size_bytes:
                    total_memory_bytes += size_bytes
            memory_devices.append({
                "locator": fields.get("Locator"),
                "manufacturer": fields.get("Manufacturer"),
                "size": size_raw or None,
                "size_bytes": size_bytes,
                "type": fields.get("Type"),
                "speed": fields.get("Speed"),
            })
    return {
        "bios": bios,
        "system": system,
        "board": board,
        "processors": processors,
        "processor_count": len(processors),
        "memory_devices": memory_devices,
        "memory_device_count": len(memory_devices),
        "total_memory_bytes": total_memory_bytes,
        "record_count": parsed["record_count"],
    }


def parse_acpi_tables(text: str) -> dict[str, Any]:
    """Lista tabelas ACPI exportadas (DSDT, SSDT).

    Aceita a saída de ``acpidump``/``ls /sys/firmware/acpi/tables``:
    linhas ``ASSINATURA @ 0xENDEREÇO (tamanho)`` ou simplesmente o
    nome da tabela, uma por linha. Devolve assinatura, endereço e
    tamanho quando informados, e sinaliza a presença de DSDT/SSDT.
    """
    text = _require_text(text, "as tabelas ACPI")
    tables: list[dict[str, Any]] = []
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        match = re.match(
            r"^([A-Z0-9]{4})\s+@\s+(0x[0-9A-Fa-f]+)\s*\(\s*(\d+)\s*(?:bytes)?\s*\)",
            stripped,
        )
        if match:
            tables.append({
                "signature": match.group(1),
                "address": match.group(2),
                "length_bytes": int(match.group(3)),
            })
            continue
        plain = re.match(r"^([A-Z0-9]{4})$", stripped)
        if plain:
            tables.append({
                "signature": plain.group(1),
                "address": None,
                "length_bytes": None,
            })
            continue
        # Formato "DSDT: ..." / "SSDT1 (len 1234)".
        alt = re.match(r"^([A-Z0-9]{4})\s*[:\-]?\s*(?:\(?.*?(\d+)\s*bytes?\)?)?\s*$", stripped)
        if alt and alt.group(1) in ("DSDT", "SSDT", "FACP", "APIC", "MCFG", "HPET", "RSDT", "XSDT", "FACS"):
            tables.append({
                "signature": alt.group(1),
                "address": None,
                "length_bytes": int(alt.group(2)) if alt.group(2) else None,
            })
    signatures = [t["signature"] for t in tables]
    return {
        "tables": tables,
        "table_count": len(tables),
        "has_dsdt": "DSDT" in signatures,
        "has_ssdt": "SSDT" in signatures,
        "signatures": signatures,
    }


# ---------------------------------------------------------------------------
# Periféricos e armazenamento


def parse_pci_inventory(text: str) -> dict[str, Any]:
    """Inventaria dispositivos PCI via export lspci.

    Interpreta a saída de ``lspci`` (``slot classe: fabricante
    dispositivo [revisão]``) e, quando presente, as linhas de
    detalhe de ``lspci -v`` (``Subsystem:``, ``Kernel driver in
    use:``, ``Kernel modules:``). Devolve slot, classe, descrição,
    driver em uso e módulos associados.
    """
    text = _require_text(text, "o export do lspci")
    devices: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in _lines(text):
        if not line.strip():
            continue
        device_match = re.match(
            r"^([0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F])\s+([^:]+):\s+(.+)$",
            line,
        )
        if device_match:
            current = {
                "slot": device_match.group(1),
                "class": device_match.group(2).strip(),
                "description": device_match.group(3).strip(),
                "subsystem": None,
                "driver": None,
                "kernel_modules": [],
            }
            devices.append(current)
            continue
        if current is None:
            continue
        detail = line.strip()
        if detail.startswith("Subsystem:"):
            current["subsystem"] = detail[len("Subsystem:"):].strip()
        elif detail.startswith("Kernel driver in use:"):
            current["driver"] = detail[len("Kernel driver in use:"):].strip()
        elif detail.startswith("Kernel modules:"):
            current["kernel_modules"] = [
                m.strip() for m in detail[len("Kernel modules:"):].split(",") if m.strip()
            ]
    by_class: dict[str, int] = {}
    for device in devices:
        by_class[device["class"]] = by_class.get(device["class"], 0) + 1
    return {
        "devices": devices,
        "device_count": len(devices),
        "by_class": by_class,
    }


def parse_usb_inventory(text: str) -> dict[str, Any]:
    """Inventaria dispositivos USB via export lsusb.

    Interpreta a saída de ``lsusb``:
    ``Bus NNN Device NNN: ID vvvv:pppp Fabricante Produto``.
    Devolve barramento, dispositivo, IDs de fabricante/produto e
    descrição; linhas sem formato entram em ``unparsed``.
    """
    text = _require_text(text, "o export do lsusb")
    devices: list[dict[str, Any]] = []
    unparsed: list[str] = []
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        match = re.match(
            r"^Bus\s+(\d+)\s+Device\s+(\d+):\s+ID\s+([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\s*(.*)$",
            stripped,
        )
        if not match:
            unparsed.append(stripped)
            continue
        devices.append({
            "bus": int(match.group(1)),
            "device": int(match.group(2)),
            "vendor_id": match.group(3).lower(),
            "product_id": match.group(4).lower(),
            "description": match.group(5).strip() or None,
        })
    return {
        "devices": devices,
        "device_count": len(devices),
        "unparsed": unparsed,
        "unparsed_count": len(unparsed),
    }


def parse_smart_data(text: str) -> dict[str, Any]:
    """Lê dados SMART de discos via export smartctl.

    Interpreta a saída de ``smartctl -a``: cabeçalho (``Device
    Model``, ``Serial Number``, ``Firmware Version``,
    ``SMART overall-health self-assessment test result``) e a
    tabela de atributos (``ID# ATTRIBUTE_NAME FLAG VALUE WORST
    THRESH TYPE UPDATED WHEN_FAILED RAW_VALUE``). Atributos com
    ``VALUE <= THRESH`` são sinalizados como falhando.
    """
    text = _require_text(text, "o export do smartctl")
    info: dict[str, Any] = {}
    health: str | None = None
    attributes: list[dict[str, Any]] = []
    in_table = False
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("ID#"):
            in_table = True
            continue
        if in_table:
            match = re.match(
                r"^(\d+)\s+(\S+)\s+(0x[0-9a-fA-F]+)\s+(\d+)\s+(\d+)\s+(\d+)\s+"
                r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*$",
                stripped,
            )
            if match:
                value = int(match.group(4))
                thresh = int(match.group(6))
                attributes.append({
                    "id": int(match.group(1)),
                    "name": match.group(2),
                    "flag": match.group(3),
                    "value": value,
                    "worst": int(match.group(5)),
                    "threshold": thresh,
                    "type": match.group(7),
                    "updated": match.group(8),
                    "when_failed": None if match.group(9) == "-" else match.group(9),
                    "raw_value": match.group(10),
                    "failing": value <= thresh,
                })
                continue
            if not re.match(r"^\d+\s", stripped):
                in_table = False
        if ":" in stripped:
            key, value = stripped.split(":", 1)
            key = key.strip()
            value = value.strip()
            if key == "SMART overall-health self-assessment test result":
                health = value
            elif key in ("Device Model", "Serial Number", "Firmware Version",
                         "Model Family", "User Capacity", "Sector Sizes",
                         "Rotation Rate", "Form Factor", "Device is",
                         "ATA Version is", "SATA Version is"):
                info[key] = value
    failing = [a for a in attributes if a["failing"]]
    return {
        "info": info,
        "health": health,
        "healthy": health is not None and health.upper() == "PASSED",
        "attributes": attributes,
        "attribute_count": len(attributes),
        "failing_attributes": failing,
        "failing_count": len(failing),
    }


def parse_lvm_snapshots(text: str) -> dict[str, Any]:
    """Lista snapshots LVM com origem e tamanho.

    Interpreta a saída de ``lvs`` (tabela com ``LV VG Attr LSize
    Pool Origin Data% ...``). Um volume é snapshot quando o
    atributo começa com ``s`` ou quando tem ``Origin`` preenchido.
    Devolve todos os volumes e, em separado, os snapshots com
    origem e tamanho.
    """
    text = _require_text(text, "a saída do lvs")
    volumes: list[dict[str, Any]] = []
    header_seen = False
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("LV") and "VG" in stripped:
            header_seen = True
            continue
        parts = stripped.split()
        if len(parts) < 4:
            continue
        if not header_seen and parts[0] == "LV":
            header_seen = True
            continue
        attr = parts[2] if len(parts) > 2 else ""
        # O lvs omite a coluna Pool quando vazia, então Origin pode
        # estar no índice 4 (sem Pool) ou 5 (com Pool).
        if len(parts) >= 7:
            pool, origin = parts[4], parts[5]
        elif len(parts) == 6:
            pool, origin = None, parts[4]
        else:
            pool, origin = None, None
        is_snapshot = attr.startswith("s") or bool(origin)
        volumes.append({
            "lv": parts[0],
            "vg": parts[1],
            "attr": attr,
            "size": parts[3],
            "size_bytes": _parse_size(parts[3]),
            "pool": pool,
            "origin": origin,
            "is_snapshot": is_snapshot,
        })
    snapshots = [v for v in volumes if v["is_snapshot"]]
    return {
        "volumes": volumes,
        "volume_count": len(volumes),
        "snapshots": snapshots,
        "snapshot_count": len(snapshots),
    }


def parse_multipath_config(text: str) -> dict[str, Any]:
    """Lista configuração multipath.

    Interpreta ``multipath.conf``: seções ``defaults``,
    ``blacklist``, ``devices`` (com blocos ``device`` aninhados) e
    ``multipaths`` (com blocos ``multipath``). Cada seção vira um
    dicionário de chaves/valores; blocos aninhados viram listas.
    Comentários (``#``) e linhas vazias são ignorados.
    """
    text = _require_text(text, "o multipath.conf")
    root: dict[str, Any] = {}
    stack: list[dict[str, Any]] = [root]
    for line in _lines(text):
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        if stripped == "}":
            if len(stack) > 1:
                stack.pop()
            continue
        section_match = re.match(r"^(\w+)\s*\{$", stripped)
        if section_match:
            name = section_match.group(1)
            current = stack[-1]
            if name in ("device", "multipath"):
                current.setdefault(name + "s", []).append({})
                stack.append(current[name + "s"][-1])
            else:
                current[name] = {}
                stack.append(current[name])
            continue
        if "=" in stripped:
            key, value = stripped.split("=", 1)
            stack[-1][key.strip()] = value.strip().strip("\"'")
            continue
        kv = stripped.split(None, 1)
        if len(kv) == 2:
            stack[-1][kv[0]] = kv[1].strip().strip("\"'")
    return {
        "config": root,
        "defaults": root.get("defaults", {}),
        "blacklist": root.get("blacklist", {}),
        "devices": root.get("devices", {}),
        "multipaths": root.get("multipaths", {}),
    }


def parse_zram_config(text: str) -> dict[str, Any]:
    """Lista dispositivos zram e swap comprimido.

    Interpreta a saída de ``zramctl`` (tabela ``NAME ALGORITHM
    DISKSIZE DATA COMPR TOTAL STREAMS MOUNTPOINT``). Tamanhos com
    sufixo (K/M/G) são convertidos para bytes. Devolve os
    dispositivos com uso de dados, compressão e ponto de montagem.
    """
    text = _require_text(text, "a saída do zramctl")
    devices: list[dict[str, Any]] = []
    header_seen = False
    for line in _lines(text):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("NAME") and "ALGORITHM" in stripped:
            header_seen = True
            continue
        parts = stripped.split()
        if len(parts) < 7:
            continue
        if not header_seen and parts[0] == "NAME":
            header_seen = True
            continue
        device = {
            "name": parts[0],
            "algorithm": parts[1],
            "disksize": parts[2],
            "disksize_bytes": _parse_size(parts[2]),
            "data": parts[3],
            "data_bytes": _parse_size(parts[3]),
            "compressed": parts[4],
            "compressed_bytes": _parse_size(parts[4]),
            "total": parts[5],
            "total_bytes": _parse_size(parts[5]),
            "streams": int(parts[6]) if parts[6].isdigit() else None,
            "mountpoint": parts[7] if len(parts) > 7 else None,
        }
        devices.append(device)
    total_disksize = sum(d["disksize_bytes"] or 0 for d in devices)
    return {
        "devices": devices,
        "device_count": len(devices),
        "total_disksize_bytes": total_disksize,
    }


__all__ = [
    "parse_grub_config",
    "parse_efi_variables",
    "parse_initramfs_inventory",
    "parse_kernel_taint",
    "parse_module_signing",
    "parse_dkms_inventory",
    "parse_dmidecode_export",
    "parse_smbios_tables",
    "parse_acpi_tables",
    "parse_pci_inventory",
    "parse_usb_inventory",
    "parse_smart_data",
    "parse_lvm_snapshots",
    "parse_multipath_config",
    "parse_zram_config",
]
