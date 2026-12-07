"""Detecção de técnicas anti-análise — lote E02, grupo E.

Detectores offline e somente leitura: recebem bytes de um binário
(ou as strings já extraídas dele) e uma lista opcional de imports,
e devolvem quais marcadores de anti-VM, anti-debug, anti-sandbox e
injeção de código aparecem no material. Nada aqui executa o binário,
acessa rede ou dado restrito, nada burla autenticação e nenhum dado
pessoal é coletado: os resultados são indicadores e pontuações,
nunca provas definitivas — APIs como ``Sleep`` ou ``GetTickCount``
são comuns em software legítimo.

Limitação LGPD: strings, caminhos, nomes de host/usuário e
processos presentes no material podem ser dados pessoais. As
funções tratam apenas o material que o operador forneceu no âmbito
de uma investigação legítima; nada aqui faz doxxing e nenhum dado
restrito é acessado. Os testes usam apenas fixtures sintéticas
inventadas.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from ..errors import ValidationError

__all__ = [
    "detect_anti_vm_checks",
    "detect_anti_debug_apis",
    "detect_timing_checks",
    "detect_sandbox_evasion_strings",
    "detect_peb_debugger_flags",
    "detect_hardware_breakpoint_checks",
    "detect_cpuid_fingerprinting",
    "detect_user_interaction_checks",
    "detect_sleep_evasion",
    "detect_apc_injection_markers",
    "detect_thread_hijacking_markers",
    "detect_host_fingerprint_checks",
    "detect_resource_checks",
    "detect_parent_process_check",
    "detect_api_unhooking_markers",
    "detect_etw_patching_markers",
    "detect_amsi_patching_markers",
    "detect_process_hollowing_markers",
    "detect_dll_injection_markers",
]

MAX_INPUT_BYTES = 64 * 1024 * 1024

_WEIGHTS = {"string": 8, "import": 15, "regex": 10}
_DETECT_THRESHOLD = 30


def _as_text(data: bytes | str) -> str:
    """Normaliza bytes/str para texto pesquisável (latin-1 preserva bytes)."""
    if data is None or not isinstance(data, (bytes, str)):
        raise ValidationError("data deve ser bytes ou str.")
    if isinstance(data, bytes):
        if len(data) > MAX_INPUT_BYTES:
            raise ValidationError("data excede o limite de 64 MiB.")
        if not data:
            raise ValidationError("data vazia.")
        return data.decode("latin-1")
    if len(data.encode("utf-8", "ignore")) > MAX_INPUT_BYTES:
        raise ValidationError("data excede o limite de 64 MiB.")
    if not data:
        raise ValidationError("data vazia.")
    return data


def _norm_imports(imports: Iterable[str] | None) -> list[str]:
    """Normaliza a lista de imports para comparação."""
    if imports is None:
        return []
    if isinstance(imports, (str, bytes)):
        raise ValidationError("imports deve ser uma lista de nomes.")
    try:
        items = list(imports)
    except TypeError as exc:
        raise ValidationError("imports deve ser uma lista de nomes.") from exc
    for item in items:
        if not isinstance(item, str):
            raise ValidationError("cada import deve ser str.")
    return items


def _detect(
    data: bytes | str,
    technique: str,
    mitre: str,
    spec: dict[str, list[str]],
    imports: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Motor genérico de detecção por marcadores de uma técnica."""
    text = _as_text(data)
    lowered = text.lower()
    import_blob = "\n".join(_norm_imports(imports)).lower()

    markers: dict[str, list[str]] = {"strings": [], "imports": [], "regex": []}
    score = 0
    for marker in spec.get("strings", []):
        if marker.lower() in lowered:
            markers["strings"].append(marker)
            score += _WEIGHTS["string"]
    for marker in spec.get("imports", []):
        if marker.lower() in import_blob:
            markers["imports"].append(marker)
            score += _WEIGHTS["import"]
    for pattern in spec.get("regex", []):
        if re.search(pattern, text, re.IGNORECASE):
            markers["regex"].append(pattern)
            score += _WEIGHTS["regex"]
    score = min(score, 100)
    categories_hit = sum(1 for values in markers.values() if values)
    detected = score >= _DETECT_THRESHOLD
    if score >= 70:
        confidence = "alta"
    elif score >= 40:
        confidence = "média"
    else:
        confidence = "baixa"
    return {
        "technique": technique,
        "mitre": mitre,
        "detected": detected,
        "score": score,
        "confidence": confidence,
        "markers": markers,
        "categories_hit": categories_hit,
        "total_markers": sum(len(v) for v in markers.values()),
        "note": (
            "Indicadores estáticos; APIs e strings isoladas são comuns em "
            "software legítimo. Confirme com análise dinâmica ou comportamental."
        ),
    }


_SPECS: dict[str, dict[str, Any]] = {
    "anti_vm": {
        "technique": "Anti-VM",
        "mitre": "T1497.001",
        "strings": ["vmware", "virtualbox", "vbox", "qemu", "xen", "hyper-v", "vmtoolsd", "VBoxService", "vmwaretools", "parallels"],
        "imports": ["RegOpenKeyExA", "GetAdaptersInfo", "SetupDiEnumDeviceInfo", "EnumDisplayDevicesA"],
        "regex": [r"vmware", r"virtualbox", r"vbox", r"HARDWARE\\\\DESCRIPTION\\\\System\\\\BIOS", r"SYSTEM\\\\CurrentControlSet\\\\Services\\\\Disk\\\\Enum"],
    },
    "anti_debug_apis": {
        "technique": "Anti-debug (APIs)",
        "mitre": "T1497.001",
        "strings": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugString"],
        "imports": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugStringA", "DebugActiveProcess"],
        "regex": [r"IsDebuggerPresent", r"CheckRemoteDebuggerPresent", r"NtQueryInformationProcess"],
    },
    "timing": {
        "technique": "Timing checks",
        "mitre": "T1497.003",
        "strings": ["GetTickCount", "QueryPerformanceCounter", "GetTickCount64", "RDTSC", "rdtsc", "timeGetTime"],
        "imports": ["GetTickCount", "QueryPerformanceCounter", "GetTickCount64", "timeGetTime", "GetSystemTimeAsFileTime"],
        "regex": [r"GetTickCount(64)?", r"QueryPerformanceCounter", r"\brdtsc\b"],
    },
    "sandbox_evasion": {
        "technique": "Evasão de sandbox",
        "mitre": "T1497",
        "strings": ["sandbox", "cuckoo", "any.run", "joesandbox", "hybrid-analysis", "virustotal", "wireshark", "procmon", "process monitor", "fiddler"],
        "imports": ["FindWindowA", "EnumProcesses", "CreateToolhelp32Snapshot"],
        "regex": [r"sandbox", r"cuckoo", r"any\.run", r"hybrid-analysis", r"virustotal"],
    },
    "peb_flags": {
        "technique": "PEB debugger flags",
        "mitre": "T1497.001",
        "strings": ["BeingDebugged", "NtGlobalFlag", "PEB", "ProcessHeap", "HeapFlags"],
        "imports": ["NtQueryInformationProcess", "GetProcessHeap", "HeapAlloc"],
        "regex": [r"BeingDebugged", r"NtGlobalFlag", r"ProcessHeap"],
    },
    "hw_breakpoint": {
        "technique": "Hardware breakpoint checks",
        "mitre": "T1497.001",
        "strings": ["Dr0", "Dr1", "Dr2", "Dr3", "Dr6", "Dr7", "GetThreadContext", "CONTEXT_DEBUG_REGISTERS"],
        "imports": ["GetThreadContext", "SetThreadContext", "GetThreadSelectorEntry"],
        "regex": [r"\bDr[0-7]\b", r"GetThreadContext", r"CONTEXT_DEBUG_REGISTERS"],
    },
    "cpuid": {
        "technique": "CPUID fingerprinting",
        "mitre": "T1497.001",
        "strings": ["CPUID", "cpuid", "__cpuid", "GenuineIntel", "AuthenticAMD", "Hypervisor"],
        "imports": ["__cpuid", "GetNativeSystemInfo"],
        "regex": [r"\bcpuid\b", r"__cpuid", r"GenuineIntel", r"AuthenticAMD"],
    },
    "user_interaction": {
        "technique": "User interaction checks",
        "mitre": "T1497.002",
        "strings": ["GetCursorPos", "GetAsyncKeyState", "GetLastInputInfo", "GetForegroundWindow", "FindWindow"],
        "imports": ["GetCursorPos", "GetAsyncKeyState", "GetLastInputInfo", "GetForegroundWindow", "FindWindowA", "GetMessageA"],
        "regex": [r"GetCursorPos", r"GetLastInputInfo", r"GetAsyncKeyState"],
    },
    "sleep_evasion": {
        "technique": "Sleep/delay de evasão",
        "mitre": "T1497.003",
        "strings": ["Sleep", "SleepEx", "NtDelayExecution", "WaitForSingleObject", "CreateWaitableTimer"],
        "imports": ["Sleep", "SleepEx", "NtDelayExecution", "WaitForSingleObject", "CreateWaitableTimerW"],
        "regex": [r"\bSleep\s*\(\s*\d{5,}", r"NtDelayExecution"],
    },
    "apc_injection": {
        "technique": "Injeção APC",
        "mitre": "T1055.004",
        "strings": ["QueueUserAPC", "NtQueueApcThread", "QueueUserAPC"],
        "imports": ["QueueUserAPC", "NtQueueApcThread", "OpenThread", "VirtualAllocEx"],
        "regex": [r"QueueUserAPC", r"NtQueueApcThread"],
    },
    "thread_hijack": {
        "technique": "Hijack de thread",
        "mitre": "T1055.003",
        "strings": ["SuspendThread", "SetThreadContext", "ResumeThread", "GetThreadContext"],
        "imports": ["SuspendThread", "SetThreadContext", "ResumeThread", "GetThreadContext", "OpenThread"],
        "regex": [r"SuspendThread", r"SetThreadContext", r"ResumeThread"],
    },
    "host_fingerprint": {
        "technique": "Host fingerprint checks",
        "mitre": "T1497.001",
        "strings": ["GetComputerName", "GetUserName", "GetSystemInfo", "SANDBOX", "MALWARE", "VIRUS", "John Doe"],
        "imports": ["GetComputerNameA", "GetUserNameA", "GetSystemInfo", "GetVolumeInformationA"],
        "regex": [r"GetComputerName", r"GetUserName", r"\bSANDBOX\b"],
    },
    "resource_checks": {
        "technique": "Resource checks",
        "mitre": "T1497.001",
        "strings": ["GlobalMemoryStatusEx", "GetDiskFreeSpaceEx", "GetSystemInfo", "GetSystemMetrics", "NUMBER_OF_PROCESSORS"],
        "imports": ["GlobalMemoryStatusEx", "GetDiskFreeSpaceExA", "GetSystemInfo", "GetSystemMetrics", "GetTickCount64"],
        "regex": [r"GlobalMemoryStatusEx", r"GetDiskFreeSpaceEx", r"NUMBER_OF_PROCESSORS"],
    },
    "parent_process": {
        "technique": "Parent process check",
        "mitre": "T1497.001",
        "strings": ["NtQueryInformationProcess", "ProcessBasicInformation", "InheritedFromUniqueProcessId", "explorer.exe"],
        "imports": ["NtQueryInformationProcess", "CreateToolhelp32Snapshot", "Process32First", "OpenProcess"],
        "regex": [r"InheritedFromUniqueProcessId", r"ProcessBasicInformation"],
    },
    "api_unhooking": {
        "technique": "API unhooking",
        "mitre": "T1562.001",
        "strings": ["ntdll.dll", "NtProtectVirtualMemory", "WriteProcessMemory", "Unhook", "unhook"],
        "imports": ["NtProtectVirtualMemory", "WriteProcessMemory", "GetModuleHandleA", "ReadProcessMemory"],
        "regex": [r"[Uu]nhook", r"NtProtectVirtualMemory"],
    },
    "etw_patching": {
        "technique": "ETW patching",
        "mitre": "T1562.006",
        "strings": ["EtwEventWrite", "EtwEventRegister", "ntdll.dll", "NtTraceEvent", "Etwp"],
        "imports": ["EtwEventWrite", "EtwEventRegister", "NtTraceEvent", "WriteProcessMemory"],
        "regex": [r"EtwEventWrite", r"EtwEventRegister", r"NtTraceEvent"],
    },
    "amsi_patching": {
        "technique": "AMSI patching",
        "mitre": "T1562.001",
        "strings": ["AmsiScanBuffer", "amsi.dll", "AmsiInitialize", "amsi", "AMSI"],
        "imports": ["AmsiScanBuffer", "AmsiInitialize", "WriteProcessMemory", "VirtualProtect"],
        "regex": [r"AmsiScanBuffer", r"amsi\.dll", r"AmsiInitialize"],
    },
    "process_hollowing": {
        "technique": "Process hollowing",
        "mitre": "T1055.012",
        "strings": ["NtUnmapViewOfSection", "ZwUnmapViewOfSection", "CreateProcessA", "ResumeThread", "SetThreadContext"],
        "imports": ["NtUnmapViewOfSection", "ZwUnmapViewOfSection", "CreateProcessA", "WriteProcessMemory", "ResumeThread", "SetThreadContext"],
        "regex": [r"(Nt|Zw)UnmapViewOfSection", r"CreateProcessA"],
    },
    "dll_injection": {
        "technique": "Injeção de DLL",
        "mitre": "T1055.001",
        "strings": ["WriteProcessMemory", "CreateRemoteThread", "LoadLibraryA", "VirtualAllocEx", "OpenProcess"],
        "imports": ["WriteProcessMemory", "CreateRemoteThread", "LoadLibraryA", "VirtualAllocEx", "OpenProcess"],
        "regex": [r"CreateRemoteThread", r"WriteProcessMemory", r"VirtualAllocEx"],
    },
}


def _run(key: str, data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    spec = _SPECS[key]
    return _detect(data, spec["technique"], spec["mitre"], spec, imports)


def detect_anti_vm_checks(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta checks anti-VM (registro, arquivos, processos, drivers de virtualização).

    Procura nomes de produtos de virtualização (VMware, VirtualBox,
    QEMU, Xen, Hyper-V) e chaves de registro de BIOS/disco.
    """
    return _run("anti_vm", data, imports)


def detect_anti_debug_apis(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta APIs anti-debug (IsDebuggerPresent, CheckRemoteDebuggerPresent, NtQueryInformationProcess).

    Procura as APIs clássicas de detecção de depurador anexado.
    """
    return _run("anti_debug_apis", data, imports)


def detect_timing_checks(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta checks de timing (RDTSC, GetTickCount, QueryPerformanceCounter).

    Procura contadores de tempo usados para medir a lentidão típica
    de depuração e emulação.
    """
    return _run("timing", data, imports)


def detect_sandbox_evasion_strings(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta strings de evasão de sandbox (nomes de sandboxes e ferramentas).

    Procura nomes de sandboxes (Cuckoo, Any.Run, Joe Sandbox) e de
    ferramentas de análise (Wireshark, ProcMon, Fiddler).
    """
    return _run("sandbox_evasion", data, imports)


def detect_peb_debugger_flags(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta acesso a flags do PEB (BeingDebugged, NtGlobalFlag).

    Procura leituras diretas dos campos do Process Environment
    Block que indicam depuração.
    """
    return _run("peb_flags", data, imports)


def detect_hardware_breakpoint_checks(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta checks de breakpoints de hardware (registradores Dr0–Dr7).

    Procura referências aos registradores de debug e ao uso de
    GetThreadContext com CONTEXT_DEBUG_REGISTERS.
    """
    return _run("hw_breakpoint", data, imports)


def detect_cpuid_fingerprinting(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta uso de CPUID para fingerprint de ambiente.

    Procura a instrução/função CPUID e strings de fabricante de CPU
    e de hipervisor.
    """
    return _run("cpuid", data, imports)


def detect_user_interaction_checks(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta checks de interação do usuário (mouse, cliques, janelas em foco).

    Procura APIs de posição do cursor, último input e janela em
    primeiro plano, usadas para distinguir sandbox de usuário real.
    """
    return _run("user_interaction", data, imports)


def detect_sleep_evasion(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta sleep/delay longo usado como evasão de sandbox.

    Procura chamadas de espera (Sleep, NtDelayExecution, timers)
    com valores longos que esgotam o tempo de análise da sandbox.
    """
    return _run("sleep_evasion", data, imports)


def detect_apc_injection_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores de injeção APC (QueueUserAPC, NtQueueApcThread).

    Procura APIs de enfileiramento de Asynchronous Procedure Call
    em thread remota.
    """
    return _run("apc_injection", data, imports)


def detect_thread_hijacking_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores de hijack de thread (SuspendThread, SetThreadContext, ResumeThread).

    Procura a sequência suspender thread, trocar contexto e retomar
    execução em outro endereço.
    """
    return _run("thread_hijack", data, imports)


def detect_host_fingerprint_checks(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta checks de hostname, usuário e domínio (nomes de sandbox).

    Procura leituras de nome de computador/usuário e nomes típicos
    de máquinas de análise.
    """
    return _run("host_fingerprint", data, imports)


def detect_resource_checks(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta checks de recursos (disco, RAM, CPUs, resolução, uptime).

    Procura consultas a memória, disco livre, contagem de CPUs e
    métricas de sistema usadas para identificar VMs pequenas.
    """
    return _run("resource_checks", data, imports)


def detect_parent_process_check(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta checks de processo pai (execução fora do esperado).

    Procura a leitura de InheritedFromUniqueProcessId via
    NtQueryInformationProcess para validar o processo pai.
    """
    return _run("parent_process", data, imports)


def detect_api_unhooking_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores de unhooking (restauração de bytes de API hookada).

    Procura referências a ntdll.dll e a NtProtectVirtualMemory /
    WriteProcessMemory para reescrever bytes de funções hookadas.
    """
    return _run("api_unhooking", data, imports)


def detect_etw_patching_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores de patching do ETW (Event Tracing for Windows).

    Procura referências a EtwEventWrite/EtwEventRegister e a escrita
    em memória para neutralizar o rastreamento de eventos.
    """
    return _run("etw_patching", data, imports)


def detect_amsi_patching_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores de patching do AMSI em memória.

    Procura referências a amsi.dll e AmsiScanBuffer, alvo do patch
    que desabilita a varredura antimalware de scripts.
    """
    return _run("amsi_patching", data, imports)


def detect_process_hollowing_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores de process hollowing (suspensão, unmap, escrita remota).

    Procura NtUnmapViewOfSection combinado com criação de processo
    suspenso, escrita remota e retomada de thread.
    """
    return _run("process_hollowing", data, imports)


def detect_dll_injection_markers(data: bytes | str, imports: Iterable[str] | None = None) -> dict[str, Any]:
    """Detecta marcadores de injeção de DLL (WriteProcessMemory, CreateRemoteThread).

    Procura a sequência clássica de injeção: alocar e escrever em
    processo remoto e criar thread remota chamando LoadLibrary.
    """
    return _run("dll_injection", data, imports)
