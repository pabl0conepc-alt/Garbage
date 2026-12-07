"""Auditoria de pipelines de CI/CD — lote I03 (grupo I).

Análises passivas sobre configurações exportadas: GitLab CI, Azure
DevOps, Jenkinsfiles, CircleCI, Bitbucket Pipelines, Drone, Buildkite,
Tekton, Flux, Argo CD e charts Helm. As entradas são YAML/texto/JSON
fornecidos pelo operador (exports dos próprios repositórios e
pipelines); o parse YAML reutiliza
:func:`garbage_intel.cloud_native_audit.yaml_documents` (subconjunto
YAML sem PyYAML, sem execução de tags).

Tudo é offline e somente leitura: nada é executado, nada sai para a
rede e nenhuma saída devolve valores de segredo — só nomes de chaves,
linhas e padrões detectados.

Limitação LGPD: as configurações podem conter nomes de projetos e
usuários internos do operador; nada aqui busca dados pessoais de
terceiros nem serve para doxxing.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from ..cloud_native_audit import yaml_documents
from ..errors import ValidationError

__all__ = [
    "audit_gitlab_ci_permissions",
    "audit_gitlab_ci_secrets",
    "audit_azure_devops_pipelines",
    "audit_jenkins_pipelines",
    "audit_circleci_configs",
    "audit_bitbucket_pipelines",
    "audit_drone_configs",
    "audit_buildkite_pipelines",
    "audit_tekton_pipelines",
    "audit_flux_kustomizations",
    "audit_argocd_projects",
    "audit_helm_chart_signatures",
]

_MAX_TEXT = 8 * 1024 * 1024
_MAX_DOCS = 2000

_SECRET_VALUE_PATTERNS = (
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("generic_token", re.compile(r"(?i)(?:ghp_|gho_|glpat-|xox[baprs]-|sk-[A-Za-z0-9]{16,})")),
    ("long_secret", re.compile(r"^[A-Za-z0-9+/=_.\-]{24,}$")),
)

_JENKINS_SECRET_PATTERNS = (
    ("password_literal", re.compile(r"(?i)\bpassword\s*[:=]\s*['\"][^'\"]+['\"]")),
    ("token_literal", re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|secret[_-]?token|auth[_-]?token)\s*[:=]\s*['\"][^'\"]+['\"]")),
    ("basic_auth_url", re.compile(r"https?://[^/\s:]+:[^/\s@]+@")),
    ("curl_credentials", re.compile(r"(?i)\bcurl\b[^\n]*\s(?:-u|--user)\s+\S+:\S+")),
    ("ssh_key_literal", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("env_password", re.compile(r"(?i)\benv\.(?:PASSWORD|SECRET|TOKEN|API_KEY)\s*=")),
)

_GITLAB_RESERVED_TOP_KEYS = {
    "stages", "variables", "default", "include", "workflow", "image",
    "services", "cache", "before_script", "after_script",
}


# ---------------------------------------------------------------------------
# Base comum
# ---------------------------------------------------------------------------


def _docs(data: Any, label: str) -> list[Any]:
    """Normaliza a entrada para a lista de documentos YAML/JSON."""
    if isinstance(data, (str, bytes, bytearray)) and len(data) > _MAX_TEXT:
        raise ValidationError(f"{label} excede o limite de tamanho")
    raw = yaml_documents(data)
    docs: list[Any] = []
    for item in raw:
        if isinstance(item, list):
            docs.extend(item)
        else:
            docs.append(item)
    if len(docs) > _MAX_DOCS:
        raise ValidationError(f"{label} excede o limite de {_MAX_DOCS} documentos")
    return docs


def _text_of(data: Any, label: str) -> str:
    """Normaliza a entrada para texto UTF-8, com limite de tamanho."""
    if isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
    elif isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raise ValidationError(f"{label} precisa ser texto")
    if len(raw) > _MAX_TEXT:
        raise ValidationError(f"{label} excede o limite de tamanho")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"{label} precisa ser UTF-8") from exc


def _finding(severity: str, resource: str, message: str, **extra: Any) -> dict[str, Any]:
    """Monta o dict canônico de um achado."""
    item: dict[str, Any] = {"severity": severity, "resource": resource, "message": message}
    item.update(extra)
    return item


def _result(findings: list[dict[str, Any]], checked: int, **extra: Any) -> dict[str, Any]:
    """Monta o resultado padrão de uma auditoria."""
    summary: dict[str, int] = {}
    for item in findings:
        summary[item["severity"]] = summary.get(item["severity"], 0) + 1
    out: dict[str, Any] = {"findings": findings, "checked": checked, "summary": summary}
    out.update(extra)
    return out


def _mapping(value: Any) -> dict[str, Any]:
    """Normaliza um valor para dict (vazio quando não é mapping)."""
    return dict(value) if isinstance(value, Mapping) else {}


def _jobs(config: Mapping[str, Any], reserved: Iterable[str] | None = None) -> dict[str, dict[str, Any]]:
    """Extrai os jobs de um config YAML (chaves de topo fora das reservadas)."""
    skip = set(reserved or ()) | _GITLAB_RESERVED_TOP_KEYS
    jobs: dict[str, dict[str, Any]] = {}
    for key, value in config.items():
        if key in skip:
            continue
        if isinstance(value, Mapping):
            jobs[str(key)] = dict(value)
    return jobs


def _looks_like_secret(value: str) -> str | None:
    """Devolve o nome do padrão de segredo casado, ou ``None``."""
    for name, pattern in _SECRET_VALUE_PATTERNS:
        if pattern.search(value):
            return name
    return None


# ---------------------------------------------------------------------------
# GitLab CI
# ---------------------------------------------------------------------------


def audit_gitlab_ci_permissions(data: Any) -> dict[str, Any]:
    """Sinaliza permissões amplas em pipelines GitLab CI exportados.

    Sinaliza jobs sem nenhuma restrição de execução (sem ``rules``,
    ``only`` ou ``except`` — rodam em qualquer pipeline, inclusive de
    MRs não confiáveis), jobs de deploy com ``allow_failure: true`` e
    jobs que usam ``environment`` sem ``action: stop``/``when: manual``.
    """
    docs = _docs(data, "GitLab CI")
    findings: list[dict[str, Any]] = []
    checked = 0
    for doc in docs:
        config = _mapping(doc)
        for name, job in _jobs(config).items():
            checked += 1
            restricted = any(key in job for key in ("rules", "only", "except"))
            if not restricted:
                findings.append(_finding(
                    "alta", f"job:{name}",
                    "job GitLab CI sem restrição de execução (sem rules/only/except)",
                ))
            stage = str(job.get("stage") or "")
            if job.get("allow_failure") is True and stage in {"deploy", "production", "release"}:
                findings.append(_finding(
                    "media", f"job:{name}",
                    "job de deploy com allow_failure: true",
                    stage=stage,
                ))
            environment = job.get("environment")
            if isinstance(environment, Mapping) and environment.get("name"):
                if job.get("when") != "manual" and environment.get("action") != "stop":
                    findings.append(_finding(
                        "baixa", f"job:{name}",
                        "job com environment sem when: manual (deploy automático)",
                        environment=str(environment.get("name")),
                    ))
            elif isinstance(environment, str) and job.get("when") != "manual":
                findings.append(_finding(
                    "baixa", f"job:{name}",
                    "job com environment sem when: manual (deploy automático)",
                    environment=environment,
                ))
    return _result(findings, checked)


def audit_gitlab_ci_secrets(data: Any) -> dict[str, Any]:
    """Detecta variáveis CI GitLab sem máscara ou proteção.

    Aceita o ``.gitlab-ci.yml`` (seção ``variables`` com valores que
    parecem segredo) ou a lista exportada de variáveis de CI (dicts com
    ``key``, ``masked`` e ``protected``). A saída traz só o nome da
    variável e o problema — nunca o valor.
    """
    findings: list[dict[str, Any]] = []
    checked = 0
    if isinstance(data, (list, tuple)):
        variables = list(data)
        if len(variables) > _MAX_DOCS:
            raise ValidationError("variáveis excedem o limite")
        for entry in variables:
            if not isinstance(entry, Mapping):
                continue
            checked += 1
            key = str(entry.get("key") or entry.get("name") or "")
            value = entry.get("value")
            if isinstance(value, str) and _looks_like_secret(value):
                findings.append(_finding(
                    "alta", f"variable:{key or '?'}",
                    "variável CI GitLab com valor com aparência de segredo",
                    pattern=_looks_like_secret(value),
                ))
            if entry.get("masked") is False:
                findings.append(_finding(
                    "media", f"variable:{key or '?'}",
                    "variável CI GitLab sem máscara (masked: false)",
                ))
            if entry.get("protected") is False and "prod" in key.lower():
                findings.append(_finding(
                    "media", f"variable:{key or '?'}",
                    "variável de produção sem proteção (protected: false)",
                ))
        return _result(findings, checked)
    docs = _docs(data, "GitLab CI")
    for doc in docs:
        config = _mapping(doc)
        variables = config.get("variables")
        if not isinstance(variables, Mapping):
            continue
        for key, value in variables.items():
            checked += 1
            if isinstance(value, str) and _looks_like_secret(value):
                findings.append(_finding(
                    "alta", f"variable:{key}",
                    "variável CI GitLab com valor com aparência de segredo",
                    pattern=_looks_like_secret(value),
                ))
            if isinstance(value, Mapping):
                nested = value.get("value")
                if isinstance(nested, str) and _looks_like_secret(nested):
                    findings.append(_finding(
                        "alta", f"variable:{key}",
                        "variável CI GitLab com valor com aparência de segredo",
                        pattern=_looks_like_secret(nested),
                    ))
    return _result(findings, checked)


# ---------------------------------------------------------------------------
# Azure DevOps, Jenkins, CircleCI, Bitbucket, Drone, Buildkite
# ---------------------------------------------------------------------------


def audit_azure_devops_pipelines(data: Any) -> dict[str, Any]:
    """Sinaliza pipelines Azure DevOps com agentes auto-hospedados sem isolamento.

    Sinaliza jobs que usam pool auto-hospedado (``pool.name`` sem
    ``vmImage``) sem ``demands`` de isolamento, e steps com
    ``persistCredentials: true`` no checkout.
    """
    docs = _docs(data, "Azure Pipelines")
    findings: list[dict[str, Any]] = []
    checked = 0
    for doc in docs:
        config = _mapping(doc)
        jobs = config.get("jobs")
        job_list = jobs if isinstance(jobs, list) else [config] if "steps" in config else []
        for job in job_list:
            if not isinstance(job, Mapping):
                continue
            checked += 1
            name = str(job.get("job") or job.get("deployment") or "?")
            pool = job.get("pool")
            if isinstance(pool, Mapping) and pool.get("name") and not pool.get("vmImage"):
                if not pool.get("demands"):
                    findings.append(_finding(
                        "media", f"job:{name}",
                        "job Azure DevOps em pool auto-hospedado sem demands de isolamento",
                        pool=str(pool.get("name")),
                    ))
            for step in job.get("steps") or []:
                if not isinstance(step, Mapping):
                    continue
                checkout = step.get("checkout")
                if checkout == "self" or isinstance(checkout, Mapping):
                    persist = step.get("persistCredentials")
                    if persist is True:
                        findings.append(_finding(
                            "media", f"job:{name}",
                            "checkout com persistCredentials: true (token persiste no agente)",
                        ))
    return _result(findings, checked)


def audit_jenkins_pipelines(data: Any) -> dict[str, Any]:
    """Detecta Jenkinsfiles com credenciais em texto claro.

    Varre o texto do Jenkinsfile com padrões de credencial embutida
    (senha/token literal, URL com usuário:senha, ``curl -u`` com
    senha, chave privada, ``env.PASSWORD = ...``). A saída traz o
    padrão e o número da linha — nunca o valor.
    """
    text = _text_of(data, "Jenkinsfile")
    findings: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for pattern_name, pattern in _JENKINS_SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(_finding(
                    "alta", f"Jenkinsfile:{lineno}",
                    f"Jenkinsfile com credencial em texto claro ({pattern_name})",
                    pattern=pattern_name, line=lineno,
                ))
                break
    if "withCredentials" not in text and re.search(r"(?i)\b(credentials|usernamePassword|string)\s*\(", text):
        findings.append(_finding(
            "baixa", "Jenkinsfile",
            "Jenkinsfile usa credenciais sem bloco withCredentials",
        ))
    return _result(findings, len(text.splitlines()), lines=len(text.splitlines()))


def audit_circleci_configs(data: Any) -> dict[str, Any]:
    """Sinaliza configs CircleCI com contextos sem restrição.

    Sinaliza jobs que usam ``context`` (o contexto é compartilhado por
    toda a organização quando não há restrição no projeto), workflows
    sem ``filters`` (rodam em qualquer branch) e orbs fixados só no
    major (``orb@1`` em vez de ``orb@1.2.3``).
    """
    docs = _docs(data, "CircleCI")
    findings: list[dict[str, Any]] = []
    checked = 0
    for doc in docs:
        config = _mapping(doc)
        jobs = _mapping(config.get("jobs"))
        for name, job in jobs.items():
            if not isinstance(job, Mapping):
                continue
            checked += 1
            contexts = job.get("context")
            if contexts:
                names = contexts if isinstance(contexts, list) else [contexts]
                findings.append(_finding(
                    "media", f"job:{name}",
                    "job CircleCI usa contexto compartilhado: " + ", ".join(str(c) for c in names),
                    contexts=[str(c) for c in names],
                ))
        workflows = config.get("workflows")
        if isinstance(workflows, Mapping):
            for wf_name, workflow in workflows.items():
                if not isinstance(workflow, Mapping):
                    continue
                for job_entry in workflow.get("jobs") or []:
                    if isinstance(job_entry, Mapping):
                        for job_name, job_cfg in job_entry.items():
                            if isinstance(job_cfg, Mapping) and "filters" not in job_cfg:
                                findings.append(_finding(
                                    "baixa", f"workflow:{wf_name}/job:{job_name}",
                                    "job de workflow CircleCI sem filters (roda em qualquer branch)",
                                ))
                    elif isinstance(job_entry, str):
                        findings.append(_finding(
                            "baixa", f"workflow:{wf_name}/job:{job_entry}",
                            "job de workflow CircleCI sem filters (roda em qualquer branch)",
                        ))
        orbs = config.get("orbs")
        if isinstance(orbs, Mapping):
            for orb_name, orb_ref in orbs.items():
                ref = str(orb_ref)
                match = re.search(r"@(\d+)$", ref)
                if match:
                    findings.append(_finding(
                        "baixa", f"orb:{orb_name}",
                        f"orb CircleCI fixado só no major ({ref})",
                        orb=ref,
                    ))
    return _result(findings, checked)


def audit_bitbucket_pipelines(data: Any) -> dict[str, Any]:
    """Detecta pipelines Bitbucket com variáveis expostas.

    Sinaliza steps de deployment sem ``trigger: manual``, linhas de
    script que imprimem variáveis (``echo $VAR``) e imagens ``latest``
    no pipeline.
    """
    docs = _docs(data, "Bitbucket Pipelines")
    findings: list[dict[str, Any]] = []
    checked = 0
    for doc in docs:
        config = _mapping(doc)
        pipelines = config.get("pipelines")
        if not isinstance(pipelines, Mapping):
            continue
        image = config.get("image")
        if isinstance(image, str) and image.endswith(":latest"):
            findings.append(_finding(
                "baixa", "pipeline", "pipeline Bitbucket com imagem latest",
                image=image,
            ))
        for section, steps in pipelines.items():
            step_list: list[Any] = []
            if isinstance(steps, list):
                step_list = steps
            elif isinstance(steps, Mapping):
                # branches/tags/pull-requests: {nome: [steps]}
                for branch_steps in steps.values():
                    if isinstance(branch_steps, list):
                        step_list.extend(branch_steps)
            for entry in step_list:
                step = entry.get("step") if isinstance(entry, Mapping) else None
                if not isinstance(step, Mapping):
                    continue
                checked += 1
                deployment = step.get("deployment")
                if deployment and step.get("trigger") != "manual":
                    findings.append(_finding(
                        "media", f"step:{deployment}",
                        "deployment Bitbucket sem trigger: manual",
                        deployment=str(deployment),
                    ))
                script = step.get("script")
                lines = script if isinstance(script, list) else [script] if isinstance(script, str) else []
                for line in lines:
                    if isinstance(line, str) and re.search(r"\becho\b[^\n]*\$[A-Za-z_]", line):
                        findings.append(_finding(
                            "media", f"step:{deployment or step.get('name') or '?'}",
                            "script Bitbucket imprime variável de ambiente (echo $VAR)",
                        ))
                        break
    return _result(findings, checked)


def audit_drone_configs(data: Any) -> dict[str, Any]:
    """Sinaliza configs Drone com segredos em texto claro.

    Sinaliza steps com valores de ``environment`` que parecem segredo,
    steps com ``privileged: true`` e imagens ``latest``. A saída traz
    só o nome da variável — nunca o valor.
    """
    docs = _docs(data, "Drone")
    findings: list[dict[str, Any]] = []
    checked = 0
    for doc in docs:
        config = _mapping(doc)
        for step in config.get("steps") or []:
            if not isinstance(step, Mapping):
                continue
            checked += 1
            name = str(step.get("name") or "?")
            image = str(step.get("image") or "")
            if image.endswith(":latest"):
                findings.append(_finding(
                    "baixa", f"step:{name}", "step Drone com imagem latest",
                    image=image,
                ))
            if step.get("privileged") is True:
                findings.append(_finding(
                    "media", f"step:{name}", "step Drone com privileged: true",
                ))
            environment = step.get("environment")
            if isinstance(environment, Mapping):
                for key, value in environment.items():
                    if isinstance(value, str) and _looks_like_secret(value):
                        findings.append(_finding(
                            "alta", f"step:{name}",
                            "step Drone com segredo em texto claro no environment",
                            variable=str(key), pattern=_looks_like_secret(value),
                        ))
            commands = step.get("commands")
            if isinstance(commands, list):
                for command in commands:
                    if isinstance(command, str) and re.search(r"(?i)(password|token|secret)\s*=\s*['\"][^'\"]+['\"]", command):
                        findings.append(_finding(
                            "alta", f"step:{name}",
                            "step Drone com segredo em texto claro no comando",
                        ))
                        break
    return _result(findings, checked)


def audit_buildkite_pipelines(data: Any) -> dict[str, Any]:
    """Detecta pipelines Buildkite sem assinatura de step.

    Sinaliza steps sem ``key`` (sem identidade rastreável) e sem
    nenhum campo de assinatura (``signature``/``signed``), além de
    plugins fixados sem versão.
    """
    docs = _docs(data, "Buildkite")
    findings: list[dict[str, Any]] = []
    checked = 0
    for doc in docs:
        config = _mapping(doc)
        steps = config.get("steps")
        if not isinstance(steps, list):
            continue
        for step in steps:
            if not isinstance(step, Mapping):
                continue
            checked += 1
            label = str(step.get("label") or step.get("command") or "?")[:60]
            if "key" not in step and not any(key in step for key in ("signature", "signed")):
                findings.append(_finding(
                    "baixa", f"step:{label}",
                    "step Buildkite sem key nem assinatura (sem identidade rastreável)",
                ))
            plugins = step.get("plugins")
            if isinstance(plugins, list):
                for plugin in plugins:
                    if isinstance(plugin, Mapping):
                        for plugin_name, plugin_cfg in plugin.items():
                            if isinstance(plugin_cfg, Mapping) and "version" not in plugin_cfg and "configuration" not in plugin_cfg:
                                findings.append(_finding(
                                    "baixa", f"step:{label}",
                                    f"plugin Buildkite sem versão declarada ({plugin_name})",
                                    plugin=str(plugin_name),
                                ))
    return _result(findings, checked)


# ---------------------------------------------------------------------------
# GitOps e Helm
# ---------------------------------------------------------------------------


def audit_tekton_pipelines(data: Any) -> dict[str, Any]:
    """Sinaliza pipelines Tekton com workspaces compartilhados.

    Sinaliza workspaces vinculados a mais de uma task no mesmo
    Pipeline (dados compartilhados entre tasks) e workspaces
    ``emptyDir`` usados como compartilhamento persistente.
    """
    docs = _docs(data, "Tekton")
    findings: list[dict[str, Any]] = []
    checked = 0
    for doc in docs:
        config = _mapping(doc)
        if str(config.get("kind") or "") != "Pipeline":
            continue
        name = str(_mapping(config.get("metadata")).get("name") or "?")
        spec = _mapping(config.get("spec"))
        usage: dict[str, list[str]] = {}
        for task in spec.get("tasks") or []:
            if not isinstance(task, Mapping):
                continue
            checked += 1
            task_name = str(task.get("name") or "?")
            for workspace in task.get("workspaces") or []:
                if isinstance(workspace, Mapping) and workspace.get("workspace"):
                    usage.setdefault(str(workspace["workspace"]), []).append(task_name)
        for workspace_name, tasks in usage.items():
            if len(tasks) > 1:
                findings.append(_finding(
                    "media", f"pipeline:{name}",
                    f"workspace Tekton compartilhado entre tasks ({workspace_name})",
                    workspace=workspace_name, tasks=tasks,
                ))
        for workspace in spec.get("workspaces") or []:
            if isinstance(workspace, Mapping) and "emptyDir" in workspace:
                findings.append(_finding(
                    "baixa", f"pipeline:{name}",
                    "pipeline Tekton com workspace emptyDir (sem persistência)",
                    workspace=str(workspace.get("name") or "?"),
                ))
    return _result(findings, checked)


def audit_flux_kustomizations(data: Any) -> dict[str, Any]:
    """Detecta kustomizations Flux sem verificação de assinatura.

    Sinaliza Kustomization cuja fonte (GitRepository referenciado em
    ``sourceRef``) não tem ``spec.verify`` com cosign, e Kustomization
    cuja fonte não aparece nos manifests (não auditável).
    """
    docs = _docs(data, "Flux")
    repos: dict[str, dict[str, Any]] = {}
    for doc in docs:
        config = _mapping(doc)
        if str(config.get("kind") or "") == "GitRepository":
            meta = _mapping(config.get("metadata"))
            repos[str(meta.get("name") or "")] = config
    findings: list[dict[str, Any]] = []
    checked = 0
    for doc in docs:
        config = _mapping(doc)
        if str(config.get("kind") or "") != "Kustomization":
            continue
        checked += 1
        meta = _mapping(config.get("metadata"))
        name = str(meta.get("name") or "?")
        source_ref = _mapping(_mapping(config.get("spec")).get("sourceRef"))
        repo_name = str(source_ref.get("name") or "")
        repo_kind = str(source_ref.get("kind") or "GitRepository")
        if repo_kind != "GitRepository":
            findings.append(_finding(
                "baixa", f"kustomization:{name}",
                f"kustomization Flux com fonte {repo_kind} (verificação de assinatura não aplicável)",
                source=repo_name,
            ))
            continue
        repo = repos.get(repo_name)
        if repo is None:
            findings.append(_finding(
                "media", f"kustomization:{name}",
                "kustomization Flux com fonte GitRepository ausente nos manifests (não auditável)",
                source=repo_name,
            ))
            continue
        verify = _mapping(_mapping(repo.get("spec")).get("verify"))
        if not verify or str(verify.get("mode") or "") not in {"head", "head-and-verify"}:
            findings.append(_finding(
                "media", f"kustomization:{name}",
                "kustomization Flux sem verificação de assinatura (spec.verify ausente no GitRepository)",
                source=repo_name,
            ))
    return _result(findings, checked)


def audit_argocd_projects(data: Any) -> dict[str, Any]:
    """Sinaliza projetos Argo CD sem restrição de origem.

    Sinaliza AppProject com ``*`` em ``sourceRepos`` (qualquer
    repositório) ou com ``*`` em ``destinations`` (qualquer servidor
    ou namespace de destino).
    """
    docs = _docs(data, "Argo CD")
    findings: list[dict[str, Any]] = []
    checked = 0
    for doc in docs:
        config = _mapping(doc)
        if str(config.get("kind") or "") != "AppProject":
            continue
        checked += 1
        meta = _mapping(config.get("metadata"))
        name = str(meta.get("name") or "?")
        spec = _mapping(config.get("spec"))
        repos = spec.get("sourceRepos") or []
        if isinstance(repos, list) and "*" in [str(item) for item in repos]:
            findings.append(_finding(
                "alta", f"project:{name}",
                "projeto Argo CD com sourceRepos: * (qualquer repositório)",
            ))
        for destination in spec.get("destinations") or []:
            if not isinstance(destination, Mapping):
                continue
            if str(destination.get("server") or "") == "*" or str(destination.get("namespace") or "") == "*":
                findings.append(_finding(
                    "alta", f"project:{name}",
                    "projeto Argo CD com destination * (qualquer servidor/namespace)",
                    destination={str(k): str(v) for k, v in destination.items()},
                ))
                break
    return _result(findings, checked)


def audit_helm_chart_signatures(data: Any) -> dict[str, Any]:
    """Verifica assinaturas de charts Helm exportados.

    ``data`` é a lista exportada de charts (dicts com ``name``,
    ``version`` e ``provenance`` — dict com ``signed``/``signer`` — ou
    texto ``.prov`` com ``Signed by``). Charts sem proveniência ou
    com assinatura não verificada são sinalizados. Presença de
    assinatura não implica confiança: só confere o metadado declarado.
    """
    if isinstance(data, (str, bytes, bytearray)):
        parsed = _docs(data, "Helm")
        charts = parsed if isinstance(parsed, list) else [parsed]
    elif isinstance(data, Mapping):
        charts = data.get("charts") or [data]
        if not isinstance(charts, list):
            charts = [charts]
    elif isinstance(data, (list, tuple)):
        charts = list(data)
    else:
        raise ValidationError("charts precisam ser lista, dict ou texto")
    if len(charts) > _MAX_DOCS:
        raise ValidationError("charts excedem o limite")
    findings: list[dict[str, Any]] = []
    checked = 0
    for entry in charts:
        if not isinstance(entry, Mapping):
            continue
        checked += 1
        name = str(entry.get("name") or "?")
        version = str(entry.get("version") or "")
        provenance = entry.get("provenance") or entry.get("prov")
        signed = False
        if isinstance(provenance, Mapping):
            signed = bool(provenance.get("signed") or provenance.get("verified"))
        elif isinstance(provenance, str):
            signed = "Signed by" in provenance or "signed" in provenance.lower()
        if not signed:
            findings.append(_finding(
                "media", f"chart:{name}",
                "chart Helm sem assinatura de proveniência verificada",
                version=version,
            ))
    return _result(findings, checked)
