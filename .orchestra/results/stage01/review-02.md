# Stage 01 (Fase C) — reviewer R2 security-policy review

Scope: read-only review of `docs/implementation/FEATURE_STATUS.json`,
`docs/implementation/MASTER_ROADMAP.md`, the 39 files
`.orchestra/results/stage01/agent-NN-classification.md`, and — where a name was
ambiguous — the referenced source (`garbage_intel/**`, `.orchestra/input/**`,
`.orchestra/project-conventions.md`). Only this file was written; no source,
docs, tests or git index were modified.

## Verdict

**NO REJECTIONS REQUIRED — 0 of the 732 classified capabilities must be changed to `rejected`.** All 732 capability titles are technical forensic/engineering domains paired with neutral verbs (`acompanhar`, `classificar`, `comparar`, `correlacionar`, `detectar alterações`, `explicar`, `exportar`, `gerar relatório`, `indexar`, `inventariar`, `validar`, `verificar integridade`); none requests search, enumeration, profiling or correlation of people/usernames, breach or stealer-log data, unauthorized access, exploitation of third parties, stealth collection or credential theft. All 59,292 backlog variants are generated from the nine authorized/offline contexts (`arquivos ... fornecidos pelo analista`, `laboratório próprio`, `ativos ... explicitamente autorizados`, `registros importados pelo usuário`, `coletas históricas já armazenadas`, `artefatos de build locais`, `datasets sintéticos de teste`, `fontes configuradas pelo administrador`, `evidências anexadas a uma investigação`) and the backlog itself states the prohibition and the external-operation guardrail at line 13. The 61 `correlacionar` capabilities correlate only technical artifacts (events, flows, files, components, resources, rules, trust boundaries); the one repository implementation that *does* score persons/accounts/avatars/bios — `garbage_intel/compare.py:79` — is explicitly excluded by the classifiers and is not cited as the implementation of any capability. External adapters are described as read-only, bounded, offline-first, with permanent egress labels, network/target-contact/key gates, audit records, opt-in delivery and simulation/offline refusal. `FEATURE_STATUS.json`, `MASTER_ROADMAP.md` and every agent file consistently carry zero `rejected` entries.

## Policy violations found

| capability | reason | required status |
| --- | --- | --- |
| — (none) | No capability in the 732-item inventory, 39 classification files or 59,292 proposal variants contains a prohibited capability or is viable only because of prohibited behaviour. The person-correlation implementation in `garbage_intel/compare.py` is out-of-scope legacy code and is referenced only as "excluded / other domain", never as implementation evidence. | no change — keep current status; `rejected` count stays 0 |

## Ambiguous-but-accepted capabilities

| capability | why ambiguous | verified context (source) | accepted with guard |
| --- | --- | --- | --- |
| `Cloud Azure — * recursos e identidades` (12 capabilities) | "identidades" could suggest user identities | `garbage_intel/cloud_posture.py:2762` `catalog_service_principals` catalogues exported service principals/app-role assignments; `:1216` `analyze_access_findings` classifies ARN scope from exports; `:2591` `mask_sensitive_fields` and `:2612` `interpret_entra_signins` explicitly emit no user names, user IDs, IPs, user agents or device names, and request no token; `docs/W3_09B.md:3-8` documents operator exports with no credentials/API calls | infrastructure identities only; never resolve a principal/member to a person or username |
| All 61 `correlacionar — *` capabilities | "correlacionar" can mean person correlation | All 61 subjects are technical (séries, Prefetch/Amcache/LNK, flows, files, components, RBAC objects, STIX objects, trust boundaries, frames …). Agent-08 explicitly records that `compare.py:79` is person correlation and excluded; in the TLS rows `compare.py:134` is only a shared-value signal, not a chain correlator; no capability cites `compare.py` as an implementation | never reuse the `compare.py` username/avatar/bio scoring as a correlation primitive |
| `IAM organizacional — correlacionar roles e permissões`, `Cloud GCP — correlacionar IAM e recursos`, `Kubernetes — classificar objetos e RBAC` | IAM bindings/RBAC `User` subjects look person-like | `cloud_posture.py:3309` `analyze_gcp_iam_bindings` expands only the documented primitive-role hierarchy — "Nothing is looked up at runtime" (`:3315`); `cloud_native_audit.py:1928` redacts RBAC `User` subjects (docs `W3_10A.md:22-25`) | correlation of access-control objects only; no identity enrichment, no person lookup |
| `acompanhar — *` family (all domains) | "acompanhar" could imply live/target tracking | Domain "acompanhar" verdicts are offline diffs of successive analyst exports; `garbage_intel/monitoring.py:1-18,146,262` is a generic saved-query monitor that re-runs through the normal orchestrator with network, target-contact and key gates, bounded runs, `record_activity` audit and an opt-in webhook (no unsolicited egress) | any live/scheduled variant needs explicit authorized scope, confirmation, audit and simulation mode |
| External adapters: MISP/OpenCTI, TAXII/NVD/OSV/CISA KEV, DAST/Testes de API, Nmap discovery, Resposta endpoint/VQL, TLS handshake, website surface | network, cloud and endpoint collection can be mutating or covert | `garbage_intel/offline_guard.py` defines permanent labels (`connectors`, `live_url_check`, `misp_opencti`, `ai_assistant`, `taxii_cti`, `plugins`); `cti_platforms.py:185-186` calls `_assert_network_allowed` + `_egress_log` and `:332` `record_activity`; `net.py:581-586` refuses offline, restricts TLS retrieval to port 443 and logs egress; `intel_web_surface.py:1-10` fetches only home page/robots/sitemap/manifest and runs no form or script; `docs/CATALOGO_FERRAMENTAS.md:46` keeps third-party active scanning behind `intel.allow_target_contact`; backlog contexts are "somente leitura"/"offline" and `docs/W3_11C.md:22` states no people correlation | existing case→MISP/OpenCTI push is confined to the analyst's own configured server with offline guard/egress log/audit; every new adapter must start read-only with scope, confirmation, audit and simulation/offline mode |
| `Linux forensics — classificar journald e auth logs` | auth logs contain usernames | `garbage_intel/unix_artifacts.py:371` `parse_auth_log` and `:682` `parse_ssh_auth_log` parse supplied text only; `_redact_account_in_message` removes parsed account names from emitted messages | no person lookup or cross-source username profiling |
| `E-mail — correlacionar EML/MIME/cabeçalhos` | e-mail headers identify people | `garbage_intel/modules/email_analysis.py:224-241` correlates Return-Path/Reply-To/DKIM/Message-ID *domains* and hop times; `container_formats/support.py:43,51,67` explicitly forbids person correlation/profiling | technical header fields only; sender/recipient person correlation stays rejected by design |
| `Segredos em código — *` | "segredos" could suggest credential theft | `garbage_intel/iac_code_audit.py:1387-1508` scans local files and imports Gitleaks/TruffleHog reports with `executed_tools=False`; `tools/log_viewer.py:157` masks credentials | detection of secrets in the analyst's own code, never harvesting or reusing credentials |

## Verification commands

All commands are read-only, run from `/home/pablo/Documentos/Projeto Padrão/Garbage`.

1. Inventory and status integrity (39 files → 732 rows → final JSON):

```bash
python3 - <<'PY'
import json,re,pathlib
ok=lambda b:'PASS' if b else 'FAIL'
fs=json.load(open('docs/implementation/FEATURE_STATUS.json')); caps=fs['capabilities']
corr=json.load(open('.orchestra/results/stage01/corrections.json'))['corrections']
raw={}
for f in pathlib.Path('.orchestra/results/stage01').glob('agent-??-classification.md'):
    for line in f.read_text(encoding='utf-8').splitlines():
        m=re.match(r'^\|\s*\d+\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*(\w+)\s*\|',line)
        if m: raw[m.group(1).strip()]=m.group(3).strip()
final=dict(raw); changed=set()
for c in corr:
    m=c['match']
    for k in caps:
        if 'capability' in m and k!=m['capability']: continue
        if 'category' in m and caps[k]['category']!=m['category']: continue
        if 'status' in m and raw[k]!=m['status']: continue
        if 'status_in' in m and raw[k] not in m['status_in']: continue
        if final[k]!=c['status']: final[k]=c['status']; changed.add(k)
print(ok(len(list(pathlib.Path('.orchestra/results/stage01').glob('agent-??-classification.md')))==39),'39 classification files')
print(ok(len(raw)==732 and set(raw)==set(caps)),'732 rows, titles match FEATURE_STATUS')
print(ok(len(changed)==20),'debug corrections change exactly 20 capabilities')
print(ok(all(final[k]==v['status'] for k,v in caps.items())),'raw + corrections == final statuses')
print(ok('rejected' not in fs['counts'] and not any(v['status']=='rejected' for v in caps.values())),'no rejected capability')
PY
```

Observed: five `PASS` lines, `39`, `732`, `20`, no `rejected` entry.

2. Prohibited-term screen over every capability title, evidence and note (with negation review):

```bash
python3 - <<'PY'
import json,re
caps=json.load(open('docs/implementation/FEATURE_STATUS.json'))['capabilities']
terms=['pessoa','people','username','perfilamento','profil','breach','stealer','credencial',
       'credential','senha','password','unauthor','não autorizado','stealth','furtiv',
       'exploit','terceir','third.part']
affirm=[]
for k,v in caps.items():
    blob=' '.join([k,str(v.get('evidence','')),str(v.get('notes',''))]).lower()
    for t in terms:
        for m in re.finditer(re.escape(t),blob):
            ctx=blob[max(0,m.start()-35):m.end()+35]
            if re.search(r'\b(no|not|never|nem|não|sem|excluded|out.of.scope|nunca)\b',ctx): continue
            affirm.append((k,t,ctx.strip()))
print('non-negated contexts:',len(affirm))
for a in affirm: print(a)
PY
```

Observed: six contexts, all benign — four are `profile="gcp"`, `AUTH_PROFILES`,
`build_completeness_profile`, `inventory_configuration_profiles`, and two are
"credential masking". Zero affirmative person/username/breach/stealer/credential-theft/
unauthorized-access/stealth/exploitation contexts.

3. Backlog policy and authorized contexts:

```bash
python3 - <<'PY'
import re,pathlib
lines=pathlib.Path('.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md').read_text(encoding='utf-8').splitlines()
print('policy:', 'Não propor busca, enumeração, perfilamento ou correlação automática de pessoas' in lines[12])
print('guardrail:', 'Toda operação de rede, cloud ou endpoint exige escopo autorizado, confirmação, limites, auditoria e modo de simulação' in lines[12])
ctx={m.group(1) for l in lines if (m:=re.search(r'fluxo para ([^;]+);',l))}
print('contexts:',len(ctx), sorted(ctx))
PY
```

Observed: `policy: True`, `guardrail: True`, nine contexts, all analyst-supplied,
lab, explicitly authorized, imported, stored, build, synthetic, admin-configured
or attached-evidence data.

4. Ambiguous names and adapter guardrails:

```bash
grep -n "no user names, user IDs, IPs, device names or user agents\|catalogue exported service principals" garbage_intel/cloud_posture.py
grep -n "Nothing is looked up at runtime" garbage_intel/cloud_posture.py
grep -n "no person correlation\|no person profiling" garbage_intel/container_formats/support.py
grep -n "_redact_account_in_message" garbage_intel/unix_artifacts.py
grep -n "assert_network_allowed\|egress_log\|record_activity" garbage_intel/cti_platforms.py garbage_intel/net.py garbage_intel/monitoring.py | head -20
grep -n "only port 443 is allowed\|runs no\|no form or script" garbage_intel/net.py garbage_intel/modules/intel_web_surface.py
grep -n "Typical use: two account lookups" garbage_intel/compare.py
```

Observed: Azure sign-in personal fields are masked; GCP IAM expansion performs no
runtime lookup; e-mail code explicitly forbids person correlation; auth-log
account names are redacted; CTI/network/monitoring code enforces offline guard,
egress logging and audit records; TLS retrieval is port-443-only; the website
surface connector fetches only declared public paths; `compare.py` documents
person/account scoring and is the excluded out-of-scope primitive.

## Recommendation

Close Stage 01 from the security-policy perspective with `rejected: 0`, while
making four guardrails explicit in the Stage-002 acceptance criteria:

1. Add a standing note to all `correlacionar` and `acompanhar` capabilities:
   correlate only technical artifacts; never reuse `garbage_intel/compare.py`
   (username/avatar/bio scoring) and never resolve IAM/RBAC principals to people.
2. For any cloud, network or endpoint adapter, start read-only and require
   explicit authorized scope, confirmation, audit record and simulation/offline
   mode; keep `intel.allow_target_contact`, the offline guard and egress log as
   non-bypassable gates. No silent collection of endpoint, third-party or
   credential data.
3. Treat the pre-existing `garbage_intel/compare.py` person-correlation feature
   as out-of-scope legacy: exclude it from implementation evidence and from any
   Stage-002 work package. It is not a Stage-01 capability and is not modified
   by this review.
4. Preserve the current `FEATURE_STATUS.json` / `MASTER_ROADMAP.md` status data;
   no capability needs a policy-driven status change. Structural/traceability
   defects reported by other reviewers are independent of this security verdict.
