# W10 — fechamento de lacunas do bloco G-0435..G-0450 (wave-3, área 09C)

Escopo: `garbage_intel/cloud_posture.py`, `tests/test_w3_09c.py` e
`docs/W3_09C.md`. Não foi criado nenhum módulo novo: G-0435..G-0450
continuam implementados apenas em `garbage_intel/cloud_posture.py`.

## Metodologia

Para cada ID foram conferidas cinco dimensões: implementação, documentação em
`docs/W3_09C.md`, teste nominal e de erro, fronteira offline (somente
biblioteca padrão, `errors.ValidationError` e `cloud_audit.expand_iam_policy`,
do próprio pacote; sem rede, credencial, SDK, subprocesso ou banco) e
não-objetivos (resultados são pistas para revisão humana, nunca decisão
automática sobre uma conta; nenhuma integração ao vivo).

A seção G-0435..G-0450 do módulo foi comparada com
`git show orchestration/w3-09c:garbage_intel/cloud_posture.py`: é
substancialmente idêntica à da branch de origem (a merge do wave-3 apenas
renomeou helpers com sufixo para coexistir com os blocos 09A/09B). Portanto
as lacunas abaixo são do próprio bloco, não divergência de merge. Doc e teste
da branch de origem também eram idênticos aos do `HEAD` antes desta alteração.
Nenhum documento proibido (README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/
DATABASE_SCHEMA/INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS) foi editado e não
houve merge.

## Matriz por ID

| ID | Implementação | Doc | Teste | Offline | Não-objetivos | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0435 | `gcp_audit_log_coverage` (herança de `allServices`, avisos) | ✓ | ✓ 3 | ✓ | ✓ sem decisão automática | sem lacuna |
| G-0436 | `load_oci_audit`, `group_by_compartment`, `summarize_compartments` (cópias profundas) | ✓ | ✓ 2 | ✓ | ✓ só export local | sem lacuna |
| G-0437 | `analyze_oci_policy` (`where` apenas registrado) | ✓ | ✓ 3 | ✓ | ✓ condição ≠ controle aplicado | sem lacuna |
| G-0438 | `catalog_resources_by_region` (sem inferência de nome/ID) | ✓ | ✓ 2 | ✓ | ✓ região declarada | sem lacuna |
| G-0439 | `compare_inventories` (explicações e avisos) | ✓ | ✓ 3 | ✓ | ✓ ausência ≠ exclusão | sem lacuna |
| G-0440 | `find_orphan_resources` | ✓ | ✓ 2 + 1 | ✓ | ✗ ressalva só no docstring | **lacuna 1** |
| G-0441 | `build_evidence_package` | ✓ | ✓ 2 + 1 | ✓ | ✗ `manifest.json` sobrescrevia export | **lacuna 2** |
| G-0442 | `map_cis_controls` | ✓ | ✓ 2 + 1 | ✓ | ✗ benchmark/noção de cobertura | **lacunas 3 e 4** |
| G-0443 | `load_cspm_results` (SARIF 2.x / JSON documentado) | ✓ | ✓ 3 | ✓ | ✓ nada é executado/adivinhado | sem lacuna |
| G-0444 | `normalize_cloud_findings` (`raw` completo preservado) | ✓ | ✓ 3 | ✓ | ✓ nenhum campo descartado | sem lacuna |
| G-0445 | `describe_cloud_records` | ✓ | ✓ 2 | ✓ | ✓ origem declarada ou `unknown` | sem lacuna |
| G-0446 | `detect_region_conflicts` | ✓ | ✓ 3 | ✓ | ✓ nenhuma API consultada | sem lacuna |
| G-0447 | `validate_audit_export_completeness` | ✓ | ✓ 3 | ✓ | ✓ completude só vs. expectativas dadas | sem lacuna |
| G-0448 | `query_audit_trail` | ✓ | ✓ 3 + 1 | ✓ | ✗ limite aplicado não era informado | **lacuna 5** |
| G-0449 | `demo_exports`, `run_demo` | ✓ | ✓ 3 + 1 | ✓ | ✗ demo não exercitava `load_oci_audit` | **lacuna 6** |
| G-0450 | `REQUIRED_CLOUD_APIS`, `describe_required_apis` | ✓ | ✓ (com G-0449) | ✓ | ✓ `live_integration_implemented=False` | sem lacuna |

## Lacunas confirmadas e correções

1. **G-0440 — ressalva de `unreferenced` fora do resultado.**
   A única frase que impedia ler `unreferenced` como órfão confirmado estava no
   docstring Python; quem consumia o dicionário não a via. O retorno agora
   traz `note` dizendo que a referência ausente pode ser export incompleto e
   que recurso sem referenciador não está comprovadamente órfão. Regressão:
   `test_g0440_unreferenced_disclaimer_is_part_of_the_result`.
2. **G-0441 — arquivo de evidência chamado `manifest.json` era destruído.**
   `_safe_filename()` aceitava o nome, copiava os bytes e depois a escrita do
   próprio manifesto sobrescrevia o arquivo: o `sha256` do manifesto não
   conferia com o arquivo armazenado. O nome `manifest.json` foi reservado no
   conjunto de nomes usados, então o export vira `manifest.json-2` e seus
   bytes originais sobrevivem. Regressão:
   `test_g0441_manifest_named_evidence_keeps_original_bytes`.
3. **G-0442 — controle genérico recebia o benchmark do perfil.**
   Regras `generic` (CIS Controls v8, p. ex. controle `5`) casadas sob perfil
   `auto`/`aws`/`gcp` eram rotuladas como `CIS AWS Foundations Benchmark
   v1.5.0`, `CIS Google Cloud Platform Foundation Benchmark v2.0.0` etc.
   O benchmark agora vem do catálogo da própria regra
   (`_CIS_PROFILE_NAMES[rule["provider"]]`) e controles específicos do
   provedor são listados antes dos genéricos, preservando a ordem esperada
   pelo teste pré-existente. Regressão:
   `test_g0442_generic_control_keeps_cis_controls_benchmark`.
4. **G-0442 — `note` não explicitava os não-objetivos.**
   O texto só pedia confirmação da versão do benchmark; agora diz também que
   o mapeamento não é afirmação de cobertura completa nem confirmação de que
   o controle foi violado. Mesma regressão do item 3.
5. **G-0448 — limite efetivo ausente em `filters`.**
   `limit` influenciava `truncated` e a quantidade de eventos, mas não era
   devolvido entre os critérios aplicados; o padrão (50 000) também ficava
   invisível. `filters["limit"]` agora registra o limite usado. Regressão:
   `test_g0448_filters_report_applied_limit`.
6. **G-0449 — demo não exercitava todo o bloco de leitura.**
   `run_demo()` chamava `group_by_compartment`/`summarize_compartments`, mas
   não `load_oci_audit`, embora a doc dissesse "todas as funções acima". O
   carregador passou a ser exercitado em memória e a contagem aparece em
   `oci_audit_loaded`. `build_evidence_package` continua fora do demo porque
   a doc exige que nada seja escrito; a redação da doc agora deixa isso
   explícito. Regressão: `test_g0449_demo_exercises_oci_audit_loader_in_memory`.

Além disso, `test_docs_cover_every_id_and_reference_gap_report` verifica que
os 16 IDs aparecem em `docs/W3_09C.md` e neste relatório, e que a contagem da
suíte no documento da branch foi atualizada (47 testes).

## Hipóteses refutadas (sem alteração)

- G-0435: `allServices` é separado em `inherited_log_types`, tipos
  desconhecidos geram aviso e não entram em `effective_log_types`, e serviços
  esperados sem configuração aparecem com `missing_explicit_config`.
- G-0436/G-0445: deep copies e fallback de origem para o caminho do arquivo
  existem e estão cobertos por teste.
- G-0437: verbos/personalizados, `manage all-resources in tenancy` e
  instruções inválidas preservadas com `valid=False` já são testados.
- G-0438/G-0439/G-0446: nenhuma região é inferida de nomes/IDs, remoção nunca
  é afirmada como exclusão e nenhum provedor é consultado.
- G-0443/G-0444: formatos desconhecidos levantam `ValidationError`; `raw`
  preserva o objeto original mesmo para severidade desconhecida e itens que
  não são objetos.
- G-0447: limites de 5 000 buckets, granularidade e intervalo invertido já
  levantam `ValidationError` e `note` registra a relatividade da completude.
- G-0450: apenas documentação; `live_integration_implemented` é `False` e
  nenhuma credencial, escopo, rate limit ou proveniência de chamada ao vivo
  foi implementada.
- Não-objetivos gerais: a seção do bloco não importa SDK, não abre socket, não
  chama `subprocess` e não grava fora de `output_dir` em G-0441; nenhum
  módulo/teste de outro ID foi alterado.

## Testes executados

Somente a suíte afetada:

```
python3 -m unittest tests.test_w3_09c -v
Ran 47 tests ... OK
```

41 testes pré-existentes + 6 de regressão, com dados sintéticos e diretórios
temporários criados pelos próprios testes, sem rede, credenciais ou conta
real. O hash do commit é informado no relatório final da subtarefa.
