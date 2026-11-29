# Transformações: normalização, deduplicação, proveniência e limites

Este documento descreve o comportamento de `garbage_intel/transforms.py` após
as melhorias de normalização de entidades, deduplicação, proveniência, limites
e integração com os importadores de CTI e forense. Nenhuma entidade sobre
pessoas (`person`, `username`, `profile`) é criada, usada como entrada ou
registrada na trilha de proveniência.

## Normalização

- `imported_artifact(registro)` aceita os formatos usados pelos importadores:
  `{"type": ..., "value": ...}`, `{"entity_type": ..., "identifier"/"name": ...}`
  e achados de conectores (`{"result_type": ..., "value": ...}`). Apenas o
  indicador é lido; campos extras (notas, tags, nomes) nunca são copiados.
  Registros pessoais e valores que não são indicadores são recusados com
  `ValidationError`.
- `normalize_entity_value(tipo_entidade, valor)` canôniza domínios, IPs, URLs,
  e-mails, hashes, ASN, CVE e CIDR pelo mesmo detector usado pelo orquestrador;
  tipos livres (organização, arquivo, imagem, indicador) conservam o texto com
  espaços normalizados. `EXAMPLE.COM.` e `example.com` tornam-se a mesma
  chave. Também recusa tipos pessoais.
- `entity_key(tipo, valor)` é um hash SHA-256 truncado do par tipo/valor
  normalizado e serve para comparar achados de fontes diferentes.
- `entity_artifact(entidade)` continua validando a compatibilidade entre o
  tipo da entidade e o indicador consultado, mas devolve o valor canônico.

A normalização é usada para comparação, deduplicação e proveniência. A criação
da entidade continua a cargo de `intel.promote_results`, que aplica as regras
do registro canônico de entidades (por exemplo, remover prioridade de MX e
curinga de certificados).

## Deduplicação

- Dentro de uma transformação, achados com a mesma chave canônica são
  agrupados; o primeiro vira entidade/relacionamento e os demais apenas
  acrescentam proveniência (`outcome: "duplicate"`).
- Entre transformações da mesma execução, um indicador já promovido é reutilizado
  em vez de gerar outra entidade ou relacionamento. A proveniência do segundo
  conector aponta para a entidade preservada.
- Quando há duplicatas, o log recebe o evento
  `{"event": "deduplicated", "kept": n, "duplicates": m}`. O formato dos eventos
  já existentes (`input`, `source`, `limit`, `not-promoted`, `promoted`) não
  mudou.
- O orçamento `max_new_entities` agora só é consumido por entidades efetivamente
  promovidas; achados inválidos que o registro recusa não bloqueiam uma
  transformação seguinte.

## Proveniência

- Cada candidato gera uma entrada com `result_id`, `connector_id`,
  `result_type`, `entity_type`, valor canônico limitado a 300 caracteres,
  `content_hash`, `source` (referência validada por `validation.safe_reference`,
  com fallback `note://garbage/intel-run/<id>`), `origin` e `outcome`
  (`created`, `reused`, `duplicate`, `skipped` ou `candidate-limit`).
- `origin` identifica a família do importador: `cti` (MISP/OpenCTI), `forensic`
  (conectores locais, incluindo plugins) e `osint` (demais fontes).
- O campo `data` do achado nunca entra na trilha: ele pode conter anotações ou
  nomes de pessoas vindos de CTI ou de artefatos forenses. Se o próprio valor
  for classificado como usuário, CPF, telefone ou perfil, ele é substituído por
  `[personal artifact omitted]`.
- As entradas ficam em `items[i].provenance` no retorno de `run_transforms` e,
  de forma persistente, no evento `promoted` dentro de `log_json`; portanto
  `entity_history` também as devolve. `provenance_count` e
  `provenance_truncated` indicam quantas existiam e se o limite foi atingido.

## Limites

- `MAX_CANDIDATES = 100`: teto por execução de achados candidatos a promoção;
  o excesso gera o evento `candidate-limit` e entrada de proveniência com
  `outcome: "candidate-limit"`.
- `MAX_PROVENANCE = 50`: teto de entradas de proveniência por transformação.
- `MAX_VALUE_CHARS = 300` e `MAX_REFERENCE_CHARS = 500`: tamanho máximo do
  valor e da referência guardados no log.
- `entity_history` aceita limites inválidos sem lançar exceção e continua
  limitado a `MAX_HISTORY = 100`; `run_transforms` mantém o teto de 30
  transformações e o intervalo de 1 a 50 entidades por parâmetro.

## Integração com importadores

- Os importadores de CTI (`cti_platforms`, `cti_export`) e forenses
  (`windows_artifacts`, `linux_artifacts`, `macos_artifacts`,
  `mobile_artifacts`, `browser_artifacts`, entre outros) produzem registros,
  não nós do grafo. `transforms_for_artifact(banco, registro)` normaliza um
  desses registros e devolve as transformações compatíveis, sem criar
  entidade — útil antes de promover o achado para o caso.
- `imported_artifact` é o ponto único de normalização usado internamente pelos
  candidatos de `run_transforms`, então um mesmo indicador encontrado por um
  conector local, por uma plataforma CTI ou por uma fonte pública recebe o
  mesmo tratamento e a proveniência correspondente à sua origem.

## Testes

`tests/test_transforms_improvements.py` cobre normalização, recusa de dados
pessoais, deduplicação interna e entre conectores, proveniência de CTI/forense,
limites e compatibilidade com o contrato anterior de logs e parâmetros.
Comando usado:

```
python3 -m unittest tests.test_transforms_improvements
```
