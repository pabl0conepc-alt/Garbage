# W4-AUDIT-08 — auditoria das branches w3-21/22/23/24

Base: `orchestration/wave-3` no ponto inicial `0af25b5`. Como as branches foram
mescladas pelo orquestrador durante a auditoria, o material auditado foi
reconstruído de `0af25b5..<tip de cada branch>` (mais arquivos não rastreados)
e congelado em cópia temporária fora do repositório. Nenhum código de produção
foi modificado.

## Resumo

- **10 bugs confirmados**: 3 altos, 4 médios, 3 baixos.
- **339 testes focados** executados (21a 59, 21b 24, 21c 29, 22a 26, 22b 28,
  23a 32, 23b 27, 23c 28, 24a 28, 24b 27, 24c 31): **todos passam**. Os bugs
  abaixo escapam da suíte de cada módulo.
- **Violações de escopo/não-objetivos**: 3 (vazamento de dados pessoais em
  compartilhamento, reexposição de conteúdo mascarado, nomes em claro na
  política de exportação). **Não** foi encontrado CPF→identidade, doxxing,
  resolução de pessoas, consulta a bases vazadas, rede ou dependências externas.

## Top 5

### 1. ALTO — w3-21c: `share_case_fields` publica e-mail e telefone reais como `public` (G-1042)

`FIELD_AUDIENCES["value"]` e `["identifier"]` valem `"public"`, e o filtro de
entidade só reconhece `entity_type`/`type` em `{person, username, profile}`.
Um registro `{"type": "email", "value": "ana@example.org", "identifier": "ana@example.org"}`
é devolvido intacto com `audience="public"`/`"community"`. O doc
(`W3_21C.md`, G-1042) afirma que "contato e registros de pessoas falham
fechado" — divergência direta e violação do não-objetivo "dados de pessoas".
O teste `test_unknown_fields_and_personal_entities_fail_closed` cobre apenas
`entity_type: person` com valor benigno (`example.org`), não este caso.

Evidência (probe):
```
PUBLIC SHARE: {'audience': 'public', 'shared': {'cases': [
  {'identifier': 'ana@example.org', 'type': 'email', 'value': 'ana@example.org'},
  {'identifier': '+55 11 99999-1234', 'type': 'phone', 'value': '+55 11 99999-1234'}],
  'schema': 'x'}, 'dropped': [], 'fields_kept': 10}
```
Correção: tratar `type`/`entity_type` em `{email, phone, cpf, document, ...}`
 como entidade de contato e rebaixar `value`/`identifier` quando o conteúdo
parece pessoal; validar com `detect_category` já existente em 21a sem lookup.

### 2. ALTO — w3-23c: `apply_field_masks` reexpõe caracteres mascarados (G-1141/G-1144)

O loop lê o valor de origem com `_path_value(original, field)` (linha 866) mas
escreve em `masked_record` (cópia profunda). Regras repetidas para o mesmo
campo voltam ao valor **original**, de modo que uma regra `prefix` posterior
anula uma regra `all` anterior. O doc afirma: "o número de caracteres escondidos
é informado, mas o conteúdo original nunca aparece na saída".

Evidência (probe):
```
rec={"secret":"SENSITIVE123456"}
rules=[{"field":"secret","mode":"all"},{"field":"secret","mode":"prefix","keep":2}]
-> {'secret': 'SE•••••••••••••'}   # vaza o prefixo original
```
Afeta também `presentation_spec()` (G-1144), que usa `apply_field_masks`.

### 3. ALTO — w3-22b: teto de passos do `regex_search` é por posição, não global (G-1089)

`regex_search` itera `len(text)+1` posições de início e chama
`_bounded_match(..., budget=max_steps)` em cada uma; `report["steps"] = steps`
sobrescreve o valor a cada iteração. O limite documentado ("hard step ceiling")
não é global e o campo `steps` do relatório subesta o trabalho realizado.

Evidência (probe):
```
regex_search("a"*4000, "(a|a){50}z", max_steps=10000)
-> matched=False, limited=False, reason=None, steps_reported=8, elapsed=4.87 s
```
Com o limite de entrada padrão de 8 KiB isso é uma negação de serviço local.
Correção: orçamento compartilhado entre posições e soma acumulada de `steps`.

### 4. MÉDIO — w3-22a: UTF-32 sem BOM é detectado como UTF-8 "high" (G-1054)

`detect_encoding` só testa layout de NUL de 2 bytes (UTF-16). Bytes ASCII em
UTF-32 LE/BE são UTF-8 válido (NUL é permitido), então o ramo
`strict-utf8` vence e devolve confiança `high`. O doc `W3_22A.md` §2 promete
detecção "BOM UTF-8, UTF-32 LE/BE, UTF-16 LE/BE; layout de NUL...".

Evidência (probe):
```
UTF32LE-noBOM detected: utf-8 strict-utf8 high
UTF32LE-noBOM lines: 3 ['{\x00\x00\x00"\x00\x00\x00i...', '\x00\x00\x00{...', '\x00\x00\x00']
```
Importação silenciosamente corrompida (linhas com NUL e fronteiras erradas).
`_newline_token` já suporta UTF-32; falta apenas a detecção (layout de 4 bytes).

### 5. MÉDIO — w3-24c: `inspect_zipapp` não detecta import de rede aninhado (G-1194)

`network_imports` percorre apenas `tree.body` (imports de nível superior). Um
zipapp com `def f(): import socket` passa com `ok=True` e
`top_level_network_imports=[]`. O doc afirma validar "um ambiente limpo e sem
rede". (O bug de `import os, requests` já foi corrigido na versão final via
`_import_modules`; este permanece.)

Evidência (probe):
```
nested-network-import ok: True network: [] issues: []
```

## Demais bugs

6. **MÉDIO — w3-21b:** `SecretFinding.value` tem `repr=False, compare=False`,
   mas `dataclasses.asdict(f)` e `vars(f)` devolvem o segredo em claro. O doc
   G-1029 promete que o valor não aparece "na serialização padrão". Confirmado:
   `"SECRETVALUE" in str(asdict(f)) == True`. `as_dict()` é seguro; a
   exposição ocorre pela serialização genérica da dataclass.

7. **MÉDIO — w3-23b:** `export_table()` escreve células CSV/TSV via
   `csv.writer` sem neutralizar valores que começam com `= + - @` (injeção de
   fórmula em planilha). O módulo w3-21c neutraliza esses prefixos no export
   de egress — inconsistência de postura de segurança. Além disso, o corte por
   `size_limit` (linha 1502) trunca o texto no meio de uma linha CSV, gerando
   artefato malformado embora `truncated=True`.

8. **BAIXO — w3-23a:** `render_markdown` usa marcadores `\x00<n>\x00` para
   trechos em HTML. `html.escape` não escapa NUL, então texto do usuário
   contendo `\x000\x00` é substituído pelo trecho stashed, duplicando conteúdo.
   Confirmado: ``` `a` e \x000\x00 ``` produziu `<code>a</code>` duas vezes.

9. **BAIXO — w3-21a:** `ExportPolicy.apply()` tokeniza apenas
   `email`, `phone`, `document`, `account-identifier`. Um campo `name` com
   `"João Silva"` é classificado como `person-name` (sensível) por
   `detect_category`, mas permanece em claro na saída. Confirmado por probe.

10. **BAIXO — w3-24b:** o runner de `isolated_parse` bloqueia apenas
    `socket.socket`/`create_connection`; `os.system`, `subprocess`, `urllib`
    e `http.client` seguem disponíveis no filho. O doc anuncia "no network",
    embora também condicione a execução a parser aprovado pelo analista.

## Observações de escopo (não contabilizadas como bugs)

- `docs/W3_21B.md` usa `529.982.247-25` como exemplo de justificativa de
  importação: é um CPF de teste bem conhecido, sem resolução para identidade.
  Recomenda-se trocar por valor obviamente fictício para evitar leitura de
  "dados de pessoas" em auditoria.
- Nenhuma das branches abre socket, consulta serviço externo, resolve CPF ou
  identificador para pessoa, usa base vazada ou adiciona dependência de rede.
  As violações de escopo são de **exposição local de dados**, não de
  enriquecimento/doxxing.

## Verificação

```
python3 -m unittest discover -s tests -p 'test_<modulo>.py'   # em cada worktree
```
339 testes, 339 OK. Cada finding foi confirmado por probe ad-hoc executado
contra a branch correspondente, sem alterar código de produção.
