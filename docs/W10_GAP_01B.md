# W10 — fechamento de lacunas: bloco G-0018..G-0034 (01b)

Branch: `orchestration/w10-w3-01b`. Base: `9105383db004739b5937dcc0fcab69a887e0d873`
(`orchestration/wave-3`). Referência: `orchestration/w3-01b`
(`db212ce168d568b70986e68c4b31a9251669415e`), lida via `git show`.
Nenhum merge; nenhum documento protegido alterado; nenhum módulo duplicado.

## Método

Para cada ID do bloco foi verificada a presença de (a) implementação em
`garbage_intel/acquisition_workflow.py`, (b) descrição em `docs/W3_01B.md`,
(c) teste em `tests/test_w3_01b.py`, (d) ausência de rede/comando externo/escrita
de evidência e (e) aderência aos não-objetivos (sem perfilamento de pessoas,
sem decodificação/montagem de imagens, sem tocar em `api.py`/`web/`/`db.py`).
Foram cruzados os relatórios `W4_AUDIT_01`, `W5_VERIFY_01`, `W4_AUDIT_09`,
`W4_AUDIT_10`, `W5_VERIFY_09` e `W6_FIX_07` e reproduzidos localmente os
defeitos ainda abertos na linha wave-3.

## Auditoria por ID

| ID | Implementação | Doc | Teste | Offline / não-objetivos | Lacuna |
| --- | --- | --- | --- | --- | --- |
| G-0018 (`resume_plan`) | ok | ok | ok | ok (somente bytes/digests informados) | nenhuma própria; ver contrato `from_dict` abaixo |
| G-0019 (`build_block_map`, `BlockMap`) | ok | ok | ok | ok | `BlockMap.from_dict({})` lançava `TypeError` |
| G-0020 (`config_snapshot`, `diff_config_snapshots`) | ok | ok | ok | ok | nenhuma |
| G-0021 / G-0022 | deliberadamente ausentes | ok (BAGIT) | cobertas em `tests/test_bagit*` | ok | nenhuma; não reimplementadas |
| G-0023 (`detach_sign_manifest`) | ok | ok | ok | ok (chave não persistida) | nenhuma |
| G-0024 (`verify_detached_signature`) | **status incoerente** | ok | **sem teste do caso** | ok | **corrigida** |
| G-0025 (`parse_timestamp_token`, `verify_timestamp_token`) | ok | ok | **teste ineficaz** | ok (nenhum TSA contatado) | **teste corrigido** |
| G-0026 (`time_provenance`) | ok | ok | ok | ok | nenhuma |
| G-0028 (`TransferReceipt`, `verify_receipt`) | ok | ok | ok | ok | `TransferReceipt.from_dict({})` lançava `TypeError` |
| G-0029 (`Seal`, `seal_inventory`) | ok | ok | ok | ok | `Seal.from_dict({})` lançava `TypeError` |
| G-0030 (`EnvelopeInspection`, `compare_inspections`) | ok | ok | ok | ok | `EnvelopeInspection.from_dict({})` lançava `TypeError` |
| G-0031 (`PhotoRecord`, `hash_photo`, `photo_inventory`) | ok | ok | ok | ok (só hash de bytes) | `PhotoRecord.from_dict({})` lançava `TypeError` |
| G-0032 (checklist de mídia) | **vazamento de exceção** | ok | **sem teste do caso** | ok | **corrigida** |
| G-0033 (`Adapter`, `adapter_inventory`) | ok | ok | ok | ok | `Adapter.from_dict({})` lançava `TypeError` |
| G-0034 (`check_destination_capacity`) | ok | ok | ok | ok (`disk_usage` read-only) | nenhuma |

## Lacunas corrigidas

1. **G-0024 — `status="verified"` com `valid=False`** (W4_AUDIT_01 item 8,
   confirmado por W5_VERIFY_01). Ao remover `manifest_sha256` de um registro
   HMAC válido, o código devolvia `valid=False`, `issues=[]` e
   `status="verified"`. Agora o digest ausente/inválido gera issue explícito e o
   status só é `verified` quando `valid` é verdadeiro; os estados
   `manifest_digest_missing`, `key_missing` e `unverified_offline` permanecem
   distintos. Assinaturas externas continuam `signature_valid=None` /
   `unverified_offline`, sem alegação de confiança na cadeia.
2. **G-0032 — `update_media_checklist()` vazava `TypeError`/`AttributeError`**
   (W4_AUDIT_01 item 11, confirmado por W5_VERIFY_01). O `json.loads(json.dumps(...))`
   transformava `notes=object()` em `TypeError`, e um item não-dict causava
   `AttributeError` no loop. A cópia passou a ser explícita e validada
   (`id`, `label`, `status`, `notes`, ids únicos, limite `MAX_ITEMS`); entradas
   inválidas levantam `ValidationError` e o checklist de entrada não é mutado.
3. **G-0025 — teste nominal ineficaz**. O teste
   `test_g0025_unsupported_imprint_algorithm_is_flagged` procurava uma sequência
   de bytes inexistente no token e não afirmava nada sobre o algoritmo. O helper
   `make_token()` aceita agora um OID de imprint e o teste exercita de fato o
   ramo "unsupported OID" com um token DER bem formado.
4. **Contrato de erro dos registros (G-0019/G-0028..G-0033)**. Os nove
   `from_dict()` públicos lançavam `TypeError` para dicionários incompletos,
   contrariando a promessa de `ValidationError` em `docs/W3_01B.md`. `_object()`
   ganhou parâmetro `required` e todos os registros declaram seus campos
   obrigatórios; campos desconhecidos continuam sendo rejeitados.

## Testes de regressão

Novo arquivo: `tests/test_w10_gap_01b.py` (16 testes: status de assinatura,
checklist, token com OID não suportado e contrato dos `from_dict`). O teste
ineficaz em `tests/test_w3_01b.py` foi corrigido. Nenhum outro módulo de teste
foi alterado.

Comando executado (somente testes afetados):

```sh
python3 -m unittest tests.test_w3_01b tests.test_w10_gap_01b
```

Resultado: **44 testes, OK**.

## Escopo mantido / itens não tratados

- Nenhuma dependência de terceiros, rede, subprocess, banco, API ou web; único
  acesso a filesystem permanece `shutil.disk_usage()` em G-0034.
- Nenhum arquivo de evidência escrito, nenhuma imagem decodificada e nenhum
  dado pessoal coletado; rótulos de operador/custodiante permanecem textos
  fornecidos pelo chamador.
- A colisão do nome público `to_json` com `garbage_intel.acquisition.to_json`
  (W4_AUDIT_09 / W5_VERIFY_09 item 12) **não** foi renomeada neste branch:
  mudar a API pública exigiria atualizar consumidores fora do bloco G-0018..G-0034.
  Registrada como pendência, sem duplicação de módulo.
- Documentos protegidos (`README`, `TESTING`, `ARCHITECTURE`, `API_REFERENCE`,
  `ROADMAP`, `DATABASE_SCHEMA`, `INSTALLATION`, `PLANO_OSINT`,
  `DEVELOPMENT_STATUS`) não foram tocados.

## Hashes SHA-256 dos arquivos alterados

```
garbage_intel/acquisition_workflow.py  ac176ef78b36e24c94a9660da3d276ea9d2e5e02e455a54dd7c0c07a71b7c8a7
tests/test_w3_01b.py                   b8d5e98ed2164055312166192f74948b24ef3ae8f1e6256ba4878e019f30559b
tests/test_w10_gap_01b.py              185660e5322e2b7db49f97d2b06a2ee20ba08b72967c2dca3a97b794de8018e0
```
