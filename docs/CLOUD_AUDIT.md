# Auditoria de nuvem offline (área 09 — G-0401, G-0402, G-0403)

`garbage_intel/cloud_audit.py` analisa **exports locais** de CloudTrail e
políticas IAM fornecidos pelo operador. É somente stdlib: não importa SDK, não
lê credenciais, não abre socket e não chama API de nuvem. O resultado é dado
para revisão estática — nunca uma decisão automática sobre a conta.

| ID | Função | O que entrega |
| --- | --- | --- |
| G-0401 | `load_cloudtrail(path_or_dir)`, `group_by_service(events)` | Carrega o export e agrupa registros por serviço AWS |
| G-0402 | `iam_change_sequence(events)` | Sequência cronológica de alterações IAM, com `requestParameters` |
| G-0403 | `expand_iam_policy(policy, ...)` | Lista explícita de ações e recursos derivada de wildcards |

## G-0401 — carga e agrupamento

`load_cloudtrail(path_or_dir)` aceita `str` ou `Path` de um arquivo ou
diretório local:

- JSON com lista de registros, `{"Records": [...]}`, `{"events": [...]}` ou
  variantes embrulhadas em `data`, `payload`, `response`, `result`, `body`,
  `content`;
- gzip (`.json.gz`, ou qualquer arquivo cujos bytes comecem com o magic
  `1f 8b`), descomprimido em memória com limite;
- diretório em árvore, como o layout `AWSLogs/<conta>/CloudTrail/<região>/<ano>/<mês>/<dia>/…`:
  os arquivos são percorridos em ordem alfabética de caminho.

Só entram na lista objetos que parecem registros CloudTrail (possuem
`eventSource`, `eventName`, `eventID`, `eventTime`, `userIdentity`, `awsRegion`
ou `requestParameters`). Isso mantém fora arquivos de digest e outros
metadados. Arquivos `.txt`/outros formatos são ignorados; links simbólicos
dentro de diretórios não são seguidos. Caminhos remotos (`https://`, `s3://`,
UNC) são recusados com `ValidationError`.

Limites: 64 MiB por arquivo depois de descomprimir, 10 000 arquivos por
diretório e 200 000 registros no total. JSON inválido, gzip corrompido
(inclusive erro de `zlib` no fluxo deflate), arquivo ausente e estouro de
limite geram `ValidationError` com o caminho problemático. A função não
deduplica registros; se o export tiver repetição, ela preserva as duas cópias.

`group_by_service(events)` devolve `dict[str, list[dict]]` com as chaves em
ordem alfabética. `eventSource`, `awsService` ou `service` são normalizados:
remove-se o sufixo `.amazonaws.com` / `.amazonaws.com.cn` e pega-se o primeiro
rótulo. Assim `iam.amazonaws.com` e `IAM.AMAZONAWS.COM.CN` caem em `iam`.
Registros sem fonte caem em `unknown`; itens que não são dicionários são
ignorados.

```python
from garbage_intel.cloud_audit import group_by_service, load_cloudtrail

events = load_cloudtrail("/exports/AWSLogs/123456789012/CloudTrail")
por_servico = group_by_service(events)
iam_events = por_servico.get("iam", [])
```

## G-0402 — sequência de alterações IAM

`iam_change_sequence(events)` filtra apenas eventos do serviço `iam`, remove
chamadas somente-leitura e ordena pelo `eventTime` (ISO-8601, com `Z` ou
offset), do mais antigo para o mais recente.

- A flag `readOnly` do CloudTrail prevalece quando presente (`true`, `yes`,
  `1`). Sem ela, nomes começando com `Describe`, `Get`, `List`, `Lookup`,
  `Simulate`, `Validate`, `Generate`, `Check`, `Search`, `Query`, `View` ou
  `Export` são tratados como leitura.
- Horários ausentes ou inválidos vão para o fim, na ordem original; empates
  também mantêm a ordem original.
- Cada item devolvido tem exatamente `eventTime`, `eventSource`, `eventName` e
  `requestParameters` (cópia profunda do dicionário original, para o chamador
  poder mexer no export sem alterar o resultado).

```python
from garbage_intel.cloud_audit import iam_change_sequence

for change in iam_change_sequence(por_servico.get("iam", [])):
    print(change["eventTime"], change["eventName"], change["requestParameters"])
```

Isso responde "o que mudou, em que ordem e com quais parâmetros" sem inventar
intenção: um `CreateUser` na sequência não prova quem autorizou nem por quê.

## G-0403 — expansão de política IAM

`expand_iam_policy(policy, *, known_actions=None, known_resources=None)` lê o
`Statement` (objeto ou lista) e devolve:

```python
{
    "version": "2012-10-17",
    "actions": [...],            # união explícita de todas as instruções
    "resources": [...],          # união explícita de todas as instruções
    "statements": [
        {
            "index": 0, "sid": ..., "effect": "Allow",
            "actions": [...], "resources": [...],
            "unresolved": {"actions": [...], "resources": [...]},
            # "principal": ..., "condition": ..., quando presentes
            # "not_action": ..., "not_resource": ..., quando presentes
        }
    ],
    "unresolved": {"actions": [...], "resources": [...]},
    "warnings": [...],
}
```

Regras de expansão:

- `Action` com `*` ou `?` é casado contra `known_actions` quando fornecido;
  sem isso, contra um catálogo embutido curado (iam, s3, ec2, sts, kms,
  lambda, dynamodb, cloudtrail, logs, sns, sqs, rds, monitoring,
  secretsmanager, ssm, organizations). A comparação de nomes de ação ignora
  maiúsculas/minúsculas e preserva a grafia do catálogo.
- `Resource` com wildcard só é enumerado se `known_resources` trouxer os ARNs
  que existem. Sem inventário, o padrão vai para `unresolved` com aviso —
  não há como adivinhar quais recursos casam com `arn:...:role/*`.
- `NotAction` / `NotResource` viram o complemento do universo correspondente
  (quando há universo/inventário) e geram aviso: negação é fácil de errar na
  revisão.
- Padrões que não casam com nada ficam em `unresolved`, nunca silenciosamente
  descartados — vale também para `NotAction`/`NotResource`, cujo complemento
  não pode dar a impressão de ter excluído um padrão desconhecido. `Sid`,
  `Effect`, `Principal` e `Condition` são preservados por instrução para
  contexto.
- Sem `known_actions`, um aviso diz que o catálogo embutido é um subconjunto.
  Para revisão completa, o operador deve passar a lista de ações conhecidas
  da conta. Limites: 1 000 instruções e 10 000 ações/recursos por política.

```python
from garbage_intel.cloud_audit import expand_iam_policy

policy = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow",
                   "Action": ["iam:Get*", "s3:PutObject"],
                   "Resource": "arn:aws:iam::123456789012:role/*"}],
}
review = expand_iam_policy(
    policy,
    known_actions=["iam:GetUser", "iam:GetRole", "iam:CreateUser", "s3:PutObject"],
    known_resources=["arn:aws:iam::123456789012:role/admin"],
)
# review["actions"]   -> ["iam:GetRole", "iam:GetUser", "s3:PutObject"]
# review["resources"] -> ["arn:aws:iam::123456789012:role/admin"]
```

`ValidationError` é levantada para política que não é dicionário, sem
`Statement`, com instrução inválida ou com catálogo/inventário do tipo errado.

## Testes

```sh
python -m unittest tests.test_cloud_audit -v
```

`tests/test_cloud_audit.py` usa apenas arquivos sintéticos escritos em
`TemporaryDirectory`: JSON simples, `Records` aninhado, gzip por sufixo e por
magic bytes, árvore de diretórios, ordenação com offsets, expansão com
catálogo próprio e com catálogo embutido, negação e entradas inválidas.
