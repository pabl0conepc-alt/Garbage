# Auditoria antes da área OSINT Investigation

Data: 2026-12-03. Base: `main` em `a3e6694` (PRs #67 e #69). Branch de trabalho:
`feat/osint-investigation`, sem commit.

## Como o projeto roda

- Python 3.10+ só com a biblioteca padrão. Sem dependências de terceiros.
- Início: `./scripts/run.sh serve --port 8765` ou `python3 -m garbage_intel serve`.
  O zipapp (`tools/build_zipapp.py`) leva o pacote e `web/`.
- Configuração: tabela `application_settings` (tela Configurações) e variáveis de
  ambiente. Fontes de rede **ligadas** por padrão (`intel.allow_network` =
  `true`); contato com o alvo desligado por padrão (`intel.allow_target_contact`
  = `false`). O modo offline (`offline_guard`) bloqueia toda saída.
- Testes: `python3 -m unittest discover -s tests` (cerca de 5 min, 5230 testes,
  49 ignorados sem as libs nativas). A contagem é conferida por
  `tools/check_test_count_docs.py` em README, DEVELOPMENT_STATUS e docs/TESTING.md.
  As rotas são conferidas em `tests/test_e2e.py` e
  `tests/test_api_routes_improvements.py` (373 rotas).

## Investigações

- `investigations` (casos) com observações, entidades, relações, evidências,
  fontes, quadros e linha do tempo (`activities`). Código em `cases.py`,
  `store.py`, `entities.py` e `api.py`.
- Pesquisa multifonte: `intel.py`, com tabelas `intel_runs`, `intel_results`,
  `intel_cache` e `intel_source_status`. Faz fan-out por tipo, cache com TTL,
  token bucket, retry com backoff, timeout, cancelamento e status por fonte
  (`ok`, `empty`, `error`, `timeout`, `rate-limited`, `key-missing`,
  `unsupported`, `network-disabled`, `target-contact-disabled`, `disabled`,
  `cancelled`, `tool-missing`).
- Sniper (`sniper/engine.py`) roda em cascata sobre o runtime multifonte. Tem
  finalidade obrigatória, escopo, orçamento, deduplicação por hash de conteúdo,
  confiança (confirmado, provável, possível, não verificado, contraditório),
  política de dados pessoais, auditoria, retenção de 90 dias, exclusão e export
  em JSON, CSV, HTML e PDF. Tabelas: `sniper_searches`, `sniper_nodes`,
  `sniper_findings`, `sniper_edges`, `sniper_suppressed` e `sniper_events`.
  Tela: `web/views-sniper.js`.
- `dossier.py` resume uma execução multifonte por tipo de alvo (dono, onde está,
  exposição).

## Padrão de conector

`intel.register_connector(Connector(id, nome, descrição, accepts, run, network=…,
contacts_target=…, requires_key=…, key_id=…, rate_per_minute=…, ttl_seconds=…,
source_url=…))`. A função recebe um `ConnectorContext` e devolve uma lista de
`Finding(result_type, value, data, source_url, response_sha256)`. O HTTP passa
por `net.fetch`, que valida o destino depois do DNS, fixa o socket no IP
validado, refaz a validação a cada redirecionamento, limita bytes e tempo e
consulta o `offline_guard`. As chaves vêm de `intel_keys.get_secret`: primeiro
a variável de ambiente, depois o banco local. O registro recusa conector de rede
que aceite CPF ou telefone. A classificação do Sniper fica em
`sniper/catalog.py`.

Existem 92 conectores. Os mais relevantes para o pedido:

| Pedido | Já existe |
| --- | --- |
| DNS A/AAAA/MX/NS/TXT/CAA/CNAME | `dns-doh` |
| SPF, DKIM (seletores comuns), DMARC, DNSSEC, MTA-STS, TLS-RPT, BIMI, CAA, provedor de e-mail, domínio descartável | `email-posture` (com explicação de cada item e contagem de consultas SPF) |
| WHOIS/RDAP de domínio, IP, ASN e contato de abuso | `rdap`, `ripestat` |
| Certificate Transparency | `crtsh`, `certspotter` |
| Certificado ao vivo (SAN, emissor, validade) | `tls-certificate` (contato com alvo) |
| Subdomínios de fontes públicas | `crtsh`, `subdomain-center`, `hackertarget-hosts`, `otx-hosts`, `dns-common-names` |
| Tecnologias, cabeçalhos de segurança, redirecionamentos, título | `web-fingerprint` (contato com alvo) |
| robots.txt, sitemap, metadados, CSP | `web-surface` (contato com alvo) |
| security.txt | `security-txt` |
| Typosquatting | `typosquat` |
| Arquivo web | `wayback` |
| ASN, prefixos anunciados, BGP | `cymru-asn`, `ripestat`, `peeringdb` |
| Faixas de nuvem, listas de bloqueio, Tor | `ip-lists`, `dnsbl` |
| Reputação | `abuseipdb`, `greynoise`, `otx`, `virustotal` (chave), `urlhaus`/`threatfox` (chave) |
| CNPJ (Receita via BrasilAPI e Minha Receita), sanções CEIS/CNEP, contratos CGU, PNCP | `brasilapi-cnpj`, `minhareceita-cnpj`, `sancoes-cgu`, `contratos-cgu`, `pncp-orgao` |
| Telefone offline (E.164, DDD, 0800/0300/4004) | `br-documents` |
| Geocodificação | `nominatim`, CEP da BrasilAPI |
| Organização internacional | `gleif`, `sec-edgar`, `wikidata-org`, `opencorporates` |

## Lacunas confirmadas no código

1. CNPJ alfanumérico: `cnpj_valid` e `detect` só aceitam dígitos.
2. Detecção de tipo com CPF recusado e ambiguidade de 11 dígitos: o
   `detect_artifact` aceita CPF como tipo.
3. SOA, DNS curinga (wildcard) e CNAME órfão: não existem.
4. Estado RPKI do par prefixo/ASN: o `ripestat` não consulta.
5. Classificação de CDN, nuvem, anycast e hospedagem compartilhada a partir dos
   resultados: só há listas de faixas de nuvem.
6. Classe do e-mail (corporativo, gratuito ou descartável): só existe a lista de
   descartáveis. Faltam `comercial@` e `privacidade@` em `ROLE_MAILBOXES`.
7. Páginas institucionais (contato, sobre, imprensa, privacidade, segurança) e
   perfis oficiais confirmados por link no site oficial: o `web-surface` só
   conta hosts externos.
8. Endereços divergentes entre fontes, MEI ou empresário individual com
   endereço possivelmente residencial fora do mapa.
9. Formato único de resultado, comparação entre reexecuções, notas e etiquetas
   por investigação OSINT, e relação inferida com confirmação ou rejeição e
   histórico.
10. Cadastro autorizado de pessoas: não existe. O servidor não tem
    autenticação; o acesso é só por loopback, com Host e Origin conferidos.
11. Cópia de segurança automática antes de migrar: `db.initialize` migra sem
    backup. Existe `tools/migration_helper.py backup`, mas é manual.

## Proteções existentes conferidas

- Servidor: só loopback. `Host` precisa ser `127.0.0.1` ou `localhost` na
  porta do servidor, o que barra DNS rebinding. `Origin`, quando presente,
  precisa ser a mesma origem. O corpo precisa ser `application/json`, o que
  impede CSRF por formulário simples. Há CSP restritiva e `nosniff`.
- SSRF: `net.fetch` (descrito acima).
- Segredos: `redaction.mask_secrets` nas mensagens de erro; `sanitize_log` no
  log de requisições.
- SQL: parametrizado em todo o código lido.

## Banco e migrações

`db.MIGRATIONS` é uma tupla `(versão, descrição, função)`, aplicada por
descrição em `db.initialize`. A última é a 20 (Sniper). Novas tabelas entram
como migração 21.

## Mudanças não commitadas a preservar

- `~/Garbage` (`main`): árvore limpa.
- `~/.cache/garbage-work` (branch `feat/backlog-continue`): trabalho de Carving
  não commitado (`api.py`, `app.js`, `index.html`, testes, docs). Não é tocado.

## Linha de base dos testes

Ver [OSINT_PROGRESS.md](OSINT_PROGRESS.md#linha-de-base).
