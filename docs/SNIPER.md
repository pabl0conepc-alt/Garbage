# Sniper — pesquisa OSINT em cascata

Sniper é o motor de investigação e enriquecimento de indicadores do GARBAGE.
Recebe **um indicador** (e, se quiser, uma finalidade), consulta as fontes aplicáveis ao
tipo do indicador, usa os resultados para descobrir novos indicadores dentro do
escopo e pesquisa esses também, até esgotar os relevantes ou atingir os
limites. Cada resultado sai com fonte, horário, método, confiança e o dado
bruto preservado.

Sniper **não pesquisa pessoas**. CPF, telefone, e-mail e contas são registrados
quando aparecem, mas nunca expandidos; dados pessoais de terceiros encontrados
nos resultados são omitidos e listados com o motivo. Ver
[Política de informações](#política-de-informações).

Um CPF ou telefone pode ser a raiz de uma pesquisa, mas só a análise local
(`br-documents`: dígitos verificadores, região fiscal, DDD) responde: nenhum
conector de rede aceita esses tipos, e eles nunca são expandidos. A finalidade
é opcional (padrão "não informada"). A tela própria do Sniper continua em
`#/sniper`; a pesquisa em cascata roda a partir da tela Pesquisa.

## Onde fica no código

Sniper não é um segundo motor: roda sobre o runtime multifonte que já existia
(`garbage_intel/intel.py`) e reaproveita os mesmos conectores, chaves, cache,
rate limits e status de fontes.

| Arquivo | O que faz |
| --- | --- |
| `garbage_intel/intel.py` | Runtime compartilhado: registro de conectores, execução paralela (pool `intel.max_workers`), cache com TTL por conector, rate limit por conector (token bucket), retry com backoff exponencial e jitter (3 tentativas, só falhas transitórias), tempo limite por conector (`intel.connector_timeout_seconds`, padrão 30 s, ou o do conector), cancelamento (`cancel_run`), liga/desliga por conector, status `tool-missing` para ferramentas de linha de comando ausentes |
| `garbage_intel/intel_keys.py` | Chaves: variável de ambiente primeiro (`SNIPER_<PROVEDOR>_API_KEY` ou `GARBAGE_<PROVEDOR>_API_KEY`), depois o banco local; provedores novos do Sniper são **só** por ambiente |
| `garbage_intel/sniper/engine.py` | Cascata, orçamento, escopo, deduplicação, proveniência, confiança, contradições, auditoria, retenção, exclusão e integração com entidades do caso |
| `garbage_intel/sniper/extract.py` | Que novos indicadores cada resultado aponta, relevância e trava de escopo |
| `garbage_intel/sniper/policy.py` | Política de informações: supressão de e-mail pessoal, CPF e telefone de terceiros |
| `garbage_intel/sniper/catalog.py` | Categorias, mapa tipo → categorias, nível de confiança por fonte |
| `garbage_intel/sniper/connectors_open.py` | Fontes novas sem chave |
| `garbage_intel/sniper/connectors_keyed.py` | Fontes novas com chave (ambiente) |
| `garbage_intel/sniper/connectors_cli.py` | Sherlock, Maigret e theHarvester via subprocesso |
| `garbage_intel/sniper/report.py` | Relatórios JSON, CSV, HTML (grafo interativo) e PDF (gerador próprio, só stdlib) |
| `web/views-sniper.js` | Tela: pesquisa, progresso, resultados, grafo, histórico, painel de conectores |

Tudo continua em Python 3.10+ sem dependências de terceiros; nenhum framework
novo foi introduzido.

## Fluxo

1. O tipo é detectado (`detect_artifact`); o analista pode forçar outro.
2. Finalidade é obrigatória (mín. 10 caracteres); base legal e investigação são opcionais.
3. As fontes são as que aceitam o tipo, filtradas pelas categorias do tipo ou pela lista escolhida na tela.
4. Cada indicador vira uma execução do runtime multifonte (paralela, com cache, rate limit, retry e tempo limite).
5. Os resultados são normalizados, deduplicados (hash de conteúdo + indicador + fonte) e passam pela política de informações.
6. Novos indicadores são extraídos (registros DNS, nomes de certificado, subdomínios, ASN, CVE, site oficial, organização, endereço criador…).
7. Cada um recebe relevância; entra no próximo nível se estiver no escopo, acima da relevância mínima e dentro dos limites.
8. Ao final, confiança é recalculada (corroboração e contradição) e a pesquisa é fechada e auditada.

### Controles da cascata

| Opção | Padrão | Faixa | Efeito |
| --- | --- | --- | --- |
| `cascade` | `true` | — | Desligado = só o indicador inicial (`max_depth` 0) |
| `max_depth` | 3 | 0–5 | Níveis de descoberta |
| `max_queries` | 100 | 1–1000 | Consultas a fontes no total (cada fonte × indicador conta 1) |
| `max_indicators` | 50 | 1–500 | Novos indicadores pesquisados por nível (os mais relevantes) |
| `scope_lock` | `true` | — | Domínios só do mesmo domínio registrável do alvo; IP/ASN/CVE/hash só quando vêm de um nó do escopo |
| `dedup_check` | `true` | — | Não pesquisa de novo um indicador já visto na mesma pesquisa |
| `min_relevance` | 0.5 | 0–1 | Relevância mínima para entrar na cascata |

Um indicador que não entra aparece no grafo e na tabela com o motivo:
`out-of-scope`, `low-relevance`, `limit`, `budget-exhausted`, `not-expanded`
(profundidade máxima), `personal-not-expanded` ou `no-sources`.

Para uma organização (`org:Nome`), o site oficial encontrado no registro raiz
(Wikidata, SEC EDGAR) entra no escopo; o resto da organização não.

### Tipos de indicador e categorias

| Tipo | Como escrever | Categorias |
| --- | --- | --- |
| Domínio / subdomínio | `example.com` | e-mail e domínio, infraestrutura, CTI, arquivamento, local |
| IP v4/v6, CIDR, ASN | `192.0.2.1`, `AS15169` | IP/ASN, infraestrutura, CTI |
| URL | `https://…` | infraestrutura, CTI, arquivamento |
| E-mail corporativo | `security@example.com` | e-mail e domínio, CTI (nunca expandido) |
| Hash MD5/SHA-1/SHA-256 | hex | CTI |
| CVE | `CVE-2021-44228` | CTI |
| CNPJ | `11.222.333/0001-81` (sintético, dígitos válidos) | empresas (Brasil), CTI |
| Organização | `org:Nome da empresa` | empresas (internacional) |
| Endereço blockchain | `1…`/`3…`/`bc1…` (com checksum) ou `0x…` | blockchain |
| Username público | `user:nome` | usernames (nunca expandido) |
| Texto/tema | `topic:termos` | pesquisa web e notícias |
| Local | `local:endereço` ou `lat,lon` | GEOINT |
| Arquivo / imagem | tela **Arquivos** (análise estática, EXIF, OCR, YARA, ClamAV) | — |

Arquivos e imagens continuam no módulo de análise de arquivos já existente;
Sniper não duplica essa parte.

## Proveniência e confiança

Cada resultado guarda: conteúdo, fonte (nome e URL), coletado em, publicado em
(quando a fonte informa), tipo de fonte (`api`, `cli`, `scraping`,
`database`), método, confiança e motivo, verificado, indicadores relacionados,
SHA-256 da resposta, hash do conteúdo e o dado bruto (com dados pessoais de
terceiros omitidos).

| Confiança | Quando |
| --- | --- |
| `confirmed` | Fonte primária para aquele dado (RDAP, DNS, CT log, registro oficial, catálogo oficial, a própria blockchain), ou dado provável corroborado por outra fonte |
| `probable` | Resposta direta de fonte estabelecida, sem corroboração; ou pista corroborada |
| `possible` | Pista: correspondência por nome, heurística, buscador, DNS passivo, presença de username |
| `unverified` | Aviso ou dado que a própria fonte marca como não verificado |
| `contradictory` | Fontes diferentes dão respostas disjuntas para o mesmo atributo (ASN, registrador, país); as duas são mostradas, nenhuma é escolhida |

Corroboração sobe um nível; duas fontes que repetem o mesmo dado podem ter
copiado uma da outra, por isso o relatório lista quem corroborou.

## Política de informações

Permitido: dados públicos, institucionais e técnicos. Suprimido (e listado com
o motivo na tela e no relatório):

- e-mail que não é de caixa institucional (abuse@, security@, contato@…);
- CPF de terceiro;
- telefone;
- nome e CPF de pessoa física fornecedora no PNCP;
- e-mails do theHarvester (só hosts e IPs ficam).

Nunca expandidos pela cascata: CPF, telefone, e-mail, username e contas.
Conectores de rede não aceitam CPF nem telefone (regra do runtime).
OpenSanctions descarta pessoas; ICIJ Offshore Leaks consulta só entidades.
Hunter.io devolve apenas contagens, nunca endereços.

## Segurança, auditoria e LGPD

- Toda pesquisa registra quem (`requested_by`, padrão: usuário do sistema), quando, o quê e por quê (finalidade e base legal) em `sniper_searches` e no log de atividades; exportações também são auditadas.
- Retenção: `sniper.retention_days` (padrão 90) em Configurações; pesquisas vencidas e as execuções que fizeram são apagadas ao iniciar o servidor e ao listar o histórico.
- Exclusão sob demanda: botão **Excluir** ou `DELETE /api/sniper/searches/<id>` (apaga também as execuções multifonte da pesquisa).
- Chaves: só por variável de ambiente para os provedores do Sniper; nunca retornadas pela API nem gravadas em logs (são removidas das mensagens de erro).
- O servidor continua só em loopback e sem autenticação.

## Configurar chaves de API

Defina as variáveis antes de iniciar o GARBAGE:

```sh
export SNIPER_SECURITYTRAILS_API_KEY=...
export SNIPER_GOOGLE_CSE_API_KEY=...
export SNIPER_GOOGLE_CSE_CX=...        # id do mecanismo do Programmable Search
./scripts/run.sh serve --port 8765
```

`GARBAGE_<PROVEDOR>_API_KEY` também é aceito. Para provedores antigos
(VirusTotal, AbuseIPDB, Shodan…) a variável de ambiente tem prioridade sobre a
chave salva em Configurações. Sem chave, a fonte aparece como **⚠ sem chave**
(pendente de configuração) e não é chamada.

Ferramentas de linha de comando (Sherlock, Maigret, theHarvester) são usadas
quando estão no `PATH`; senão aparecem como **⚠ ferramenta ausente**.

## Conectores

Estado em 2026-12-03: 99 conectores no registro compartilhado (7 da OSINT Investigation: `dns-hygiene`, `rpki`, `reverse-dns`, `ip-geo`, `gravatar`, `hibp-breaches`, `org-pages`; ver [OSINT_INVESTIGATION.md](OSINT_INVESTIGATION.md)). Em 2026-11-29 eram 92. Os 24 conectores
acrescentados naquela data estão em `garbage_intel/sniper/`; as fontes sem chave
novas daquela data (mempool.space, Blockscout, Blockchair, GLEIF, SEC EDGAR,
Wikidata, ICIJ, CIRCL Vulnerability-Lookup, PNCP) foram verificadas ao vivo em
2026-11-29. As fontes com
chave foram implementadas pela documentação de cada API e testadas com
respostas gravadas; **não foram executadas ao vivo sem chave**.

**Pesquisa web e notícias**

| Id | Fonte | Aceita | Requer |
| --- | --- | --- | --- |
| `brave-search` | Brave Search | topic | `SNIPER_BRAVE_API_KEY` |
| `crossref` | Crossref | topic | — |
| `exa` | Exa | topic | `SNIPER_EXA_API_KEY` |
| `gdelt-news` | GDELT news | topic | — |
| `google-cse` | Google Programmable Search | topic | `SNIPER_GOOGLE_CSE_API_KEY` |
| `hackernews` | Hacker News | topic | — |
| `openalex` | OpenAlex | topic | opcional `SNIPER_OPENALEX_API_KEY` |
| `rss-feed` | RSS/Atom feed | url | — |
| `tavily` | Tavily | topic | `SNIPER_TAVILY_API_KEY` |
| `wikipedia` | Wikipedia and Wikidata | topic | — |

**Usernames e presença pública**

| Id | Fonte | Aceita | Requer |
| --- | --- | --- | --- |
| `discord-invite` | Discord invite | discord-invite | — |
| `discord-snowflake` | Discord ID decode | discord-id | — |
| `discord-user` | Discord user | discord-id | `SNIPER_DISCORD_API_KEY` |
| `maigret` | Maigret | username | ferramenta `maigret` |
| `minecraft` | Minecraft | minecraft | — |
| `roblox-user` | Roblox user | roblox-user | — |
| `sherlock` | Sherlock | username | ferramenta `sherlock` |
| `steam` | Steam | steam | — |
| `telegram` | Telegram | telegram | — |
| `username-sites` | Username across sites | username | — |
| `username-variations` | Username variations | username | — |

**E-mail e domínio**

| Id | Fonte | Aceita | Requer |
| --- | --- | --- | --- |
| `certspotter` | Cert Spotter | domain, url | — |
| `crtsh` | Certificate Transparency (crt.sh) | domain, url, email | — |
| `dns-common-names` | Nomes comuns (DNS) | domain | — |
| `dns-doh` | DNS (DNS over HTTPS) | domain, url, email | — |
| `email-posture` | Email and domain posture | domain, email | — |
| `emailrep` | EmailRep | email | `SNIPER_EMAILREP_API_KEY` |
| `hibp` | Have I Been Pwned | email | `SNIPER_HIBP_API_KEY` |
| `hunter` | Hunter.io (contagem) | domain, email | `SNIPER_HUNTER_API_KEY` |
| `rdap` | RDAP registration data | domain, email, ipv4, ipv6, cidr, asn | — |
| `security-txt` | security.txt | domain, url | — |

**Telefone (somente offline)**

| Id | Fonte | Aceita | Requer |
| --- | --- | --- | --- |
| `br-documents` | Documentos e telefones (offline) | cpf, cnpj, phone | — |

**Infraestrutura e domínios**

| Id | Fonte | Aceita | Requer |
| --- | --- | --- | --- |
| `github` | GitHub | url | — |
| `hackertarget-hosts` | HackerTarget | domain | — |
| `mnemonic-pdns` | Histórico de DNS (Mnemonic) | ipv4, ipv6, domain | — |
| `netlas` | Netlas | ipv4, ipv6, domain | `SNIPER_NETLAS_API_KEY` |
| `otx-hosts` | AlienVault OTX (hosts) | domain, url | opcional `SNIPER_OTX_API_KEY` |
| `reverse-ip` | Domínios no mesmo IP (HackerTarget) | ipv4 | — |
| `securitytrails` | SecurityTrails | domain, url | `SNIPER_SECURITYTRAILS_API_KEY` |
| `shodan` | Shodan | ipv4, ipv6 | opcional `SNIPER_SHODAN_API_KEY` |
| `shodan-internetdb` | Shodan InternetDB | ipv4, ipv6 | — |
| `subdomain-center` | subdomain.center | domain | — |
| `theharvester` | theHarvester | domain | ferramenta `theHarvester` |
| `tls-certificate` | TLS certificate | domain, url, ipv4, ipv6 | — |
| `typosquat` | Typosquatting | domain | — |
| `urlscan` | urlscan.io | domain, ipv4, ipv6, url, sha256 | opcional `SNIPER_URLSCAN_API_KEY` |
| `web-fingerprint` | Web fingerprint | domain, url, ipv4, ipv6 | — |
| `web-surface` | Website surface | domain, url | — |

**IP, ASN e redes**

| Id | Fonte | Aceita | Requer |
| --- | --- | --- | --- |
| `cymru-asn` | Team Cymru IP-to-ASN | ipv4, ipv6, asn | — |
| `dnsbl` | Listas antispam (DNSBL) | ipv4 | — |
| `ip-lists` | Listas públicas de IP | ipv4, ipv6 | — |
| `ipinfo` | IPinfo | ipv4, ipv6 | opcional `SNIPER_IPINFO_API_KEY` |
| `peeringdb` | PeeringDB | asn | — |
| `ripestat` | RIPEstat | ipv4, ipv6, cidr, asn | — |

**Threat intelligence**

| Id | Fonte | Aceita | Requer |
| --- | --- | --- | --- |
| `abuseipdb` | AbuseIPDB | ipv4, ipv6 | `SNIPER_ABUSEIPDB_API_KEY` |
| `circl-hashlookup` | CIRCL hashlookup | md5, sha1, sha256 | — |
| `circl-vulnerability` | CIRCL Vulnerability-Lookup | cve | — |
| `cisa-kev-local` | CISA KEV (local snapshot) | cve | — |
| `first-epss` | FIRST EPSS | cve | — |
| `greynoise` | GreyNoise | ipv4 | opcional `SNIPER_GREYNOISE_API_KEY` |
| `malwarebazaar` | MalwareBazaar | md5, sha1, sha256 | `SNIPER_ABUSECH_API_KEY` |
| `misp` | MISP | domain, ipv4, ipv6, url, email, md5, sha1, sha256, cve | `SNIPER_MISP_API_KEY` |
| `nvd` | NVD | cve | opcional `SNIPER_NVD_API_KEY` |
| `opencti` | OpenCTI | domain, ipv4, ipv6, url, email, md5, sha1, sha256 | `SNIPER_OPENCTI_API_KEY` |
| `osv` | OSV.dev | cve | — |
| `otx` | AlienVault OTX | ipv4, ipv6, domain, url, md5, sha1, sha256, cve | opcional `SNIPER_OTX_API_KEY` |
| `phishing-lists` | Listas públicas de phishing | domain, url | — |
| `ransomware-live` | Vítimas de ransomware (ransomware.live) | domain, cnpj | — |
| `threatfox` | ThreatFox | ipv4, domain, url, md5, sha256 | `SNIPER_ABUSECH_API_KEY` |
| `urlhaus` | URLhaus | url, domain, ipv4, md5, sha256 | `SNIPER_ABUSECH_API_KEY` |
| `virustotal` | VirusTotal | ipv4, ipv6, domain, url, md5, sha1, sha256 | `SNIPER_VIRUSTOTAL_API_KEY` |

**Empresas (internacional)**

| Id | Fonte | Aceita | Requer |
| --- | --- | --- | --- |
| `companieshouse` | UK Companies House | organization | `SNIPER_COMPANIESHOUSE_API_KEY` |
| `gleif` | GLEIF | organization, cnpj | — |
| `icij-offshore` | ICIJ Offshore Leaks | organization | — |
| `opencorporates` | OpenCorporates | organization | `SNIPER_OPENCORPORATES_API_KEY` |
| `opensanctions` | OpenSanctions | organization | `SNIPER_OPENSANCTIONS_API_KEY` |
| `sec-edgar` | SEC EDGAR | organization | — |
| `wikidata-org` | Wikidata (organisations) | organization | — |

**Empresas (Brasil)**

| Id | Fonte | Aceita | Requer |
| --- | --- | --- | --- |
| `brasilapi-cnpj` | BrasilAPI CNPJ | cnpj | — |
| `contratos-cgu` | Contratos e pagamentos federais (CGU) | cnpj | `SNIPER_PORTALTRANSPARENCIA_API_KEY` |
| `minhareceita-cnpj` | Minha Receita | cnpj | — |
| `pncp-orgao` | PNCP (contratos do órgão) | cnpj | — |
| `registrobr-cnpj` | Registro.br | cnpj | — |
| `sancoes-cgu` | Sanções federais (CGU) | cnpj | `SNIPER_PORTALTRANSPARENCIA_API_KEY` |

**GEOINT**

| Id | Fonte | Aceita | Requer |
| --- | --- | --- | --- |
| `nominatim` | OpenStreetMap Nominatim | location | — |

**Blockchain**

| Id | Fonte | Aceita | Requer |
| --- | --- | --- | --- |
| `blockchair` | Blockchair | btc-address, eth-address | — |
| `blockscout-eth` | Blockscout (Ethereum) | eth-address | — |
| `etherscan` | Etherscan | eth-address | `SNIPER_ETHERSCAN_API_KEY` |
| `mempool-space` | mempool.space | btc-address | — |

**Arquivamento**

| Id | Fonte | Aceita | Requer |
| --- | --- | --- | --- |
| `wayback` | Internet Archive (Wayback CDX) | domain, url | — |

**Workspace local**

| Id | Fonte | Aceita | Requer |
| --- | --- | --- | --- |
| `local-structure` | Structural facts | domain, ipv4, ipv6, cidr, url, email, md5, sha1, sha256, asn | — |
| `local-workspace` | Local workspace | domain, ipv4, ipv6, cidr, url, email, md5, sha1, sha256, asn | — |

### Itens do catálogo não integrados (e por quê)

| Item | Situação |
| --- | --- |
| Twilio Lookup, NumVerify | Não integrados: telefone é tipo pessoal e o runtime proíbe conectores de rede para telefone e CPF. A validação offline (formato, região, tipo de linha) continua em `br-documents`. |
| Bing Web Search | API encerrada pela Microsoft em 2025. |
| BGPView | API fora do ar (sem resposta em 2026-11-29); RIPEstat, Team Cymru e PeeringDB cobrem ASN. |
| Google News, operadores avançados (dorks) | Sem API oficial; scraping de buscador contraria os termos. Use `topic:` (GDELT, Hacker News, Wikipedia, Crossref, OpenAlex) ou um buscador com chave (Brave, Google Programmable Search, Tavily, Exa). |
| Censys, FOFA, ZoomEye, BuiltWith | Não integrados nesta etapa; Shodan, Shodan InternetDB, Netlas, urlscan.io e o fingerprint web local cobrem o mesmo tipo de dado. |
| WhatsMyName, Blackbird, Social Analyzer | Sherlock e Maigret (CLI) e o conector `username-sites` cobrem presença pública. |
| SpiderFoot, Recon-ng, Web-Check, DNSdumpster | Ferramentas completas/servidores próprios; as consultas equivalentes (DNS, CT, subdomínios passivos, WHOIS/RDAP, cabeçalhos) já existem como conectores. |
| ExifTool, Tesseract, OCRmyPDF, Tika, OpenCV, FFmpeg, Whisper, MediaInfo | Análise de arquivos fica no módulo **Arquivos** (EXIF, OCR com Tesseract, texto de documentos); vídeo/áudio continua planejado. |
| TinEye, Forensically, Mapillary, KartaView, Sentinel Hub, NASA Earthdata, SunCalc | Sem integração automatizável sem conta/termos específicos nesta etapa. |
| HIBP | Mantido como no GARBAGE (chave paga, só nomes de vazamentos para um e-mail informado como raiz); nunca na cascata. |
| Autopsy, ALEAPP, iLEAPP, ArchiveBox, changedetection.io, Huginn | Ferramentas externas; preservação de página e monitoramento já existem no GARBAGE. |

## API

| Método e caminho | Descrição |
| --- | --- |
| `GET /api/sniper/catalog` | Tipos, categorias, mapa tipo → categorias, padrões e conectores com status |
| `GET /api/sniper/searches` | Histórico |
| `POST /api/sniper/searches` | Inicia: `value`, `purpose` (opcional; padrão "não informada"), `type`, `legal_basis`, `requested_by`, `investigation_id`, opções da cascata, `categories`, `connectors`, `async` (padrão `true`) |
| `GET /api/sniper/searches/<id>` | Estado, progresso, nós, resultados, arestas, omissões, eventos (`?raw=1` inclui dados brutos) |
| `POST /api/sniper/searches/<id>/cancel` | Cancela (corpo `{}`) |
| `POST /api/sniper/searches/<id>/promote` | `{investigation_id}`: indicadores pesquisados viram entidades e relações do caso |
| `GET /api/sniper/searches/<id>/export?format=json\|csv\|html\|pdf` | Relatório |
| `DELETE /api/sniper/searches/<id>` | Exclusão sob demanda |
| `PUT /api/intel/connectors/<id>` | `{enabled}`: liga/desliga uma fonte |
| `POST /api/intel/runs/<id>/cancel` | Cancela uma execução multifonte |

## Banco de dados

Migração 20 (`Sniper cascade searches`): `sniper_searches`, `sniper_nodes`,
`sniper_findings` (único por `search_id` + `content_hash`), `sniper_edges`,
`sniper_suppressed`, `sniper_events`, todas com `ON DELETE CASCADE` a partir da
pesquisa; e a coluna `intel_source_status.total_latency_ms` (tempo médio no
painel de conectores).

## Testes

`tests/test_sniper_connectors.py` (cada conector novo com respostas gravadas,
erros 4xx/5xx e JSON inválido, chaves por ambiente, CLI com subprocesso
simulado) e `tests/test_sniper_engine.py` (cascata, escopo, deduplicação,
política, confiança e contradição, limites, cancelamento, tempo limite,
cache, rate limit, retenção, exclusão, entidades do caso, os quatro formatos
de relatório e a API).
