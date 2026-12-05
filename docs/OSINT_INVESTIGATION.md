# OSINT Investigation

Investigação passiva de um alvo. Roda a partir da tela **Pesquisa**: escolha
uma profundidade de cascata (1 a 3) ao lado do campo de busca. "Só esta
consulta" continua sendo a pesquisa multifonte de sempre. Alvos que só a
cascata entende (`user:`, `nome:`) vão direto para ela. Os resultados abrem em
`#/osint/<id>`; a lista fica em **Pesquisa → Investigações em cascata**
(`#/osint`) e o histórico do Sniper em `#/sniper/history`. O cadastro de
pessoas com autorização fica em [PERSON_REGISTRY.md](PERSON_REGISTRY.md).

Não é um segundo motor. A cascata (domínio, URL, IP, bloco, ASN, CNPJ,
organização) é uma pesquisa do [Sniper](SNIPER.md) restrita às fontes listadas
abaixo. E-mail e nome de usuário são consultas multifonte diretas. CPF e
telefone passam só pela análise local de documentos; nome gera links; arquivos
são analisados localmente, com consulta opcional do SHA-256. Esta camada acrescenta o registro
da investigação, o formato único dos resultados, o estado de cada fonte, a
revisão de relações, a comparação entre execuções, o mapa com incerteza, as
exportações e a exclusão completa.

## Como usar

1. Digite o alvo. O tipo é detectado ao digitar e pode ser trocado no seletor.
   Prefixos aceitos: `org:`, `cnpj:`, `tel:`, `asn:`, `user:` (ou `usuario:`),
   `nome:` (ou `name:`).
2. Título e etiquetas são opcionais. A finalidade também é opcional (pela API,
   `purpose`; sem ela fica "não informada").
3. Escolha a profundidade da cascata (0 a 3) e se o cache pode ser usado.
4. Clique em **Investigar**. Os resultados parciais aparecem enquanto as fontes
   respondem; **Cancelar** interrompe as consultas pendentes.
5. **Reexecutar** roda de novo. Marque "forçar atualização" para ignorar o
   cache. A aba **Comparação** mostra o que entrou, mudou e saiu.

Pela API: `POST /api/osint/investigations` com `target` e, opcionalmente,
`purpose`, `type`, `legal_basis`, `title`, `tags`, `investigation_id`,
`options` (`max_depth`, `max_queries`, `use_cache`) e `async`.

## Tipos de alvo

| Tipo | Exemplo | O que é feito |
| --- | --- | --- |
| Domínio, URL | `example.com`, `https://example.com/x` | Cascata: DNS, RDAP, CT, subdomínios públicos, higiene de DNS, TLS, cabeçalhos, páginas institucionais, Wayback, reputação |
| IPv4, IPv6, CIDR | `192.0.2.1`, `2001:db8::1`, `198.51.100.0/24` | Cascata: RDAP, ASN, RPKI, DNS reverso, geolocalização aproximada, listas, reputação |
| ASN | `AS64500` | RDAP, RIPEstat, Team Cymru, PeeringDB |
| E-mail | `contato@example.com` | Sintaxe e classe do domínio (local), Gravatar (existência), HIBP (nome e data do incidente), MX/SPF/DMARC do domínio |
| Telefone | `+55 11 3456-7890` | Só local (fonte `br-documents`): E.164, DDD, região, tipo de linha, números de serviço |
| CPF | `183.892.067-65`, `cpf:18389206765` | Só local (fonte `br-documents`): dígitos verificadores e região fiscal de emissão. Nome, nascimento, endereço e situação cadastral não são consultados |
| CNPJ | `11.222.333/0001-81`, `12.ABC.345/01DE-35` | Cascata em fontes de empresa; links de dados abertos |
| Organização | `org:Empresa Exemplo` | Fontes de empresa e links de busca |
| Nome de usuário | `user:exemplo` | Presença em plataformas públicas, sempre "possível" |
| Nome | `nome:Empresa Exemplo` | Só links prontos (buscadores, diários oficiais, dados abertos); nada é consultado |

Recusas:

- `pessoa:` é recusado. Não há busca de pessoa física.
- Nenhuma fonte de rede aceita CPF ou telefone: o registro de conectores
  recusa esse cadastro. A cascata nunca parte de um CPF.
- Onze dígitos que podem ser CPF ou telefone ficam ambíguos até o tipo ser
  escolhido.
- Endereços privados, de documentação, CGNAT, link-local, multicast,
  loopback, blocos largos demais (IPv4 menor que /8, IPv6 menor que /19), ASNs
  privados e sufixos internos (`.local`, `.internal`, `.lan`…) recebem só
  análise local.

### CNPJ alfanumérico

O formato da Receita Federal (12 caracteres alfanuméricos e 2 dígitos
verificadores) é validado com o cálculo oficial (valor do caractere = código
ASCII − 48). Só a análise local (`br-documents`) aceita esse formato por
enquanto; as demais fontes recebem o estado "não suportado" com o motivo.

## Abas

- **Visão geral**: resultados gerais, endereços divergentes entre fontes,
  itens omitidos pela política de dados pessoais, limitações.
- **Fontes**: estado de cada fonte para cada indicador: sucesso, sem dados,
  erro, timeout, limite de requisições, sem chave, ferramenta ausente, rede ou
  contato com o alvo desligado, cancelada.
- **Infraestrutura**: DNS, certificados, TLS, cabeçalhos, ASN, RPKI, PTR,
  geolocalização e a classificação inferida (CDN, nuvem, anycast, hospedagem
  compartilhada) com a evidência usada.
- **Contatos**: e-mails e telefones publicados no site oficial, páginas
  institucionais (contato, sobre, imprensa, privacidade, segurança), perfis
  oficiais confirmados por link no site, security.txt, contato de abuso.
- **Relações**: documentadas (DNS, certificado, ASN) e inferidas (mesmo IP,
  nome parecido, fonte heurística). Uma relação inferida pode ser confirmada ou
  rejeitada, com nota; cada decisão fica no histórico. Rejeitadas saem do grafo.
- **Grafo**: SVG leve com até 150 nós, zoom, teclado (Tab e Enter) e evidência
  de cada nó e ligação.
- **Mapa**: lista em texto sempre; mapa de ruas só ao clicar, com o círculo de
  incerteza. Geolocalização de IP indica a rede, não pessoas. Endereço de
  empresário individual ou MEI não vai ao mapa.
- **Arquivos**: hashes (MD5, SHA-1, SHA-256) e metadados de arquivos enviados
  pelo analista (até 4 MiB). O conteúdo não é guardado.
- **Comparação**: novos, alterados e removidos entre as duas últimas execuções.
- **Notas e linha do tempo**: notas, etiquetas e todos os eventos.

## Formato de resultado

Cada item traz `subject` (indicador de onde veio), `type`, `value`, `status`,
`confidence`, `sources` (fonte, URL, data UTC, se veio do cache), `collected_at`
e `details`. Itens iguais vindos de fontes diferentes são unidos, mantendo
todas as fontes.

| Situação | Quando |
| --- | --- |
| confirmado | fonte primária (DNS, RDAP, registro oficial) |
| estimado | geolocalização, região do DDD |
| inferido | heurística, nome de usuário, nome parecido, classificação de infraestrutura |
| não verificado | demais casos |

O CPF pesquisado aparece como foi digitado; qualquer outro CPF que apareça em
texto de fonte é mascarado.

## Fontes por módulo sem rede

- **Telefone** e **CPF**: `br-documents` (análise local).
- **Links de busca**: DuckDuckGo, Google, Bing, Querido Diário, Diário
  Oficial da União, Portal da Transparência e, para CNPJ, Minha Receita,
  BrasilAPI e o comprovante da Receita. São links prontos; nada é consultado.
- **Arquivos**: hashes MD5, SHA-1, SHA-256, TLSH e ssdeep, metadados EXIF,
  PDF e Office, formato pelo conteúdo. Com a opção marcada, o SHA-256 (nunca o
  arquivo) é consultado em CIRCL hashlookup, MalwareBazaar, VirusTotal, OTX e
  ThreatFox.

## Fontes novas

| Fonte | Conector | Chave | Observação |
| --- | --- | --- | --- |
| DNS por HTTPS (Cloudflare) | `dns-hygiene` | não | SOA, DNS curinga por rótulo aleatório, CNAME órfão (NXDOMAIN no destino) |
| RIPEstat | `rpki` | não | Estado RPKI do par prefixo/ASN |
| DNS por HTTPS | `reverse-dns` | não | PTR |
| RIPEstat (GeoLite) | `ip-geo` | não | País e cidade, raio de 1000 km (país) ou 100 km (cidade) |
| Gravatar | `gravatar` | não | Só existência, consulta pelo hash SHA-256 do endereço |
| Have I Been Pwned | `hibp-breaches` | `GARBAGE_HIBP_API_KEY` | Só nome e data do incidente |
| Site do alvo | `org-pages` | não | Página inicial e até 2 páginas do mesmo host; exige contato com o alvo ligado |

As demais fontes são as já existentes no runtime multifonte. A lista completa,
com a disponibilidade de cada uma, aparece no formulário e em
`GET /api/osint/catalog`.

## Chaves opcionais

Todas vêm de variáveis de ambiente (ou do cofre local em Configurações). Sem
chave, a fonte aparece como "sem chave" e as outras continuam.

| Variável | Fonte | Sem a chave |
| --- | --- | --- |
| `GARBAGE_HIBP_API_KEY` | Have I Been Pwned (incidentes por e-mail) | sem chave |
| `GARBAGE_VIRUSTOTAL_API_KEY` | VirusTotal | sem chave |
| `GARBAGE_ABUSEIPDB_API_KEY` | AbuseIPDB | sem chave |
| `GARBAGE_SECURITYTRAILS_API_KEY` | SecurityTrails | sem chave |
| `GARBAGE_ABUSECH_API_KEY` | URLhaus e ThreatFox | sem chave |
| `GARBAGE_PORTALTRANSPARENCIA_API_KEY` | Sanções (CEIS/CNEP) e contratos da CGU | sem chave |
| `GARBAGE_OPENCORPORATES_API_KEY`, `GARBAGE_COMPANIESHOUSE_API_KEY`, `GARBAGE_OPENSANCTIONS_API_KEY` | Fontes de empresa | sem chave |
| `GARBAGE_OTX_API_KEY`, `GARBAGE_URLSCAN_API_KEY`, `GARBAGE_IPINFO_API_KEY`, `GARBAGE_GREYNOISE_API_KEY` | OTX, urlscan.io, IPinfo, GreyNoise | funcionam sem chave, com limite menor |

Cada variável também aceita o prefixo `SNIPER_` (por exemplo
`SNIPER_HIBP_API_KEY`). O nome exato de cada variável aparece no formulário, ao lado da fonte. Ver
também [SNIPER.md](SNIPER.md#configurar-chaves-de-api).

## Configuração

- `intel.allow_network` (Configurações): fontes de rede. Ligado por padrão.
- `intel.allow_target_contact`: fontes que acessam o próprio alvo (TLS,
  cabeçalhos, páginas institucionais). Desligado por padrão.
- O modo offline bloqueia toda saída.

## Privacidade e segurança

- Só coleta passiva em fontes públicas e APIs permitidas, respeitando limite
  de requisições (token bucket por fonte) e cache.
- Sem varredura de portas, força bruta, transferência de zona, exploração,
  dicionário de subdomínios, contorno de login, CAPTCHA ou paywall.
- Sem bases vazadas, stealer logs, dumps de credenciais, data brokers ou busca
  reversa de dados pessoais. O HIBP devolve só o nome do incidente.
- Toda requisição passa por `net.fetch` (proteção contra SSRF: DNS fixado,
  redirecionamentos revalidados, limites de bytes e tempo).
- O servidor só escuta em 127.0.0.1, confere Host e Origin e exige JSON.
- Todo conteúdo externo entra na página como texto; links só abrem `http` e
  `https`.
- O CSV neutraliza fórmulas (`=`, `+`, `-`, `@`, tab, CR). O HTML de
  impressão escapa todo valor.
- Valores digitados vão no corpo da requisição, nunca na URL, para não
  aparecerem no log.
- **Excluir** apaga a investigação, as execuções, as pesquisas Sniper e
  multifonte que ela criou, o cache dessas consultas, arquivos, notas e
  decisões. No registro de atividades fica só que algo foi excluído.

## Limitações

- Geolocalização de IP vem do GeoLite e indica a rede. Anycast e espaço
  desconhecido não recebem ponto.
- IP compartilhado, mesma CDN ou mesmo ASN não provam mesma organização.
- Subdomínio de certificado não está necessariamente ativo.
- DKIM é testado só em seletores comuns.
- MX válido não prova que a caixa exista; SMTP não é testado.
- Nome de usuário igual não prova identidade.
- Região do DDD não é a localização do aparelho, e a faixa não confirma a
  operadora por causa da portabilidade.
- CNPJ alfanumérico: só validação local até as fontes aceitarem o formato.
