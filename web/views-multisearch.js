"use strict";

/* Multi-source intelligence: one artifact, every compatible connector. */

(function () {
  const G = window.GARBAGE;
  const {
    el, api, toast, panel, badge, table, loadingBlock,
    formatDate, shortId, go, state,
  } = G;

  const CONNECTOR_TEXT = {
    "local-structure": ["Fatos estruturais", "Sintaxe, forma canônica e fatos estruturais do artefato. Nada sai da máquina."],
    "local-workspace": ["Workspace local", "Correspondências exatas em entidades, evidências, análises de arquivos e no índice de indicadores."],
    "cisa-kev-local": ["CISA KEV (snapshot local)", "Indica se a CVE está no catálogo KEV salvo localmente. Atualize o catálogo na tela CISA KEV."],
    "dns-doh": ["DNS (DNS over HTTPS)", "Registros A, AAAA, CNAME, MX, NS, TXT, CAA, SPF e DMARC pelo resolvedor público da Cloudflare. O resolvedor vê o nome consultado."],
    "cymru-asn": ["Team Cymru IP→ASN", "ASN de origem, prefixo anunciado, país, registro e nome do AS de um IP ou ASN."],
    rdap: ["RDAP (dados de registro)", "Status, datas, servidores de nome, faixas e contatos de organização (registrar, abuse). Dados pessoais de titulares não são guardados."],
    crtsh: ["Certificate Transparency (crt.sh)", "Nomes em certificados não expirados do domínio e subdomínios, com emissores."],
    wayback: ["Internet Archive (Wayback)", "Capturas arquivadas distintas de um domínio ou URL, com datas e status."],
    "first-epss": ["FIRST EPSS", "Probabilidade e percentil de exploração (EPSS) de uma CVE."],
    "tls-certificate": ["Certificado TLS", "Um handshake TLS na porta 443 do alvo: confiança, protocolo, titular, emissor, validade, SANs, chave, fingerprints e pin SPKI."],
    github: ["GitHub", "Metadados públicos de uma organização (site, repositórios) ou de um repositório a partir de uma URL do github.com. Contas pessoais não são coletadas."],
    typosquat: ["Typosquatting", "Gera erros de digitação, caracteres parecidos, bits trocados e outros TLDs do domínio e pergunta a um resolvedor DNS-over-HTTPS quais existem. Nunca contata as variações."],
    "security-txt": ["security.txt", "O arquivo RFC 9116 que a organização publica: contatos de segurança, política, chave, validade e assinatura. Um GET HTTPS ao servidor do alvo."],
    "web-fingerprint": ["Impressão digital web", "Um GET HTTPS da página do alvo (e do favicon): status, redirecionamentos, cabeçalhos de segurança, cookies, título, tecnologias e hash do favicon."],
    "shodan-internetdb": ["Shodan InternetDB", "Portas abertas, nomes, CPEs, tags e CVEs que as varreduras do Shodan registraram para um IP."],
    ripestat: ["RIPEstat", "ASN de origem, titular do AS, prefixos anunciados e contato de abuso, pelo RIPE NCC."],
    peeringdb: ["PeeringDB", "Operador, tipo de rede, perfil de tráfego e presença em pontos de troca de um ASN."],
    ipinfo: ["IPinfo", "Dono da rede, nome reverso e localização aproximada da rede de um IP."],
    "circl-hashlookup": ["CIRCL hashlookup", "Diz se o hash pertence a software conhecido e distribuído (NSRL e outras bases)."],
    urlscan: ["urlscan.io", "Varreduras públicas de páginas que são ou carregam este domínio, IP, URL ou arquivo."],
    certspotter: ["Cert Spotter", "Certificados emitidos para o domínio e subdomínios, pelo Certificate Transparency."],
    nvd: ["NVD (NIST)", "Registro da CVE: descrição, CVSS, CWE e referências."],
    osv: ["OSV.dev", "Pacotes de código aberto e versões afetadas pela vulnerabilidade, com as correções."],
    virustotal: ["VirusTotal", "Detecções dos motores, rótulo de ameaça, tags e contexto de IPs, domínios, URLs e arquivos."],
    abuseipdb: ["AbuseIPDB", "Denúncias de abuso da comunidade e pontuação de confiança de um IP em 90 dias."],
    greynoise: ["GreyNoise", "Se o IP faz varredura em massa da internet ou é um serviço benigno conhecido."],
    otx: ["AlienVault OTX", "Relatos de ameaça da comunidade (pulses), famílias de malware e técnicas ATT&CK."],
    shodan: ["Shodan", "Serviços, banners, produtos, nomes TLS e CVEs inferidas de um IP."],
    urlhaus: ["URLhaus", "URLs de distribuição de malware ligadas a uma URL, host ou hash de payload."],
    threatfox: ["ThreatFox", "Indicadores de comprometimento ligados a famílias de malware e infraestrutura de botnets."],
    malwarebazaar: ["MalwareBazaar", "Registro de amostra de malware: família, tipo, entrega e hashes de semelhança."],
    "br-documents": ["Documentos e telefones", "Dígitos verificadores de CPF e CNPJ, região fiscal, país, DDD e tipo de linha. Offline; não busca o dono."],
    "brasilapi-cnpj": ["BrasilAPI CNPJ", "Cadastro público da Receita Federal: razão social, situação, atividades, endereço, porte e capital. Sem nomes de sócios."],
    "minhareceita-cnpj": ["Minha Receita", "O mesmo cadastro público da Receita Federal por outro espelho. Sem nomes de sócios."],
    "ransomware-live": ["Vítimas de ransomware (ransomware.live)", "Se a organização aparece como vítima em sites de vazamento de grupos de ransomware. Cada post é a alegação do grupo."],
    "phishing-lists": ["Listas públicas de phishing", "OpenPhish, Phishing Army, Block List Project e Phishing.Database, baixadas inteiras e conferidas aqui; o domínio não é enviado."],
    misp: ["MISP", "Eventos do seu MISP que contêm o valor."],
    opencti: ["OpenCTI", "Observáveis do seu OpenCTI com o valor: pontuação, etiquetas, indicadores e relatórios."],
    "reverse-ip": ["Domínios no mesmo IP (HackerTarget)", "Domínios cujo DNS aponta para o IP hoje (50 consultas grátis por dia)."],
    "mnemonic-pdns": ["Histórico de DNS (Mnemonic)", "Para onde um domínio ou IP já apontou, com a primeira e a última vez vistos."],
    "ip-lists": ["Listas públicas de IP", "Saída Tor, botnets do Feodo Tracker, Spamhaus DROP e faixas da AWS, Google Cloud, Cloudflare e Fastly. As listas são baixadas inteiras; o IP não é enviado."],
    "dnsbl": ["Listas antispam (DNSBL)", "Sete listas de spam e abuso consultadas pelo DNS público."],
    "hackertarget-hosts": ["HackerTarget", "Hosts do domínio e o IP de cada um, das bases de DNS da HackerTarget (50 consultas grátis por dia)."],
    "otx-hosts": ["AlienVault OTX (hosts)", "Hosts e URLs do domínio vistos pela comunidade OTX."],
    "subdomain-center": ["subdomain.center", "Subdomínios reunidos de bases públicas."],
    "dns-common-names": ["Nomes comuns (DNS)", "Confere se uns cinquenta nomes comuns (www, mail, vpn, api, dev…) existem no domínio, pelo DNS público."],
    "registrobr-cnpj": ["Registro.br", "Quantos domínios .br, blocos de IP e AS estão em nome do CNPJ, e os sites prováveis confirmados pelo titular. Contatos não são lidos."],
    "contratos-cgu": ["Contratos e pagamentos federais (CGU)", "Contratos do governo federal com a empresa e os maiores pagamentos dos últimos dois anos. Usa a mesma chave gratuita."],
    "sancoes-cgu": ["Sanções federais (CGU)", "CEIS, CNEP, CEPIM e acordos de leniência no Portal da Transparência. Precisa de uma chave gratuita."],
    nominatim: ["OpenStreetMap", "Endereço para coordenadas ou coordenadas para endereço, com dados do OpenStreetMap."],
    "discord-snowflake": ["Discord: data do ID", "Data de criação embutida num ID do Discord. Nada sai da máquina."],
    "discord-user": ["Discord: usuário", "Perfil público de um usuário pelo ID: nome, nome de exibição, avatar, banner, insígnias e tag de servidor. Exige um token de bot seu."],
    "discord-invite": ["Discord: convite", "Servidor por trás de um convite: nome, ID, data de criação, descrição, recursos, membros e online, quem convidou e validade."],
    "roblox-user": ["Roblox", "Perfil público por ID ou nome: nomes, criação, banimento, descrição, amigos e seguidores, grupos e cargos, nomes anteriores e avatar."],
    "username-sites": ["Username em 17 sites", "Se o nome existe em GitHub, GitLab, Chess.com, Lichess, Hacker News, DEV, Docker Hub, npm, PyPI, Keybase, Codeberg, Minecraft, Steam, Bluesky, Mastodon, Hugging Face e Launchpad, com o link do perfil."],
    "username-variations": ["Variações de username", "Forma normalizada, traços estruturais e grafias parecidas para pesquisar em seguida. Nada sai da máquina."],
    minecraft: ["Minecraft", "Perfil Java Edition por nome: UUID, skin e capa pela API pública da Mojang."],
    steam: ["Steam", "Perfil público da Steam Community: nome, SteamID64, membro desde, privacidade, banimentos VAC e de troca e avatar. Nome real e localização não são guardados."],
    telegram: ["Telegram", "Prévia pública do t.me de usuário, bot, grupo ou canal: nome, descrição, membros ou inscritos e foto."],
    hibp: ["Have I Been Pwned", "Vazamentos em que um e-mail apareceu: nome, data, tamanho e tipos de dado expostos. Exige sua chave do HIBP; nunca traz os dados vazados."],
    "email-posture": ["Postura de e-mail e domínio", "Nota de SPF, DMARC, DKIM, DNSSEC, MTA-STS, TLS-RPT, BIMI e CAA pelo DNS público, provedor de e-mail e domínio descartável."],
    "gdelt-news": ["GDELT (notícias)", "Notícias do mundo todo dos últimos três meses que citam os termos, das mais recentes para as mais antigas, com domínio, idioma e país da fonte."],
    hackernews: ["Hacker News", "Discussões no Hacker News sobre os termos, com pontos, comentários e link da thread."],
    wikipedia: ["Wikipedia e Wikidata", "Artigos da Wikipedia (português e inglês) e entidades do Wikidata que correspondem aos termos."],
    crossref: ["Crossref", "Trabalhos acadêmicos sobre os termos: título, DOI, ano, autores e periódico."],
    openalex: ["OpenAlex", "Pesquisas sobre os termos com ano, DOI, citações, autores e periódico. A chave opcional aumenta a cota diária."],
    "rss-feed": ["Feed RSS/Atom", "Lê um feed a partir da URL https: título e itens mais recentes com links, datas e resumos. Contata o servidor do feed."],
    "web-surface": ["Superfície do site", "Página inicial, robots.txt, sitemap e manifest: caminhos bloqueados e sensíveis, seções do sitemap, SEO e Open Graph, canonical, hreflang, pontos fracos da CSP, conteúdo misto, hosts externos e hash do texto para monitoramento. Contata o servidor do alvo."],
  };

  const RESULT_LABELS = {
    fact: "Fato", warning: "Aviso", notice: "Aviso", entity: "Entidade", evidence: "Evidência",
    "file-analysis": "Análise de arquivo", indicator: "Indicador", "co-occurrence": "Coocorrência",
    lookalike: "Domínio semelhante", "dns-a": "DNS A", "dns-aaaa": "DNS AAAA", "dns-cname": "DNS CNAME",
    "dns-mx": "DNS MX", "dns-ns": "DNS NS", "dns-txt": "DNS TXT", "dns-caa": "DNS CAA",
    "dns-dmarc": "DMARC", asn: "ASN", "as-name": "Nome do AS", "rdap-handle": "Handle RDAP",
    "rdap-name": "Nome no registro", "rdap-status": "Status no registro", "rdap-event": "Evento de registro",
    nameserver: "Servidor de nomes", organization: "Organização", "abuse-contact": "Contato de abuso",
    "ip-range": "Faixa de IP", cidr: "CIDR", "asn-range": "Faixa de ASN", dnssec: "DNSSEC",
    "ct-name": "Nome em certificado", "ct-issuer": "Emissor de certificado",
    "archive-summary": "Resumo do arquivo", "archive-capture": "Captura arquivada",
    epss: "EPSS", "kev-entry": "Entrada KEV",
    "tls-trust": "Confiança TLS", "cert-subject": "Titular do certificado", "cert-issuer": "Emissor",
    "cert-validity": "Validade", "cert-key": "Chave pública", "cert-sha256": "SHA-256 do certificado",
    "cert-spki": "Pin SPKI", "cert-san": "Nome alternativo (SAN)", "cert-san-ip": "IP no SAN",
    "cert-extensions": "Extensões", "http-response": "Resposta HTTP", "http-redirect": "Redirecionamento",
    "security-header": "Cabeçalho de segurança", "missing-header": "Cabeçalho ausente",
    "disclosure-header": "Cabeçalho que expõe software", cookie: "Cookie", "page-title": "Título da página",
    "page-meta": "Meta da página", technology: "Tecnologia", favicon: "Hash do favicon (mmh3)",
    "open-port": "Porta aberta", hostname: "Nome de host", cpe: "CPE", tag: "Tag", cve: "CVE",
    "origin-asn": "ASN de origem", "as-holder": "Titular do AS", "announced-prefix": "Prefixo anunciado",
    routing: "Roteamento", "network-operator": "Operador de rede", "network-owner": "Dono da rede",
    geolocation: "Localização", "known-file": "Arquivo conhecido", scan: "Varredura urlscan",
    subdomain: "Subdomínio", certificate: "Certificado", "cve-record": "Registro da CVE",
    reference: "Referência", "affected-package": "Pacote afetado", alias: "Identificador alternativo",
    verdict: "Veredito dos motores", "threat-label": "Rótulo de ameaça", category: "Categoria",
    file: "Arquivo", "dns-record": "Registro DNS", "final-url": "URL final", "abuse-score": "Pontuação de abuso",
    "internet-noise": "Ruído na internet", "pulse-count": "Relatos (pulses)", pulse: "Relato (pulse)",
    "malware-family": "Família de malware", "attack-technique": "Técnica ATT&CK", host: "Host",
    service: "Serviço", payload: "Payload", "malicious-url": "URL maliciosa", ioc: "IOC", sample: "Amostra",
    "github-org": "Organização no GitHub", website: "Site", repository: "Repositório", "repo-homepage": "Site do repositório",
    "fork-of": "Fork de", "owner-type": "Tipo do dono", "security-txt": "security.txt",
    "security-contact-email": "Contato de segurança (e-mail)", "security-contact-url": "Contato de segurança (URL)",
    "security-contact": "Contato de segurança", "security-policy": "Política de divulgação",
    "security-encryption": "Chave de criptografia", "security-acknowledgments": "Agradecimentos",
    "security-hiring": "Vagas de segurança", "security-csaf": "CSAF",
    typosquat: "Variação existente", "typosquat-summary": "Resumo de typosquatting",
    validity: "Validade", "fiscal-region": "Região fiscal", establishment: "Estabelecimento", formatted: "Formato",
    country: "País", "phone-region": "DDD", "line-type": "Tipo de linha", "check-digits": "Dígitos verificadores", "registrobr-holder": "Registro.br", "company-domain": "Site da empresa", sanction: "Sanção", "sanction-check": "Sanções", "observed-url": "URL vista", "misp-event": "Evento no MISP", "phishing-listed": "Lista de phishing", "ransomware-victim": "Vítima de ransomware", "ransomware-mention": "Citado em post de ransomware", "ransomware-check": "Ransomware", "phishing-under": "Nomes listados abaixo", "phishing-check": "Listas de phishing", "opencti-observable": "Observável no OpenCTI", "opencti-report": "Relatório no OpenCTI", "cohosted-domain": "Domínio no mesmo IP", "pdns-name": "Nome no histórico", "pdns-answer": "Resposta no histórico",
    "tor-exit": "Saída Tor", "botnet-c2": "Botnet", "drop-listed": "Spamhaus DROP", "cloud-range": "Nuvem ou CDN", "lists-checked": "Listas conferidas",
    blocklist: "Lista antispam", "blocklist-check": "Listas antispam", contract: "Contrato federal", "contracts-summary": "Contratos federais", payment: "Pagamento federal", "payments-summary": "Pagamentos federais",
    "phone-format": "Formato para discar", state: "Estado", service: "Serviço", "phone-suggestion": "Com o 9", "trade-name": "Nome fantasia",
    "registration-status": "Situação cadastral", founded: "Início das atividades", "main-activity": "Atividade principal",
    "secondary-activity": "Atividade secundária", "legal-nature": "Natureza jurídica", "company-size": "Porte",
    "share-capital": "Capital social", address: "Endereço", "company-phone": "Telefone da empresa",
    partners: "Sócios", "tax-regime": "Regime tributário", coordinates: "Coordenadas",
    "created-at": "Criado em", username: "Nome de usuário", avatar: "Avatar", banner: "Banner",
    "accent-color": "Cor de destaque", badge: "Insígnia", "server-tag": "Tag de servidor", account: "Conta",
    server: "Servidor", "server-feature": "Recurso do servidor", "server-icon": "Ícone do servidor",
    "member-count": "Membros", "invite-channel": "Canal do convite", inviter: "Quem convidou",
    "invite-expires": "Validade do convite", invite: "Convite", "user-id": "ID do usuário", banned: "Banido",
    description: "Descrição", "friends-count": "Amigos", "followers-count": "Seguidores",
    "following-count": "Seguindo", group: "Grupo", "previous-username": "Nome anterior",
    "site-unknown": "Site sem resposta clara", "telegram-name": "Nome no Telegram", handle: "Identificador",
    breach: "Vazamento", "username-analysis": "Análise do username", variation: "Variação", skin: "Skin",
    cape: "Capa", "steam-id64": "SteamID64", "persona-name": "Nome na Steam", "custom-url": "URL personalizada",
    "member-since": "Membro desde", privacy: "Privacidade", "vac-banned": "Banido por VAC",
    "trade-ban": "Banimento de troca", "limited-account": "Conta limitada", headline: "Título",
    "posture-score": "Nota de postura", "posture-check": "Verificação", "mail-provider": "Provedor de e-mail",
    "disposable-domain": "Domínio descartável", "robots-txt": "robots.txt", "robots-disallow": "Caminho bloqueado",
    sitemap: "Sitemap", "sitemap-notable": "URL sensível no sitemap", canonical: "Canonical",
    "seo-meta": "Meta de SEO", "social-meta": "Meta social (Open Graph)", "seo-missing": "Meta ausente",
    hreflang: "Idioma alternativo", "page-links": "Links da página", "mixed-content": "Conteúdo misto",
    "news-article": "Notícia", discussion: "Discussão", "encyclopedia-article": "Artigo de enciclopédia",
    "wikidata-entity": "Entidade do Wikidata", publication: "Publicação", feed: "Feed", "feed-item": "Item do feed",
    csp: "Content-Security-Policy", "page-text-hash": "Hash do texto da página", "web-manifest": "Manifest do app",
  };

  const DATA_LABELS = {
    label: "", record: "registro", name: "nome", policy: "política", null_mx: "MX nulo",
    prefix: "prefixo", country: "país", registry: "registro", allocated: "alocação", asn: "ASN",
    object: "objeto", action: "ação", role: "papel", type: "tipo", certificates: "certificados",
    first_seen: "primeira vez", last_seen: "última vez", wildcard: "curinga", first: "primeira",
    last: "última", limited_to: "limite", timestamp: "data", status: "status", mimetype: "tipo MIME",
    digest: "digest", percentile: "percentil", date: "data", model_version: "modelo",
    vendor_project: "fornecedor", product: "produto", vulnerability_name: "vulnerabilidade",
    date_added: "incluída em", due_date: "prazo", ransomware_use: "uso em ransomware",
    meaning: "", origin_count: "origens", verification_status: "verificação", count: "ocorrências",
    entity_type: "categoria", identifier: "identificador", sha256: "SHA-256", format: "formato",
    integrity_status: "integridade", distance: "distância", reason: "motivo",
    error: "erro", protocol: "protocolo", cipher: "cifra", address: "endereço",
    hostname_match: "nome confere", cn: "CN", organization: "organização", self_issued: "autoassinado",
    days_remaining: "dias restantes", validity_days: "validade (dias)", expired: "expirado",
    not_yet_valid: "ainda não válido", curve: "curva", signature: "assinatura",
    weak_signature: "assinatura fraca", sha1: "SHA-1", serial: "serial", pin: "",
    sct_embedded: "SCT embutido", ca: "CA", ocsp: "OCSP", extended_key_usage: "uso estendido",
    final_url: "URL final", redirects: "redirecionamentos", content_type: "tipo", bytes: "bytes",
    value: "valor", header: "cabeçalho", secure: "Secure", httponly: "HttpOnly", samesite: "SameSite",
    category: "categoria", version: "versão", evidence: "evidência", algorithm: "algoritmo",
    md5: "MD5", url: "URL",
    source: "fonte", holder: "titular", announced: "anunciado", registry_block: "bloco no registro",
    website: "site", scope: "alcance", traffic_ratio: "tráfego", ix_count: "pontos de troca",
    facility_count: "data centers", irr_as_set: "AS-SET", anycast: "anycast", coordinates: "coordenadas",
    timezone: "fuso", source_set: "base", product_version: "versão", size_bytes: "tamanho",
    trust: "confiança", known_malicious: "malicioso conhecido", scanned_at: "varrido em",
    relation: "relação", page_domain: "domínio da página", page_ip: "IP da página", asn_name: "nome do AS",
    server: "servidor", title: "título", tls_issuer: "emissor TLS", domain_age_days: "idade do domínio (dias)",
    verdict_malicious: "veredito malicioso", report: "relatório", screenshot: "captura",
    not_before: "válido desde", not_after: "válido até", revoked: "revogado", spki_sha256: "SPKI SHA-256",
    names: "nomes", description: "descrição", published: "publicada", modified: "alterada", cvss: "CVSS",
    cwe: "CWE", kev_due_date: "prazo KEV", tags: "tags", fixed_in: "corrigido em", purl: "purl",
    versions_listed: "versões listadas", malicious: "malicioso", suspicious: "suspeito",
    harmless: "inofensivo", undetected: "não detectado", timeout: "sem resposta", reputation: "reputação",
    last_analysis: "última análise", categories: "categorias", first_submission: "primeiro envio",
    ssdeep: "ssdeep", tlsh: "TLSH", network: "rede", reports_90d: "denúncias (90 dias)",
    distinct_reporters: "denunciantes", last_reported: "última denúncia", usage_type: "uso", isp: "provedor",
    domain: "domínio", tor_exit: "saída Tor", allow_listed: "na lista de permissões",
    scanning_internet: "varre a internet", known_benign_service: "serviço benigno conhecido",
    created: "criado", adversary: "adversário", tlp: "TLP", references: "referências", link: "link",
    os: "sistema", last_update: "atualizado", ports: "portas", module: "módulo", cpe: "CPE",
    http_title: "título HTTP", http_server: "servidor HTTP", tls_subject_cn: "CN do TLS", seen: "visto em",
    file_type: "tipo de arquivo", url_count: "URLs", threat: "ameaça", threat_type: "tipo de ameaça",
    malware: "malware", aliases: "outros nomes", confidence: "confiança", file_name: "nome do arquivo",
    mime: "MIME", delivery: "entrega", imphash: "imphash",
    full_name: "nome completo", language: "linguagem", stars: "estrelas", forks: "forks", created_at: "criado em",
    pushed_at: "último push", archived: "arquivado", fork: "fork", license: "licença", topics: "tópicos",
    location: "local", public_repos: "repositórios públicos", verified: "verificada", email: "e-mail",
    repository: "repositório", owner: "dono", expires: "expira", signed: "assinado", canonical: "canônico",
    preferred_languages: "idiomas", missing_expires: "sem Expires",
    kind: "técnica", nameservers: "servidores de nomes", generated: "geradas", checked: "checadas",
    existing: "existentes", unanswered: "sem resposta", engine: "motor",
  };

  const STATUS_TEXT = {
    ok: ["Com resultados", "success"],
    empty: ["Sem resultados", "neutral"],
    error: ["Erro", "danger"],
    "rate-limited": ["Limite de taxa", "warning"],
    "network-disabled": ["Rede desativada", "warning"],
    "target-contact-disabled": ["Contato com o alvo desativado", "warning"],
    "key-missing": ["Sem chave", "neutral"],
    "module-disabled": ["Módulo desativado", "warning"],
    pending: ["Consultando…", "neutral"],
    unsupported: ["Não se aplica", "neutral"],
    ready: ["Pronto", "success"],
  };

  /* Phone mentions: quoted-text search of the number across public
     sources, via POST /api/intel/phone-mentions. Runs once per value,
     only after the main run finishes, and only for phone artifacts.
     It never identifies the line owner: it only shows where the quoted
     number was cited (title/URL/snippet) or "Sem ocorrência". */
  const PHONE_MENTION_SOURCES = [
    "qwant", "grep.app", "bluesky", "temphone", "brave-search", "crossref",
    "exa", "gdelt-news", "google-cse", "hackernews", "openalex", "tavily", "wikipedia",
  ];
  const PHONE_MENTION_NAMES = {
    qwant: "Qwant",
    "grep.app": "grep.app",
    bluesky: "Bluesky",
    temphone: "TemPhone",
    "brave-search": "Brave Search",
    crossref: "Crossref",
    exa: "Exa",
    "gdelt-news": "GDELT (notícias)",
    "google-cse": "Google (busca personalizada)",
    hackernews: "Hacker News",
    openalex: "OpenAlex",
    tavily: "Tavily",
    wikipedia: "Wikipedia",
  };

  const TYPE_LABELS = {
    domain: "Domínio", ipv4: "IPv4", ipv6: "IPv6", cidr: "CIDR", url: "URL", email: "E-mail",
    md5: "MD5", sha1: "SHA-1", sha256: "SHA-256", asn: "ASN", cve: "CVE",
    cnpj: "CNPJ", cpf: "CPF", phone: "Telefone", location: "Local",
    "discord-id": "ID do Discord", "discord-invite": "Convite do Discord", "roblox-user": "Roblox",
    username: "Username", telegram: "Telegram", minecraft: "Minecraft", steam: "Steam", topic: "Tema",
  };

  /* Which findings can become a shared entity, and as which category. */
  const ENTITY_FROM_RESULT = {
    "dns-a": "ipv4", "dns-aaaa": "ipv6", "dns-ns": "domain", "dns-cname": "domain",
    "dns-mx": "domain", nameserver: "domain", "ct-name": "domain", organization: "organization",
    "abuse-contact": "email", "archive-capture": "url", lookalike: "domain",
    "cert-san": "domain", "http-redirect": "url", hostname: "domain", subdomain: "domain",
    "as-holder": "organization", "network-owner": "organization", "network-operator": "organization",
    "malicious-url": "url", "final-url": "url",
  };

  const PIVOTABLE = new Set([
    "dns-a", "dns-aaaa", "dns-ns", "dns-cname", "dns-mx", "nameserver", "ct-name",
    "asn", "cidr", "abuse-contact", "lookalike", "co-occurrence", "indicator", "cert-san",
    "cert-san-ip", "http-redirect", "hostname", "origin-asn", "announced-prefix", "subdomain",
    "malicious-url", "final-url", "ioc", "cve", "variation", "inviter",
  ]);

  const PROVIDER_NOTE = {
    virustotal: "Obrigatória. Chaves gratuitas: 4 consultas por minuto e 500 por dia.",
    abuseipdb: "Obrigatória. Chaves gratuitas: 1.000 consultas por dia.",
    abusech: "Obrigatória. Uma Auth-Key serve para URLhaus, ThreatFox e MalwareBazaar.",
    greynoise: "Opcional: a consulta funciona sem chave, com limite menor.",
    otx: "Opcional: a consulta de indicadores funciona sem chave.",
    shodan: "Opcional: a consulta de host funciona sem chave; com chave segue os limites do seu plano.",
    urlscan: "Opcional: a busca funciona sem chave, com limite menor.",
    nvd: "Opcional: aumenta o limite de 5 para 50 consultas a cada 30 s.",
    ipinfo: "Opcional: sem token, o limite anônimo é menor.",
    discord: "Obrigatório para o perfil de usuário. Crie um bot no Developer Portal e cole o token dele.",
    ai: "Para o assistente e o Investigador IA em endpoints com chave (OpenRouter, OpenAI, Anthropic…). Servidores locais como Ollama não precisam.",
    openalex: "Opcional: sem chave, as buscas dividem uma cota diária gratuita pequena por IP.",
    hibp: "Obrigatória e paga. Mostra só em quais vazamentos o e-mail apareceu.",
  };

  function button(label, onClick, options = {}) {
    return el(
      "button",
      {
        class: `button ${options.variant || "button-secondary"} button-small`,
        type: "button",
        disabled: Boolean(options.disabled),
        "aria-label": options.ariaLabel || null,
        onClick,
      },
      label,
    );
  }

  function connectorName(id, fallback) {
    return CONNECTOR_TEXT[id]?.[0] || fallback || id;
  }

  function connectorDescription(id, fallback) {
    return CONNECTOR_TEXT[id]?.[1] || fallback || "";
  }

  function statusBadgeFor(status) {
    const [label, tone] = STATUS_TEXT[status] || [status, "neutral"];
    return badge(label, tone);
  }

  /* Normalise a finding value into something the detector and entity
     registry accept (MX priority, wildcard prefix, trailing dot). */
  function cleanValue(item) {
    let value = String(item.value || "").trim();
    if (item.result_type === "dns-mx") value = value.split(/\s+/).pop() || "";
    if (item.result_type === "ct-name") value = value.replace(/^\*\./, "");
    if (item.result_type === "variation" && item.data?.query) return item.data.query;
    if (item.result_type === "inviter") return `discord:${item.data?.user_id || ""}`;
    return value.replace(/\.$/, "");
  }

  function dataSummary(data) {
    return Object.entries(data || {})
      .filter(([, value]) => value !== "" && value !== null && value !== undefined && value !== false)
      .map(([key, value]) => {
        const label = DATA_LABELS[key] ?? key;
        const text = value === true ? "sim" : G.translateText(String(value));
        return label ? `${label}: ${text}` : text;
      })
      .join(" · ");
  }

  function downloadJson(name, data) {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = el("a", { href: url, download: name });
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function enableNetwork(onDone) {
    const accepted = await G.confirm({
      title: "Ativar conectores de rede",
      message:
        "Os conectores de rede enviam o artefato consultado a serviços de terceiros: resolvedor DNS da Cloudflare, registros RDAP, RIPEstat, PeeringDB, Team Cymru, crt.sh, Cert Spotter, Internet Archive, urlscan.io, Shodan, GreyNoise, OTX, IPinfo, CIRCL, NVD, OSV e FIRST, além dos provedores cujas chaves você salvar. Nenhum deles acessa os servidores do alvo. Você pode desativar isso a qualquer momento em Configurações.",
      confirmLabel: "Ativar rede",
    });
    if (!accepted) return;
    try {
      const result = await api("/api/settings", {
        method: "PATCH",
        body: JSON.stringify({ "intel.allow_network": "true" }),
      });
      state.settings = result.values;
      toast("Conectores de rede ativados.");
      onDone();
    } catch (error) {
      toast(error.message, "error");
    }
  }

  async function enableTargetContact(onDone) {
    const accepted = await G.confirm({
      title: "Permitir contato com o alvo",
      message:
        "Os conectores Certificado TLS e Impressão digital web acessam diretamente os servidores do artefato: um handshake TLS na porta 443 e um GET HTTPS da página e do favicon, como um visitante comum. O alvo pode registrar o seu endereço IP. Use apenas em alvos que você está autorizado a analisar.",
      confirmLabel: "Permitir contato",
    });
    if (!accepted) return;
    try {
      const result = await api("/api/settings", {
        method: "PATCH",
        body: JSON.stringify({ "intel.allow_target_contact": "true" }),
      });
      state.settings = result.values;
      toast("Contato com o alvo permitido.");
      onDone();
    } catch (error) {
      toast(error.message, "error");
    }
  }


  /* ---------------------------------------------------------------- */
  /* Results: one card per source, sources in one line                */
  /* ---------------------------------------------------------------- */

  const SOURCE_ORDER = {
    pending: -1, ok: 0, empty: 1, error: 2, "rate-limited": 3, "key-missing": 4,
    "network-disabled": 5, "target-contact-disabled": 6, "module-disabled": 7, unsupported: 8,
  };
  const FLAG_LEVEL = {
    high: ["alert", "Importante"],
    medium: ["diamond", "Atenção"],
    info: ["info", "Nota"],
  };

  /* "1 fonte respondeu" / "12 fontes responderam". */
  function count(n, one, many) {
    return `${G.formatNumber(n)} ${n === 1 ? one : many}`;
  }

  function sourceTable(run, connectorsById) {
    const sources = [...run.sources].sort(
      (a, b) => (SOURCE_ORDER[a.status] ?? 9) - (SOURCE_ORDER[b.status] ?? 9) || a.connector_id.localeCompare(b.connector_id),
    );
    return table({
      columns: [
        {
          label: "Fonte",
          render: (row) =>
            el(
              "div",
              { class: "dossier-source-cell" },
              el("strong", {}, connectorName(row.connector_id, connectorsById[row.connector_id]?.name)),
              row.error ? el("span", { class: "source-row-error" }, G.translateError(row.error)) : null,
            ),
        },
        { label: "Situação", render: (row) => statusBadgeFor(row.status) },
        { label: "Resultados", cellClass: "numeric-col", render: (row) => (row.status === "ok" ? G.formatNumber(row.count) : "—") },
        {
          label: "Tempo",
          render: (row) => (row.cached ? "cache" : row.elapsed_ms ? `${G.formatNumber(row.elapsed_ms)} ms` : "—"),
        },
      ],
      rows: sources,
    });
  }

  /* ---------------------------------------------------------------- */
  /* Source cards: one compact block per source that answered          */
  /* ---------------------------------------------------------------- */

  const SOURCE_ICON_RULES = [
    [/^local-|^br-documents$/, "lock"],
    [/mail|hibp|hunter|gravatar/, "mail"],
    [/cnpj|receita|cgu|pncp|companieshouse|gleif|opencorporates|sec-edgar|icij|opensanctions|wikidata-org|org-pages/, "bank"],
    [/geo|ipinfo|nominatim/, "pin"],
    [/abuse|virustotal|otx|threat|urlhaus|greynoise|misp|opencti|phishing|ransomware|dnsbl|ip-lists|malwarebazaar|kev|nvd|epss|osv|circl|typosquat/, "shield"],
    [/github/, "code"],
    [/blockchair|blockscout|etherscan|mempool/, "diamond"],
    [/maigret|sherlock|username|telegram|steam|minecraft|roblox|discord/, "entities"],
    [/news|search|exa|tavily|cse|hackernews|rss|wikipedia|crossref|openalex/, "feed"],
    [/dns|cymru|rdap|shodan|netlas|peeringdb|ripestat|rpki|crtsh|certspotter|tls|subdomain|securitytrails|hackertarget|reverse|pdns|theharvester|security-txt/, "server"],
    [/wayback|urlscan|web-/, "globe"],
  ];

  function sourceIcon(connectorId) {
    for (const [rule, name] of SOURCE_ICON_RULES) if (rule.test(connectorId)) return name;
    return "sources";
  }

  function safeUrl(url) {
    try {
      const parsed = new URL(url);
      return ["http:", "https:"].includes(parsed.protocol) ? parsed : null;
    } catch {
      return null;
    }
  }

  /* What a card says in one line: the result kinds it found, most first. */
  function findingLine(items) {
    const kinds = new Map();
    for (const item of items) {
      const label = item.label || RESULT_LABELS[item.result_type] || item.result_type;
      kinds.set(label, (kinds.get(label) || 0) + 1);
    }
    return [...kinds.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 2)
      .map(([label, n]) => (n > 1 ? `${G.formatNumber(n)} × ${label}` : label))
      .join(" · ");
  }

  /* One card. `source` = { id, name, description, url, items }; each item
     has { result_type, label?, value, pivot?, detail?, graph? }. */
  function sourceCard(source, ctx) {
    const open = ctx.ui.openCards.has(source.key);
    const link = safeUrl(source.url);
    const shown = source.items.slice(0, 3);
    // Only a source seen for the first time animates in; redraws while
    // other sources answer leave the cards already on screen still.
    const fresh = !ctx.ui.seenCards.has(source.key);
    ctx.ui.seenCards.add(source.key);
    const card = el(
      "article",
      { class: `src-card${open ? " is-open" : ""}${fresh ? " is-new" : ""}`, "aria-label": source.name },
      el(
        "header",
        { class: "src-card-head" },
        el("span", { class: "src-card-chip", "aria-hidden": "true" }, G.icon(sourceIcon(source.id), { size: 22 })),
        el("h3", { class: "src-card-name" }, source.name),
        el("span", { class: "src-card-count", title: "Resultados desta fonte" }, G.formatNumber(source.items.length)),
        link
          ? el(
              "a",
              {
                class: "src-card-ext",
                href: link.href,
                target: "_blank",
                rel: "noopener noreferrer",
                "aria-label": `Abrir ${link.host} em nova aba`,
                title: link.host,
              },
              G.icon("external", { size: 18 }),
            )
          : null,
      ),
      el(
        "div",
        { class: "src-card-finding" },
        el("span", { class: "src-card-finding-icon", "aria-hidden": "true" }, G.icon(sourceIcon(source.id), { size: 20 })),
        el(
          "div",
          {},
          el("p", { class: "src-card-kind" }, findingLine(source.items)),
          source.description ? el("p", { class: "src-card-about" }, source.description) : null,
        ),
      ),
      el(
        "ul",
        { class: "src-card-values" },
        ...shown.map((item) =>
          el(
            "li",
            {},
            item.pivot
              ? el(
                  "button",
                  {
                    type: "button",
                    class: "src-card-value is-pivot",
                    title: `Pesquisar ${item.pivot}`,
                    onClick: () => ctx.pivot(item.pivot),
                  },
                  G.translateText(item.value),
                )
              : el("span", { class: "src-card-value" }, G.translateText(item.value)),
          ),
        ),
      ),
      el(
        "footer",
        { class: "src-card-actions" },
        el(
          "button",
          {
            type: "button",
            class: "src-card-button",
            "aria-expanded": String(open),
            "data-focus-key": `card-${source.key}`,
            onClick: () => {
              if (open) ctx.ui.openCards.delete(source.key);
              else ctx.ui.openCards.add(source.key);
              ctx.redraw();
            },
          },
          G.icon("link", { size: 18 }),
          el("span", {}, open ? "Fechar detalhes" : "Ver detalhes"),
        ),
        ctx.graph
          ? el(
              "button",
              {
                type: "button",
                class: "src-card-button is-icon",
                "aria-label": `Pôr os resultados de ${source.name} no grafo`,
                title: "Pôr no grafo",
                "data-focus-key": `graph-${source.key}`,
                onClick: (event) => ctx.graph(source, event.currentTarget),
              },
              G.icon("graph", { size: 18 }),
            )
          : null,
      ),
      open ? sourceDetails(source, ctx) : null,
    );
    if (fresh) card.style.setProperty("--enter-delay", `${Math.min(ctx.ui.enterIndex++, 8) * 45}ms`);
    return card;
  }

  function sourceDetails(source, ctx) {
    return el(
      "div",
      { class: "src-card-details" },
      el(
        "ul",
        { class: "src-detail-list" },
        ...source.items.map((item) =>
          el(
            "li",
            { class: "src-detail" },
            el("span", { class: "src-detail-type" }, item.label || RESULT_LABELS[item.result_type] || item.result_type),
            el("code", { class: "src-detail-value" }, G.translateText(item.value)),
            item.detail ? el("span", { class: "src-detail-data" }, item.detail) : null,
            el(
              "span",
              { class: "src-detail-actions" },
              item.pivot ? button("Pesquisar", () => ctx.pivot(item.pivot), { ariaLabel: `Pesquisar ${item.pivot}` }) : null,
              item.entity && ctx.entity ? button("Entidade", () => ctx.entity(item), { ariaLabel: `Registrar ${item.value} como entidade` }) : null,
              ctx.graphItem ? button("Grafo", () => ctx.graphItem(item), { ariaLabel: `Pôr ${item.value} no grafo` }) : null,
              item.url && safeUrl(item.url)
                ? el("a", { class: "button button-ghost button-small", href: safeUrl(item.url).href, target: "_blank", rel: "noopener noreferrer" }, "Abrir")
                : null,
            ),
          ),
        ),
      ),
    );
  }

  /* Intel run results grouped into card sources, busiest source first. */
  function runSources(run, connectorsById) {
    const groups = new Map();
    for (const row of run.results) {
      if (row.status && row.status !== "ok") continue;
      if (!groups.has(row.connector_id)) groups.set(row.connector_id, []);
      groups.get(row.connector_id).push({
        ...row,
        value: String(row.value ?? ""),
        pivot: PIVOTABLE.has(row.result_type) ? cleanValue(row) : "",
        entity: Boolean(ENTITY_FROM_RESULT[row.result_type]),
        detail: dataSummary(row.data),
        url: row.source_url || "",
      });
    }
    return [...groups.entries()]
      .map(([id, items]) => {
        const connector = connectorsById[id];
        return {
          key: id,
          id,
          name: connectorName(id, connector?.name),
          description: connectorDescription(id, connector?.description),
          url: items.find((item) => item.url)?.url || connector?.source_url || "",
          items,
        };
      })
      .sort((a, b) => b.items.length - a.items.length || a.name.localeCompare(b.name));
  }

  /* Cascade (OSINT investigation) results grouped the same way. */
  function cascadeSources(report) {
    const groups = new Map();
    for (const item of report.results || []) {
      const first = (item.sources || [])[0] || { source: "GARBAGE", connector_id: "local" };
      const key = first.connector_id || first.source;
      if (!groups.has(key)) groups.set(key, { first, items: [] });
      const details = Object.entries(item.details || {})
        .filter(([, value]) => value !== "" && value !== null && value !== undefined && typeof value !== "object")
        .map(([name, value]) => `${DATA_LABELS[name] ?? name}${DATA_LABELS[name] === "" ? "" : ": "}${value}`)
        .join(" · ");
      groups.get(key).items.push({
        result_type: item.type,
        label: RESULT_LABELS[item.type] || item.type,
        value: String(item.value ?? ""),
        pivot: item.type === "search-link" ? "" : String(item.value ?? "").slice(0, 300),
        detail: [item.subject ? `de ${item.subject}` : "", details].filter(Boolean).join(" · "),
        url: item.type === "search-link" ? item.value : first.url || "",
      });
    }
    return [...groups.entries()]
      .map(([key, { first, items }]) => ({
        key: `c-${key}`,
        id: first.connector_id || "",
        name: first.connector_id ? connectorName(first.connector_id, first.source) : first.source,
        description: first.connector_id ? connectorDescription(first.connector_id, "") : "",
        url: items.find((item) => item.url)?.url || "",
        items,
      }))
      .sort((a, b) => b.items.length - a.items.length || a.name.localeCompare(b.name));
  }

  /* ---------------------------------------------------------------- */
  /* Sources and API keys (shown in Configurações)                    */
  /* ---------------------------------------------------------------- */

  async function renderIntelConnectors(host) {
    host.replaceChildren(loadingBlock("Carregando fontes…"));
    let connectorData;
    try {
      connectorData = await api("/api/intel/connectors");
    } catch (error) {
      host.replaceChildren(G.inlineError(error.message));
      return;
    }
    const refresh = () => renderIntelConnectors(host);
    const actions = !connectorData.network_allowed
      ? [button("Ativar rede", () => enableNetwork(refresh), { variant: "button-primary" })]
      : !connectorData.target_contact_allowed
        ? [button("Permitir contato com o alvo", () => enableTargetContact(refresh))]
        : [];
    host.replaceChildren(
      panel(
        {
          title: "Fontes",
          caption: connectorData.network_allowed ? "Rede ativada" : "Rede desativada",
          actions,
        },
        table({
          columns: [
            {
              label: "FONTE",
              render: (row) =>
                el(
                  "strong",
                  {
                    tabindex: "0",
                    "data-tooltip": [
                      connectorDescription(row.connector_id, row.description),
                      `${row.rate_per_minute}/min`,
                      row.ttl_seconds ? `cache ${Math.round(row.ttl_seconds / 3600) || 1} h` : "sem cache",
                    ].filter(Boolean).join(" · "),
                  },
                  connectorName(row.connector_id, row.name),
                ),
            },
            { label: "ACEITA", render: (row) => row.accepts.map((type) => TYPE_LABELS[type] || type).join(", ") },
            {
              label: "ACESSO",
              render: (row) =>
                el(
                  "div",
                  { class: "connector-cell" },
                  el("span", {}, row.contacts_target ? "Contata o alvo" : row.network ? "Rede" : "Local"),
                  row.key_id
                    ? el(
                        "a",
                        { class: "table-link", href: "#/settings/chaves" },
                        row.key_configured ? "Chave salva" : row.requires_key ? "Precisa de chave" : "Chave opcional",
                      )
                    : null,
                ),
            },
            { label: "ESTADO", render: (row) => statusBadgeFor(row.availability) },
            {
              label: "ÚLTIMA EXECUÇÃO",
              render: (row) =>
                row.status
                  ? el(
                      "div",
                      { class: "connector-cell" },
                      statusBadgeFor(row.status.last_status),
                      el("span", {}, `${G.relativeTime(row.status.last_run_at)} · ${row.status.success_count} / ${row.status.error_count}`),
                      row.today && (row.today.requests || row.today.cached)
                        ? el("span", { class: "muted" }, `Hoje: ${row.today.requests} consulta(s) · ${row.today.errors} erro(s) · ${row.today.cached} do cache`)
                        : null,
                      row.status.last_error
                        ? el("span", { class: "source-row-error" }, G.translateError(row.status.last_error))
                        : null,
                    )
                  : el("span", { class: "muted" }, "Nunca"),
            },
          ],
          rows: connectorData.items,
        }),
      ),
    );
    G.hydrateIcons(host);
  }

  async function renderIntelKeys(host) {
    host.replaceChildren(loadingBlock("Carregando chaves…"));
    let keys;
    let connectorData;
    try {
      [keys, connectorData] = await Promise.all([api("/api/intel/keys"), api("/api/intel/connectors")]);
    } catch (error) {
      host.replaceChildren(G.inlineError(error.message));
      return;
    }
    const refresh = () => renderIntelKeys(host);
    const usedBy = {};
    for (const item of connectorData.items) {
      if (item.key_id) (usedBy[item.key_id] ||= []).push(connectorName(item.connector_id, item.name));
    }
    const row = (provider) => {
      const input = el("input", {
        class: "input key-input",
        type: "password",
        autocomplete: "off",
        spellcheck: "false",
        placeholder: provider.configured ? `Substituir (${provider.hint})` : "Cole a chave",
        "aria-label": `Chave de API de ${provider.name}`,
      });
      const save = async () => {
        if (!input.value.trim()) return;
        try {
          await api(`/api/intel/keys/${provider.provider_id}`, { method: "PUT", body: JSON.stringify({ key: input.value }) });
          input.value = "";
          toast(`Chave de ${provider.name} salva neste computador.`);
          refresh();
        } catch (error) {
          toast(error.message, "error");
        }
      };
      input.addEventListener("keydown", (event) => {
        if (event.key === "Enter") save();
      });
      const note = [PROVIDER_NOTE[provider.provider_id] || provider.note, `Usada por: ${(usedBy[provider.provider_id] || []).join(", ")}`]
        .filter(Boolean)
        .join(" · ");
      return el(
        "div",
        { class: "key-row" },
        el(
          "div",
          { class: "key-info" },
          el("strong", { tabindex: "0", "data-tooltip": note }, provider.name),
        ),
        el(
          "div",
          { class: "key-state" },
          provider.configured ? badge(`Salva ${provider.hint}`, "success") : badge("Não configurada", "neutral"),
          el("a", { class: "table-link", href: provider.signup_url, target: "_blank", rel: "noopener noreferrer" }, "Obter chave"),
        ),
        el(
          "div",
          { class: "key-actions" },
          input,
          button("Salvar", save, { variant: "button-primary" }),
          provider.configured
            ? button("Remover", async () => {
                const confirmed = await G.confirm({
                  title: "Remover chave",
                  message: `A chave de ${provider.name} será apagada deste computador. As fontes que dependem dela deixam de rodar.`,
                  confirmLabel: "Remover",
                  danger: true,
                });
                if (!confirmed) return;
                try {
                  await api(`/api/intel/keys/${provider.provider_id}`, { method: "DELETE" });
                  toast(`Chave de ${provider.name} removida.`);
                  refresh();
                } catch (error) {
                  toast(error.message, "error");
                }
              })
            : null,
        ),
      );
    };
    host.replaceChildren(
      panel(
        {
          title: "Chaves de API",
          caption: `${keys.items.filter((item) => item.configured).length} de ${keys.total} salvas`,
        },
        el("p", { class: "panel-note" }, "Ficam só neste computador e vão apenas ao provedor de cada uma."),
        el("div", { class: "key-list" }, ...keys.items.map(row)),
      ),
    );
  }

  /* ---------------------------------------------------------------- */
  /* Search screen                                                    */
  /* ---------------------------------------------------------------- */

  function freshUi() {
    return { expanded: new Set(), open: new Set(), openCards: new Set(), seenCards: new Set(), filters: {}, rawExpanded: new Set(), sourcesOpen: false, rawOpen: false };
  }

  /* Coverage computed on the client when a run carries no dossier. */
  function fallbackDossier(run) {
    const sources = run.sources || [];
    const names = (status) => sources.filter((item) => status.includes(item.status)).map((item) => connectorName(item.connector_id));
    return {
      type: run.query_type,
      type_label: TYPE_LABELS[run.query_type] || run.query_type,
      value: run.query_value,
      title: run.query_value,
      subtitle: "",
      facts: [],
      flags: [],
      sections: [],
      coverage: {
        answered: names(["ok"]).length,
        empty: names(["empty"]).length,
        failed: names(["error", "rate-limited"]),
        missing_key: names(["key-missing"]),
        network_off: names(["network-disabled", "target-contact-disabled"]).length,
        pending: names(["pending"]).length,
      },
    };
  }

  async function renderMultiSearch(root, params = []) {
    // The source and key screens moved to Configurações.
    const moved = { conectores: "conectores", chaves: "chaves" }[params[0]];
    if (moved) {
      location.hash = `#/settings/${moved}`;
      return;
    }
    const connectorData = await api("/api/intel/connectors");
    await G.loadInvestigations?.();
    const investigations = (state.investigations || []).filter((item) => item.status === "open");
    const connectorsById = Object.fromEntries(connectorData.items.map((item) => [item.connector_id, item]));
    let detected = null;
    let detectedFor = null;
    let detectError = "";
    let pollToken = 0;
    let detectTimer = null;
    let ui = freshUi();
    document.body.classList.add("search-dark");
    G.cleanupFns.push(() => {
      pollToken += 1;
      clearTimeout(detectTimer);
      document.body.classList.remove("search-dark");
    });

    const input = el("input", {
      class: "input query-input",
      type: "text",
      id: "multisearch-input",
      autocomplete: "off",
      spellcheck: "false",
      "aria-label": "Artefato para consultar",
      placeholder: "domínio, IP, URL, e-mail, hash, CNPJ, username, telefone…",
      maxlength: "2000",
    });
    const detectedNode = el("span", { class: "query-detected", "aria-live": "polite" });
    const caseSelect = el(
      "select",
      { class: "input compact-select query-case", "aria-label": "Associar a uma investigação" },
      el("option", { value: "" }, "sem investigação"),
      ...investigations.map((item) => el("option", { value: item.id }, item.name)),
    );
    const cacheToggle = el("input", { type: "checkbox", checked: true, id: "multisearch-cache" });
    // Depth 0 is this screen's own multi-source query; 1 to 3 run the
    // cascade (OSINT investigation over Sniper) and open its result.
    const depthSelect = el(
      "select",
      { class: "input compact-select query-depth", "aria-label": "Profundidade da pesquisa" },
      el("option", { value: "0" }, "Só esta consulta"),
      el("option", { value: "1" }, "Cascata 1 nível"),
      el("option", { value: "2" }, "Cascata 2 níveis"),
      el("option", { value: "3" }, "Cascata 3 níveis"),
    );
    const runButton = el(
      "button",
      { class: "search-bar-run", type: "submit", "aria-label": "Pesquisar", title: "Pesquisar" },
      G.icon("search", { size: 24 }),
    );
    const resultArea = el("div", { class: "multisearch-results" });
    const leadNode = el("p", { class: "search-lead", "aria-live": "polite" }, "Pesquise um domínio, IP, URL, e-mail, hash, CNPJ, username ou telefone: todas as fontes compatíveis respondem aqui.");

    async function detect() {
      const value = input.value.trim();
      clearTimeout(detectTimer);
      if (!value) {
        detected = null;
        detectedFor = "";
        detectError = "";
        detectedNode.replaceChildren();
        return;
      }
      try {
        const answer = await api(`/api/intel/detect?value=${encodeURIComponent(value)}`);
        if (input.value.trim() !== value) return;
        detected = answer;
        detectError = "";
        detectedNode.replaceChildren(
          ...[
            badge(TYPE_LABELS[detected.type] || detected.type, "info"),
            detected.value !== value ? el("code", {}, detected.value) : null,
          ].filter(Boolean),
        );
      } catch (error) {
        if (input.value.trim() !== value) return;
        // Targets only the cascade understands (user:, nome:, org: with
        // checks, CPF) go there.
        try {
          const found = await api("/api/osint/detect", { method: "POST", body: JSON.stringify({ value }) });
          if (input.value.trim() !== value) return;
          if (found.type !== "ambiguous") {
            detected = { type: found.type, value: found.value, cascade: true };
            detectError = "";
            detectedNode.replaceChildren(badge(found.label || found.type, "info"));
            detectedFor = value;
            return;
          }
          detected = null;
          detectError = (found.warnings || []).join(" ") || error.message;
          detectedNode.replaceChildren(el("span", { class: "query-invalid" }, detectError));
          detectedFor = value;
          return;
        } catch {
          /* fall through to the original message */
        }
        detected = null;
        detectError = error.message;
        detectedNode.replaceChildren(el("span", { class: "query-invalid" }, error.message));
      }
      detectedFor = value;
    }

    /* Re-render without losing the control the user is on (a filter being
       typed into, a "Mostrar todos" just pressed) while sources arrive. */
    function keepFocus(render) {
      const active = document.activeElement;
      const key = active && resultArea.contains(active) ? active.dataset?.focusKey : null;
      const selection = key && typeof active.selectionStart === "number" ? [active.selectionStart, active.selectionEnd] : null;
      render();
      if (!key) return;
      const next = [...resultArea.querySelectorAll("[data-focus-key]")].find((node) => node.dataset.focusKey === key);
      if (!next) return;
      next.focus({ preventScroll: true });
      if (selection && next.setSelectionRange) next.setSelectionRange(...selection);
    }

    const handlers = {
      pivot: (value) => {
        input.value = value;
        window.scrollTo({ top: 0, behavior: "auto" });
        submit({ fromPivot: true });
      },
      entity: (row) =>
        G.entityDialog(
          {
            entity_type: ENTITY_FROM_RESULT[row.result_type],
            identifier: cleanValue(row),
            name: cleanValue(row),
            description: `${RESULT_LABELS[row.result_type] || row.result_type} obtido na consulta multifonte de ${row.run_value || input.value.trim()}.`,
            source_reference: row.source_url || `note://garbage/intel-run/${row.run_id}`,
            collection_basis: "public",
          },
          {},
        ),
    };

    async function addToGraph(run, item = null) {
      try {
        const added = await api("/api/graph/add", {
          method: "POST",
          body: JSON.stringify({ run_id: run.id, item, investigation_id: caseSelect.value || run.investigation_id || null }),
        });
        G.state.graphFocus = added.entity_id;
        G.state.graphRoot = added.root_id;
        toast(item ? `${item.value} foi para o grafo.` : `${run.query_value} foi para o grafo.`);
        G.go("graph", added.investigation_id || undefined);
      } catch (error) {
        toast(error.message, "error");
      }
    }

    async function recordRun(run) {
      const investigationId = caseSelect.value || run.investigation_id;
      if (!investigationId) {
        toast("Escolha uma investigação aberta, na barra de pesquisa, para registrar os resultados.", "warning");
        caseSelect.focus();
        return;
      }
      try {
        const recorded = await api(`/api/intel/runs/${run.id}/record`, {
          method: "POST",
          body: JSON.stringify({ investigation_id: investigationId }),
        });
        toast(
          `Observação registrada com ${recorded.finding_count} resultado(s)${recorded.truncated ? " (texto truncado no limite)" : ""}.`,
        );
      } catch (error) {
        toast(error.message, "error");
      }
    }

    /* The line above the bar ("3 fontes encontraram resultados…") and the
       strip under it: attention flags, progress and the run's actions. */
    function summary(run, dossier, found) {
      const progress = run.progress || { total: run.sources.length, pending: dossier.coverage?.pending || 0 };
      const running = run.status === "running" && progress.pending > 0;
      const answered = progress.total - progress.pending;
      const flags = dossier.flags || [];
      const caseId = caseSelect.value || run.investigation_id || "";
      leadNode.textContent = running
        ? `${answered} de ${progress.total} fontes responderam · ${count(found, "fonte encontrou", "fontes encontraram")} resultados até agora`
        : `${count(found, "fonte encontrou", "fontes encontraram")} resultados pra sua pesquisa`;
      const fill = el("span", { class: "dossier-progress-fill" });
      fill.style.width = `${Math.round((answered / Math.max(1, progress.total)) * 100)}%`;
      return el(
        "header",
        { class: "search-summary" },
        el(
          "div",
          { class: "search-summary-top" },
          el(
            "h2",
            { class: "search-summary-title", tabindex: "-1", "data-focus-key": "title" },
            el("span", { class: "search-summary-type" }, dossier.type_label || TYPE_LABELS[run.query_type] || run.query_type),
            el("span", { class: "search-summary-value" }, dossier.title || run.query_value),
          ),
          el(
            "div",
            { class: "search-summary-actions" },
            button("Pôr tudo no grafo", () => addToGraph(run), { variant: "button-ghost" }),
            button("Exportar JSON", () => downloadJson(`garbage-intel-${shortId(run.id)}.json`, run), { variant: "button-ghost" }),
            button("Registrar no caso", () => recordRun(run), {
              variant: caseId ? "button-secondary" : "button-ghost",
              disabled: !run.results.length,
            }),
          ),
        ),
        flags.length
          ? el(
              "ul",
              { class: "dossier-flags search-flags", "aria-label": "Pontos de atenção" },
              ...flags.map((flag) => {
                const [glyph, label] = FLAG_LEVEL[flag.level] || FLAG_LEVEL.info;
                return el(
                  "li",
                  { class: `dossier-flag level-${FLAG_LEVEL[flag.level] ? flag.level : "info"}` },
                  G.icon(glyph, { size: 16, className: "dossier-flag-icon" }),
                  el("span", { class: "visually-hidden" }, `${label}: `),
                  el("span", {}, flag.text),
                );
              }),
            )
          : null,
        running
          ? el(
              "div",
              { class: "dossier-progress", role: "status" },
              el("span", { class: "dossier-progress-track", "aria-hidden": "true" }, fill),
              el(
                "span",
                {},
                progress.pending <= 3
                  ? `aguardando ${run.sources
                      .filter((item) => item.status === "pending")
                      .map((item) => connectorName(item.connector_id, connectorsById[item.connector_id]?.name))
                      .join(", ")}`
                  : `${progress.pending} fontes ainda consultando…`,
              ),
            )
          : run.status === "interrupted"
            ? el("p", { class: "dossier-progress", role: "status" }, "A consulta foi interrompida antes de todas as fontes responderem.")
            : null,
      );
    }

    /* One clear line when sources were left out by configuration. */
    function configurationNotice(run) {
      const network = run.sources.filter((item) => item.status === "network-disabled").length;
      const target = run.sources.filter((item) => item.status === "target-contact-disabled").length;
      const lines = [];
      if (network) {
        lines.push(
          el(
            "p",
            { class: "dossier-alert", role: "note" },
            G.icon("alert", { size: 16, className: "dossier-flag-icon" }),
            el("span", {}, `A rede está desativada: ${count(network, "fonte não foi consultada", "fontes não foram consultadas")}.`),
            el("a", { class: "dossier-link", href: "#/settings/conectores" }, "Ativar em Configurações › Conectores"),
          ),
        );
      }
      if (target) {
        lines.push(
          el(
            "p",
            { class: "dossier-alert", role: "note" },
            G.icon("info", { size: 16, className: "dossier-flag-icon" }),
            el("span", {}, `${count(target, "fonte que acessa", "fontes que acessam")} o próprio alvo ${target === 1 ? "ficou" : "ficaram"} de fora.`),
            el("a", { class: "dossier-link", href: "#/settings/conectores" }, "Permitir em Configurações › Conectores"),
          ),
        );
      }
      return lines;
    }

    function coverageLine(run, dossier) {
      const coverage = dossier.coverage || {};
      const parts = [];
      const waiting = run.status === "running" && coverage.pending > 0;
      parts.push(el("span", {}, count(coverage.answered || 0, "fonte respondeu", "fontes responderam")));
      if (coverage.empty) parts.push(el("span", {}, `${G.formatNumber(coverage.empty)} sem resultado`));
      if (coverage.missing_key?.length) {
        parts.push(
          el("span", {}, `${G.formatNumber(coverage.missing_key.length)} sem chave (${coverage.missing_key.join(", ")})`),
          el("a", { class: "dossier-link", href: "#/settings/chaves" }, "Configurar chaves"),
        );
      }
      if (coverage.failed?.length) {
        parts.push(
          el("span", {}, `${G.formatNumber(coverage.failed.length)} ${coverage.failed.length === 1 ? "falhou" : "falharam"} (${coverage.failed.join(", ")})`),
        );
      }
      if (coverage.network_off) parts.push(el("span", {}, `${G.formatNumber(coverage.network_off)} fora por configuração`));
      if (waiting) parts.push(el("span", {}, `${G.formatNumber(coverage.pending)} ainda consultando`));
      if (run.started_at) parts.push(el("span", { class: "dossier-muted" }, formatDate(run.started_at, { time: true })));
      const line = [];
      parts.forEach((part, index) => {
        if (index) line.push(el("span", { class: "dossier-sep", "aria-hidden": "true" }, "·"));
        line.push(part);
      });
      const tableHost = el("div", { class: "dossier-sources", id: "dossier-sources" });
      const toggle = el("button", {
        type: "button",
        class: "dossier-more",
        "aria-controls": "dossier-sources",
        "data-focus-key": "sources-toggle",
      });
      const sync = () => {
        toggle.setAttribute("aria-expanded", String(ui.sourcesOpen));
        toggle.textContent = ui.sourcesOpen ? "Ocultar fontes" : "Ver fontes";
        tableHost.hidden = !ui.sourcesOpen;
        tableHost.replaceChildren(...(ui.sourcesOpen ? [sourceTable(run, connectorsById)] : []));
      };
      toggle.addEventListener("click", () => {
        ui.sourcesOpen = !ui.sourcesOpen;
        sync();
      });
      sync();
      return el(
        "section",
        { class: "dossier-coverage", "aria-label": "Fontes consultadas" },
        el("p", { class: "dossier-coverage-line" }, ...line, el("span", { class: "dossier-sep", "aria-hidden": "true" }, "·"), toggle),
        tableHost,
      );
    }

    /* What stands in for the sections when there is nothing to show. */
    function emptyAnswer(run, dossier) {
      const coverage = dossier.coverage || {};
      const pending = run.status === "running" && coverage.pending > 0;
      if (pending) {
        return el("p", { class: "dossier-waiting" }, "As respostas aparecem aqui conforme as fontes respondem.");
      }
      // Nothing to show: say why (failures, network off) before "not found".
      if (coverage.failed?.length) {
        return el(
          "div",
          { class: "dossier-empty", role: "status" },
          el("h3", {}, coverage.answered ? "Nenhuma resposta útil" : "Nenhuma fonte conseguiu responder"),
          el("p", {}, `${count(coverage.failed.length, "fonte falhou", "fontes falharam")}: ${coverage.failed.join(", ")}. Pode ser limite de taxa ou instabilidade do serviço; as outras não trouxeram dados.`),
          button("Consultar de novo", () => {
            input.value = run.query_value;
            submit({ fresh: true });
          }, { variant: "button-primary" }),
        );
      }
      if (coverage.network_off) {
        return el(
          "div",
          { class: "dossier-empty", role: "status" },
          el("h3", {}, "Só as verificações locais rodaram"),
          el("p", {}, `Elas não têm nada a dizer sobre ${run.query_value}. As outras fontes precisam de rede ou de contato com o alvo.`),
        );
      }
      return el(
        "div",
        { class: "dossier-empty", role: "status" },
        el("h3", {}, "Nenhuma fonte encontrou dados"),
        el("p", {}, `As fontes consultadas não têm registros sobre ${run.query_value}.`),
      );
    }

    /* Live check of a URL or domain: kept per value so the block survives
       the redraws of a running search. */
    function liveBlock(run) {
      if (!["url", "domain"].includes(run.query_type) || !G.moduleEnabled("live-check")) return null;
      const live = (state.liveChecks ||= {})[run.query_value] ||= { busy: false, result: null, error: "", screenshot: true, javascript: false };
      const host = el("section", { class: "dossier-block is-wide live-block", "aria-label": "Verificação ao vivo" });
      const draw = () => {
        const shot = el("input", { type: "checkbox", checked: live.screenshot, id: "live-shot" });
        const script = el("input", { type: "checkbox", checked: live.javascript, id: "live-js" });
        shot.addEventListener("change", () => { live.screenshot = shot.checked; });
        script.addEventListener("change", () => { live.javascript = script.checked; });
        const go = button(live.busy ? "Verificando…" : live.result ? "Verificar de novo" : "Verificar ao vivo", async () => {
          live.busy = true;
          live.error = "";
          draw();
          try {
            live.result = await api("/api/intelligence/live-checks", {
              method: "POST",
              body: JSON.stringify({ url: run.query_value, screenshot: live.screenshot, javascript: live.javascript, investigation_id: caseSelect.value || run.investigation_id || null }),
            });
          } catch (error) {
            live.error = error.message;
          } finally {
            live.busy = false;
            draw();
          }
        }, { variant: live.result ? "button-secondary" : "button-primary", disabled: live.busy });
        const parts = [
          el("h3", { class: "dossier-block-title" }, "Verificação ao vivo"),
          el("div", { class: "live-controls" },
            go,
            el("label", { class: "toolbar-check", for: "live-shot" }, shot, "Captura de tela"),
            el("label", { class: "toolbar-check", for: "live-js" }, script, "Permitir JavaScript na captura (mais fiel, mais arriscado)"),
          ),
          el("p", { class: "dossier-muted" }, "Acessa o site a partir deste computador: o site vê o seu IP. Segue os redirecionamentos, lê a página sem executá-la e tira a captura num navegador descartável."),
        ];
        if (live.error) parts.push(G.inlineError(live.error));
        if (live.result) parts.push(...liveResult(live.result).filter(Boolean));
        host.replaceChildren(...parts);
      };
      draw();
      return host;
    }

    function liveResult(result) {
      const page = result.page || {};
      const flags = (result.flags || []).map((flag) => {
        const [glyph, label] = FLAG_LEVEL[flag.level] || FLAG_LEVEL.info;
        return el("li", { class: `dossier-flag level-${FLAG_LEVEL[flag.level] ? flag.level : "info"}` }, G.icon(glyph, { size: 16, className: "dossier-flag-icon" }), el("span", { class: "visually-hidden" }, `${label}: `), el("span", {}, flag.text));
      });
      const hops = el("ol", { class: "live-hops" }, ...(result.hops || []).map((hop) =>
        el("li", {},
          el("span", { class: "live-status" }, hop.status ? String(hop.status) : "erro"),
          el("code", {}, hop.url),
          el("span", { class: "dossier-muted" }, [hop.address, hop.server, hop.error].filter(Boolean).join(" · ")),
        )));
      const facts = [
        ["Página final", result.final_url],
        ["Título", page.title],
        ["Tamanho", page.size ? G.formatBytes(page.size) : ""],
        ["Tecnologias", (page.technologies || []).map((item) => item.name).join(", ")],
      ].filter(([, value]) => value);
      const forms = (page.forms || []).map((form) =>
        el("li", {},
          form.password ? G.badge("Pede senha", "warning") : null, " ",
          el("code", {}, `${form.method.toUpperCase()} ${form.action}`),
          el("span", { class: "dossier-muted" }, ` · ${form.fields} campo(s)${form.other_site ? " · envia para outro site" : ""}`),
        ));
      const hosts = (page.external_hosts || []).map((item) => {
        const node = el("button", { type: "button", class: "dossier-pivot" }, el("span", { class: "dossier-pivot-text" }, item.host), G.icon("arrow", { size: 14, className: "dossier-pivot-icon" }));
        node.addEventListener("click", () => handlers.pivot(item.host));
        return el("li", { class: "dossier-item-box" }, node, el("span", { class: "dossier-muted" }, ` ${item.kinds.join(", ")}`));
      });
      const shot = result.screenshot;
      return [
        flags.length ? el("ul", { class: "dossier-flags" }, ...flags) : el("p", { class: "dossier-muted" }, "Nenhum sinal de alerta na página."),
        el("h4", { class: "subhead" }, `Caminho (${(result.hops || []).length} passo(s))`),
        hops,
        facts.length ? el("dl", { class: "live-facts" }, ...facts.flatMap(([label, value]) => [el("dt", {}, label), el("dd", {}, value)])) : null,
        forms.length ? el("h4", { class: "subhead" }, "Formulários") : null,
        forms.length ? el("ul", { class: "live-forms" }, ...forms) : null,
        hosts.length ? el("h4", { class: "subhead" }, `Outros sites que a página carrega (${hosts.length})`) : null,
        hosts.length ? el("ul", { class: "dossier-list" }, ...hosts) : null,
        shot ? el("h4", { class: "subhead" }, "Captura de tela") : null,
        shot && shot.taken
          ? el("a", { href: `/api/intelligence/live-checks/${result.id}/screenshot`, target: "_blank", rel: "noopener" },
              el("img", { class: "live-shot", src: `/api/intelligence/live-checks/${result.id}/screenshot`, alt: `Captura de ${result.final_url}` }))
          : shot ? el("p", { class: "dossier-muted" }, shot.note || "Sem captura.") : null,
        shot && shot.taken ? el("p", { class: "dossier-muted" }, shot.note) : null,
      ];
    }

    function phoneMentionBadge(source) {
      const items = source.items || [];
      if (source.status === "ok") {
        return items.length ? badge(count(items.length, "menção", "menções"), "success") : badge("Sem ocorrência", "neutral");
      }
      if (source.status === "empty") return badge("Sem ocorrência", "neutral");
      if (source.status === "error") return badge("Erro", "danger");
      if (source.status === "key-missing") return badge("Chave não configurada", "neutral");
      if (source.status === "network-disabled") return badge("Rede desativada", "warning");
      return badge(source.status || "Indisponível", "neutral");
    }

    function phoneMentionSource(source) {
      const items = source.items || [];
      const name = PHONE_MENTION_NAMES[source.id] || source.name || source.id;
      const body = [];
      if (source.status === "error") {
        body.push(el("p", { class: "source-row-error" }, source.error ? G.translateError(source.error) : "Erro na consulta."));
      } else if (!items.length) {
        body.push(el("p", { class: "dossier-muted" }, "Sem ocorrência"));
      } else {
        body.push(
          el(
            "ul",
            { class: "dossier-list" },
            ...items.map((item) =>
              el(
                "li",
                {},
                item.url
                  ? el("a", { href: item.url, target: "_blank", rel: "noopener noreferrer" }, item.title || item.url)
                  : el("span", {}, item.title || "Sem título"),
                item.snippet ? el("p", { class: "dossier-muted" }, item.snippet) : null,
              ),
            ),
          ),
        );
      }
      return el(
        "section",
        { class: "dossier-block phone-mention-source", "aria-label": name },
        el("div", {}, el("h3", { class: "dossier-block-title" }, name), phoneMentionBadge(source)),
        ...body,
      );
    }

    function phoneMentionsContent(mentions) {
      const subtitle =
        "Busca pelo número entre aspas em fontes públicas. Mostra onde o número foi citado — não identifica o dono da linha.";
      if (mentions.busy && !mentions.result && !mentions.error) {
        return [
          panel(
            { title: "Menções ao número na web" },
            el("p", { class: "dossier-muted" }, subtitle),
            loadingBlock("Buscando menções ao número…"),
          ),
        ];
      }
      if (mentions.error && !mentions.result) {
        return [
          panel(
            { title: "Menções ao número na web" },
            el("p", { class: "dossier-muted" }, subtitle),
            G.inlineError(mentions.error),
            ...PHONE_MENTION_SOURCES.map((id) =>
              el(
                "section",
                { class: "dossier-block phone-mention-source", "aria-label": PHONE_MENTION_NAMES[id] },
                el("div", {}, el("h3", { class: "dossier-block-title" }, PHONE_MENTION_NAMES[id]), badge("Indisponível", "neutral")),
                el("p", { class: "dossier-muted" }, "Sem ocorrência"),
              ),
            ),
          ),
        ];
      }
      const result = mentions.result || {};
      const order = (id) => {
        const index = PHONE_MENTION_SOURCES.indexOf(id);
        return index === -1 ? PHONE_MENTION_SOURCES.length : index;
      };
      const sources = [...(result.sources || [])].sort((a, b) => order(a.id) - order(b.id));
      return [
        panel(
          { title: "Menções ao número na web" },
          el("p", { class: "dossier-muted" }, subtitle),
          result.quoted ? el("p", {}, "Busca por ", el("code", {}, result.quoted), " em fontes públicas.") : null,
          ...sources.map((source) => phoneMentionSource(source)),
        ),
      ];
    }

    /* Kept per value so the panel survives the redraws of showRun. */
    function phoneMentionsBlock(run) {
      if (run.query_type !== "phone" || run.status === "running") return null;
      const mentions = ((state.phoneMentions ||= {}))[run.query_value] ||= {
        started: false, busy: false, result: null, error: "",
      };
      const host = el("section", { class: "phone-mentions", "aria-label": "Menções ao número na web" });
      const draw = () => host.replaceChildren(...phoneMentionsContent(mentions));
      if (!mentions.started) {
        mentions.started = true;
        mentions.busy = true;
        draw();
        // The number goes in the POST body, never in the URL, so it
        // does not land in logs.
        api("/api/intel/phone-mentions", { method: "POST", body: JSON.stringify({ number: run.query_value }) })
          .then((result) => {
            if (result && result.ok) {
              mentions.result = result;
              mentions.error = "";
            } else {
              mentions.result = null;
              mentions.error = (result && result.error) || "Resposta inválida do servidor.";
            }
          })
          .catch((error) => {
            mentions.result = null;
            mentions.error = error.message;
          })
          .finally(() => {
            mentions.busy = false;
            draw();
          });
      } else {
        draw();
      }
      return host;
    }

    function graphPayload(item, sourceName) {
      return {
        value: String(item.pivot || item.value).slice(0, 300),
        label: String(item.label || RESULT_LABELS[item.result_type] || item.result_type || "").slice(0, 120),
        section: sourceName.slice(0, 120),
        sources: sourceName.slice(0, 200),
        hint: String(item.detail || "").slice(0, 500),
      };
    }

    /* A card's graph button: its results (up to 25) join the graph, then
       the graph opens on the last one. */
    async function addSourceToGraph(run, source, node) {
      node.disabled = true;
      const caseId = caseSelect.value || run.investigation_id || null;
      let added = null;
      try {
        for (const item of source.items.slice(0, 25)) {
          added = await api("/api/graph/add", {
            method: "POST",
            body: JSON.stringify({ run_id: run.id, item: graphPayload(item, source.name), investigation_id: caseId }),
          });
        }
        if (!added) return;
        G.state.graphFocus = added.entity_id;
        G.state.graphRoot = added.root_id;
        toast(`${count(Math.min(25, source.items.length), "resultado", "resultados")} de ${source.name} no grafo.`);
        G.go("graph", added.investigation_id || undefined);
      } catch (error) {
        toast(error.message, "error");
      } finally {
        node.disabled = false;
      }
    }

    /* One result from the details list: joins the graph, the page stays. */
    async function addItemToGraph(run, item, sourceName) {
      try {
        await api("/api/graph/add", {
          method: "POST",
          body: JSON.stringify({ run_id: run.id, item: graphPayload(item, sourceName), investigation_id: caseSelect.value || run.investigation_id || null }),
        });
        toast(`${String(item.value).slice(0, 80)} foi para o grafo.`);
      } catch (error) {
        toast(error.message, "error");
      }
    }

    let shownRun = null;
    function showRun(run) {
      shownRun = run;
      const dossier = run.dossier || fallbackDossier(run);
      const sources = runSources(run, connectorsById);
      ui.enterIndex = 0;
      const live = liveBlock(run);
      const cards = sources.map((source) =>
        sourceCard(source, {
          ui,
          pivot: handlers.pivot,
          redraw: () => showRun(shownRun),
          entity: (item) => handlers.entity({ ...item, run_value: run.query_value, run_id: run.id }),
          graph: (_, node) => addSourceToGraph(run, source, node),
          graphItem: (item) => addItemToGraph(run, item, source.name),
        }),
      );
      keepFocus(() => {
        resultArea.replaceChildren(
          el(
            "article",
            { class: "search-run", "aria-label": `Resultado para ${run.query_value}` },
            summary(run, dossier, sources.length),
            ...configurationNotice(run),
            cards.length || live ? el("div", { class: "src-grid" }, ...cards, live) : emptyAnswer(run, dossier),
            coverageLine(run, dossier),
            phoneMentionsBlock(run),
            run.results.length ? rawData(run) : null,
          ),
        );
        G.hydrateIcons(resultArea);
      });
    }

    /* Cascade (depth 1 to 3): the OSINT investigation runs in the
       background and its results arrive here as the same cards. */
    let shownCascade = null;
    function showCascade(report) {
      shownCascade = report;
      const sources = cascadeSources(report);
      ui.enterIndex = 0;
      const progress = report.progress || {};
      const running = report.status === "running";
      const total = progress.sources_total || 0;
      const answered = total - (progress.sources_pending || 0);
      leadNode.textContent = running
        ? `${answered} de ${total} consultas da cascata responderam · ${count(sources.length, "fonte encontrou", "fontes encontraram")} resultados até agora`
        : `${count(sources.length, "fonte encontrou", "fontes encontraram")} resultados pra sua pesquisa`;
      const fill = el("span", { class: "dossier-progress-fill" });
      fill.style.width = `${Math.round((answered / Math.max(1, total)) * 100)}%`;
      const cards = sources.map((source) =>
        sourceCard(source, {
          ui,
          pivot: handlers.pivot,
          redraw: () => showCascade(shownCascade),
          graph: () => {
            location.hash = `#/osint/${report.id}/graph`;
          },
        }),
      );
      keepFocus(() => {
        resultArea.replaceChildren(
          el(
            "article",
            { class: "search-run", "aria-label": `Cascata para ${report.target_value}` },
            el(
              "header",
              { class: "search-summary" },
              el(
                "div",
                { class: "search-summary-top" },
                el(
                  "h2",
                  { class: "search-summary-title", tabindex: "-1", "data-focus-key": "title" },
                  el("span", { class: "search-summary-type" }, `Cascata · ${TYPE_LABELS[report.target_type] || report.target_type}`),
                  el("span", { class: "search-summary-value" }, report.target_value),
                ),
                el(
                  "div",
                  { class: "search-summary-actions" },
                  el("a", { class: "button button-ghost button-small", href: `#/osint/${report.id}/graph` }, "Grafo da cascata"),
                  el("a", { class: "button button-ghost button-small", href: `#/osint/${report.id}` }, "Investigação completa"),
                ),
              ),
              running
                ? el(
                    "div",
                    { class: "dossier-progress", role: "status" },
                    el("span", { class: "dossier-progress-track", "aria-hidden": "true" }, fill),
                    el("span", {}, "resultados parciais; a cascata segue os indicadores relacionados"),
                  )
                : null,
            ),
            cards.length
              ? el("div", { class: "src-grid" }, ...cards)
              : running
                ? el("p", { class: "dossier-waiting" }, "As respostas aparecem aqui conforme as fontes respondem.")
                : el("div", { class: "dossier-empty", role: "status" }, el("h3", {}, "Nenhuma fonte encontrou dados"), el("p", {}, `A cascata não achou registros sobre ${report.target_value}.`)),
            (report.suppressed || []).length
              ? el("p", { class: "dossier-coverage-line" }, `${count(report.suppressed.length, "resultado omitido", "resultados omitidos")} pela política de dados pessoais.`)
              : null,
          ),
        );
        G.hydrateIcons(resultArea);
      });
    }

    async function followCascade(id, token) {
      while (token === pollToken) {
        let report;
        try {
          report = await api(`/api/osint/investigations/${encodeURIComponent(id)}`);
        } catch (error) {
          if (token === pollToken) resultArea.replaceChildren(G.inlineError(error.message));
          return;
        }
        if (token !== pollToken) return;
        if (!input.value.trim()) input.value = report.target_value;
        showCascade(report);
        if (report.status !== "running") return;
        await new Promise((resolve) => window.setTimeout(resolve, 2500));
      }
    }

    function showMessage(title, description) {
      resultArea.replaceChildren(
        el(
          "div",
          { class: "dossier" },
          el("div", { class: "dossier-empty", role: "status" }, el("h2", {}, title), description ? el("p", {}, description) : null),
        ),
      );
    }

    /* Sources answer one by one: poll and redraw while any is pending. */
    async function follow(run, token) {
      let seen = run.progress?.pending;
      while (run.status === "running" && token === pollToken) {
        await new Promise((resolve) => window.setTimeout(resolve, 700));
        if (token !== pollToken) return;
        run = await api(`/api/intel/runs/${run.id}`);
        if (token !== pollToken) return;
        if (run.progress?.pending !== seen || run.status !== "running") {
          seen = run.progress?.pending;
          showRun(run);
        }
      }
    }

    async function submit({ fromPivot = false, fresh = false } = {}) {
      const value = input.value.trim();
      if (!value) {
        input.focus();
        return;
      }
      if (detectedFor !== value) await detect();
      if (!detected) {
        showMessage("Não reconheci este artefato", detectError ? G.translateError(detectError) : "");
        return;
      }
      if (detected.cascade || Number(depthSelect.value) > 0) {
        runButton.disabled = true;
        try {
          const body = {
            target: value,
            options: { max_depth: Math.max(1, Number(depthSelect.value)), use_cache: fresh ? false : cacheToggle.checked },
            investigation_id: caseSelect.value || null,
            async: true,
          };
          if (detected.cascade) body.options.max_depth = Number(depthSelect.value) || 1;
          const created = await api("/api/osint/investigations", { method: "POST", body: JSON.stringify(body) });
          const target = `#/multisearch/c/${created.id}`;
          if (location.hash !== target) history.pushState(null, "", target);
          state.currentParams = ["c", created.id];
          ui = freshUi();
          runButton.disabled = false;
          await followCascade(created.id, ++pollToken);
        } catch (error) {
          resultArea.replaceChildren(G.inlineError(error.message));
        } finally {
          runButton.disabled = false;
        }
        return;
      }
      // Every compatible source runs; there is no per-source choice.
      const compatible = connectorData.items
        .filter((item) => item.accepts.includes(detected.type))
        .map((item) => item.connector_id);
      if (!compatible.length) {
        showMessage(
          "Nenhuma fonte aceita este tipo de artefato",
          `${detected.value} foi reconhecido como ${TYPE_LABELS[detected.type] || detected.type}, mas nenhuma fonte instalada consulta esse tipo.`,
        );
        return;
      }
      const token = ++pollToken;
      runButton.disabled = true;
      leadNode.textContent = `Consultando ${count(compatible.length, "fonte", "fontes")}…`;
      resultArea.replaceChildren(
        el(
          "div",
          { class: "dossier" },
          el(
            "header",
            { class: "dossier-head" },
            el("div", { class: "dossier-head-top" }, el("span", { class: "dossier-type" }, TYPE_LABELS[detected.type] || detected.type)),
            el("h2", { class: "dossier-title", tabindex: "-1", "data-focus-key": "title" }, detected.value),
            el("div", { class: "dossier-progress", role: "status" }, el("span", {}, `Consultando ${count(compatible.length, "fonte", "fontes")}…`)),
          ),
        ),
      );
      try {
        const run = await api("/api/intel/runs", {
          method: "POST",
          body: JSON.stringify({
            value,
            connectors: compatible,
            investigation_id: caseSelect.value || null,
            use_cache: fresh ? false : cacheToggle.checked,
            async: true,
          }),
        });
        if (token !== pollToken) return;
        // Each search is a history entry: Back returns to the previous answer.
        const target = `#/multisearch/${run.id}`;
        if (location.hash !== target) history.pushState(null, "", target);
        state.currentParams = [run.id];
        ui = freshUi();
        showRun(run);
        if (fromPivot) resultArea.querySelector(".dossier-title")?.focus({ preventScroll: true });
        runButton.disabled = false;
        await follow(run, token);
      } catch (error) {
        if (token === pollToken) resultArea.replaceChildren(G.inlineError(error.message));
      } finally {
        runButton.disabled = false;
      }
    }

    input.addEventListener("input", () => {
      clearTimeout(detectTimer);
      detectTimer = window.setTimeout(detect, 250);
    });
    // Enter always searches, even while a previous search is still running.
    input.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" || event.isComposing) return;
      event.preventDefault();
      submit();
    });
    const form = el(
      "form",
      {
        class: "search-bar",
        role: "search",
        onSubmit: (event) => {
          event.preventDefault();
          submit();
          input.focus();
        },
      },
      el("span", { class: "search-bar-icon", "aria-hidden": "true" }, G.icon("search", { size: 22 })),
      el("div", { class: "search-bar-field" }, input, detectedNode),
      el(
        "div",
        { class: "search-bar-options" },
        caseSelect,
        depthSelect,
        el(
          "label",
          { class: "search-bar-cache", for: "multisearch-cache", "data-tooltip": "Reutilizar respostas recentes das fontes" },
          cacheToggle,
          el("span", {}, "Cache"),
        ),
      ),
      runButton,
    );

    root.append(
      ...[
        el(
          "div",
          { class: "search-lead-row" },
          leadNode,
          el("a", { class: "search-lead-link", href: "#/activity" }, G.icon("clock", { size: 16 }), "Pesquisas recentes"),
        ),
        connectorData.network_allowed
          ? null
          : el(
              "div",
              { class: "notice-bar", role: "note" },
              el("span", {}, "Rede desativada: só fontes locais."),
              button("Ativar rede", () => enableNetwork(() => G.refreshView())),
            ),
        form,
        resultArea,
      ].filter(Boolean),
    );
    G.hydrateIcons(root);

    if (params[0] === "c" && /^[\w-]{6,64}$/.test(params[1] || "")) {
      if (depthSelect.value === "0") depthSelect.value = "1";
      followCascade(params[1], ++pollToken).catch(() => {});
      return;
    }
    const runId = params[0] && /^[0-9a-f-]{36}$/i.test(params[0]) ? params[0] : null;
    if (runId) {
      try {
        const run = await api(`/api/intel/runs/${runId}`);
        input.value = run.query_value;
        detect();
        showRun(run);
        if (run.status === "running") follow(run, ++pollToken).catch(() => {});
      } catch (error) {
        resultArea.replaceChildren(G.inlineError(error.message));
      }
    } else if (state.pendingMultiSearch) {
      input.value = state.pendingMultiSearch;
      state.pendingMultiSearch = "";
      await detect();
      submit();
    } else {
      window.setTimeout(() => input.focus(), 50);
    }
  }

  G.views.multisearch = renderMultiSearch;
  G.renderIntelConnectors = renderIntelConnectors;
  G.renderIntelKeys = renderIntelKeys;
  G.connectorLabel = (id) => connectorName(id, id);
  G.resultTypeLabel = (type) => RESULT_LABELS[type] || type;
  G.typeLabel = (type) => TYPE_LABELS[type] || type;
  G.sourceStatusLabel = (status) => (STATUS_TEXT[status] || [status])[0];
  G.sourceStatusTone = (status) => (STATUS_TEXT[status] || [status, "neutral"])[1];
  G.connectorDescription = (id, fallback) => connectorDescription(id, fallback);
  G.multiSearch = function multiSearch(value) {
    state.pendingMultiSearch = value;
    go("multisearch");
  };
})();
