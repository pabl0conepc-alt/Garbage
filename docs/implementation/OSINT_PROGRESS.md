# OSINT Investigation: andamento

Auditoria: [OSINT_AUDIT.md](OSINT_AUDIT.md).

## Linha de base

`python3 -m unittest discover -s tests` em `main` (`a3e6694`), antes de
qualquer mudança: **5230 testes, OK, 49 ignorados, 382 s**. Nenhum teste
falhava.

## Etapas

| # | Etapa | Situação |
| --- | --- | --- |
| 1 | Tipos de alvo (`osint_targets.py`), CNPJ alfanumérico, recusa de CPF, ambiguidade de 11 dígitos, faixas privadas, limite de CIDR, classe de e-mail, caixas genéricas em português | concluída |
| 2 | Conectores novos: higiene de DNS (SOA, curinga, CNAME órfão), RPKI, DNS reverso, geolocalização aproximada, Gravatar, HIBP (nome e data), páginas institucionais e perfis oficiais | concluída |
| 3 | Migração 21 com cópia de segurança automática antes de migrar | concluída |
| 4 | Camada OSINT Investigation (`osint_investigation.py`): módulos independentes, formato único, estados das fontes, abas, CDN e nuvem, endereços divergentes, MEI fora do mapa, relações com revisão, comparação entre execuções, notas, etiquetas, linha do tempo, arquivos, exportação, exclusão completa | concluída |
| 5 | Cadastro autorizado de pessoas (`person_registry.py`) com senha scrypt e token conferido na API | concluída |
| 6 | Rotas da API: 13 em `/api/osint/`, 12 em `/api/registry/` (373 → 398) | concluída |
| 7 | Interface (`web/views-osint.js`), círculo de incerteza em `street-map.js` | concluída |
| 8 | Documentação: `docs/OSINT_INVESTIGATION.md`, `docs/PERSON_REGISTRY.md`, README, ROADMAP, SNIPER | concluída |
| 9 | Suíte completa e verificação | concluída: 5293 testes, OK, 49 ignorados (era 5230 na linha de base) |

## Verificação manual

- Interface aberta no navegador em servidor local com banco temporário:
  detecção (ambíguo, CPF recusado, domínio), investigação de `example.com`
  com rede ligada, abas Grafo, Mapa, Fontes, Relações e Linha do tempo.
- Cadastro: definição de senha, criação de registro com
  `<img src=x onerror=…>` no nome (exibido como texto, nenhuma imagem criada).
  O log do servidor não trouxe nenhum valor pessoal.
- Corrigido na verificação: o GeoLite devolve país `?` em 0,0 para anycast;
  esse ponto não é mais criado. O status da execução na linha do tempo foi
  traduzido.
