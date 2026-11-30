# GARBAGE — master implementation roadmap

- Generated: 2026-11-30T04:40:08+00:00
- Backlog: 59,292 proposals = 732 distinct capabilities x 81 surface variants.
- Stage 01: audited by 39 agents, verified by 10 debug agents, reviewed by 5 reviewers.
- Debug corrections applied: 20; R3 downgrades applied: 7

## Status

| Status | Capabilities | Backlog proposals covered |
|---|---:|---:|
| existing | 174 | 14094 |
| partial | 367 | 29727 |
| planned | 148 | 11988 |
| rejected | 0 | 0 |
| needs_research | 43 | 3483 |

## Implementation queue (grouped by domain)

Ordered by domain so each stage assigns non-overlapping file scopes.

### Anomalias (9 open capabilities)
- [partial] Anomalias — acompanhar séries temporais
- [planned] Anomalias — classificar séries temporais
- [partial] Anomalias — explicar séries temporais
- [partial] Anomalias — exportar séries temporais
- [partial] Anomalias — gerar relatório séries temporais
- [partial] Anomalias — indexar séries temporais
- [partial] Anomalias — inventariar séries temporais
- [partial] Anomalias — validar séries temporais
- [partial] Anomalias — verificar integridade séries temporais

### Artefatos Windows (12 open capabilities)
- [partial] Artefatos Windows — acompanhar Prefetch/Amcache/LNK
- [partial] Artefatos Windows — classificar Prefetch/Amcache/LNK
- [partial] Artefatos Windows — comparar Prefetch/Amcache/LNK
- [partial] Artefatos Windows — correlacionar Prefetch/Amcache/LNK
- [partial] Artefatos Windows — detectar alterações Prefetch/Amcache/LNK
- [partial] Artefatos Windows — explicar Prefetch/Amcache/LNK
- [partial] Artefatos Windows — exportar Prefetch/Amcache/LNK
- [planned] Artefatos Windows — gerar relatório Prefetch/Amcache/LNK
- [planned] Artefatos Windows — indexar Prefetch/Amcache/LNK
- [partial] Artefatos Windows — inventariar Prefetch/Amcache/LNK
- [partial] Artefatos Windows — validar Prefetch/Amcache/LNK
- [planned] Artefatos Windows — verificar integridade Prefetch/Amcache/LNK

### Auditoria de banco (12 open capabilities)
- [planned] Auditoria de banco — acompanhar schema e grants
- [planned] Auditoria de banco — classificar schema e grants
- [partial] Auditoria de banco — comparar schema e grants
- [planned] Auditoria de banco — correlacionar schema e grants
- [partial] Auditoria de banco — detectar alterações schema e grants
- [planned] Auditoria de banco — explicar schema e grants
- [planned] Auditoria de banco — exportar schema e grants
- [planned] Auditoria de banco — gerar relatório schema e grants
- [planned] Auditoria de banco — indexar schema e grants
- [partial] Auditoria de banco — inventariar schema e grants
- [partial] Auditoria de banco — validar schema e grants
- [planned] Auditoria de banco — verificar integridade schema e grants

### CI/CD (10 open capabilities)
- [planned] CI/CD — acompanhar workflows e pipelines
- [partial] CI/CD — classificar workflows e pipelines
- [partial] CI/CD — comparar workflows e pipelines
- [planned] CI/CD — correlacionar workflows e pipelines
- [partial] CI/CD — detectar alterações workflows e pipelines
- [partial] CI/CD — explicar workflows e pipelines
- [partial] CI/CD — exportar workflows e pipelines
- [partial] CI/CD — gerar relatório workflows e pipelines
- [partial] CI/CD — indexar workflows e pipelines
- [partial] CI/CD — verificar integridade workflows e pipelines

### Capacidades de malware (8 open capabilities)
- [partial] Capacidades de malware — acompanhar features estáticas
- [partial] Capacidades de malware — classificar features estáticas
- [planned] Capacidades de malware — correlacionar features estáticas
- [partial] Capacidades de malware — explicar features estáticas
- [planned] Capacidades de malware — exportar features estáticas
- [partial] Capacidades de malware — gerar relatório features estáticas
- [partial] Capacidades de malware — indexar features estáticas
- [partial] Capacidades de malware — verificar integridade features estáticas

### Carving (12 open capabilities)
- [planned] Carving — acompanhar blocos e assinaturas
- [partial] Carving — classificar blocos e assinaturas
- [partial] Carving — comparar blocos e assinaturas
- [planned] Carving — correlacionar blocos e assinaturas
- [partial] Carving — detectar alterações blocos e assinaturas
- [planned] Carving — explicar blocos e assinaturas
- [planned] Carving — exportar blocos e assinaturas
- [planned] Carving — gerar relatório blocos e assinaturas
- [partial] Carving — indexar blocos e assinaturas
- [partial] Carving — inventariar blocos e assinaturas
- [partial] Carving — validar blocos e assinaturas
- [partial] Carving — verificar integridade blocos e assinaturas

### Cloud AWS (6 open capabilities)
- [partial] Cloud AWS — acompanhar configuração de contas
- [partial] Cloud AWS — correlacionar configuração de contas
- [partial] Cloud AWS — exportar configuração de contas
- [partial] Cloud AWS — gerar relatório configuração de contas
- [partial] Cloud AWS — indexar configuração de contas
- [partial] Cloud AWS — verificar integridade configuração de contas

### Cloud Azure (5 open capabilities)
- [partial] Cloud Azure — acompanhar recursos e identidades
- [partial] Cloud Azure — exportar recursos e identidades
- [partial] Cloud Azure — gerar relatório recursos e identidades
- [partial] Cloud Azure — indexar recursos e identidades
- [partial] Cloud Azure — verificar integridade recursos e identidades

### Cloud GCP (7 open capabilities)
- [planned] Cloud GCP — acompanhar IAM e recursos
- [partial] Cloud GCP — correlacionar IAM e recursos
- [partial] Cloud GCP — explicar IAM e recursos
- [partial] Cloud GCP — exportar IAM e recursos
- [partial] Cloud GCP — gerar relatório IAM e recursos
- [partial] Cloud GCP — indexar IAM e recursos
- [partial] Cloud GCP — verificar integridade IAM e recursos

### Configuração segura (11 open capabilities)
- [planned] Configuração segura — acompanhar baselines
- [partial] Configuração segura — classificar baselines
- [planned] Configuração segura — correlacionar baselines
- [partial] Configuração segura — detectar alterações baselines
- [partial] Configuração segura — explicar baselines
- [planned] Configuração segura — exportar baselines
- [planned] Configuração segura — gerar relatório baselines
- [planned] Configuração segura — indexar baselines
- [planned] Configuração segura — inventariar baselines
- [planned] Configuração segura — validar baselines
- [planned] Configuração segura — verificar integridade baselines

### Containers OCI (7 open capabilities)
- [planned] Containers OCI — acompanhar manifestos e camadas
- [planned] Containers OCI — classificar manifestos e camadas
- [partial] Containers OCI — correlacionar manifestos e camadas
- [partial] Containers OCI — detectar alterações manifestos e camadas
- [planned] Containers OCI — explicar manifestos e camadas
- [planned] Containers OCI — exportar manifestos e camadas
- [planned] Containers OCI — indexar manifestos e camadas

### DAST (12 open capabilities)
- [planned] DAST — acompanhar respostas HTTP
- [partial] DAST — classificar respostas HTTP
- [planned] DAST — comparar respostas HTTP
- [planned] DAST — correlacionar respostas HTTP
- [partial] DAST — detectar alterações respostas HTTP
- [partial] DAST — explicar respostas HTTP
- [partial] DAST — exportar respostas HTTP
- [partial] DAST — gerar relatório respostas HTTP
- [planned] DAST — indexar respostas HTTP
- [partial] DAST — inventariar respostas HTTP
- [partial] DAST — validar respostas HTTP
- [partial] DAST — verificar integridade respostas HTTP

### DNS (9 open capabilities)
- [partial] DNS — acompanhar consultas e respostas
- [partial] DNS — classificar consultas e respostas
- [partial] DNS — comparar consultas e respostas
- [planned] DNS — correlacionar consultas e respostas
- [partial] DNS — detectar alterações consultas e respostas
- [partial] DNS — explicar consultas e respostas
- [partial] DNS — exportar consultas e respostas
- [partial] DNS — gerar relatório consultas e respostas
- [partial] DNS — validar consultas e respostas

### Dependências (6 open capabilities)
- [partial] Dependências — acompanhar lockfiles e manifests
- [planned] Dependências — correlacionar lockfiles e manifests
- [planned] Dependências — explicar lockfiles e manifests
- [partial] Dependências — exportar lockfiles e manifests
- [partial] Dependências — gerar relatório lockfiles e manifests
- [partial] Dependências — verificar integridade lockfiles e manifests

### Disco (3 open capabilities)
- [partial] Disco — acompanhar imagens e partições
- [partial] Disco — correlacionar imagens e partições
- [partial] Disco — indexar imagens e partições

### Documentos (7 open capabilities)
- [partial] Documentos — acompanhar PDF/OOXML/OLE/RTF
- [partial] Documentos — comparar PDF/OOXML/OLE/RTF
- [partial] Documentos — correlacionar PDF/OOXML/OLE/RTF
- [partial] Documentos — exportar PDF/OOXML/OLE/RTF
- [partial] Documentos — gerar relatório PDF/OOXML/OLE/RTF
- [partial] Documentos — indexar PDF/OOXML/OLE/RTF
- [partial] Documentos — verificar integridade PDF/OOXML/OLE/RTF

### E-mail (7 open capabilities)
- [partial] E-mail — acompanhar EML/MIME/cabeçalhos
- [partial] E-mail — correlacionar EML/MIME/cabeçalhos
- [partial] E-mail — detectar alterações EML/MIME/cabeçalhos
- [partial] E-mail — explicar EML/MIME/cabeçalhos
- [partial] E-mail — exportar EML/MIME/cabeçalhos
- [partial] E-mail — gerar relatório EML/MIME/cabeçalhos
- [partial] E-mail — indexar EML/MIME/cabeçalhos

### Engenharia reversa (6 open capabilities)
- [partial] Engenharia reversa — acompanhar funções e estruturas
- [partial] Engenharia reversa — explicar funções e estruturas
- [partial] Engenharia reversa — gerar relatório funções e estruturas
- [partial] Engenharia reversa — inventariar funções e estruturas
- [partial] Engenharia reversa — validar funções e estruturas
- [partial] Engenharia reversa — verificar integridade funções e estruturas

### Executáveis (10 open capabilities)
- [partial] Executáveis — acompanhar ELF/PE/Mach-O
- [partial] Executáveis — correlacionar ELF/PE/Mach-O
- [partial] Executáveis — detectar alterações ELF/PE/Mach-O
- [partial] Executáveis — explicar ELF/PE/Mach-O
- [partial] Executáveis — exportar ELF/PE/Mach-O
- [partial] Executáveis — gerar relatório ELF/PE/Mach-O
- [partial] Executáveis — indexar ELF/PE/Mach-O
- [partial] Executáveis — inventariar ELF/PE/Mach-O
- [partial] Executáveis — validar ELF/PE/Mach-O
- [partial] Executáveis — verificar integridade ELF/PE/Mach-O

### Firmware (12 open capabilities)
- [planned] Firmware — acompanhar partições e strings
- [partial] Firmware — classificar partições e strings
- [partial] Firmware — comparar partições e strings
- [planned] Firmware — correlacionar partições e strings
- [partial] Firmware — detectar alterações partições e strings
- [planned] Firmware — explicar partições e strings
- [partial] Firmware — exportar partições e strings
- [partial] Firmware — gerar relatório partições e strings
- [partial] Firmware — indexar partições e strings
- [partial] Firmware — inventariar partições e strings
- [partial] Firmware — validar partições e strings
- [partial] Firmware — verificar integridade partições e strings

### Gestão de vulnerabilidades (4 open capabilities)
- [partial] Gestão de vulnerabilidades — explicar achados e exceções
- [partial] Gestão de vulnerabilidades — gerar relatório achados e exceções
- [partial] Gestão de vulnerabilidades — indexar achados e exceções
- [partial] Gestão de vulnerabilidades — verificar integridade achados e exceções

### Git e histórico (12 open capabilities)
- [partial] Git e histórico — acompanhar commits, branches, tags e diffs
- [partial] Git e histórico — classificar commits, branches, tags e diffs
- [partial] Git e histórico — comparar commits, branches, tags e diffs
- [partial] Git e histórico — correlacionar commits, branches, tags e diffs
- [partial] Git e histórico — detectar alterações commits, branches, tags e diffs
- [partial] Git e histórico — explicar commits, branches, tags e diffs
- [partial] Git e histórico — exportar commits, branches, tags e diffs
- [partial] Git e histórico — gerar relatório commits, branches, tags e diffs
- [planned] Git e histórico — indexar commits, branches, tags e diffs
- [partial] Git e histórico — inventariar commits, branches, tags e diffs
- [partial] Git e histórico — validar commits, branches, tags e diffs
- [partial] Git e histórico — verificar integridade commits, branches, tags e diffs

### IAM organizacional (8 open capabilities)
- [partial] IAM organizacional — correlacionar roles e permissões
- [partial] IAM organizacional — explicar roles e permissões
- [partial] IAM organizacional — exportar roles e permissões
- [partial] IAM organizacional — gerar relatório roles e permissões
- [partial] IAM organizacional — indexar roles e permissões
- [partial] IAM organizacional — inventariar roles e permissões
- [partial] IAM organizacional — validar roles e permissões
- [partial] IAM organizacional — verificar integridade roles e permissões

### IDS (9 open capabilities)
- [partial] IDS — acompanhar alertas e eventos
- [partial] IDS — classificar alertas e eventos
- [partial] IDS — detectar alterações alertas e eventos
- [partial] IDS — explicar alertas e eventos
- [partial] IDS — exportar alertas e eventos
- [partial] IDS — gerar relatório alertas e eventos
- [partial] IDS — indexar alertas e eventos
- [partial] IDS — validar alertas e eventos
- [partial] IDS — verificar integridade alertas e eventos

### IaC (6 open capabilities)
- [partial] IaC — acompanhar Terraform e Kubernetes YAML
- [partial] IaC — correlacionar Terraform e Kubernetes YAML
- [planned] IaC — explicar Terraform e Kubernetes YAML
- [partial] IaC — exportar Terraform e Kubernetes YAML
- [partial] IaC — indexar Terraform e Kubernetes YAML
- [partial] IaC — verificar integridade Terraform e Kubernetes YAML

### Integridade Git (12 open capabilities)
- [planned] Integridade Git — acompanhar objetos, refs e packs
- [planned] Integridade Git — classificar objetos, refs e packs
- [planned] Integridade Git — comparar objetos, refs e packs
- [planned] Integridade Git — correlacionar objetos, refs e packs
- [planned] Integridade Git — detectar alterações objetos, refs e packs
- [planned] Integridade Git — explicar objetos, refs e packs
- [planned] Integridade Git — exportar objetos, refs e packs
- [planned] Integridade Git — gerar relatório objetos, refs e packs
- [planned] Integridade Git — indexar objetos, refs e packs
- [planned] Integridade Git — inventariar objetos, refs e packs
- [planned] Integridade Git — validar objetos, refs e packs
- [planned] Integridade Git — verificar integridade objetos, refs e packs

### Inventário de serviços (12 open capabilities)
- [planned] Inventário de serviços — acompanhar resultados de descoberta
- [planned] Inventário de serviços — classificar resultados de descoberta
- [planned] Inventário de serviços — comparar resultados de descoberta
- [planned] Inventário de serviços — correlacionar resultados de descoberta
- [planned] Inventário de serviços — detectar alterações resultados de descoberta
- [planned] Inventário de serviços — explicar resultados de descoberta
- [planned] Inventário de serviços — exportar resultados de descoberta
- [planned] Inventário de serviços — gerar relatório resultados de descoberta
- [planned] Inventário de serviços — indexar resultados de descoberta
- [planned] Inventário de serviços — inventariar resultados de descoberta
- [planned] Inventário de serviços — validar resultados de descoberta
- [planned] Inventário de serviços — verificar integridade resultados de descoberta

### Inventário endpoint (12 open capabilities)
- [partial] Inventário endpoint — acompanhar hosts e inventário
- [partial] Inventário endpoint — classificar hosts e inventário
- [partial] Inventário endpoint — comparar hosts e inventário
- [planned] Inventário endpoint — correlacionar hosts e inventário
- [partial] Inventário endpoint — detectar alterações hosts e inventário
- [planned] Inventário endpoint — explicar hosts e inventário
- [partial] Inventário endpoint — exportar hosts e inventário
- [partial] Inventário endpoint — gerar relatório hosts e inventário
- [partial] Inventário endpoint — indexar hosts e inventário
- [partial] Inventário endpoint — inventariar hosts e inventário
- [partial] Inventário endpoint — validar hosts e inventário
- [partial] Inventário endpoint — verificar integridade hosts e inventário

### Kubernetes (7 open capabilities)
- [partial] Kubernetes — acompanhar objetos e RBAC
- [partial] Kubernetes — correlacionar objetos e RBAC
- [partial] Kubernetes — explicar objetos e RBAC
- [partial] Kubernetes — exportar objetos e RBAC
- [partial] Kubernetes — indexar objetos e RBAC
- [partial] Kubernetes — inventariar objetos e RBAC
- [partial] Kubernetes — verificar integridade objetos e RBAC

### Licenças (7 open capabilities)
- [partial] Licenças — acompanhar declarações e textos
- [partial] Licenças — comparar declarações e textos
- [planned] Licenças — correlacionar declarações e textos
- [partial] Licenças — detectar alterações declarações e textos
- [partial] Licenças — exportar declarações e textos
- [partial] Licenças — indexar declarações e textos
- [partial] Licenças — verificar integridade declarações e textos

### Linux forensics (12 open capabilities)
- [partial] Linux forensics — acompanhar journald e auth logs
- [partial] Linux forensics — classificar journald e auth logs
- [partial] Linux forensics — comparar journald e auth logs
- [partial] Linux forensics — correlacionar journald e auth logs
- [partial] Linux forensics — detectar alterações journald e auth logs
- [partial] Linux forensics — explicar journald e auth logs
- [partial] Linux forensics — exportar journald e auth logs
- [partial] Linux forensics — gerar relatório journald e auth logs
- [partial] Linux forensics — indexar journald e auth logs
- [partial] Linux forensics — inventariar journald e auth logs
- [partial] Linux forensics — validar journald e auth logs
- [partial] Linux forensics — verificar integridade journald e auth logs

### MISP (12 open capabilities)
- [partial] MISP — acompanhar eventos e taxonomias
- [partial] MISP — classificar eventos e taxonomias
- [partial] MISP — comparar eventos e taxonomias
- [partial] MISP — correlacionar eventos e taxonomias
- [partial] MISP — detectar alterações eventos e taxonomias
- [partial] MISP — explicar eventos e taxonomias
- [partial] MISP — exportar eventos e taxonomias
- [partial] MISP — gerar relatório eventos e taxonomias
- [needs_research] MISP — indexar eventos e taxonomias
- [needs_research] MISP — inventariar eventos e taxonomias
- [partial] MISP — validar eventos e taxonomias
- [needs_research] MISP — verificar integridade eventos e taxonomias

### Memória (12 open capabilities)
- [needs_research] Memória — acompanhar dumps de memória
- [partial] Memória — classificar dumps de memória
- [needs_research] Memória — comparar dumps de memória
- [needs_research] Memória — correlacionar dumps de memória
- [needs_research] Memória — detectar alterações dumps de memória
- [needs_research] Memória — explicar dumps de memória
- [partial] Memória — exportar dumps de memória
- [partial] Memória — gerar relatório dumps de memória
- [needs_research] Memória — indexar dumps de memória
- [partial] Memória — inventariar dumps de memória
- [partial] Memória — validar dumps de memória
- [partial] Memória — verificar integridade dumps de memória

### Metadados de rede (10 open capabilities)
- [partial] Metadados de rede — acompanhar logs de protocolos
- [partial] Metadados de rede — classificar logs de protocolos
- [partial] Metadados de rede — comparar logs de protocolos
- [partial] Metadados de rede — detectar alterações logs de protocolos
- [partial] Metadados de rede — explicar logs de protocolos
- [partial] Metadados de rede — exportar logs de protocolos
- [partial] Metadados de rede — gerar relatório logs de protocolos
- [partial] Metadados de rede — indexar logs de protocolos
- [partial] Metadados de rede — validar logs de protocolos
- [partial] Metadados de rede — verificar integridade logs de protocolos

### Mídia (12 open capabilities)
- [planned] Mídia — acompanhar EXIF/XMP/IPTC
- [partial] Mídia — classificar EXIF/XMP/IPTC
- [partial] Mídia — comparar EXIF/XMP/IPTC
- [partial] Mídia — correlacionar EXIF/XMP/IPTC
- [partial] Mídia — detectar alterações EXIF/XMP/IPTC
- [partial] Mídia — explicar EXIF/XMP/IPTC
- [partial] Mídia — exportar EXIF/XMP/IPTC
- [partial] Mídia — gerar relatório EXIF/XMP/IPTC
- [partial] Mídia — indexar EXIF/XMP/IPTC
- [partial] Mídia — inventariar EXIF/XMP/IPTC
- [partial] Mídia — validar EXIF/XMP/IPTC
- [planned] Mídia — verificar integridade EXIF/XMP/IPTC

### OCR (12 open capabilities)
- [planned] OCR — acompanhar imagens de páginas
- [planned] OCR — classificar imagens de páginas
- [planned] OCR — comparar imagens de páginas
- [planned] OCR — correlacionar imagens de páginas
- [planned] OCR — detectar alterações imagens de páginas
- [planned] OCR — explicar imagens de páginas
- [planned] OCR — exportar imagens de páginas
- [planned] OCR — gerar relatório imagens de páginas
- [planned] OCR — indexar imagens de páginas
- [planned] OCR — inventariar imagens de páginas
- [planned] OCR — validar imagens de páginas
- [planned] OCR — verificar integridade imagens de páginas

### Observabilidade (12 open capabilities)
- [partial] Observabilidade — acompanhar logs e métricas
- [partial] Observabilidade — classificar logs e métricas
- [partial] Observabilidade — comparar logs e métricas
- [planned] Observabilidade — correlacionar logs e métricas
- [planned] Observabilidade — detectar alterações logs e métricas
- [partial] Observabilidade — explicar logs e métricas
- [partial] Observabilidade — exportar logs e métricas
- [planned] Observabilidade — gerar relatório logs e métricas
- [planned] Observabilidade — indexar logs e métricas
- [planned] Observabilidade — inventariar logs e métricas
- [planned] Observabilidade — validar logs e métricas
- [planned] Observabilidade — verificar integridade logs e métricas

### OpenCTI (10 open capabilities)
- [partial] OpenCTI — acompanhar objetos STIX
- [partial] OpenCTI — classificar objetos STIX
- [planned] OpenCTI — comparar objetos STIX
- [partial] OpenCTI — correlacionar objetos STIX
- [partial] OpenCTI — detectar alterações objetos STIX
- [planned] OpenCTI — explicar objetos STIX
- [partial] OpenCTI — indexar objetos STIX
- [partial] OpenCTI — inventariar objetos STIX
- [partial] OpenCTI — validar objetos STIX
- [partial] OpenCTI — verificar integridade objetos STIX

### PCAP (8 open capabilities)
- [partial] PCAP — acompanhar capturas de pacotes
- [partial] PCAP — correlacionar capturas de pacotes
- [partial] PCAP — detectar alterações capturas de pacotes
- [planned] PCAP — explicar capturas de pacotes
- [partial] PCAP — exportar capturas de pacotes
- [partial] PCAP — gerar relatório capturas de pacotes
- [partial] PCAP — indexar capturas de pacotes
- [partial] PCAP — inventariar capturas de pacotes

### Postura cloud (3 open capabilities)
- [partial] Postura cloud — acompanhar configurações e auditoria
- [partial] Postura cloud — correlacionar configurações e auditoria
- [partial] Postura cloud — indexar configurações e auditoria

### Resposta endpoint (12 open capabilities)
- [needs_research] Resposta endpoint — acompanhar artefatos e consultas VQL
- [needs_research] Resposta endpoint — classificar artefatos e consultas VQL
- [needs_research] Resposta endpoint — comparar artefatos e consultas VQL
- [needs_research] Resposta endpoint — correlacionar artefatos e consultas VQL
- [needs_research] Resposta endpoint — detectar alterações artefatos e consultas VQL
- [needs_research] Resposta endpoint — explicar artefatos e consultas VQL
- [needs_research] Resposta endpoint — exportar artefatos e consultas VQL
- [needs_research] Resposta endpoint — gerar relatório artefatos e consultas VQL
- [needs_research] Resposta endpoint — indexar artefatos e consultas VQL
- [needs_research] Resposta endpoint — inventariar artefatos e consultas VQL
- [needs_research] Resposta endpoint — validar artefatos e consultas VQL
- [needs_research] Resposta endpoint — verificar integridade artefatos e consultas VQL

### SAST (12 open capabilities)
- [needs_research] SAST — acompanhar AST e fluxos de código
- [needs_research] SAST — classificar AST e fluxos de código
- [partial] SAST — comparar AST e fluxos de código
- [partial] SAST — correlacionar AST e fluxos de código
- [partial] SAST — detectar alterações AST e fluxos de código
- [partial] SAST — explicar AST e fluxos de código
- [partial] SAST — exportar AST e fluxos de código
- [partial] SAST — gerar relatório AST e fluxos de código
- [partial] SAST — indexar AST e fluxos de código
- [partial] SAST — inventariar AST e fluxos de código
- [partial] SAST — validar AST e fluxos de código
- [partial] SAST — verificar integridade AST e fluxos de código

### SBOM CycloneDX (5 open capabilities)
- [partial] SBOM CycloneDX — acompanhar componentes e dependências
- [partial] SBOM CycloneDX — explicar componentes e dependências
- [partial] SBOM CycloneDX — exportar componentes e dependências
- [partial] SBOM CycloneDX — gerar relatório componentes e dependências
- [partial] SBOM CycloneDX — indexar componentes e dependências

### SBOM SPDX (5 open capabilities)
- [partial] SBOM SPDX — acompanhar pacotes e relações
- [planned] SBOM SPDX — explicar pacotes e relações
- [partial] SBOM SPDX — exportar pacotes e relações
- [partial] SBOM SPDX — gerar relatório pacotes e relações
- [partial] SBOM SPDX — indexar pacotes e relações

### STIX/TAXII (11 open capabilities)
- [partial] STIX/TAXII — acompanhar bundles e collections
- [partial] STIX/TAXII — classificar bundles e collections
- [planned] STIX/TAXII — comparar bundles e collections
- [partial] STIX/TAXII — correlacionar bundles e collections
- [partial] STIX/TAXII — detectar alterações bundles e collections
- [partial] STIX/TAXII — explicar bundles e collections
- [partial] STIX/TAXII — exportar bundles e collections
- [partial] STIX/TAXII — gerar relatório bundles e collections
- [partial] STIX/TAXII — indexar bundles e collections
- [partial] STIX/TAXII — validar bundles e collections
- [partial] STIX/TAXII — verificar integridade bundles e collections

### Segredos em código (7 open capabilities)
- [partial] Segredos em código — acompanhar diffs e histórico
- [partial] Segredos em código — explicar diffs e histórico
- [partial] Segredos em código — exportar diffs e histórico
- [partial] Segredos em código — gerar relatório diffs e histórico
- [partial] Segredos em código — indexar diffs e histórico
- [partial] Segredos em código — validar diffs e histórico
- [partial] Segredos em código — verificar integridade diffs e histórico

### Segurança de IA (12 open capabilities)
- [planned] Segurança de IA — acompanhar prompts e filtros
- [planned] Segurança de IA — classificar prompts e filtros
- [planned] Segurança de IA — comparar prompts e filtros
- [planned] Segurança de IA — correlacionar prompts e filtros
- [planned] Segurança de IA — detectar alterações prompts e filtros
- [planned] Segurança de IA — explicar prompts e filtros
- [planned] Segurança de IA — exportar prompts e filtros
- [planned] Segurança de IA — gerar relatório prompts e filtros
- [planned] Segurança de IA — indexar prompts e filtros
- [planned] Segurança de IA — inventariar prompts e filtros
- [planned] Segurança de IA — validar prompts e filtros
- [planned] Segurança de IA — verificar integridade prompts e filtros

### Sigma (5 open capabilities)
- [partial] Sigma — detectar alterações regras e eventos
- [partial] Sigma — explicar regras e eventos
- [partial] Sigma — exportar regras e eventos
- [partial] Sigma — indexar regras e eventos
- [partial] Sigma — verificar integridade regras e eventos

### Supply chain (2 open capabilities)
- [partial] Supply chain — acompanhar proveniência e assinaturas
- [partial] Supply chain — exportar proveniência e assinaturas

### TLS (11 open capabilities)
- [partial] TLS — acompanhar cadeias X.509
- [partial] TLS — classificar cadeias X.509
- [partial] TLS — comparar cadeias X.509
- [partial] TLS — correlacionar cadeias X.509
- [partial] TLS — detectar alterações cadeias X.509
- [partial] TLS — explicar cadeias X.509
- [partial] TLS — exportar cadeias X.509
- [partial] TLS — gerar relatório cadeias X.509
- [partial] TLS — indexar cadeias X.509
- [partial] TLS — validar cadeias X.509
- [partial] TLS — verificar integridade cadeias X.509

### Testes de API (12 open capabilities)
- [needs_research] Testes de API — acompanhar OpenAPI e respostas
- [needs_research] Testes de API — classificar OpenAPI e respostas
- [needs_research] Testes de API — comparar OpenAPI e respostas
- [needs_research] Testes de API — correlacionar OpenAPI e respostas
- [needs_research] Testes de API — detectar alterações OpenAPI e respostas
- [needs_research] Testes de API — explicar OpenAPI e respostas
- [needs_research] Testes de API — exportar OpenAPI e respostas
- [needs_research] Testes de API — gerar relatório OpenAPI e respostas
- [needs_research] Testes de API — indexar OpenAPI e respostas
- [needs_research] Testes de API — inventariar OpenAPI e respostas
- [needs_research] Testes de API — validar OpenAPI e respostas
- [needs_research] Testes de API — verificar integridade OpenAPI e respostas

### Threat modeling (12 open capabilities)
- [planned] Threat modeling — acompanhar limites de confiança
- [planned] Threat modeling — classificar limites de confiança
- [planned] Threat modeling — comparar limites de confiança
- [planned] Threat modeling — correlacionar limites de confiança
- [planned] Threat modeling — detectar alterações limites de confiança
- [planned] Threat modeling — explicar limites de confiança
- [planned] Threat modeling — exportar limites de confiança
- [planned] Threat modeling — gerar relatório limites de confiança
- [planned] Threat modeling — indexar limites de confiança
- [planned] Threat modeling — inventariar limites de confiança
- [planned] Threat modeling — validar limites de confiança
- [planned] Threat modeling — verificar integridade limites de confiança

### Timeline forense (5 open capabilities)
- [partial] Timeline forense — detectar alterações eventos temporais
- [partial] Timeline forense — exportar eventos temporais
- [partial] Timeline forense — gerar relatório eventos temporais
- [partial] Timeline forense — indexar eventos temporais
- [partial] Timeline forense — verificar integridade eventos temporais

### Transparência (12 open capabilities)
- [needs_research] Transparência — acompanhar provas de logs
- [needs_research] Transparência — classificar provas de logs
- [needs_research] Transparência — comparar provas de logs
- [needs_research] Transparência — correlacionar provas de logs
- [needs_research] Transparência — detectar alterações provas de logs
- [needs_research] Transparência — explicar provas de logs
- [partial] Transparência — exportar provas de logs
- [partial] Transparência — gerar relatório provas de logs
- [partial] Transparência — indexar provas de logs
- [partial] Transparência — inventariar provas de logs
- [needs_research] Transparência — validar provas de logs
- [needs_research] Transparência — verificar integridade provas de logs

### Vulnerabilidades (7 open capabilities)
- [partial] Vulnerabilidades — acompanhar CVE e advisories
- [partial] Vulnerabilidades — detectar alterações CVE e advisories
- [partial] Vulnerabilidades — explicar CVE e advisories
- [partial] Vulnerabilidades — gerar relatório CVE e advisories
- [partial] Vulnerabilidades — indexar CVE e advisories
- [partial] Vulnerabilidades — inventariar CVE e advisories
- [partial] Vulnerabilidades — verificar integridade CVE e advisories

### Vídeo (12 open capabilities)
- [planned] Vídeo — acompanhar frames e timestamps
- [planned] Vídeo — classificar frames e timestamps
- [planned] Vídeo — comparar frames e timestamps
- [planned] Vídeo — correlacionar frames e timestamps
- [planned] Vídeo — detectar alterações frames e timestamps
- [planned] Vídeo — explicar frames e timestamps
- [planned] Vídeo — exportar frames e timestamps
- [planned] Vídeo — gerar relatório frames e timestamps
- [planned] Vídeo — indexar frames e timestamps
- [planned] Vídeo — inventariar frames e timestamps
- [planned] Vídeo — validar frames e timestamps
- [planned] Vídeo — verificar integridade frames e timestamps

### Windows Event Logs (8 open capabilities)
- [partial] Windows Event Logs — acompanhar arquivos EVTX
- [partial] Windows Event Logs — classificar arquivos EVTX
- [partial] Windows Event Logs — comparar arquivos EVTX
- [partial] Windows Event Logs — correlacionar arquivos EVTX
- [partial] Windows Event Logs — exportar arquivos EVTX
- [partial] Windows Event Logs — gerar relatório arquivos EVTX
- [partial] Windows Event Logs — indexar arquivos EVTX
- [partial] Windows Event Logs — verificar integridade arquivos EVTX

### Windows Registry (9 open capabilities)
- [partial] Windows Registry — acompanhar hives e valores
- [partial] Windows Registry — classificar hives e valores
- [partial] Windows Registry — correlacionar hives e valores
- [partial] Windows Registry — explicar hives e valores
- [partial] Windows Registry — exportar hives e valores
- [partial] Windows Registry — gerar relatório hives e valores
- [partial] Windows Registry — indexar hives e valores
- [partial] Windows Registry — validar hives e valores
- [partial] Windows Registry — verificar integridade hives e valores

### YARA (12 open capabilities)
- [partial] YARA — acompanhar regras e correspondências
- [partial] YARA — classificar regras e correspondências
- [partial] YARA — comparar regras e correspondências
- [partial] YARA — correlacionar regras e correspondências
- [partial] YARA — detectar alterações regras e correspondências
- [partial] YARA — explicar regras e correspondências
- [partial] YARA — exportar regras e correspondências
- [partial] YARA — gerar relatório regras e correspondências
- [partial] YARA — indexar regras e correspondências
- [partial] YARA — inventariar regras e correspondências
- [partial] YARA — validar regras e correspondências
- [partial] YARA — verificar integridade regras e correspondências

### macOS forensics (12 open capabilities)
- [partial] macOS forensics — acompanhar Unified Logs e plist
- [partial] macOS forensics — classificar Unified Logs e plist
- [partial] macOS forensics — comparar Unified Logs e plist
- [partial] macOS forensics — correlacionar Unified Logs e plist
- [partial] macOS forensics — detectar alterações Unified Logs e plist
- [partial] macOS forensics — explicar Unified Logs e plist
- [partial] macOS forensics — exportar Unified Logs e plist
- [partial] macOS forensics — gerar relatório Unified Logs e plist
- [partial] macOS forensics — indexar Unified Logs e plist
- [partial] macOS forensics — inventariar Unified Logs e plist
- [partial] macOS forensics — validar Unified Logs e plist
- [partial] macOS forensics — verificar integridade Unified Logs e plist

### Áudio (12 open capabilities)
- [planned] Áudio — acompanhar streams e espectrogramas
- [planned] Áudio — classificar streams e espectrogramas
- [planned] Áudio — comparar streams e espectrogramas
- [planned] Áudio — correlacionar streams e espectrogramas
- [planned] Áudio — detectar alterações streams e espectrogramas
- [planned] Áudio — explicar streams e espectrogramas
- [planned] Áudio — exportar streams e espectrogramas
- [planned] Áudio — gerar relatório streams e espectrogramas
- [planned] Áudio — indexar streams e espectrogramas
- [planned] Áudio — inventariar streams e espectrogramas
- [planned] Áudio — validar streams e espectrogramas
- [planned] Áudio — verificar integridade streams e espectrogramas
