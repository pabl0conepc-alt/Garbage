"use strict";

/* Quatro telas somente leitura para as áreas W3 09–12 (nuvem, contêineres,
 * redes e protocolos). Contrato: docs/W4_WIRE_03.md (rotas e limites) e
 * docs/W5_VERIFY_12.md §4.2 (envelope único {op, args} / {result}).
 *
 * Invariantes desta camada:
 *  - nenhuma função é chamada pelo nome vindo do operador: todo `op` precisa
 *    estar na whitelist estática `area:modulo:funcao` abaixo;
 *  - nenhuma URL é montada a partir de entrada: apenas as rotas literais em
 *    ROUTES são passadas a G.api;
 *  - nada aqui faz rede direta, grava arquivo, constrói PDU/comando ou lê
 *    corpo de protocolo. `G.api` fala somente com a API local de loopback;
 *  - o redutor recursivo reaplica mask_secrets e pseudonimiza endereços
 *    privados antes de qualquer texto chegar ao DOM (el/textContent).
 *
 * A fiação (script tag, _STATIC_FILES, G.EXTRA_VIEWS e handlers) pertence ao
 * agente de integração; ver docs/W6_UI_03.md. */

(function () {
  const G = window.GARBAGE;
  G.views = G.views || {};

  const {
    el, api, toast, pageHeader, panel, badge, table, metric,
    loadingBlock, inlineError, formatNumber,
  } = G;

  const MAX_STRING = 4096;
  const MAX_ITEMS = 200;
  const MAX_KEYS = 60;
  const MAX_DEPTH = 8;
  const MAX_LOG_CHARS = 600;
  const MAX_CHECKS = 20;
  const MAX_FINDINGS = 200;
  const MAX_FILES = 8;
  const MAX_FILE_BYTES = 4 * 1024 * 1024;
  const MAX_SOURCE_CHARS = 8 * 1024 * 1024;

  /* Caminhos canônicos completos. Nunca concatenar o prefixo /api/. */
  const ROUTES = Object.freeze({
    catalog: Object.freeze({
      "09": "/api/w3/checks/catalog?area=09",
      "10": "/api/w3/checks/catalog?area=10",
      "11": "/api/w3/checks/catalog?area=11",
      "12": "/api/w3/checks/catalog?area=12",
    }),
    analyze: Object.freeze({
      "09": "/api/w3/cloud/analyze",
      "10": "/api/w3/containers/analyze",
      "11": "/api/w3/network/analyze",
      "12": "/api/w3/protocols/analyze",
    }),
  });

  const AREAS = Object.freeze({
    "09": Object.freeze({
      view: "w3CloudAudit",
      title: "Postura de nuvem",
      lead: "Achados AWS/Azure/GCP/OCI, delta IAM e cobertura de logs. A análise é offline: nenhuma conta é consultada e nenhum export é gravado.",
      limit: "Até 1000 instruções por política, 20 000 registros por export e 5000 achados devolvidos. Exportações grandes devem usar o módulo local.",
      groups: [
        { label: "Identidade e acesso", match: /iam|role|policy|principal|service.?account|entra|access|binding|conditional|rbac/i },
        { label: "Registros e cobertura", match: /log|audit|activity|retention|coverage|finding|trail|config/i },
        { label: "Armazenamento e chaves", match: /bucket|storage|kms|key|lifecycle|cloudfront|storage_iam/i },
        { label: "Rede e inventário", match: /security.?group|acl|nsg|firewall|vpc|flow|region|inventor|resource|compartment|cis|oci/i },
      ],
    }),
    "10": Object.freeze({
      view: "w3ContainerAudit",
      title: "Contêineres e manifests",
      lead: "Imagem/configuração, RBAC, securityContext, manifests e camadas OCI. Nenhuma imagem é executada e nenhum cluster é contatado.",
      limit: "Até 50 000 linhas YAML, 10 000 objetos e 8 MiB por arquivo descomprimido; no máximo 8 blobs base64 por manifesto.",
      groups: [
        { label: "Imagem e configuração", match: /image|inspect|tag|compose|volume|mount|inventory|docker/i },
        { label: "RBAC e admission", match: /rbac|role|binding|admission|gatekeeper|kyverno|service.?account|token/i },
        { label: "Contexto de segurança", match: /security.?context|root|capabilit|seccomp|apparmor|isolat|probes|host|policy/i },
        { label: "Manifests e camadas", match: /manifest|helm|kustomize|argo|flux|crd|digest|layer|resource|metrics|dependency|checklist/i },
      ],
    }),
    "11": Object.freeze({
      view: "w3NetworkReview",
      title: "Revisão de redes",
      lead: "Captura offline, TLS/DNS/HTTP, logs Zeek/EVE, lacunas e proveniência. Endereços privados aparecem como pseudônimos estáveis; a captura original nunca é devolvida.",
      limit: "Até 20 000 pacotes/tuplas e 10 000 resultados por consulta; captura limitada a 8 MiB e critérios validados antes da leitura.",
      groups: [
        { label: "Pacotes e fluxos", match: /packet|ip|tcp|udp|flow|fragment|reassembl|icmp|multicast|conversation|persistent|session/i },
        { label: "TLS, DNS e HTTP", match: /tls|dns|http|quic|dhcp|arp|certificate|header|content_length|hello|negotiation/i },
        { label: "Zeek, EVE e proveniência", match: /zeek|eve|provenance|hash|compare|gap|timestamp|coverage|filter/i },
      ],
    }),
    "12": Object.freeze({
      view: "w3ProtocolReview",
      title: "Protocolos corporativos e industriais",
      lead: "SMB2, NFS/Kerberos/LDAP, Modbus/DNP3/OPC UA e inventário industrial. Somente metadados observáveis: nenhum corpo de mensagem, valor Kerberos ou comando de controle é lido ou gerado.",
      limit: "Até 5000 mensagens/registros e 4096 caracteres por campo de texto; nenhum corpo de protocolo é decodificado.",
      groups: [
        { label: "Protocolos corporativos", match: /smb|nfs|kerberos|ldap|rdp|ssh|ftp|smtp|starttls|plaintext/i },
        { label: "Protocolos industriais", match: /modbus|dnp3|opcua|bacnet|s7comm|profinet|enip|dcp/i },
        { label: "Logs e inventário de rede", match: /log|syslog|bgp|ospf|lldp|cdp|stp|arp|mac|ptp|ntp|ipsec|vpn|wlan|firewall|aaa|radius|tacacs|qos|acl|segment|neighbor|protocol_inventory/i },
      ],
    }),
  });

  /* 247 IDs permitidos: as 252 funções públicas das branches W3 09–12 menos
   * cinco com efeito de gravação/saída binária ou exemplo (W4_WIRE_03 §5). */
  const ALLOWED = Object.freeze({
    "09": Object.freeze({
      cloud_posture: Object.freeze(["default_wildcard_rules", "detect_broad_wildcards", "compare_iam_policies", "audit_s3_buckets", "audit_s3_retention", "check_lifecycle_retention", "load_config_report", "compare_config_baseline", "summarize_securityhub_findings", "analyze_access_findings", "catalog_kms_keys", "check_key_rotation", "audit_security_groups", "compare_network_acls", "audit_ec2_tags", "load_vpc_flow_logs", "summarize_flows", "documents", "map_load_balancer_relations", "inventory_cloudfront", "assess_cloudwatch_retention", "import_azure_activity_logs", "mask_sensitive_fields", "interpret_entra_signins", "review_conditional_access", "catalog_service_principals", "compare_azure_role_assignments", "analyze_nsg_rules", "import_resource_graph_csv", "check_activity_log_retention", "import_gcp_audit_logs", "analyze_gcp_iam_bindings", "inactive_gcp_service_accounts", "compare_org_policies", "inventory_gcp_firewall", "analyze_cloud_storage_iam", "gcp_audit_log_coverage", "load_oci_audit", "group_by_compartment", "summarize_compartments", "analyze_oci_policy", "catalog_resources_by_region", "compare_inventories", "find_orphan_resources", "map_cis_controls", "load_cspm_results", "normalize_cloud_findings", "describe_cloud_records", "detect_region_conflicts", "validate_audit_export_completeness", "query_audit_trail", "describe_required_apis"]),
      cloud_audit: Object.freeze(["load_cloudtrail", "service_name", "group_by_service", "iam_change_sequence", "expand_iam_policy"]),
    }),
    "10": Object.freeze({
      cloud_native_audit: Object.freeze(["yaml_documents", "inspect_image_config", "detect_root_user", "label_inventory", "image_inventory", "mutable_tag_findings", "analyze_compose", "compare_compose", "normalize_docker_inspect", "group_docker_events", "volume_usage", "detect_host_mounts", "capability_report", "isolation_modes", "compare_isolation", "seccomp_report", "validate_apparmor", "load_kubernetes_audit", "group_audit_events", "rbac_changes", "broad_cluster_bindings", "compare_rbac", "network_policy_map", "namespaces_without_policy", "pod_security_admission"]),
      k8s_audit: Object.freeze(["parse_manifests", "iter_workloads", "audit_security_context", "find_host_usage", "audit_service_account_tokens", "validate_resources", "compare_resources_with_metrics", "analyze_probes", "find_unpinned_images", "helm_release_report", "compare_helm_charts", "kustomize_report", "argo_inventory", "argo_sync_report", "flux_events_report", "validate_gatekeeper", "kyverno_report", "crd_catalog", "compare_crds", "ingress_report", "tls_secret_inventory", "secret_rotation_report", "etcd_config_audit", "service_dependencies", "correlate_metrics_events", "collection_checklist"]),
      oci_inventory: Object.freeze(["sha256_digest", "validate_manifest", "compare_digests", "layer_report"]),
    }),
    "11": Object.freeze({
      network_packets: Object.freeze(["iter_ip_packets", "tcp_retransmissions", "tcp_handshake_timing", "tcp_closures", "tcp_options", "ip_fragmentation", "reassemble_ip", "dns_messages", "dns_truncation", "dns_response_ttls", "dns_unanswered", "tls_hellos", "tls_negotiation", "tls_extensions", "tls_certificates"]),
      net_protocol_forensics: Object.freeze(["tls_client_hello_observations", "tls_certificate_inventory", "expired_certificates", "http_header_analysis", "content_length_mismatches", "http2_metadata", "quic_metadata", "classify_flows", "endpoint_pivot", "conversation_matrix", "sankey_zones", "persistent_connections", "dhcp_transactions", "dhcp_leases", "arp_analysis"]),
      capture_review: Object.freeze(["icmp_summary", "multicast_summary", "tls_renegotiation", "import_zeek_logs", "import_eve_json", "correlate_eve", "compare_captures", "capture_gaps", "timestamp_report", "query_packets", "apply_saved_filters", "provenance_hashes", "protocol_coverage", "mask_private_addresses"]),
      pcap_offline: Object.freeze(["validate_pcap", "iter_packets", "tcp_flow_summary", "udp_sessions"]),
    }),
    "12": Object.freeze({
      corporate_protocols: Object.freeze(["parse_nfs3", "parse_nfs4", "parse_kerberos", "parse_ldap", "group_ldap_transactions", "classify_ldap_operations", "parse_rdp_negotiation", "parse_ssh_banner", "parse_ssh_algorithms", "inventory_ftp", "detect_ftps", "parse_smtp_ehlo", "parse_starttls", "detect_legacy_plaintext"]),
      industrial_protocols: Object.freeze(["parse_modbus_tcp", "catalog_modbus_functions", "summarize_modbus_units", "parse_dnp3", "find_dnp3_gaps", "parse_opcua", "group_opcua_sessions", "describe_opcua_security", "parse_bacnet", "list_bacnet_services", "parse_s7comm"]),
      industrial_net: Object.freeze(["mask_identifiers", "iter_frames", "iter_transport", "parse_s7comm", "s7comm_operations", "parse_enip", "enip_summary", "parse_profinet_dcp", "profinet_dcp_inventory", "classify_ethertype", "ethertype_inventory", "parse_ptp", "ptp_offsets", "ptp_summary", "parse_ntp", "ntp_observations", "detect_inconsistent_ntp_servers", "parse_iptables_log", "parse_pfsense_log", "parse_fortinet_log", "parse_asa_log", "parse_firewall_log", "parse_ipsec_log", "ipsec_summary", "parse_openvpn_log", "parse_wireguard_log", "vpn_log_summary", "parse_wlan_controller_log", "wlan_metadata_summary", "parse_syslog", "group_syslog", "stp_topology_changes", "parse_bgp_log", "bgp_session_states", "render_bgp_sessions", "parse_bgp_prefixes", "compare_bgp_prefixes", "ospf_adjacency_changes", "ospf_summary", "parse_lldp_inventory", "parse_cdp_inventory", "reconstruct_neighbors", "parse_arp_table", "parse_mac_table", "compare_network_segments", "parse_dhcp_snooping_log", "parse_dai_log", "switch_security_events", "parse_radius_log", "parse_tacacs_log", "aaa_log_summary", "parse_qos_config", "parse_acl", "compare_acls", "syslog_field_map", "normalize_syslog_fields", "detect_truncated_syslog", "protocol_inventory", "render_protocol_inventory"]),
      smb_parser: Object.freeze(["parse_smb2", "group_sessions", "operation_counts"]),
    }),
  });

  /* Nomes que nunca devem atravessar a fronteira, mesmo que apareçam num
   * catálogo futuro: efeito de gravação, rede, execução ou construção de PDU. */
  const FORBIDDEN_FUNC = /^(?:.*(?:fetch|write|save|store|upload|download|export|build|construct|generate|send|execute|run_demo|demo|install|apply|delete|remove|publish)|pdu|command|payload|raw|body)$/i;

  function parseId(id) {
    if (typeof id !== "string") return null;
    const parts = id.split(":");
    if (parts.length !== 3) return null;
    const area = parts[0];
    const module = parts[1];
    const func = parts[2];
    if (!/^\d{2}$/.test(area)) return null;
    if (!/^[a-z][a-z0-9_]*$/.test(module) || !/^[a-z][a-z0-9_]*$/.test(func)) return null;
    if (FORBIDDEN_FUNC.test(func)) return null;
    const funcs = ALLOWED[area] && ALLOWED[area][module];
    if (!funcs || funcs.indexOf(func) === -1) return null;
    return { area, module, func };
  }

  function isAllowed(id, area) {
    const parsed = parseId(id);
    return Boolean(parsed) && (!area || parsed.area === area);
  }

  /* ------------------------------------------------------------------ *
   * mask_secrets (paridade com garbage_intel/redaction.py) e redutor    *
   * ------------------------------------------------------------------ */

  const RE_HEADER_SECRET = /["']?\b(authorization|proxy-authorization|auth-key|x-api-key|x-apikey|api-key|apikey|hibp-api-key|chave-api-dados)\b["']?(\s*[:=]\s*)(bearer\s+|bot\s+|basic\s+)?([^\s,;&"'}\]]+)/gi;
  const RE_QUERY_SECRET = /([?&](?:api[_-]?key|apikey|key|token|access[_-]?token|secret|password|auth[_-]?key|client[_-]?secret|sig|signature)=)([^&#\s"']+)/gi;
  const RE_FIELD_SECRET = /["']?\b(api[_-]?key|apikey|auth[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|token|secret|password|passwd|pwd|cookie)\b["']?(\s*[:=]\s*)(["']?)([^\s,;&"'}\]]+)/gi;
  const RE_BEARER = /(\bbearer\s+)([A-Za-z0-9._~+/=-]{6,})/gi;
  const RE_CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g;
  const RE_SPACES = /\s{2,}/g;

  function maskSecrets(message) {
    let text = message === null || message === undefined ? "" : String(message);
    if (!text) return text;
    text = text.replace(RE_HEADER_SECRET, (_all, label, sep, prefix) => `${label}${sep}${prefix || ""}***`);
    text = text.replace(RE_QUERY_SECRET, (_all, prefix) => `${prefix}***`);
    text = text.replace(RE_FIELD_SECRET, (_all, label, sep, quote) => `${label}${sep}${quote}***`);
    text = text.replace(RE_BEARER, (_all, prefix) => `${prefix}***`);
    return text;
  }

  function sanitizeError(error) {
    if (!error) return "Erro local sem detalhes.";
    const message = error.message || (typeof error === "string" ? error : String(error));
    let text = maskSecrets(message).replace(RE_CONTROL, " ").replace(RE_SPACES, " ").trim();
    if (!text) text = error.code ? String(error.code) : "Erro local sem detalhes.";
    return text.length > MAX_LOG_CHARS ? `${text.slice(0, MAX_LOG_CHARS - 1)}…` : text;
  }

  const SENSITIVE_KEY = /^(?:raw|.*_raw|.*_b64|content|payload|body|line|message|secret|.*_secret|token|.*_token|password|passwd|pwd|cookie|set-cookie|authorization|proxy-authorization|x-api-key|api[_-]?key|apikey|private[_-]?key|recovery[_-]?key|credential|.*_credential|stringdata|secretdata|secret[._]data|author|maintainers|owner|group|account|username|user|person|full[_-]?name|address|phone|birth|geoloc|email|cpf|rg|contact|recipient|evidence|fingerprint|certificate)$/i;

  const PRIVATE_V4 = Object.freeze([
    { prefix: [0], bits: 8 }, { prefix: [10], bits: 8 },
    { prefix: [100, 64], bits: 10 }, { prefix: [127], bits: 8 },
    { prefix: [169, 254], bits: 16 }, { prefix: [172, 16], bits: 12 },
    { prefix: [192, 0], bits: 24 }, { prefix: [192, 168], bits: 16 },
    { prefix: [198, 18], bits: 15 },
  ]);
  const RE_IPV4 = /(^|[^\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])/g;
  const RE_IPV6 = /(^|[^0-9A-Za-z:])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![0-9A-Za-z:])/g;
  const RE_LOCAL_HOST = /(^|[^A-Za-z0-9-])((?:[A-Za-z0-9-]+\.)*(?:[A-Za-z0-9-]+\.)(?:local|internal|lan|corp|intranet|arpa))(?![A-Za-z0-9-])/gi;
  const PSEUDONYMS = new Map();
  const MAX_PSEUDONYMS = 1000;

  function isPrivateV4(candidate) {
    const octets = candidate.split(".").map(Number);
    if (octets.length !== 4 || octets.some((value) => !Number.isInteger(value) || value < 0 || value > 255)) return false;
    const packed = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
    return PRIVATE_V4.some(({ prefix, bits }) => {
      let network = 0;
      for (const octet of prefix) network = (network << 8) | octet;
      network = (network << (32 - prefix.length * 8)) >>> 0;
      const mask = bits === 32 ? 0xffffffff : (0xffffffff << (32 - bits)) >>> 0;
      return ((packed & mask) >>> 0) === ((network & mask) >>> 0);
    });
  }

  function isPrivateV6(candidate) {
    const value = candidate.toLowerCase();
    return value === "::" || value === "::1" || /^f[cd][0-9a-f]/.test(value) || /^fe[89ab]/.test(value);
  }

  function token(kind, value) {
    const key = `${kind}|${value.toLowerCase()}`;
    let alias = PSEUDONYMS.get(key);
    if (!alias) {
      let a = 0x811c9dc5;
      let b = 0x01000193;
      for (let i = 0; i < key.length; i += 1) {
        const code = key.charCodeAt(i);
        a = Math.imul(a ^ code, 0x01000193) >>> 0;
        b = Math.imul(b + code + i, 0x85ebca6b) >>> 0;
      }
      alias = `<${kind}-${a.toString(16).padStart(8, "0")}${b.toString(16).padStart(8, "0").slice(0, 2)}>`;
      if (PSEUDONYMS.size >= MAX_PSEUDONYMS) PSEUDONYMS.clear();
      PSEUDONYMS.set(key, alias);
    }
    return alias;
  }

  function pseudonymize(text) {
    let result = text.replace(RE_IPV4, (all, prefix, candidate) =>
      isPrivateV4(candidate) ? `${prefix}${token("priv4", candidate)}` : all);
    result = result.replace(RE_IPV6, (all, prefix, candidate) =>
      isPrivateV6(candidate) ? `${prefix}${token("priv6", candidate)}` : all);
    result = result.replace(RE_LOCAL_HOST, (all, prefix, candidate) =>
      `${prefix}${token("host", candidate)}`);
    return result;
  }

  function cleanText(value) {
    let text = maskSecrets(value).replace(RE_CONTROL, " ");
    text = pseudonymize(text);
    return text.length > MAX_STRING ? `${text.slice(0, MAX_STRING)}…` : text;
  }

  function reduce(value) {
    const seen = new WeakSet();
    function walk(input, depth, parentKey) {
      if (parentKey && SENSITIVE_KEY.test(parentKey)) return "<redacted>";
      if (input === null || input === undefined) return null;
      if (typeof input === "string") return cleanText(input);
      if (typeof input === "number") return Number.isFinite(input) ? input : null;
      if (typeof input === "boolean") return input;
      if (typeof input === "bigint") return cleanText(String(input).slice(0, 64));
      if (typeof input === "function" || typeof input === "symbol") return null;
      if (input instanceof Date) return input.toISOString().slice(0, 32);
      if (depth >= MAX_DEPTH) return "<depth-limit>";
      if (Array.isArray(input)) {
        return input.slice(0, MAX_ITEMS).map((item) => walk(item, depth + 1, parentKey));
      }
      if (typeof input !== "object") return null;
      if (seen.has(input)) return "<circular>";
      seen.add(input);
      const output = Object.create(null);
      const keys = Object.keys(input);
      for (const key of keys.slice(0, MAX_KEYS)) {
        output[cleanText(key)] = SENSITIVE_KEY.test(key) ? "<redacted>" : walk(input[key], depth + 1, key);
      }
      if (keys.length > MAX_KEYS) output.__keys_omitted = keys.length - MAX_KEYS;
      seen.delete(input);
      return output;
    }
    return walk(value, 0);
  }

  /* ------------------------------------------------------------------ *
   * Entrada validada: somente conteúdo inline, sem caminhos do cliente  *
   * ------------------------------------------------------------------ */

  const FORBIDDEN_ARG = /^(?:path|directory|base_dir|output_dir|root|database|file|filename|filesystem|stream|reader|sink|key|private_key|authorized|sql|params|url|uri|registry|endpoint|executor|clock|now|as_of|query_text|predicate_source|include_raw|include_script_text|include_command_text|include_values|include_names|destination|output|pdu|command|payload|body|raw|secret|token|password)$/i;
  const UNSAFE_TEXT = /(?:^|[\s"'(=])(?:\/etc\/|\/var\/|file:\/\/|s3:\/\/|https?:\/\/|\\\\|\.\.(?:\/|\\|$))/i;
  const FILE_NAME = /^[^\\/\u0000-\u001f]{1,120}$/;
  const FILE_EXT = /\.(?:json|json\.gz|ndjson|csv|csv\.gz|log|txt)$/i;

  function validateFiles(files) {
    if (!Array.isArray(files) || files.length > MAX_FILES) {
      return "source.files deve ter no máximo 8 arquivos.";
    }
    for (const file of files) {
      if (!file || typeof file !== "object" || Array.isArray(file)) return "Cada arquivo precisa ser um objeto.";
      const name = typeof file.name === "string" ? file.name : "";
      if (!FILE_NAME.test(name) || name.indexOf("..") !== -1 || name.charAt(0) === "." || !FILE_EXT.test(name)) {
        return "Nome de arquivo inválido: use apenas o componente final com extensão permitida.";
      }
      const encoded = typeof file.content_base64 === "string" ? file.content_base64 : "";
      if (!/^[A-Za-z0-9+/]*={0,2}$/.test(encoded) || encoded.length % 4 !== 0 || encoded.length > Math.ceil(MAX_FILE_BYTES / 3) * 4) {
        return "content_base64 inválido ou acima de 4 MiB por arquivo.";
      }
    }
    return null;
  }

  function scanSource(value, depth) {
    if (depth > 6) return "source é profundo demais.";
    if (typeof value === "string") {
      return value.length > MAX_SOURCE_CHARS || UNSAFE_TEXT.test(value)
        ? "source contém texto muito longo ou um caminho/URL não permitido."
        : null;
    }
    if (value === null || typeof value !== "object") return null;
    if (Array.isArray(value)) {
      for (const item of value) {
        const problem = scanSource(item, depth + 1);
        if (problem) return problem;
      }
      return null;
    }
    for (const [key, item] of Object.entries(value)) {
      if (FORBIDDEN_ARG.test(key)) return `Campo de source não permitido: ${key}`;
      const problem = scanSource(item, depth + 1);
      if (problem) return problem;
    }
    if (Object.prototype.hasOwnProperty.call(value, "files")) {
      const problem = validateFiles(value.files);
      if (problem) return problem;
    }
    return null;
  }

  function parseSource(raw) {
    if (!raw || !raw.trim()) return { value: { text: "" }, error: null };
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (_error) {
      parsed = { text: raw };
    }
    if (typeof parsed === "string") parsed = { text: parsed };
    if (!parsed || typeof parsed !== "object") return { value: null, error: "source precisa ser objeto, lista ou texto." };
    const problem = scanSource(parsed, 0);
    if (problem) return { value: null, error: problem };
    return { value: parsed, error: null };
  }

  function parseOptions(raw, maxResults) {
    const value = { max_results: maxResults };
    if (!raw || !raw.trim()) return { value, error: null };
    let extra;
    try {
      extra = JSON.parse(raw);
    } catch (_error) {
      return { value: null, error: "Opções adicionais precisam ser um JSON válido." };
    }
    if (!extra || typeof extra !== "object" || Array.isArray(extra)) {
      return { value: null, error: "Opções adicionais precisam ser um objeto." };
    }
    const keys = Object.keys(extra);
    if (keys.length > 8) return { value: null, error: "No máximo 8 opções adicionais." };
    for (const key of keys) {
      if (!/^[A-Za-z][A-Za-z0-9_]{0,40}$/.test(key) || FORBIDDEN_ARG.test(key)) {
        return { value: null, error: `Opção não permitida: ${key}` };
      }
      const item = extra[key];
      if (typeof item === "string" && item.length <= MAX_STRING) value[key] = cleanText(item);
      else if (typeof item === "number" && Number.isFinite(item)) value[key] = item;
      else if (typeof item === "boolean") value[key] = item;
      else return { value: null, error: `Opção com tipo não permitido: ${key}` };
    }
    return { value, error: null };
  }

  /* ------------------------------------------------------------------ *
   * Chamada e projeção dos resultados                                   *
   * ------------------------------------------------------------------ */

  function asList(value) {
    return Array.isArray(value) ? value : [];
  }

  function envelopeValue(payload) {
    if (!payload || typeof payload !== "object") return payload;
    if (Object.prototype.hasOwnProperty.call(payload, "result")) return payload.result;
    if (Object.prototype.hasOwnProperty.call(payload, "results")) return payload.results;
    if (Object.prototype.hasOwnProperty.call(payload, "value")) return payload.value;
    return payload;
  }

  async function runArea(area, ids, source, options) {
    const route = ROUTES.analyze[area];
    if (!route) throw new Error("Área desconhecida.");
    const results = [];
    /* Um `op` por chamada (W5 §4.2). A falha de um não aborta os demais. */
    for (const id of ids) {
      if (!isAllowed(id, area)) {
        results.push({ id, ok: false, error: "ID fora da whitelist.", code: "INVALID_CHECK" });
        continue;
      }
      try {
        const payload = await api(route, {
          method: "POST",
          body: JSON.stringify({ op: id, args: { source, options } }),
        });
        const inner = envelopeValue(payload);
        const batched = Array.isArray(payload && payload.results) ? payload.results
          : Array.isArray(inner) && inner.length && inner.every((item) =>
            item && typeof item === "object" && ("ok" in item || "error" in item)) ? inner : null;
        if (batched) {
          for (const item of batched) {
            results.push({
              id: typeof item.id === "string" ? item.id : id,
              ok: item.ok !== false,
              value: item.ok === false ? undefined : reduce(item.value !== undefined ? item.value : item),
              error: item.ok === false ? sanitizeError(item.error || { code: item.code }) : undefined,
              code: item.code || (payload && payload.code) || undefined,
              truncated: Boolean(payload.truncated),
              notes: asList(payload.notes).map(cleanText),
            });
          }
        } else {
          const failed = Boolean(payload && (payload.ok === false || payload.error));
          results.push({
            id,
            ok: !failed,
            value: failed ? undefined : reduce(inner),
            error: failed ? sanitizeError(payload.error || { code: payload.code }) : undefined,
            code: failed && payload.code ? cleanText(String(payload.code)) : undefined,
            truncated: Boolean(payload && payload.truncated),
            notes: asList(payload && payload.notes).map(cleanText),
            limits: payload && payload.limits ? reduce(payload.limits) : undefined,
            total: typeof (payload && payload.total) === "number" ? payload.total : undefined,
            cap: typeof (payload && payload.cap) === "number" ? payload.cap : undefined,
          });
        }
      } catch (error) {
        results.push({
          id,
          ok: false,
          error: sanitizeError(error),
          code: error && error.code ? cleanText(String(error.code)) : "LOCAL_CHECK_ERROR",
        });
      }
    }
    return results;
  }

  function firstString(item, keys) {
    for (const key of keys) {
      if (item && typeof item[key] === "string" && item[key]) return item[key];
      if (item && typeof item[key] === "number") return String(item[key]);
    }
    return "";
  }

  function compact(value) {
    let text;
    try {
      text = JSON.stringify(value);
    } catch (_error) {
      text = String(value);
    }
    if (!text) return "—";
    return text.length > 2000 ? `${text.slice(0, 2000)}…` : text;
  }

  function findingsOf(value) {
    const items = [];
    if (Array.isArray(value)) items.push(...value);
    else if (value && typeof value === "object") {
      let nested = false;
      for (const key of ["findings", "issues", "results", "alerts", "rows", "items", "events"]) {
        if (Array.isArray(value[key])) {
          items.push(...value[key]);
          nested = true;
        }
      }
      if (!nested) items.push(value);
    } else if (value !== null && value !== undefined) {
      items.push({ detail: String(value) });
    }
    return items.slice(0, MAX_FINDINGS).map((item) => {
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        return { code: "—", severity: "", resource: "", detail: cleanText(String(item)) };
      }
      return {
        code: firstString(item, ["code", "rule", "check", "type", "id"]) || "—",
        severity: firstString(item, ["severity", "level", "risk", "status"]),
        resource: firstString(item, ["resource", "target", "subject", "name", "identifier"]),
        detail: firstString(item, ["detail", "description", "note", "summary"]) || compact(item),
      };
    });
  }

  function severityBadge(level) {
    const value = String(level || "").toLowerCase();
    const tone = /high|critical|danger|fail|error/.test(value) ? "danger"
      : /medium|warn|moderate|possible/.test(value) ? "warning"
        : /low|info|notice/.test(value) ? "info"
          : /ok|pass|success|none/.test(value) ? "success" : "neutral";
    return badge(value || "—", tone);
  }

  function drawResults(host, results, meta) {
    const findings = [];
    for (const result of results) {
      if (result.ok) findings.push(...findingsOf(result.value));
    }
    const failed = results.filter((result) => !result.ok);
    const truncated = results.some((result) => result.truncated);
    host.replaceChildren(
      el("div", { class: "metric-grid" },
        metric({ label: "Checagens", value: String(results.length) }),
        metric({ label: "Sucessos", value: formatNumber(results.length - failed.length) }),
        metric({ label: "Falhas", value: formatNumber(failed.length) }),
        metric({ label: "Achados exibidos", value: formatNumber(findings.length) }),
      ),
      el("p", {}, badge(
        truncated ? "Resultados cortados pelo servidor" : "Resultados completos",
        truncated ? "warning" : "success",
      )),
      failed.length
        ? panel({ eyebrow: "ERROS", title: "Checagens que falharam", caption: `${failed.length} falha(s)` },
            el("ul", {}, ...failed.map((result) => el("li", {},
              el("code", {}, `${result.id} (${result.code || "ERRO"})`),
              " — ",
              result.error || "Erro sem detalhes.",
            ))))
        : null,
      table({
        columns: [
          { label: "CÓDIGO", render: (row) => el("code", {}, row.code) },
          { label: "SEVERIDADE", render: (row) => severityBadge(row.severity) },
          { label: "RECURSO", render: (row) => el("code", {}, row.resource || "—") },
          { label: "DETALHE", render: (row) => el("span", {}, row.detail || "—") },
        ],
        rows: findings.slice(0, MAX_FINDINGS),
        emptyMessage: "Nenhum achado nas checagens executadas.",
      }),
      el("p", { class: "tool-limit" }, `${meta.limit} No máximo ${MAX_FINDINGS} achados por tela. ` +
        "Endereços privados e hostnames internos são pseudônimos estáveis; marcadores devolvidos pelo servidor são mantidos como texto."),
    );
  }

  function catalogOps(payload, area) {
    const raw = payload && Array.isArray(payload.ops) ? payload.ops
      : payload && Array.isArray(payload.checks) ? payload.checks
        : payload && Array.isArray(payload.results) ? payload.results : [];
    return raw.map((op) => {
      const id = typeof op === "string" ? op : op && (op.id || op.op);
      if (!isAllowed(id, area)) return null;
      return {
        id,
        summary: cleanText((op && (op.summary || op.description)) || ""),
        args: op && op.args ? Object.keys(op.args).slice(0, 8).join(", ") : "",
        limits: op && op.limits ? cleanText(compact(reduce(op.limits))) : "",
      };
    }).filter(Boolean);
  }

  function drawChecks(ops, meta, selected) {
    const nodes = [];
    const assigned = new Map();
    for (const op of ops) {
      let index = -1;
      for (let position = 0; position < meta.groups.length; position += 1) {
        if (meta.groups[position].match.test(`${op.id} ${op.summary}`)) {
          index = position;
          break;
        }
      }
      assigned.set(op.id, index);
    }
    for (let position = 0; position < meta.groups.length; position += 1) {
      const group = meta.groups[position];
      const items = ops.filter((op) => assigned.get(op.id) === position);
      if (!items.length) continue;
      nodes.push(el("h3", {}, group.label));
      nodes.push(el("div", { class: "check-list", role: "group", "aria-label": group.label },
        ...items.map((op) => el("label", { class: "check-option" },
          el("input", {
            type: "checkbox",
            value: op.id,
            "aria-label": `Selecionar ${op.id}`,
            onChange: (event) => {
              if (event && event.target && event.target.checked) selected.add(op.id);
              else selected.delete(op.id);
            },
          }),
          el("code", {}, op.id),
          el("span", {}, op.summary || "—"),
          op.args ? el("span", { class: "field-hint" }, `args: ${op.args}`) : null,
        )),
      ));
    }
    const rest = ops.filter((op) => assigned.get(op.id) === -1);
    if (rest.length) {
      nodes.push(el("h3", {}, "Outras checagens"));
      nodes.push(el("div", { class: "check-list", role: "group", "aria-label": "Outras checagens" },
        ...rest.map((op) => el("label", { class: "check-option" },
          el("input", {
            type: "checkbox",
            value: op.id,
            "aria-label": `Selecionar ${op.id}`,
            onChange: (event) => {
              if (event && event.target && event.target.checked) selected.add(op.id);
              else selected.delete(op.id);
            },
          }),
          el("code", {}, op.id),
          el("span", {}, op.summary || "—"),
        )),
      ));
    }
    if (!ops.length) nodes.push(el("p", { class: "panel-empty" }, "Nenhuma checagem permitida no catálogo; use a entrada manual."));
    return nodes;
  }

  function parseManualIds(raw, area) {
    const ids = [];
    for (const line of String(raw || "").split(/[\n,;]+/)) {
      const id = line.trim();
      if (!id) continue;
      if (!isAllowed(id, area)) return { error: `ID fora da whitelist: ${id}` };
      ids.push(id);
    }
    return { ids };
  }

  async function renderArea(root, area) {
    const meta = AREAS[area];
    const selected = new Set();
    const catalogHost = el("div", {}, loadingBlock("Lendo o catálogo…"));
    const checksHost = el("div", {}, el("p", { class: "panel-empty" }, "Carregando checagens permitidas…"));
    const sourceArea = el("textarea", {
      class: "input",
      rows: "7",
      spellcheck: "false",
      "aria-label": "Conteúdo inline (JSON, JSONL ou texto)",
      placeholder: 'Ex.: {"resources": [...]}  — sem caminhos, URLs ou arquivos locais',
    });
    const filesArea = el("textarea", {
      class: "input",
      rows: "4",
      spellcheck: "false",
      "aria-label": "Arquivos inline em JSON",
      placeholder: 'Opcional: [{"name":"export.json","content_base64":"..."}]',
    });
    const manualArea = el("textarea", {
      class: "input",
      rows: "3",
      spellcheck: "false",
      "aria-label": "IDs de checagens (um por linha)",
      placeholder: "09:cloud_posture:detect_broad_wildcards",
    });
    const optionsArea = el("textarea", {
      class: "input",
      rows: "3",
      spellcheck: "false",
      "aria-label": "Opções adicionais em JSON",
      placeholder: 'Opcional: {"expected_min_days":30}',
    });
    const maxResults = el("input", {
      class: "input compact-select",
      type: "number",
      min: "1",
      max: "1000",
      value: "200",
      "aria-label": "Máximo de resultados (1 a 1000)",
    });
    const resultHost = el("div", {}, el("p", { class: "panel-empty" }, "Selecione de 1 a 20 checagens e execute."));
    const statusHost = el("div");

    async function loadCatalog() {
      catalogHost.replaceChildren(loadingBlock("Lendo o catálogo…"));
      try {
        const payload = await api(ROUTES.catalog[area]);
        const ops = catalogOps(payload, area);
        checksHost.replaceChildren(...drawChecks(ops, meta, selected));
        catalogHost.replaceChildren(el("p", { class: "tool-limit" },
          `${ops.length} checagem(ns) permitida(s) nesta área. IDs de outras áreas ou fora da whitelist são ignorados.`));
      } catch (error) {
        checksHost.replaceChildren(inlineError("Catálogo indisponível: informe os IDs manualmente."));
        catalogHost.replaceChildren(inlineError(sanitizeError(error)));
      }
    }

    const runButton = el("button", {
      class: "button button-primary button-small",
      type: "button",
      onClick: execute,
    }, "Executar checagens selecionadas");

    async function execute() {
      const manual = parseManualIds(manualArea.value, area);
      if (manual.error) {
        statusHost.replaceChildren(inlineError(manual.error));
        return;
      }
      const ids = [];
      for (const id of [...selected, ...manual.ids]) {
        if (isAllowed(id, area) && ids.indexOf(id) === -1) ids.push(id);
      }
      if (!ids.length || ids.length > MAX_CHECKS) {
        statusHost.replaceChildren(inlineError(`Selecione de 1 a ${MAX_CHECKS} checagens.`));
        return;
      }
      let sourceText = sourceArea.value || "";
      if (filesArea.value && filesArea.value.trim()) {
        let files;
        try {
          files = JSON.parse(filesArea.value);
        } catch (_error) {
          statusHost.replaceChildren(inlineError("A lista de arquivos não é um JSON válido."));
          return;
        }
        if (!Array.isArray(files)) {
          statusHost.replaceChildren(inlineError("A lista de arquivos precisa ser um array."));
          return;
        }
        const problem = validateFiles(files);
        if (problem) {
          statusHost.replaceChildren(inlineError(problem));
          return;
        }
        let parsed;
        try {
          parsed = sourceText.trim() ? JSON.parse(sourceText) : {};
        } catch (_error) {
          parsed = { text: sourceText };
        }
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) parsed = { text: sourceText };
        parsed.files = files;
        sourceText = JSON.stringify(parsed);
      }
      const source = parseSource(sourceText);
      if (source.error) {
        statusHost.replaceChildren(inlineError(source.error));
        return;
      }
      const count = Number(maxResults.value);
      if (!Number.isInteger(count) || count < 1 || count > 1000) {
        statusHost.replaceChildren(inlineError("max_results precisa estar entre 1 e 1000."));
        return;
      }
      const options = parseOptions(optionsArea.value, count);
      if (options.error) {
        statusHost.replaceChildren(inlineError(options.error));
        return;
      }
      runButton.disabled = true;
      statusHost.replaceChildren(loadingBlock("Executando checagens locais…"));
      try {
        const results = await runArea(area, ids, source.value, options.value);
        drawResults(resultHost, results, meta);
        const ok = results.filter((result) => result.ok).length;
        statusHost.replaceChildren(el("p", { class: "tool-limit" },
          `${ok} de ${results.length} checagens concluídas. Nenhum conteúdo bruto é mantido nesta tela.`));
        toast(`${ok}/${results.length} checagens concluídas.`);
      } catch (error) {
        statusHost.replaceChildren(inlineError(sanitizeError(error)));
      } finally {
        runButton.disabled = false;
      }
    }

    root.replaceChildren(
      pageHeader({ title: meta.title, actions: [
        el("button", { class: "button button-secondary button-small", type: "button", onClick: loadCatalog }, "Atualizar catálogo"),
      ] }),
      el("p", { class: "ops-lead" }, meta.lead),
      panel({ eyebrow: "CATÁLOGO", title: "Checagens permitidas", caption: "Whitelist area:módulo:função" },
        catalogHost, checksHost),
      panel({ eyebrow: "ENTRADA", title: "Conteúdo inline", caption: "Nada é enviado por caminho" },
        sourceArea, filesArea, manualArea, optionsArea,
        el("div", { class: "inline-actions" }, maxResults, runButton),
        el("p", { class: "field-hint" }, "Use exportações pequenas: o limite da interface é menor que o do módulo local. Caminhos, URLs, arquivos locais e opções de escrita são recusados no cliente.")),
      panel({ eyebrow: "RESULTADO", title: "Achados e falhas", caption: "Projeção mascarada" }, resultHost, statusHost),
    );
    await loadCatalog();
  }

  /* Atribuições literais: o contrato de navegação procurar por
   * /G\.views\.\w+\s*=/ em web/*.js. Wrappers finos, sem estado global. */
  G.views.w3CloudAudit = (root) => renderArea(root, "09");
  G.views.w3ContainerAudit = (root) => renderArea(root, "10");
  G.views.w3NetworkReview = (root) => renderArea(root, "11");
  G.views.w3ProtocolReview = (root) => renderArea(root, "12");

  /* Helpers puros para o harness e para a integração; nenhuma capacidade
   * de rede, escrita ou construção de comando é exportada. */
  G.w3Infra = Object.freeze({
    ROUTES,
    AREAS,
    isAllowed,
    parseId,
    maskSecrets,
    sanitizeError,
    reduce,
    parseSource,
    parseOptions,
    runArea,
    findingsOf,
  });
})();
