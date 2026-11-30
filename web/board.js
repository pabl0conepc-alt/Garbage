"use strict";

/* Investigation board: persisted layout over shared entities and relationships. */

(function () {
  const G = window.GARBAGE;
  const {
    el, api, toast, confirm, formDialog, pageHeader, panel, badge, emptyState,
    table, loadingBlock, inlineError, formatDate, shortId, titleCase, entityTypeLabel,
    relationshipLabel, go, state,
  } = G;

  const ENTITY_LAYER = {
    person: "people",
    username: "accounts",
    profile: "accounts",
    email: "accounts",
    organization: "accounts",
    domain: "domains",
    url: "domains",
    ipv4: "ips",
    ipv6: "ips",
    file: "files",
    image: "files",
    hash: "files",
    ioc: "other",
    other: "other",
  };
  const KIND_LAYER = { note: "notes", text: "notes", group: "groups" };
  const LAYER_LABELS = {
    people: "Pessoas",
    accounts: "Contas",
    domains: "Domínios",
    ips: "Endereços IP",
    files: "Arquivos",
    notes: "Notas",
    groups: "Grupos",
    other: "Outros",
  };

  /* Hard limits mirror the backend validators in garbage_intel/boards.py so a
     local edit never produces a payload the server would reject. */
  const LIMITS = Object.freeze({
    elements: 2000,
    connections: 4000,
    arrangeColumns: 12,
    minCoordinate: -1e6,
    maxCoordinate: 1e6,
    minWidth: 80,
    maxWidth: 1200,
    minHeight: 60,
    maxHeight: 800,
    maxZ: 10000,
  });
  const KEYBOARD_STEP = 10;
  const KEYBOARD_STEP_LARGE = 50;
  const DRAFT_PREFIX = "garbage.board.draft.";
  const DRAFT_VERSION = 1;

  function clamp(value, min, max) {
    return Math.min(max, Math.max(min, value));
  }

  function clampGeometry(record) {
    record.width = clamp(record.width, LIMITS.minWidth, LIMITS.maxWidth);
    record.height = clamp(record.height, LIMITS.minHeight, LIMITS.maxHeight);
    record.x = Math.round(
      clamp(record.x, LIMITS.minCoordinate, LIMITS.maxCoordinate - record.width),
    );
    record.y = Math.round(
      clamp(record.y, LIMITS.minCoordinate, LIMITS.maxCoordinate - record.height),
    );
    record.z_index = Math.round(clamp(record.z_index || 0, 0, LIMITS.maxZ));
  }

  function draftKey(investigationId) {
    return `${DRAFT_PREFIX}${investigationId}`;
  }

  /* Local drafts are scoped by investigation id and versioned; anything that
     does not round-trip safely is discarded instead of breaking the view. */
  function validDraft(draft) {
    if (!draft || draft.version !== DRAFT_VERSION) return false;
    if (!Number.isInteger(draft.revision)) return false;
    if (!draft.board || typeof draft.board !== "object") return false;
    if (typeof draft.board.name !== "string" || !draft.board.name.trim()) return false;
    if (!draft.board.viewport || !draft.board.layers) return false;
    if (!Array.isArray(draft.elements) || !Array.isArray(draft.connections)) return false;
    if (draft.elements.length > LIMITS.elements) return false;
    if (draft.connections.length > LIMITS.connections) return false;
    const ids = new Set();
    for (const item of draft.elements) {
      if (!item || typeof item.id !== "string" || ids.has(item.id)) return false;
      ids.add(item.id);
      if (typeof item.element_kind !== "string" || typeof item.layer !== "string") return false;
      if (![item.x, item.y, item.width, item.height].every(Number.isFinite)) return false;
    }
    const connectionIds = new Set();
    for (const item of draft.connections) {
      if (!item || typeof item.id !== "string" || connectionIds.has(item.id)) return false;
      connectionIds.add(item.id);
      if (typeof item.source_element_id !== "string" || typeof item.target_element_id !== "string") {
        return false;
      }
      if (!ids.has(item.source_element_id) || !ids.has(item.target_element_id)) return false;
    }
    return true;
  }

  function sanitizeDraft(draft) {
    for (const record of draft.elements) clampGeometry(record);
    const viewport = draft.board.viewport;
    viewport.x = clamp(Number(viewport.x) || 0, LIMITS.minCoordinate, LIMITS.maxCoordinate);
    viewport.y = clamp(Number(viewport.y) || 0, LIMITS.minCoordinate, LIMITS.maxCoordinate);
    viewport.zoom = clamp(Number(viewport.zoom) || 1, 0.2, 3);
    for (const layer of Object.keys(draft.board.layers)) {
      draft.board.layers[layer] = Boolean(draft.board.layers[layer]);
    }
  }

  function readDraft(investigationId) {
    try {
      const raw = window.localStorage.getItem(draftKey(investigationId));
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (parsed && parsed.case_id === investigationId && validDraft(parsed)) {
        sanitizeDraft(parsed);
        return parsed;
      }
      window.localStorage.removeItem(draftKey(investigationId));
      return null;
    } catch (error) {
      return null;
    }
  }

  function writeDraft(investigationId, snapshot) {
    try {
      window.localStorage.setItem(draftKey(investigationId), JSON.stringify(snapshot));
      return true;
    } catch (error) {
      return false;
    }
  }

  function clearDraft(investigationId) {
    try {
      window.localStorage.removeItem(draftKey(investigationId));
    } catch (error) {
      /* the board still works without local storage */
    }
  }

  function button(label, onClick, options = {}) {
    return el(
      "button",
      {
        class: `button ${options.variant || "button-secondary"} button-small`,
        type: "button",
        disabled: Boolean(options.disabled),
        title: options.title || "",
        onClick,
      },
      label,
    );
  }

  function uid(prefix) {
    return `${prefix}-${crypto.randomUUID()}`;
  }

  function svgNode(name, attributes = {}) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", name);
    for (const [key, value] of Object.entries(attributes)) {
      node.setAttribute(key, String(value));
    }
    return node;
  }

  function escapeXml(value) {
    return String(value)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  /* ================================================================ */
  /* Case selector                                                     */
  /* ================================================================ */

  async function renderBoard(root, params) {
    if (!params[0]) {
      const investigations = await G.loadInvestigations(true);
      root.append(
        pageHeader({
          eyebrow: "ANÁLISE VISUAL",
          title: "Quadro de investigação",
          description:
            "Layouts persistentes sobre entidades compartilhadas. Abra um caso para organizar seu quadro.",
        }),
        panel(
          { eyebrow: "QUADROS", title: "Selecione uma investigação" },
          investigations.length
            ? table({
                columns: [
                  {
                    label: "INVESTIGAÇÃO",
                    render: (row) =>
                      el(
                        "div",
                        { class: "cell-stack" },
                        el("strong", {}, row.name),
                        el("span", {}, row.description || "Sem descrição"),
                      ),
                  },
                  { label: "STATUS", render: (row) => G.statusBadge(row.status) },
                  { label: "ENTIDADES", className: "numeric-col", render: (row) => String(row.entity_count) },
                  { label: "ATUALIZAÇÃO", render: (row) => formatDate(row.updated_at) },
                  { label: "", render: (row) => button("Abrir quadro", () => go("board", row.id)) },
                ],
                rows: investigations,
                emptyMessage: "Não há investigações.",
                onRowClick: (row) => go("board", row.id),
              })
            : emptyState({
                icon: "▦",
                title: "Nenhum quadro de caso",
                description: "Crie uma investigação e vincule entidades para iniciar um quadro.",
                action: button("Criar investigação", () => G.newInvestigation(), {
                  variant: "button-primary",
                }),
              }),
        ),
      );
      return;
    }
    await renderBoardCanvas(root, params[0]);
  }

  /* ================================================================ */
  /* Board canvas                                                      */
  /* ================================================================ */

  async function renderBoardCanvas(root, investigationId) {
    /* `server` is the canonical snapshot returned by the API. `localDraft`
       is a per-case overlay with the same shape; everything the analyst sees
       is derived from whichever one is active. */
    let server = null;
    let localDraft = null;
    let relationships = [];
    let selection = null;
    let dirty = false;
    let saving = false;
    let conflict = false;
    let autosaveTimer = null;
    let dragging = null;
    let panning = null;
    let keyboardGrab = null;
    let storageAvailable = true;

    const canvas = el("div", {
      class: "board-canvas",
      tabindex: "0",
      "aria-label": "Área do quadro de investigação",
    });
    const world = el("div", { class: "board-world" });
    const edgeLayer = svgNode("svg", {
      class: "board-edges",
      width: "1",
      height: "1",
      "aria-hidden": "true",
    });
    world.append(edgeLayer);
    canvas.append(world);
    const statusLabel = el("span", { class: "board-status" }, "Carregando…");
    const toolbar = el("div", { class: "board-toolbar" });
    const inspector = el("aside", { class: "board-inspector" });
    const shell = el(
      "div",
      { class: "board-shell" },
      toolbar,
      el(
        "div",
        { class: "board-stage" },
        canvas,
        el(
          "div",
          { class: "board-zoom" },
          button("−", () => zoomBy(0.85), { title: "Diminuir zoom" }),
          button("＋", () => zoomBy(1.18), { title: "Aumentar zoom" }),
          button("Ajustar", () => fit(), { title: "Ajustar quadro à tela" }),
        ),
      ),
      inspector,
    );
    const announceNode = el("span", {
      class: "visually-hidden",
      role: "status",
      "aria-live": "polite",
      "aria-atomic": "true",
    });
    shell.append(announceNode);
    let header;

    const nodeEls = new Map();
    const edgeEls = new Map();

    /* Derived state: one snapshot computed whenever the working set changes.
       Views never keep their own copy of counts, indexes or selection. */
    function derive() {
      const source = localDraft || server;
      const board = source ? source.board : null;
      const elements = source ? source.elements : [];
      const connections = source ? source.connections : [];
      const byId = new Map(elements.map((record) => [record.id, record]));
      const layers = board?.layers || {};
      const byLayer = Object.fromEntries(Object.keys(LAYER_LABELS).map((key) => [key, 0]));
      for (const record of elements) {
        if (Object.prototype.hasOwnProperty.call(byLayer, record.layer)) {
          byLayer[record.layer] += 1;
        }
      }
      return {
        board,
        elements,
        connections,
        byId,
        selection,
        selectedElement:
          selection?.type === "element" ? byId.get(selection.id) || null : null,
        selectedConnection:
          selection?.type === "connection"
            ? connections.find((record) => record.id === selection.id) || null
            : null,
        counts: {
          elements: elements.length,
          connections: connections.length,
          byLayer,
          layersInUse: Object.values(byLayer).filter((count) => count > 0).length,
        },
        atElementLimit: elements.length >= LIMITS.elements,
        atConnectionLimit: connections.length >= LIMITS.connections,
        nodeById: (id) => byId.get(id) || null,
        isVisible: (record) => Boolean(record) && layers[record.layer] !== false,
        hasDraft: Boolean(localDraft),
      };
    }

    let d = derive();

    function sync() {
      d = derive();
    }

    function announce(message) {
      announceNode.textContent = message;
    }

    function ensureDraft() {
      if (!localDraft) {
        localDraft = {
          version: DRAFT_VERSION,
          case_id: investigationId,
          revision: server.board.revision,
          saved_at: 0,
          board: server.board,
          elements: server.elements,
          connections: server.connections,
        };
        sync();
      }
      return localDraft;
    }

    function working() {
      return localDraft || ensureDraft();
    }

    function persistDraft() {
      const snapshot = ensureDraft();
      snapshot.revision = server.board.revision;
      snapshot.saved_at = Date.now();
      snapshot.board = d.board;
      snapshot.elements = d.elements;
      snapshot.connections = d.connections;
      storageAvailable = writeDraft(investigationId, {
        version: DRAFT_VERSION,
        case_id: investigationId,
        revision: snapshot.revision,
        saved_at: snapshot.saved_at,
        board: snapshot.board,
        elements: snapshot.elements,
        connections: snapshot.connections,
      });
      return storageAvailable;
    }

    function limitFeedback(kind) {
      const message =
        kind === "connections"
          ? `Limite de ${LIMITS.connections} conexões atingido.`
          : `Limite de ${LIMITS.elements} elementos atingido.`;
      toast(message, "error");
      announce(message);
    }

    function updateStatus() {
      if (conflict) setStatus("Conflito de revisão", "is-error");
      else if (saving) setStatus("Salvando…", "is-saving");
      else if (dirty) {
        setStatus(localDraft ? "Rascunho local · não sincronizado" : "Alterações não salvas", "is-dirty");
      } else setStatus(`Salvo · revisão ${d.board ? d.board.revision : 0}`, "is-saved");
    }

    function clampPosition(record, x, y) {
      return {
        x: Math.round(clamp(x, LIMITS.minCoordinate, LIMITS.maxCoordinate - record.width)),
        y: Math.round(clamp(y, LIMITS.minCoordinate, LIMITS.maxCoordinate - record.height)),
      };
    }

    function focusNode(id) {
      nodeEls.get(id)?.focus({ preventScroll: true });
    }

    async function load(options = {}) {
      window.clearTimeout(autosaveTimer);
      const [data, relationshipData, investigations] = await Promise.all([
        api(`/api/investigations/${investigationId}/board`),
        api(`/api/relationships?investigation_id=${encodeURIComponent(investigationId)}&limit=500`).catch(() => ({
          items: [],
        })),
        G.loadInvestigations(),
      ]);
      server = {
        board: data.board,
        elements: data.elements,
        connections: data.connections,
      };
      relationships = relationshipData.items || [];
      const stored = options.keepLocal === false ? null : readDraft(investigationId);
      if (stored && stored.revision === server.board.revision) {
        localDraft = stored;
        dirty = true;
      } else {
        localDraft = null;
        if (stored) clearDraft(investigationId);
        dirty = false;
      }
      conflict = false;
      saving = false;
      selection = null;
      keyboardGrab = null;
      sync();
      const investigation = investigations.find((item) => item.id === investigationId);
      header = pageHeader({
        eyebrow: "QUADRO DE INVESTIGAÇÃO",
        title: d.board.name,
        description: investigation?.description || "Área de trabalho visual persistente.",
        actions: [
          button("‹ Todos os quadros", () => go("board")),
          button("Abrir caso", () => go("investigations", investigationId)),
          button("Grafo", () => go("graph", investigationId)),
          button("Salvar agora", () => saveNow(), { variant: "button-primary" }),
        ],
      });
      root.replaceChildren(header, shell);
      renderAll();
      if (localDraft) {
        toast("Rascunho local restaurado para este caso.", "success");
        announce(`Rascunho local restaurado para ${d.board.name}. Salve para sincronizar.`);
      } else if (stored) {
        announce("Rascunho local descartado porque o quadro mudou no servidor.");
      }
    }

    function setStatus(text, tone = "") {
      statusLabel.textContent = text;
      statusLabel.className = `board-status ${tone}`;
    }

    function markDirty() {
      dirty = true;
      conflict = false;
      const hadDraft = d.hasDraft;
      const stored = persistDraft();
      updateStatus();
      if (!hadDraft) renderToolbar();
      if (!stored) {
        announce("Armazenamento local indisponível: as alterações vivem apenas nesta sessão.");
      }
      window.clearTimeout(autosaveTimer);
      const delay = Math.max(
        300,
        Number(G.state.settings?.["board.autosave_delay_ms"] || 1200),
      );
      autosaveTimer = window.setTimeout(() => saveNow(), delay);
    }

    function payload() {
      return {
        revision: server.board.revision,
        name: d.board.name,
        viewport: { ...d.board.viewport },
        layers: { ...d.board.layers },
        elements: d.elements.map((record) => ({
          id: record.id,
          element_kind: record.element_kind,
          entity_id: record.entity_id,
          label: record.label,
          content: record.content,
          x: record.x,
          y: record.y,
          width: record.width,
          height: record.height,
          layer: record.layer,
          z_index: record.z_index,
        })),
        connections: d.connections.map((record) => ({
          id: record.id,
          source_element_id: record.source_element_id,
          target_element_id: record.target_element_id,
          relationship_id: record.relationship_id,
          label: record.label,
          connection_type: record.connection_type,
        })),
      };
    }

    async function saveNow() {
      if (!server || saving || !dirty) {
        if (server && !dirty) updateStatus();
        return;
      }
      /* Never swap the working set under an active pointer gesture. */
      if (dragging || panning) {
        window.clearTimeout(autosaveTimer);
        autosaveTimer = window.setTimeout(() => saveNow(), 300);
        return;
      }
      window.clearTimeout(autosaveTimer);
      saving = true;
      updateStatus();
      try {
        const result = await api(`/api/investigations/${investigationId}/board`, {
          method: "PUT",
          body: JSON.stringify(payload()),
        });
        server = {
          board: result.board,
          elements: result.elements,
          connections: result.connections,
        };
        clearDraft(investigationId);
        localDraft = null;
        dirty = false;
        conflict = false;
        saving = false;
        sync();
        const focusedId = document.activeElement?.dataset?.id;
        renderToolbar();
        renderWorld();
        if (focusedId) focusNode(focusedId);
        renderInspector();
        updateStatus();
        announce(`Quadro salvo na revisão ${server.board.revision}.`);
      } catch (error) {
        if (error.status === 409) {
          conflict = true;
          toast("O quadro foi alterado em outro lugar. Recarregue para continuar com segurança.", "error");
          announce("Conflito de revisão. Recarregue o quadro para continuar.");
        } else {
          toast(error.message, "error");
          announce("Falha ao salvar. O rascunho local foi mantido.");
        }
        saving = false;
        renderToolbar();
        renderInspector();
        updateStatus();
      } finally {
        saving = false;
      }
    }

    function renderAll() {
      sync();
      renderToolbar();
      renderWorld();
      renderInspector();
      updateStatus();
    }

    function renderToolbar() {
      const investigationSelector = el(
        "select",
        {
          class: "input board-case-select",
          "aria-label": "Trocar quadro de investigação",
          onChange: (event) => go("board", event.target.value),
        },
        ...G.state.investigations.map((item) =>
          el("option", { value: item.id, selected: item.id === investigationId }, item.name),
        ),
      );
      toolbar.replaceChildren(
        investigationSelector,
        el("span", { class: "toolbar-divider" }),
        button("＋ Entidade", () => addEntity(), {
          disabled: d.atElementLimit,
          title: d.atElementLimit ? `Limite de ${LIMITS.elements} elementos atingido` : "",
        }),
        button("＋ Nota", () => addFreeElement("note"), {
          disabled: d.atElementLimit,
          title: d.atElementLimit ? `Limite de ${LIMITS.elements} elementos atingido` : "",
        }),
        button("＋ Texto", () => addFreeElement("text"), {
          disabled: d.atElementLimit,
          title: d.atElementLimit ? `Limite de ${LIMITS.elements} elementos atingido` : "",
        }),
        button("＋ Grupo", () => addFreeElement("group"), {
          disabled: d.atElementLimit,
          title: d.atElementLimit ? `Limite de ${LIMITS.elements} elementos atingido` : "",
        }),
        button("⟷ Conectar", () => addConnection(), {
          disabled: d.elements.length < 2 || d.atConnectionLimit,
          title:
            d.elements.length < 2
              ? "Adicione pelo menos dois elementos"
              : d.atConnectionLimit
                ? `Limite de ${LIMITS.connections} conexões atingido`
                : "",
        }),
        el("span", { class: "toolbar-divider" }),
        button("Organizar", () => arrange()),
        button("Exportar SVG", () => exportSvg()),
        el("span", {
          class: "mono",
          title: "Elementos e conexões / limites do quadro",
        }, `${d.counts.elements}/${LIMITS.elements} · ${d.counts.connections}/${LIMITS.connections}`),
        el("span", { class: "toolbar-spacer" }),
        statusLabel,
      );
      if (localDraft) {
        toolbar.append(
          button("Descartar rascunho local", () => discardDraft(), {
            title: "Voltar ao estado salvo no servidor",
          }),
        );
      }
      if (conflict) {
        toolbar.append(
          button("Recarregar", () => load(), { variant: "button-danger" }),
        );
      }
    }

    function discardDraft() {
      clearDraft(investigationId);
      return load({ keepLocal: false });
    }

    function nodeById(id) {
      return d.nodeById(id);
    }

    function isVisible(record) {
      return d.isVisible(record);
    }

    function connectionPath(connection) {
      const source = nodeById(connection.source_element_id);
      const target = nodeById(connection.target_element_id);
      if (!source || !target) return "";
      const x1 = source.x + source.width / 2;
      const y1 = source.y + source.height / 2;
      const x2 = target.x + target.width / 2;
      const y2 = target.y + target.height / 2;
      const dx = Math.max(50, Math.abs(x2 - x1) * 0.45);
      const direction = x2 >= x1 ? 1 : -1;
      return `M ${x1} ${y1} C ${x1 + dx * direction} ${y1}, ${x2 - dx * direction} ${y2}, ${x2} ${y2}`;
    }

    function renderWorld() {
      world.style.transform = `translate(${d.board.viewport.x}px, ${d.board.viewport.y}px) scale(${d.board.viewport.zoom})`;
      nodeEls.clear();
      edgeEls.clear();
      for (const child of [...world.children]) {
        if (child !== edgeLayer) child.remove();
      }
      edgeLayer.replaceChildren();

      for (const record of d.elements) {
        const node = buildNode(record);
        world.append(node);
        nodeEls.set(record.id, node);
      }
      if (keyboardGrab) nodeEls.get(keyboardGrab.id)?.classList.add("is-dragging");
      for (const connection of d.connections) {
        const group = svgNode("g", {
          class: "board-edge",
          "data-id": connection.id,
          tabindex: "0",
          role: "button",
        });
        const hit = svgNode("path", { class: "board-edge-hit" });
        const line = svgNode("path", { class: "board-edge-line" });
        group.append(hit, line);
        const activate = (event) => {
          event.stopPropagation();
          selection = { type: "connection", id: connection.id };
          updateSelection();
        };
        group.addEventListener("click", activate);
        group.addEventListener("keydown", (event) => {
          if (event.key === "Enter" || event.key === " ") activate(event);
        });
        edgeLayer.append(group);
        edgeEls.set(connection.id, group);
        updateEdgeGeometry(connection, group);
      }
      updateVisibility();
      canvas.classList.toggle("is-empty", d.elements.length === 0);
      updateSelection();
    }

    function buildNode(record) {
      const isEntity = record.element_kind === "entity";
      const label = record.label || (isEntity ? record.entity_name : record.element_kind);
      const node = el(
        "div",
        {
          class: `board-node kind-${record.element_kind} layer-${record.layer}`,
          tabindex: "0",
          role: "button",
          "aria-label": `${G.statusLabel(record.element_kind)}: ${label}. Enter para pegar, setas para mover, Enter para soltar, Escape para cancelar.`,
          dataset: { id: record.id },
        },
        el(
          "div",
          { class: "board-node-head" },
          el(
            "span",
            { class: "board-node-type" },
            isEntity ? entityTypeLabel(record.entity_type) : titleCase(record.element_kind),
          ),
          isEntity
            ? el(
                "span",
                { class: `board-node-dot verification-${record.entity_verification || "not-verified"}` },
              )
            : null,
        ),
        el("strong", { class: "board-node-label" }, label),
        isEntity && record.entity_identifier
          ? el("code", { class: "board-node-id" }, record.entity_identifier)
          : null,
        record.content
          ? el("p", { class: "board-node-content" }, record.content)
          : null,
        el(
          "div",
          { class: "board-node-foot" },
          isEntity ? el("span", {}, record.entity_name) : el("span", {}, LAYER_LABELS[record.layer] || record.layer),
          el("span", { class: "mono" }, shortId(record.id)),
        ),
      );
      node.style.left = `${record.x}px`;
      node.style.top = `${record.y}px`;
      node.style.width = `${record.width}px`;
      node.style.height = `${record.height}px`;
      node.style.zIndex = String(
        record.z_index || (record.element_kind === "group" ? 0 : 1),
      );
      node.addEventListener("pointerdown", (event) => startDrag(event, record));
      node.addEventListener("keydown", (event) => onNodeKey(event, record));
      node.addEventListener("click", (event) => {
        event.stopPropagation();
        if (keyboardGrab) endKeyboardGrab(false);
        selection = { type: "element", id: record.id };
        updateSelection();
      });
      node.addEventListener("dblclick", (event) => {
        event.stopPropagation();
        if (isEntity && record.entity_id) go("entities", record.entity_id);
      });
      return node;
    }

    function updateEdgeGeometry(connection, group = edgeEls.get(connection.id)) {
      if (!group) return;
      const path = connectionPath(connection);
      group.querySelector(".board-edge-hit").setAttribute("d", path);
      group.querySelector(".board-edge-line").setAttribute("d", path);
    }

    function updateGeometry() {
      for (const record of d.elements) {
        const node = nodeEls.get(record.id);
        if (!node) continue;
        node.style.left = `${record.x}px`;
        node.style.top = `${record.y}px`;
        node.style.width = `${record.width}px`;
        node.style.height = `${record.height}px`;
      }
      for (const connection of d.connections) {
        updateEdgeGeometry(connection);
      }
    }

    function updateVisibility() {
      for (const record of d.elements) {
        const node = nodeEls.get(record.id);
        if (node) node.classList.toggle("is-hidden", !isVisible(record));
      }
      for (const connection of d.connections) {
        const group = edgeEls.get(connection.id);
        const source = nodeById(connection.source_element_id);
        const target = nodeById(connection.target_element_id);
        if (group) {
          group.classList.toggle(
            "is-hidden",
            !isVisible(source) || !isVisible(target),
          );
        }
      }
    }

    function updateSelection() {
      document.querySelectorAll(".board-node.is-selected").forEach((node) =>
        node.classList.remove("is-selected"),
      );
      document.querySelectorAll(".board-edge.is-selected").forEach((edge) =>
        edge.classList.remove("is-selected"),
      );
      if (selection?.type === "element") {
        nodeEls.get(selection.id)?.classList.add("is-selected");
      } else if (selection?.type === "connection") {
        edgeEls.get(selection.id)?.classList.add("is-selected");
      }
      renderInspector();
    }

    /* ------------------------------------------------------------ */
    /* Interaction                                                  */
    /* ------------------------------------------------------------ */

    function startDrag(event, record) {
      if (event.button !== 0) return;
      if (event.target.closest(".board-node-actions")) return;
      if (keyboardGrab) endKeyboardGrab(false);
      event.stopPropagation();
      event.preventDefault();
      canvas.focus({ preventScroll: true });
      const node = nodeEls.get(record.id);
      node.setPointerCapture(event.pointerId);
      selection = { type: "element", id: record.id };
      updateSelection();
      dragging = {
        record,
        node,
        pointerId: event.pointerId,
        startX: event.clientX,
        startY: event.clientY,
        originX: record.x,
        originY: record.y,
        moved: false,
        clampedNotified: false,
      };
      node.classList.add("is-dragging");
    }

    /* Keyboard drag: Enter picks up, arrows move, Enter/Space drops and
       Escape restores the original position. Every step is announced. */
    function startKeyboardGrab(record) {
      keyboardGrab = { id: record.id, originX: record.x, originY: record.y };
      selection = { type: "element", id: record.id };
      nodeEls.get(record.id)?.classList.add("is-dragging");
      updateSelection();
      announce(
        `${record.label || "Elemento"} selecionado. Setas movem 10 px, Shift 50 px. Enter solta, Escape cancela.`,
      );
    }

    function endKeyboardGrab(cancel) {
      if (!keyboardGrab) return;
      const record = d.nodeById(keyboardGrab.id);
      if (cancel && record) {
        const origin = clampPosition(record, keyboardGrab.originX, keyboardGrab.originY);
        record.x = origin.x;
        record.y = origin.y;
        updateGeometry();
        markDirty();
      }
      nodeEls.get(keyboardGrab.id)?.classList.remove("is-dragging");
      keyboardGrab = null;
      announce(
        cancel
          ? "Movimento cancelado; posição original restaurada."
          : "Elemento solto no quadro.",
      );
    }

    function onNodeKey(event, record) {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        event.stopPropagation();
        if (keyboardGrab?.id === record.id) endKeyboardGrab(false);
        else {
          if (keyboardGrab) endKeyboardGrab(false);
          startKeyboardGrab(record);
        }
        return;
      }
      if (event.key === "Escape" && keyboardGrab?.id === record.id) {
        event.preventDefault();
        event.stopPropagation();
        endKeyboardGrab(true);
        return;
      }
      const deltas = {
        ArrowLeft: [-1, 0],
        ArrowRight: [1, 0],
        ArrowUp: [0, -1],
        ArrowDown: [0, 1],
      };
      const delta = deltas[event.key];
      if (!delta) return;
      event.preventDefault();
      event.stopPropagation();
      if (keyboardGrab?.id !== record.id) startKeyboardGrab(record);
      const step = event.shiftKey ? KEYBOARD_STEP_LARGE : KEYBOARD_STEP;
      const wantedX = record.x + delta[0] * step;
      const wantedY = record.y + delta[1] * step;
      const next = clampPosition(record, wantedX, wantedY);
      record.x = next.x;
      record.y = next.y;
      updateGeometry();
      markDirty();
      announce(
        `${record.label || "Elemento"}: x ${record.x}, y ${record.y}${
          next.x !== Math.round(wantedX) || next.y !== Math.round(wantedY)
            ? ". Limite do quadro atingido"
            : ""
        }.`,
      );
    }

    canvas.addEventListener("pointerdown", (event) => {
      if (event.button !== 0 && event.button !== 1) return;
      if (event.target.closest(".board-node") || event.target.closest(".board-edge")) return;
      event.preventDefault();
      canvas.setPointerCapture(event.pointerId);
      panning = {
        pointerId: event.pointerId,
        startX: event.clientX,
        startY: event.clientY,
        originX: d.board.viewport.x,
        originY: d.board.viewport.y,
      };
      canvas.classList.add("is-panning");
      selection = null;
      updateSelection();
    });

    canvas.addEventListener("pointermove", (event) => {
      if (dragging && event.pointerId === dragging.pointerId) {
        const dx = (event.clientX - dragging.startX) / d.board.viewport.zoom;
        const dy = (event.clientY - dragging.startY) / d.board.viewport.zoom;
        if (Math.abs(dx) > 1 || Math.abs(dy) > 1) dragging.moved = true;
        const wantedX = dragging.originX + dx;
        const wantedY = dragging.originY + dy;
        const next = clampPosition(dragging.record, wantedX, wantedY);
        const clamped =
          next.x !== Math.round(wantedX) || next.y !== Math.round(wantedY);
        if (clamped && !dragging.clampedNotified) {
          dragging.clampedNotified = true;
          announce("Limite do quadro atingido.");
        }
        dragging.record.x = next.x;
        dragging.record.y = next.y;
        updateGeometry();
        return;
      }
      if (panning && event.pointerId === panning.pointerId) {
        d.board.viewport.x = Math.round(panning.originX + event.clientX - panning.startX);
        d.board.viewport.y = Math.round(panning.originY + event.clientY - panning.startY);
        world.style.transform = `translate(${d.board.viewport.x}px, ${d.board.viewport.y}px) scale(${d.board.viewport.zoom})`;
      }
    });

    function endPointer(event) {
      if (dragging && event.pointerId === dragging.pointerId) {
        dragging.node.classList.remove("is-dragging");
        if (dragging.moved) {
          markDirty();
          announce(
            `${dragging.record.label || "Elemento"}: x ${dragging.record.x}, y ${dragging.record.y}.`,
          );
        }
        dragging = null;
      }
      if (panning && event.pointerId === panning.pointerId) {
        canvas.classList.remove("is-panning");
        markDirty();
        panning = null;
      }
    }
    canvas.addEventListener("pointerup", endPointer);
    canvas.addEventListener("pointercancel", endPointer);

    canvas.addEventListener(
      "wheel",
      (event) => {
        event.preventDefault();
        const rect = canvas.getBoundingClientRect();
        const pointerX = event.clientX - rect.left;
        const pointerY = event.clientY - rect.top;
        const worldX = (pointerX - d.board.viewport.x) / d.board.viewport.zoom;
        const worldY = (pointerY - d.board.viewport.y) / d.board.viewport.zoom;
        const next = Math.min(
          3,
          Math.max(0.2, d.board.viewport.zoom * Math.exp(-event.deltaY * 0.0012)),
        );
        d.board.viewport.zoom = Number(next.toFixed(3));
        d.board.viewport.x = pointerX - worldX * d.board.viewport.zoom;
        d.board.viewport.y = pointerY - worldY * d.board.viewport.zoom;
        world.style.transform = `translate(${d.board.viewport.x}px, ${d.board.viewport.y}px) scale(${d.board.viewport.zoom})`;
        markDirty();
      },
      { passive: false },
    );

    canvas.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && keyboardGrab) {
        event.preventDefault();
        event.stopPropagation();
        endKeyboardGrab(true);
        return;
      }
      if (!selection) return;
      if (event.key === "Excluir" || event.key === "Backspace") {
        event.preventDefault();
        removeSelection();
      } else if (event.key === "Escape") {
        selection = null;
        updateSelection();
      }
    });

    document.addEventListener("keydown", onGlobalKey);
    window.addEventListener("beforeunload", beforeUnload);
    G.cleanupFns.push(() => {
      window.clearTimeout(autosaveTimer);
      document.removeEventListener("keydown", onGlobalKey);
      window.removeEventListener("beforeunload", beforeUnload);
    });

    function onGlobalKey(event) {
      if (
        (event.key === "Excluir" || event.key === "Backspace") &&
        selection &&
        !event.target.closest("input, textarea, select") &&
        !event.target.closest("[contenteditable='true']")
      ) {
        event.preventDefault();
        removeSelection();
      }
    }

    function beforeUnload(event) {
      if (dirty) {
        event.preventDefault();
        event.returnValue = "";
      }
    }

    function zoomBy(factor) {
      const rect = canvas.getBoundingClientRect();
      const pointerX = rect.width / 2;
      const pointerY = rect.height / 2;
      const worldX = (pointerX - d.board.viewport.x) / d.board.viewport.zoom;
      const worldY = (pointerY - d.board.viewport.y) / d.board.viewport.zoom;
      d.board.viewport.zoom = Number(
        Math.min(3, Math.max(0.2, d.board.viewport.zoom * factor)).toFixed(3),
      );
      d.board.viewport.x = pointerX - worldX * d.board.viewport.zoom;
      d.board.viewport.y = pointerY - worldY * d.board.viewport.zoom;
      world.style.transform = `translate(${d.board.viewport.x}px, ${d.board.viewport.y}px) scale(${d.board.viewport.zoom})`;
      markDirty();
    }

    function fit(mark = true) {
      if (!d.elements.length) {
        working().board.viewport = { x: 0, y: 0, zoom: 1 };
      } else {
        const minX = Math.min(...d.elements.map((record) => record.x));
        const minY = Math.min(...d.elements.map((record) => record.y));
        const maxX = Math.max(...d.elements.map((record) => record.x + record.width));
        const maxY = Math.max(...d.elements.map((record) => record.y + record.height));
        const rect = canvas.getBoundingClientRect();
        const width = Math.max(1, maxX - minX);
        const height = Math.max(1, maxY - minY);
        const zoom = Math.min(
          1.1,
          Math.max(0.2, Math.min((rect.width - 140) / width, (rect.height - 140) / height)),
        );
        d.board.viewport.zoom = Number(zoom.toFixed(3));
        d.board.viewport.x = Math.round((rect.width - width * zoom) / 2 - minX * zoom);
        d.board.viewport.y = Math.round((rect.height - height * zoom) / 2 - minY * zoom);
      }
      world.style.transform = `translate(${d.board.viewport.x}px, ${d.board.viewport.y}px) scale(${d.board.viewport.zoom})`;
      if (mark) markDirty();
    }

    function arrange() {
      const placed = d.elements.filter((record) => record.element_kind !== "group");
      const groups = d.elements.filter((record) => record.element_kind === "group");
      const wantedColumns = Math.max(1, Math.ceil(Math.sqrt(placed.length)));
      const columns = Math.min(LIMITS.arrangeColumns, wantedColumns);
      placed.forEach((record, index) => {
        const next = clampPosition(record, 80 + (index % columns) * 300, 80 + Math.floor(index / columns) * 200);
        record.x = next.x;
        record.y = next.y;
      });
      groups.forEach((record, index) => {
        const next = clampPosition(record, 40 + index * 20, 40 + index * 20);
        record.x = next.x;
        record.y = next.y;
      });
      updateGeometry();
      markDirty();
      renderInspector();
      announce(
        wantedColumns > columns
          ? `Organização limitada a ${columns} colunas; ${placed.length} elementos posicionados.`
          : `${placed.length} elementos organizados em ${columns} colunas.`,
      );
    }

    function viewportCenter() {
      return {
        x: Math.round((canvas.clientWidth / 2 - d.board.viewport.x) / d.board.viewport.zoom - 120),
        y: Math.round((canvas.clientHeight / 2 - d.board.viewport.y) / d.board.viewport.zoom - 70),
      };
    }

    async function addEntity() {
      if (d.atElementLimit) {
        limitFeedback("elements");
        return;
      }
      let data;
      try {
        data = await api(
          `/api/entities?limit=500&investigation_id=${encodeURIComponent(investigationId)}`,
        );
      } catch (error) {
        toast(error.message, "error");
        return;
      }
      const placed = new Set(
        d.elements.filter((record) => record.entity_id).map((record) => record.entity_id),
      );
      const available = data.items.filter((entity) => !placed.has(entity.id));
      if (!available.length) {
        toast(
          data.items.length
            ? "Todas as entidades vinculadas a este caso já estão no quadro."
            : "Vincule entidades a esta investigação primeiro.",
          "error",
        );
        return;
      }
      await formDialog({
        eyebrow: "ADICIONAR ENTIDADE",
        title: "Posicionar uma entidade compartilhada",
        description: "O quadro armazena apenas o layout; o registro da entidade permanece canônico.",
        fields: [
          {
            name: "entity_id",
            label: "Entidade",
            type: "select",
            options: available.map((entity) => [
              entity.id,
              `${entity.name} · ${entityTypeLabel(entity.entity_type)}`,
            ]),
          },
        ],
        submitLabel: "Adicionar ao quadro",
        onSubmit: async (values) => {
          if (d.atElementLimit) {
            limitFeedback("elements");
            return;
          }
          const entity = available.find((item) => item.id === values.entity_id);
          if (!entity) throw new Error("Selecione uma entidade.");
          const center = viewportCenter();
          const record = {
            id: uid("el"),
            board_id: d.board.id,
            element_kind: "entity",
            entity_id: entity.id,
            entity_name: entity.name,
            entity_type: entity.entity_type,
            entity_identifier: entity.identifier,
            entity_verification: entity.verification_status,
            label: entity.name,
            content: "",
            x: center.x,
            y: center.y,
            width: 240,
            height: 140,
            layer: ENTITY_LAYER[entity.entity_type] || "other",
            z_index: Math.max(1, ...d.elements.map((item) => item.z_index || 0)),
          };
          clampGeometry(record);
          working().elements.push(record);
          selection = { type: "element", id: record.id };
          sync();
          renderWorld();
          focusNode(record.id);
          markDirty();
          announce(`${entity.name} adicionada ao quadro.`);
        },
      });
    }

    async function addFreeElement(kind) {
      if (d.atElementLimit) {
        limitFeedback("elements");
        return;
      }
      await formDialog({
        eyebrow: `ADICIONAR ${G.statusLabel(kind).toUpperCase()}`,
        title:
          kind === "note" ? "Adicionar nota do analista" : kind === "text" ? "Adicionar bloco de texto" : "Adicionar moldura de grupo",
        description: "Notas e grupos são elementos de apresentação locais do quadro.",
        fields: [
          {
            name: "label",
            label: "Rótulo",
            required: true,
            maxlength: 300,
            placeholder: kind === "group" ? "Nome do agrupamento" : "Título curto",
          },
          ...(kind === "group"
            ? []
            : [
                {
                  name: "content",
                  label: "Conteúdo",
                  type: "textarea",
                  rows: 4,
                  placeholder: "Anotação do analista. Não é uma observação com fonte.",
                },
              ]),
        ],
        submitLabel: "Adicionar",
        onSubmit: async (values) => {
          if (d.atElementLimit) {
            limitFeedback("elements");
            return;
          }
          const center = viewportCenter();
          const record = {
            id: uid("el"),
            board_id: d.board.id,
            element_kind: kind,
            entity_id: null,
            label: values.label,
            content: values.content || "",
            x: center.x,
            y: center.y,
            width: kind === "group" ? 420 : 240,
            height: kind === "group" ? 280 : 140,
            layer: KIND_LAYER[kind] || "notes",
            z_index: kind === "group" ? 0 : 10,
          };
          clampGeometry(record);
          working().elements.unshift(record);
          selection = { type: "element", id: record.id };
          sync();
          renderWorld();
          focusNode(record.id);
          markDirty();
          announce(`${values.label} adicionado ao quadro.`);
        },
      });
    }

    async function addConnection() {
      if (d.elements.length < 2) {
        toast("Adicione pelo menos dois elementos antes de conectar.", "error");
        return;
      }
      if (d.atConnectionLimit) {
        limitFeedback("connections");
        return;
      }
      const options = d.elements.map((record) => [
        record.id,
        `${record.label || G.statusLabel(record.element_kind)} (${G.statusLabel(record.element_kind)})`,
      ]);
      const typeOptions = (G.RELATIONSHIP_TYPES || []).map(([value, label]) => [value, label]);
      await formDialog({
        eyebrow: "CONEXÃO DO QUADRO",
        title: "Conectar dois elementos",
        description:
          "Se as duas entidades tiverem um relacionamento registrado, a conexão do quadro faz referência a ele.",
        fields: [
          { name: "source_element_id", label: "Fonte", type: "select", options },
          { name: "target_element_id", label: "Destino", type: "select", options },
          {
            name: "connection_type",
            label: "Tipo",
            type: "select",
            options: typeOptions,
            value: "connected-to",
          },
          { name: "label", label: "Rótulo", maxlength: 300 },
        ],
        submitLabel: "Conectar",
        onSubmit: async (values) => {
          if (d.atConnectionLimit) {
            limitFeedback("connections");
            return;
          }
          if (values.source_element_id === values.target_element_id) {
            throw new Error("Escolha dois elementos diferentes.");
          }
          if (
            d.connections.some(
              (record) =>
                (record.source_element_id === values.source_element_id &&
                  record.target_element_id === values.target_element_id) ||
                (record.source_element_id === values.target_element_id &&
                  record.target_element_id === values.source_element_id),
            )
          ) {
            throw new Error("Estes elementos já estão conectados.");
          }
          const source = nodeById(values.source_element_id);
          const target = nodeById(values.target_element_id);
          let relationshipId = null;
          if (source?.entity_id && target?.entity_id) {
            const match = relationships.find(
              (relationship) =>
                (relationship.source_entity_id === source.entity_id &&
                  relationship.target_entity_id === target.entity_id) ||
                (relationship.source_entity_id === target.entity_id &&
                  relationship.target_entity_id === source.entity_id),
            );
            relationshipId = match?.id || null;
          }
          working().connections.push({
            id: uid("cn"),
            board_id: d.board.id,
            source_element_id: values.source_element_id,
            target_element_id: values.target_element_id,
            relationship_id: relationshipId,
            label: values.label || "",
            connection_type: values.connection_type,
            relationship_verification: relationshipId
              ? relationships.find((item) => item.id === relationshipId)?.verification_status
              : null,
            relationship_type: relationshipId
              ? relationships.find((item) => item.id === relationshipId)?.relationship_type
              : null,
          });
          sync();
          renderWorld();
          markDirty();
          announce("Conexão criada no quadro.");
        },
      });
    }

    function removeSelection() {
      if (!selection) return;
      const target = working();
      const removed = selection.type === "element" ? "Elemento" : "Conexão";
      if (selection.type === "element") {
        target.elements = target.elements.filter((record) => record.id !== selection.id);
        target.connections = target.connections.filter(
          (record) =>
            record.source_element_id !== selection.id &&
            record.target_element_id !== selection.id,
        );
      } else if (selection.type === "connection") {
        target.connections = target.connections.filter((record) => record.id !== selection.id);
      }
      selection = null;
      keyboardGrab = null;
      sync();
      renderWorld();
      markDirty();
      announce(`${removed} removido do quadro.`);
    }

    /* ------------------------------------------------------------ */
    /* Inspector                                                    */
    /* ------------------------------------------------------------ */

    function renderInspector() {
      if (selection?.type === "element") {
        const record = d.selectedElement;
        if (!record) {
          selection = null;
          sync();
          return renderInspector();
        }
        const isEntity = record.element_kind === "entity";
        const label = el("input", {
          class: "input",
          value: record.label,
          maxlength: 300,
          "aria-label": "Rótulo do elemento",
        });
        const content = el("textarea", {
          class: "input",
          rows: 4,
          maxlength: 5000,
          placeholder: isEntity ? "Anotação do quadro" : "Conteúdo do elemento",
          "aria-label": "Conteúdo do elemento",
        });
        content.value = record.content || "";
        const layer = el(
          "select",
          { class: "input", "aria-label": "Camada do elemento" },
          ...Object.entries(LAYER_LABELS).map(([value, text]) =>
            el("option", { value, selected: value === record.layer }, text),
          ),
        );
        const applyButton = button(
          "Aplicar alterações",
          () => {
            if (!label.value.trim()) {
              toast("Um rótulo é obrigatório.", "error");
              return;
            }
            record.label = label.value.trim();
            record.content = content.value;
            record.layer = layer.value;
            renderWorld();
            markDirty();
          },
          { variant: "button-primary" },
        );
        inspector.replaceChildren(
          panel(
            { eyebrow: isEntity ? "ELEMENTO DE ENTIDADE" : titleCase(record.element_kind), title: record.label || "Sem título" },
            isEntity
              ? G.kvList([
                  ["Entidade", record.entity_name],
                  ["Categoria", entityTypeLabel(record.entity_type)],
                  ["Identificador", record.entity_identifier || "—"],
                  ["Verificação", G.statusBadge(record.entity_verification || "not-verified")],
                ])
              : null,
            el("div", { class: "field" }, el("label", {}, "Rótulo"), label),
            el("div", { class: "field" }, el("label", {}, "Conteúdo"), content),
            el("div", { class: "field" }, el("label", {}, "Camada"), layer),
            el("div", { class: "inspector-actions" }, applyButton),
            isEntity
              ? button("Abrir registro da entidade", () => go("entities", record.entity_id))
              : null,
            button("Remover do quadro", () => removeSelection(), {
              variant: "button-danger",
            }),
            el(
              "p",
              { class: "panel-note" },
              "Remover um elemento do quadro nunca exclui a entidade compartilhada nem seus relacionamentos.",
            ),
          ),
        );
        return;
      }
      if (selection?.type === "connection") {
        const record = d.selectedConnection;
        if (!record) {
          selection = null;
          sync();
          return renderInspector();
        }
        const type = el(
          "select",
          { class: "input", "aria-label": "Tipo de conexão" },
          ...(G.RELATIONSHIP_TYPES || []).map(([value, label]) =>
            el("option", { value, selected: value === record.connection_type }, label),
          ),
        );
        const label = el("input", {
          class: "input",
          value: record.label || "",
          maxlength: 300,
          "aria-label": "Rótulo da conexão",
        });
        const source = nodeById(record.source_element_id);
        const target = nodeById(record.target_element_id);
        inspector.replaceChildren(
          panel(
            { eyebrow: "CONEXÃO", title: `${source?.label || "?"} → ${target?.label || "?"}` },
            G.kvList([
              ["Tipo", relationshipLabel(record.connection_type)],
              [
                "Relacionamento compartilhado",
                record.relationship_id
                  ? el("code", { class: "hash" }, shortId(record.relationship_id))
                  : "Conexão apenas visual",
              ],
              [
                "Verificação",
                record.relationship_verification
                  ? G.statusBadge(record.relationship_verification)
                  : "Não registrado",
              ],
            ]),
            el("div", { class: "field" }, el("label", {}, "Tipo"), type),
            el("div", { class: "field" }, el("label", {}, "Rótulo"), label),
            el(
              "div",
              { class: "inspector-actions" },
              button(
                "Aplicar",
                () => {
                  record.connection_type = type.value;
                  record.label = label.value;
                  renderWorld();
                  markDirty();
                },
                { variant: "button-primary" },
              ),
              button("Excluir conexão", () => removeSelection(), {
                variant: "button-danger",
              }),
            ),
            record.relationship_id
              ? button("Abrir contexto do relacionamento", () => go("investigations", investigationId))
              : el(
                  "p",
                  { class: "panel-note" },
                  "Esta conexão é apenas visual. Registre um relacionamento no caso para que ela faça parte do grafo de inteligência.",
                ),
          ),
        );
        return;
      }
      const layerToggles = Object.entries(LAYER_LABELS).map(([key, label]) => {
        const input = el("input", {
          type: "checkbox",
          checked: d.board.layers[key] !== false,
          onChange: (event) => {
            working().board.layers[key] = event.target.checked;
            sync();
            updateVisibility();
            markDirty();
            announce(`Camada ${label} ${event.target.checked ? "visível" : "oculta"}.`);
          },
        });
        return el(
          "label",
          { class: "layer-toggle" },
          input,
          el("span", { class: `layer-swatch layer-${key}` }),
          label,
        );
      });
      const nameInput = el("input", {
        class: "input",
        value: d.board.name,
        maxlength: 200,
        "aria-label": "Nome do quadro",
      });
      const layerCounts = Object.entries(d.counts.byLayer)
        .filter(([, count]) => count > 0)
        .map(([key, count]) => `${LAYER_LABELS[key]}: ${count}`)
        .join(" · ");
      inspector.replaceChildren(
        panel(
          { eyebrow: "QUADRO", title: "Propriedades do layout" },
          G.kvList([
            ["Revisão", String(d.board.revision)],
            ["Elementos", `${d.counts.elements} / ${LIMITS.elements}`],
            ["Conexões", `${d.counts.connections} / ${LIMITS.connections}`],
            ["Camadas em uso", String(d.counts.layersInUse)],
            ["Atualização", formatDate(d.board.updated_at, { time: true })],
          ]),
          el("div", { class: "field" }, el("label", {}, "Nome do quadro"), nameInput),
          button(
            "Renomear quadro",
            () => {
              if (!nameInput.value.trim()) {
                toast("Um nome de quadro é obrigatório.", "error");
                return;
              }
              working().board.name = nameInput.value.trim();
              sync();
              if (header) {
                const heading = header.querySelector("h1");
                if (heading) heading.textContent = d.board.name;
              }
              markDirty();
            },
          ),
          el(
            "p",
            { class: "panel-note" },
            layerCounts
              ? `Cartas por camada: ${layerCounts}.`
              : "Nenhuma carta no quadro.",
          ),
        ),
        panel(
          { eyebrow: "CAMADAS", title: "Visibilidade" },
          el("div", { class: "layer-list" }, ...layerToggles),
          el(
            "p",
            { class: "panel-note" },
            "Camadas ocultas permanecem no quadro salvo e não são excluídas.",
          ),
        ),
        panel(
          { eyebrow: "TECLADO", title: "Mover sem mouse" },
          el(
            "p",
            { class: "panel-note" },
            "Tab até uma carta; Enter pega, setas movem 10 px (Shift: 50 px), Enter ou Espaço solta, Escape cancela. Excluir remove a seleção.",
          ),
        ),
        panel(
          { eyebrow: "SINCRONIZAÇÃO", title: "Persistência" },
          el(
            "p",
            { class: "panel-note" },
            `Salvamento automático após ${Math.round(
              Number(G.state.settings?.["board.autosave_delay_ms"] || 1200) / 1000,
            )}s de inatividade. Cada alteração também vira um rascunho local deste caso neste navegador e é removida após um salvamento bem-sucedido. Os salvamentos usam revisões otimistas para evitar sobrescrever outra sessão.${
              storageAvailable ? "" : " Armazenamento local indisponível: o rascunho vive apenas nesta sessão."
            }`,
          ),
          button("Salvar agora", () => saveNow(), { variant: "button-primary" }),
          localDraft
            ? button("Descartar rascunho local", () => discardDraft(), {
                title: "Voltar ao estado salvo no servidor",
              })
            : null,
          conflict
            ? button("Recarregar do servidor", () => load(), { variant: "button-danger" })
            : null,
        ),
      );
    }

    /* ------------------------------------------------------------ */
    /* Export                                                       */
    /* ------------------------------------------------------------ */

    function exportSvg() {
      if (!d.elements.length) {
        toast("O quadro está vazio.", "error");
        return;
      }
      const padding = 80;
      const minX = Math.min(...d.elements.map((record) => record.x)) - padding;
      const minY = Math.min(...d.elements.map((record) => record.y)) - padding;
      const maxX = Math.max(...d.elements.map((record) => record.x + record.width)) + padding;
      const maxY = Math.max(...d.elements.map((record) => record.y + record.height)) + padding;
      const width = maxX - minX;
      const height = maxY - minY;
      const parts = [
        `<svg xmlns="http://www.w3.org/2000/svg" width="${Math.round(width)}" height="${Math.round(height)}" viewBox="${minX} ${minY} ${width} ${height}">`,
        `<rect x="${minX}" y="${minY}" width="${width}" height="${height}" fill="#0a0d12"/>`,
      ];
      for (const record of d.elements) {
        if (!isVisible(record)) continue;
        const fill = record.element_kind === "group" ? "rgba(255,255,255,0.03)" : "#12171f";
        const stroke = record.element_kind === "group" ? "#4b5a70" : "#2c3644";
        parts.push(
          `<rect x="${record.x}" y="${record.y}" width="${record.width}" height="${record.height}" rx="8" fill="${fill}" stroke="${stroke}"/>`,
          `<text x="${record.x + 16}" y="${record.y + 26}" fill="#8fa0b5" font-family="system-ui, sans-serif" font-size="10">${escapeXml(
            record.element_kind === "entity"
              ? entityTypeLabel(record.entity_type)
              : titleCase(record.element_kind),
          )}</text>`,
          `<text x="${record.x + 16}" y="${record.y + 50}" fill="#e7edf5" font-family="Inter, system-ui, sans-serif" font-size="15" font-weight="600">${escapeXml(
            (record.label || "").slice(0, 42),
          )}</text>`,
        );
        if (record.entity_identifier) {
          parts.push(
            `<text x="${record.x + 16}" y="${record.y + 72}" fill="#7f8ea3" font-family="system-ui, sans-serif" font-size="11">${escapeXml(
              record.entity_identifier.slice(0, 44),
            )}</text>`,
          );
        }
        if (record.content) {
          const lines = record.content.slice(0, 220).match(/.{1,52}(\s|$)/g) || [];
          lines.slice(0, 5).forEach((line, index) => {
            parts.push(
              `<text x="${record.x + 16}" y="${record.y + 94 + index * 16}" fill="#a8b6c8" font-family="Inter, system-ui, sans-serif" font-size="12">${escapeXml(
                line.trim(),
              )}</text>`,
            );
          });
        }
      }
      for (const connection of d.connections) {
        const source = nodeById(connection.source_element_id);
        const target = nodeById(connection.target_element_id);
        if (!source || !target || !isVisible(source) || !isVisible(target)) continue;
        const x1 = source.x + source.width / 2;
        const y1 = source.y + source.height / 2;
        const x2 = target.x + target.width / 2;
        const y2 = target.y + target.height / 2;
        const dx = Math.max(50, Math.abs(x2 - x1) * 0.45);
        const direction = x2 >= x1 ? 1 : -1;
        parts.push(
          `<path d="M ${x1} ${y1} C ${x1 + dx * direction} ${y1}, ${x2 - dx * direction} ${y2}, ${x2} ${y2}" fill="none" stroke="#5b718c" stroke-width="1.5"/>`,
        );
      }
      parts.push("</svg>");
      const blob = new Blob([parts.join("\n")], { type: "image/svg+xml" });
      const link = document.createElement("a");
      link.href = URL.createObjectURL(blob);
      link.download = `board-${investigationId.slice(0, 8)}.svg`;
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(link.href), 2000);
      toast("Quadro exportado como SVG.");
      announce(`Quadro exportado com ${d.counts.elements} elementos e ${d.counts.connections} conexões.`);
    }

    /* ------------------------------------------------------------ */
    /* Boot                                                          */
    /* ------------------------------------------------------------ */

    G.setLoading(true);
    root.replaceChildren(loadingBlock("Abrindo quadro de investigação…"));
    try {
      await load();
    } catch (error) {
      root.replaceChildren(
        el(
          "div",
          { class: "empty-state" },
          el("span", { class: "empty-icon", "aria-hidden": "true" }, "!"),
          el("h2", {}, "Quadro indisponível"),
          el("p", {}, error.message),
          button("Tentar novamente", () => renderBoardCanvas(root, investigationId), {
            variant: "button-primary",
          }),
        ),
      );
    } finally {
      G.setLoading(false);
    }
  }

  G.views.board = renderBoard;
})();
