"use strict";

/* Formulários acessíveis para o namespace G.
   Arquivo autocontido: JS clássico, sem módulos, sem CDN, sem rede além da
   chamada que o chamador já faz com G.api. Regras de validação espelham
   garbage_intel/validation.py (clean_text, choice, safe_reference,
   bounded_int) e as mensagens seguem o vocabulário de G.translateError.
   Registra G.forms; não altera app.js, index.html nem style.css. */

(function () {
  const G = typeof window !== "undefined" ? (window.GARBAGE = window.GARBAGE || {}) : null;
  if (!G) return;

  const TEXT_MAX = 20000;      /* validation.clean_text */
  const REFERENCE_MAX = 2000;  /* validation.safe_reference */
  const SAFE_SCHEMES = ["http", "https", "file", "note"];
  const CONTROL_CHARS = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;
  const SCHEME = /^([a-z][a-z0-9+.-]*):/i;
  const INTEGER = /^[+-]?\d+$/;

  const controlState = new WeakMap();
  const feedbackState = new WeakMap();
  const busyState = new WeakMap();
  const guardState = new WeakMap();
  let errorSeq = 0;

  /* -------------------------- validação -------------------------- */

  /* Espelho de validation.clean_text: rejeita não-texto e caracteres de
     controle, remove espaços nas bordas, aplica obrigatoriedade e limite. */
  function cleanText(value, options = {}) {
    const field = options.field || "campo";
    const maxLength = Number.isFinite(options.maxLength) ? options.maxLength : TEXT_MAX;
    if (value === null || value === undefined) {
      return options.required
        ? { error: `${field} não pode ficar vazio`, value: "" }
        : { value: "" };
    }
    if (typeof value !== "string") {
      return { error: `${field} deve ser um texto`, value: "" };
    }
    if (CONTROL_CHARS.test(value)) {
      return { error: `${field} contém caracteres de controle não suportados`, value: value };
    }
    const text = value.trim();
    if (options.required && !text) {
      return { error: `${field} não pode ficar vazio`, value: text };
    }
    if (text.length > maxLength) {
      return { error: `${field} excede ${maxLength} caracteres`, value: text };
    }
    return { value: text };
  }

  /* Espelho de validation.choice / optional_choice. */
  function choice(value, options = {}) {
    const field = options.field || "campo";
    const allowed = options.allowed || [];
    if (typeof value !== "string" || !allowed.includes(value)) {
      return {
        error: `${field} deve ser uma das opções: ${allowed.join(", ")}`,
        value: value,
      };
    }
    return { value: value };
  }

  /* Espelho de validation.safe_reference: aceita apenas referências sem
     esquema ou com esquema http, https, file ou note. */
  function safeReference(value, options = {}) {
    const field = options.field || "campo";
    const maxLength = Number.isFinite(options.maxLength) ? options.maxLength : REFERENCE_MAX;
    const base = cleanText(value, { field: field, maxLength: maxLength, required: options.required });
    if (base.error) return base;
    const match = SCHEME.exec(base.value);
    if (match && SAFE_SCHEMES.indexOf(match[1].toLowerCase()) === -1) {
      return {
        error: `${field} deve usar uma referência http, https, file ou note`,
        value: base.value,
      };
    }
    return base;
  }

  /* Espelho de validation.bounded_int: value é um número JS (ou vazio,
     quando o campo é opcional). Formulários usam parseInteger antes. */
  function boundedInt(value, options = {}) {
    const field = options.field || "campo";
    if (value === null || value === undefined || value === "") {
      return { value: options.default };
    }
    if (typeof value !== "number" || !Number.isSafeInteger(value)) {
      return { error: `${field} deve ser um número inteiro`, value: value };
    }
    const below = options.min !== undefined && value < options.min;
    const above = options.max !== undefined && value > options.max;
    if (below || above) {
      return {
        error: `${field} deve ficar entre ${options.min} e ${options.max}`,
        value: value,
      };
    }
    return { value: value };
  }

  /* Converte o texto de um <input> em inteiro; null quando não é inteiro. */
  function parseInteger(value) {
    if (typeof value === "number") return Number.isSafeInteger(value) ? value : null;
    if (typeof value !== "string" || !INTEGER.test(value.trim())) return null;
    const number = Number(value.trim());
    return Number.isSafeInteger(number) ? number : null;
  }

  function matchesPattern(pattern, text) {
    if (pattern instanceof RegExp) {
      const flags = pattern.flags.replace(/[gy]/g, "");
      return new RegExp(pattern.source, flags).test(text);
    }
    return new RegExp(String(pattern)).test(text);
  }

  function validateBuiltIn(raw, field) {
    const label = (field.label || field.name || "campo").trim();
    const kind = field.type || "text";

    if (kind === "checkbox") {
      return field.required && !raw
        ? { error: `${label} deve ser marcado` }
        : { value: Boolean(raw) };
    }
    if (kind === "file") {
      return field.required && !raw
        ? { error: `Selecione ${label.toLowerCase()}` }
        : { value: raw || null };
    }
    if (kind === "integer") {
      const empty = raw === null || raw === undefined || String(raw).trim() === "";
      if (empty) {
        return field.required
          ? { error: `${label} não pode ficar vazio` }
          : { value: undefined };
      }
      const number = parseInteger(raw);
      if (number === null) return { error: `${label} deve ser um número inteiro` };
      return boundedInt(number, { field: label, min: field.min, max: field.max });
    }
    if (kind === "choice") {
      const text = raw === null || raw === undefined ? "" : String(raw).trim();
      if (!text && !field.required) return { value: "" };
      return choice(text, { field: label, allowed: field.allowed || [] });
    }

    const result = kind === "reference"
      ? safeReference(raw, {
        field: label,
        maxLength: field.maxLength,
        required: field.required,
      })
      : cleanText(raw, {
        field: label,
        maxLength: field.maxLength,
        required: field.required,
      });
    if (result.error) return result;
    if (result.value && field.minLength && result.value.length < field.minLength) {
      return {
        error: `${label} deve ter pelo menos ${field.minLength} caracteres`,
        value: result.value,
      };
    }
    if (result.value && field.pattern && !matchesPattern(field.pattern, result.value)) {
      return {
        error: field.patternMessage || `${label} não atende ao formato esperado`,
        value: result.value,
      };
    }
    return result;
  }

  /* Valida um campo e devolve { value, error? }. `value` já está no formato
     que a API aceita (texto aparado, número, booleano, File ou undefined). */
  function validateField(raw, field) {
    const result = validateBuiltIn(raw, field || {});
    if (result.error) return result;
    if (typeof field.validate === "function") {
      const custom = field.validate(result.value, field);
      if (custom) return { error: String(custom), value: result.value };
    }
    return result;
  }

  /* ------------------------ leitura do formulário ----------------------- */

  function fieldControl(form, name) {
    if (!form || !form.elements || !name) return null;
    try {
      return form.elements.namedItem(String(name)) || null;
    } catch (error) {
      return null;
    }
  }

  function readControl(control, field) {
    if (!control) return undefined;
    /* RadioNodeList não tem tagName; .value devolve "" se nada marcado. */
    if (!control.tagName && typeof control.length === "number") return control.value;
    if (field.control === "checkbox" || field.type === "checkbox") {
      return Boolean(control.checked);
    }
    if (field.control === "file" || field.type === "file") {
      return (control.files && control.files[0]) || null;
    }
    if (control.tagName === "SELECT" && control.multiple) {
      return Array.prototype.map.call(control.selectedOptions, (option) => option.value);
    }
    return control.value;
  }

  function readValues(form, fields) {
    const values = {};
    for (const field of fields || []) {
      if (!field || !field.name) continue;
      values[field.name] = readControl(fieldControl(form, field.name), field);
    }
    return values;
  }

  function validateValues(values, fields) {
    const clean = {};
    const errors = {};
    for (const field of fields || []) {
      if (!field || !field.name) continue;
      const result = validateField(values ? values[field.name] : undefined, field);
      if (result.error) errors[field.name] = result.error;
      else if (result.value !== undefined) clean[field.name] = result.value;
    }
    return { values: clean, errors: errors, names: Object.keys(errors) };
  }

  /* ---------------------- mensagens por campo -------------------------- */

  function describedTokens(control) {
    return String(control.getAttribute("aria-describedby") || "")
      .split(/\s+/)
      .filter(Boolean);
  }

  function addDescribedBy(control, id) {
    if (!id) return;
    const tokens = describedTokens(control);
    if (tokens.indexOf(id) !== -1) return;
    tokens.push(id);
    control.setAttribute("aria-describedby", tokens.join(" "));
  }

  function removeDescribedBy(control, id) {
    if (!id) return;
    const tokens = describedTokens(control).filter((token) => token !== id);
    if (tokens.length) control.setAttribute("aria-describedby", tokens.join(" "));
    else control.removeAttribute("aria-describedby");
  }

  function markControl(control, message) {
    let state = controlState.get(control);
    if (!state) {
      state = { node: null, id: null };
      controlState.set(control, state);
    }
    if (!message) {
      control.removeAttribute("aria-invalid");
      removeDescribedBy(control, state.id);
      if (state.node) state.node.hidden = true;
      return;
    }
    if (!state.node) {
      state.id = `forms-error-${++errorSeq}`;
      state.node = document.createElement("span");
      state.node.id = state.id;
      state.node.className = "form-error field-error";
      if (control.parentNode) {
        control.parentNode.insertBefore(state.node, control.nextSibling);
      }
    }
    state.node.textContent = message;
    state.node.hidden = false;
    control.setAttribute("aria-invalid", "true");
    /* Não usamos role=alert por campo: a mensagem é anunciada pelo
       aria-describedby quando o campo recebe foco, e o resumo do formulário
       já tem role=alert. Evita dupla announce no envio. */
    addDescribedBy(control, state.id);
  }

  function setFieldError(form, name, message) {
    const control = fieldControl(form, name);
    if (control) markControl(control, message || null);
    return control;
  }

  function clearFieldError(form, name) {
    return setFieldError(form, name, null);
  }

  function clearErrors(form) {
    if (!form || !form.querySelectorAll) return;
    for (const control of form.querySelectorAll('[aria-invalid="true"]')) {
      markControl(control, null);
    }
    for (const node of form.querySelectorAll('[id^="forms-error-"]')) {
      node.hidden = true;
    }
  }

  function focusFirstError(form) {
    const control = form && form.querySelector
      ? form.querySelector('[aria-invalid="true"]')
      : null;
    if (control && typeof control.focus === "function") control.focus();
    return control || null;
  }

  /* ------------------- feedback e estado de envio ---------------------- */

  function feedbackNodes(form) {
    let state = feedbackState.get(form);
    if (state) return state;
    const errorNode = document.createElement("p");
    errorNode.className = "form-error form-feedback";
    errorNode.setAttribute("role", "alert");
    errorNode.hidden = true;
    const statusNode = document.createElement("p");
    statusNode.className = "form-feedback";
    statusNode.setAttribute("role", "status");
    statusNode.setAttribute("aria-live", "polite");
    statusNode.hidden = true;
    form.appendChild(errorNode);
    form.appendChild(statusNode);
    state = { errorNode: errorNode, statusNode: statusNode };
    feedbackState.set(form, state);
    return state;
  }

  function setFeedback(form, message, tone = "error") {
    const state = feedbackNodes(form);
    if (tone === "error" && message) {
      state.errorNode.textContent = message;
      state.errorNode.hidden = false;
      state.statusNode.hidden = true;
      return state.errorNode;
    }
    state.errorNode.hidden = true;
    if (message) {
      state.statusNode.textContent = message;
      state.statusNode.hidden = false;
    } else {
      state.statusNode.hidden = true;
    }
    return state.statusNode;
  }

  function submitButtons(form) {
    return Array.prototype.slice.call(
      form.querySelectorAll('button[type="submit"], input[type="submit"]'),
    );
  }

  function setBusy(form, busy, busyLabel = "Enviando…") {
    let state = busyState.get(form);
    if (!state) {
      const buttons = submitButtons(form);
      state = {
        buttons: buttons,
        labels: new Map(buttons.map((button) => [
          button,
          button.tagName === "INPUT" ? button.value : button.textContent,
        ])),
        icons: new Set(buttons.filter((button) =>
          Array.prototype.some.call(button.childNodes, (node) => node.nodeType === 1),
        )),
      };
      busyState.set(form, state);
    }
    form.setAttribute("aria-busy", String(Boolean(busy)));
    for (const button of state.buttons) {
      button.disabled = Boolean(busy);
      button.setAttribute("aria-busy", String(Boolean(busy)));
      const original = state.labels.get(button);
      if (button.tagName === "INPUT") {
        button.value = busy ? busyLabel : original;
      } else if (!state.icons.has(button)) {
        /* Botões com ícone mantêm os filhos para não perder o SVG. */
        button.textContent = busy ? busyLabel : original;
      }
    }
  }

  /* Trava reentrante compartilhada por todos os handlers do mesmo form. */
  function submitGuard() {
    let active = false;
    return {
      get active() {
        return active;
      },
      start() {
        if (active) return false;
        active = true;
        return true;
      },
      end() {
        active = false;
      },
      async run(task) {
        if (active) return undefined;
        active = true;
        try {
          return await task();
        } finally {
          active = false;
        }
      },
    };
  }

  function guardFor(form) {
    let guard = guardState.get(form);
    if (!guard) {
      guard = submitGuard();
      guardState.set(form, guard);
    }
    return guard;
  }

  /* ------------------------- erro da API ------------------------------ */

  function escapeRegExp(text) {
    return String(text).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  /* A API devolve { error, code } sem campo dedicado; casamos o início da
     mensagem (ex.: "name must not be empty") com `name` ou `apiName`. */
  function matchField(raw, fields) {
    const text = String(raw || "").toLowerCase();
    for (const field of fields || []) {
      for (const name of [field.name, field.apiName].filter(Boolean)) {
        const pattern = new RegExp(`^${escapeRegExp(String(name).toLowerCase())}\\b`);
        if (pattern.test(text)) return field.name;
      }
    }
    return null;
  }

  function applyApiError(form, error, fields, options = {}) {
    const raw = error && error.message ? String(error.message) : String(error || "A solicitação falhou");
    const shown = typeof G.translateError === "function" ? G.translateError(raw) : raw;
    const name = options.mapError
      ? options.mapError(error, fields) || null
      : matchField(raw, fields);
    if (name && fieldControl(form, name)) {
      setFieldError(form, name, shown);
      focusFirstError(form);
    }
    setFeedback(form, shown, "error");
    return name;
  }

  /* ---------------------- handler de submit --------------------------- */

  function guardSubmit(form, options = {}) {
    if (!form || typeof form.addEventListener !== "function") return () => {};
    const fields = options.fields || [];
    const guard = guardFor(form);

    async function onSubmit(event) {
      event.preventDefault();
      /* Segundo clique, Enter repetido ou submit() programático: ignorado. */
      if (!guard.start()) return;
      const context = {
        form: form,
        fields: fields,
        setFieldError: setFieldError,
        setFeedback: setFeedback,
        focusFirstError: focusFirstError,
      };
      setBusy(form, true, options.busyLabel);
      clearErrors(form);
      setFeedback(form, "");
      try {
        const result = validateValues(readValues(form, fields), fields);
        if (result.names.length) {
          for (const name of result.names) setFieldError(form, name, result.errors[name]);
          setFeedback(
            form,
            options.invalidMessage || "Corrija os campos destacados antes de continuar.",
            "error",
          );
          focusFirstError(form);
          return;
        }
        if (options.onSubmit) await options.onSubmit(result.values, context);
        if (options.successMessage) setFeedback(form, options.successMessage, "success");
      } catch (error) {
        const handled = options.onError && options.onError(error, context) === true;
        if (!handled) applyApiError(form, error, fields, options);
      } finally {
        setBusy(form, false);
        guard.end();
      }
    }

    form.addEventListener("submit", onSubmit);
    return () => form.removeEventListener("submit", onSubmit);
  }

  G.forms = {
    TEXT_MAX: TEXT_MAX,
    REFERENCE_MAX: REFERENCE_MAX,
    validators: {
      cleanText: cleanText,
      choice: choice,
      safeReference: safeReference,
      boundedInt: boundedInt,
      parseInteger: parseInteger,
    },
    fieldControl: fieldControl,
    readValues: readValues,
    validateField: validateField,
    validateValues: validateValues,
    setFieldError: setFieldError,
    clearFieldError: clearFieldError,
    clearErrors: clearErrors,
    focusFirstError: focusFirstError,
    setFeedback: setFeedback,
    setBusy: setBusy,
    submitGuard: submitGuard,
    guardSubmit: guardSubmit,
    applyApiError: applyApiError,
  };
})();
