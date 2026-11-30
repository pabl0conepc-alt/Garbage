/* Read-only accessibility audit for the GARBAGE interface (classic JS, no
 * framework, no CDN, no network). Paste into the browser console on a running
 * GARBAGE page, or load the file with a browser automation tool. It walks the
 * navigation routes and reports, per screen, missing accessible names and
 * labels, bad images/ids/tabindex/headings, low contrast, suspicious links and
 * unlabelled tables/trees. Nothing is changed on the page.
 *
 *   const report = await garbageA11yAudit();                 // all routes
 *   const one = await garbageA11yAudit(["#/monitors"]);      // chosen routes
 *   const page = garbageA11yAuditPage();                     // current page
 *   page.screens                                             // per-screen view
 *   const csv = garbageA11yAuditCSV(report);                 // local CSV only
 *
 * Each issue carries rule/code, severity, confidence, screen, screenLabel,
 * selector, message and hint. Findings that depend on heuristics (opacity,
 * guessed SPA routes, unresolved anchors) are marked confidence: "low" so an
 * operator can review them instead of treating them as certain defects.
 */

(function (root) {
  "use strict";

  var VERSION = "2.0.0";
  var DEFAULT_WAIT = 1200;
  var SKIP = "[hidden], [aria-hidden='true'], [inert], template, dialog:not([open]), [data-a11y-ignore]";
  var HEADING = /^H[1-6]$/;
  var RULES = {
    "control-name": {
      label: "Control without an accessible name",
      severity: "high",
      hint: "Add visible text, aria-label, aria-labelledby or a descriptive title.",
      message: function () { return "Interactive control has no accessible name."; },
    },
    "field-label": {
      label: "Form field without a label",
      severity: "high",
      hint: "Associate a <label for=id>, wrap the field in a label, or use aria-label.",
      message: function (d) { return "Form field has no programmatic label (placeholder does not count)."; },
    },
    "image-alt": {
      label: "Image without alt text",
      severity: "high",
      hint: "Add a descriptive alt, or alt=\"\" when the image is decorative.",
      message: function () { return "Image has no alt attribute; screen readers cannot describe it."; },
    },
    "duplicate-id": {
      label: "Duplicate id",
      severity: "high",
      hint: "Give each visible element a unique id; check aria-labelledby targets too.",
      message: function (d) { return "Id #" + d.id + " is used " + d.count + " times."; },
    },
    "positive-tabindex": {
      label: "Positive tabindex",
      severity: "medium",
      hint: "Use 0 or -1 and keep the DOM order equal to the reading order.",
      message: function (d) { return "tabindex=" + d.tabindex + " overrides the natural focus order."; },
    },
    "heading-order": {
      label: "Skipped heading level",
      severity: "medium",
      hint: "Start each screen at h1 and advance one level at a time.",
      message: function (d) {
        return d.previous
          ? "Heading jumps from h" + d.previous + " to h" + d.level + "."
          : "First heading of the screen is h" + d.level + ", not h1.";
      },
    },
    contrast: {
      label: "Insufficient contrast",
      severity: "high",
      hint: "Use darker/lighter colours or enable the local monochrome high-contrast mode.",
      message: function (d) { return "Contrast " + d.ratio + ":1 is below " + d.required + ":1 for " + d.size + "px text."; },
    },
    "link-empty": {
      label: "Link without a destination",
      severity: "medium",
      hint: "Give the link a real href, or use a button when it performs an action.",
      message: function (d) { return "Link has href=\"" + d.href + "\" and goes nowhere."; },
    },
    "link-anchor": {
      label: "Broken local anchor",
      severity: "medium",
      hint: "Point the link at an id that exists on the page.",
      message: function (d) { return "Link target #" + d.target + " does not exist in the DOM."; },
    },
    "link-route": {
      label: "Unknown navigation route",
      severity: "low",
      hint: "Register the route in the navigation or fix the hash.",
      message: function (d) { return "Route " + d.href + " is not listed in the navigation."; },
    },
    "link-scheme": {
      label: "Unsafe link scheme",
      severity: "high",
      hint: "Use a normal URL; never run script from an href.",
      message: function (d) { return "Link uses the " + d.scheme + ": scheme."; },
    },
    "link-new-tab": {
      label: "New tab without rel=noopener",
      severity: "low",
      hint: "Add rel=\"noopener\" and tell the operator the link opens a new tab.",
      message: function () { return "target=\"_blank\" is missing rel=\"noopener\"."; },
    },
    "table-caption": {
      label: "Table without a title",
      severity: "medium",
      hint: "Add a <caption>, aria-label, aria-labelledby or a preceding heading.",
      message: function () { return "Data table has no caption or accessible name."; },
    },
    "table-header": {
      label: "Table without header cells",
      severity: "medium",
      hint: "Mark the header row/column with <th> or role=columnheader/rowheader.",
      message: function () { return "Data table has cells but no header cells."; },
    },
    "table-scope": {
      label: "Row header without scope",
      severity: "low",
      hint: "Add scope=\"row\" (or headers) to header cells in the table body.",
      message: function () { return "Header cell in the table body has no scope or headers attribute."; },
    },
    "tree-name": {
      label: "Tree without a name",
      severity: "medium",
      hint: "Add aria-label or aria-labelledby to the tree/treegrid.",
      message: function () { return "Tree widget has no accessible name."; },
    },
    "treeitem-name": {
      label: "Tree item without a name",
      severity: "high",
      hint: "Give each treeitem visible text or an aria-label.",
      message: function () { return "Tree item has no accessible name."; },
    },
    "tree-expanded": {
      label: "Expandable tree item without state",
      severity: "medium",
      hint: "Set aria-expanded=true/false on treeitems that own a group.",
      message: function () { return "Tree item owns a group but has no aria-expanded state."; },
    },
  };

  /* ----------------------------- small DOM helpers --------------------- */

  function textOf(node) {
    if (node === null || node === undefined) return "";
    var raw = typeof node === "string" || typeof node === "number" ? String(node) : (node.textContent || "");
    return raw.replace(/\s+/g, " ").trim();
  }

  function clip(value, limit) {
    var text = textOf(value);
    var max = limit || 80;
    return text.length > max ? text.slice(0, max - 1).trimEnd() + "…" : text;
  }

  function visible(node) {
    if (!node || node.nodeType !== 1) return false;
    if (node.closest(SKIP)) return false;
    if (typeof getComputedStyle !== "function") return true;
    var style = getComputedStyle(node);
    if (style.display === "none" || style.visibility === "hidden" || style.visibility === "collapse") return false;
    var box = typeof node.getBoundingClientRect === "function" ? node.getBoundingClientRect() : { width: 1, height: 1 };
    return box.width > 0 && box.height > 0;
  }

  function presentational(node) {
    var role = (node.getAttribute("role") || "").toLowerCase();
    return role === "presentation" || role === "none" || node.getAttribute("aria-hidden") === "true";
  }

  function screenFromHash() {
    var hash = typeof location !== "undefined" ? (location.hash || "") : "";
    var key = hash.replace(/^#\/?/, "").split("?")[0].split("/")[0] || "overview";
    return { key: key, label: labelForScreen(key) };
  }

  function labelForScreen(key) {
    var nav = root.GARBAGE && root.GARBAGE.NAV;
    if (Array.isArray(nav)) {
      for (var i = 0; i < nav.length; i += 1) {
        var items = nav[i] && nav[i].items;
        if (!Array.isArray(items)) continue;
        for (var j = 0; j < items.length; j += 1) {
          if (items[j] && items[j].view === key && items[j].label) return String(items[j].label);
        }
      }
    }
    return String(key || "screen").replace(/[-_]+/g, " ").replace(/^./, function (c) { return c.toUpperCase(); });
  }

  function screenOf(node) {
    for (var el = node; el && el.nodeType === 1; el = el.parentElement) {
      var marker = el.getAttribute("data-a11y-screen") || el.getAttribute("data-screen");
      if (marker) return { key: marker, label: labelForScreen(marker) };
      if (el.id === "view-root" && el.hasAttribute("data-view")) {
        var key = el.getAttribute("data-view") || screenFromHash().key;
        return { key: key, label: labelForScreen(key) };
      }
      if (el.matches && el.matches("dialog")) return { key: "dialog", label: "Dialog" };
      if (el.matches && el.matches("aside.sidebar, header, nav")) return { key: "navegacao", label: "Navigation" };
    }
    return screenFromHash();
  }

  function collectScreens() {
    var found = new Map();
    var markers = document.querySelectorAll("[data-a11y-screen], [data-screen], #view-root[data-view], dialog, header, nav, aside.sidebar");
    for (var i = 0; i < markers.length; i += 1) {
      var info = screenOf(markers[i]);
      if (!found.has(info.key)) found.set(info.key, info);
    }
    var current = screenFromHash();
    if (!found.has(current.key)) found.set(current.key, current);
    return Array.from(found.values());
  }

  function describe(node) {
    var id = node.id ? "#" + node.id : "";
    var cls = typeof node.className === "string" && node.className
      ? "." + node.className.trim().split(/\s+/).slice(0, 2).join(".")
      : "";
    return node.tagName.toLowerCase() + id + cls;
  }

  function selectorOf(node) {
    var parts = [];
    for (var el = node; el && el.nodeType === 1 && parts.length < 4; el = el.parentElement) {
      var tag = el.tagName.toLowerCase();
      if (el.id) {
        parts.unshift(tag + "#" + el.id);
        break;
      }
      var classes = String(el.className || "")
        .split(/\s+/)
        .filter(function (name) { return name && name.indexOf("a11y-") !== 0; })
        .slice(0, 2)
        .map(function (name) { return "." + name; });
      var parent = el.parentElement;
      if (parent) {
        var twins = Array.prototype.filter.call(parent.children, function (child) { return child.tagName === el.tagName; });
        if (twins.length > 1) tag += ":nth-of-type(" + (twins.indexOf(el) + 1) + ")";
      }
      parts.unshift(tag + classes.join(""));
    }
    return parts.join(" > ");
  }

  /* Visible text only: aria-hidden/hidden descendants must not name a control.
   * aria-labelledby is handled separately and may reference hidden elements. */
  function visibleText(node) {
    if (node === null || node === undefined) return "";
    if (node.nodeType === 3) {
      var parent = node.parentElement;
      if (parent && parent.closest(SKIP)) return "";
      return node.nodeValue || "";
    }
    if (node.nodeType !== 1 || node.closest(SKIP)) return "";
    var out = [];
    for (var child = node.firstChild; child; child = child.nextSibling) out.push(visibleText(child));
    return out.join(" ");
  }

  function labelledByText(node) {
    var ids = (node.getAttribute("aria-labelledby") || "").trim().split(/\s+/).filter(Boolean);
    var parts = [];
    for (var i = 0; i < ids.length; i += 1) {
      var text = textOf(document.getElementById(ids[i]));
      if (text) parts.push(text);
    }
    return parts.join(" ").trim();
  }

  function attrName(node) {
    return textOf(node.getAttribute("aria-label")) || labelledByText(node) || textOf(node.getAttribute("title"));
  }

  function accessibleName(node) {
    var direct = textOf(node.getAttribute("aria-label"));
    if (direct) return direct;
    var viaAria = labelledByText(node);
    if (viaAria) return viaAria;
    if (node.matches && node.matches("input[type='button'], input[type='submit'], input[type='reset']")) {
      var value = textOf(node.getAttribute("value"));
      if (value) return value;
    }
    if (node.labels && node.labels.length) {
      for (var i = 0; i < node.labels.length; i += 1) {
        var labelText = visibleText(node.labels[i]);
        if (labelText) return labelText;
      }
    }
    var own = visibleText(node);
    if (own) return own;
    var image = node.querySelector("img[alt], svg[aria-label], [role='img'][aria-label]");
    if (image) return textOf(image.getAttribute("alt")) || textOf(image.getAttribute("aria-label"));
    return textOf(node.getAttribute("title"));
  }

  function hasFieldLabel(node) {
    if (attrName(node)) return true;
    if (node.labels && node.labels.length) {
      for (var i = 0; i < node.labels.length; i += 1) {
        if (visibleText(node.labels[i])) return true;
      }
    }
    var wrapper = node.closest("label");
    if (wrapper && visibleText(wrapper)) return true;
    if (node.id) {
      var labels = document.querySelectorAll("label[for]");
      for (var j = 0; j < labels.length; j += 1) {
        if (labels[j].getAttribute("for") === node.id && visibleText(labels[j])) return true;
      }
    }
    return false;
  }

  function isDisabled(node) {
    if (node.closest("button:disabled, input:disabled, select:disabled, textarea:disabled, fieldset:disabled, [aria-disabled='true']")) return true;
    var label = node.closest("label");
    return !!(label && label.querySelector("input:disabled, select:disabled, textarea:disabled"));
  }

  /* --------------------------- colour maths ---------------------------- */

  function clamp(value, min, max) {
    return Math.min(max, Math.max(min, value));
  }

  function parseColor(value) {
    if (!value) return null;
    var raw = String(value).trim().toLowerCase();
    if (raw === "transparent") return { r: 0, g: 0, b: 0, a: 0 };
    if (raw === "white" || raw === "#fff" || raw === "#ffffff") return { r: 255, g: 255, b: 255, a: 1 };
    if (raw === "black" || raw === "#000" || raw === "#000000") return { r: 0, g: 0, b: 0, a: 1 };
    if (raw.charAt(0) === "#") {
      var hex = raw.slice(1);
      var byte = function (pair) { return parseInt(pair, 16); };
      var channels;
      if (/^[0-9a-f]{3}$/.test(hex)) channels = [byte(hex[0] + hex[0]), byte(hex[1] + hex[1]), byte(hex[2] + hex[2]), 1];
      else if (/^[0-9a-f]{4}$/.test(hex)) channels = [byte(hex[0] + hex[0]), byte(hex[1] + hex[1]), byte(hex[2] + hex[2]), byte(hex[3] + hex[3]) / 255];
      else if (/^[0-9a-f]{6}$/.test(hex)) channels = [byte(hex.slice(0, 2)), byte(hex.slice(2, 4)), byte(hex.slice(4, 6)), 1];
      else if (/^[0-9a-f]{8}$/.test(hex)) channels = [byte(hex.slice(0, 2)), byte(hex.slice(2, 4)), byte(hex.slice(4, 6)), byte(hex.slice(6, 8)) / 255];
      else return null;
      if (channels.slice(0, 3).some(function (n) { return !isFinite(n); })) return null;
      return { r: channels[0], g: channels[1], b: channels[2], a: clamp(channels[3], 0, 1) };
    }
    var match = raw.match(/^rgba?\(([^)]+)\)$/);
    if (!match) return null;
    var parts = match[1].split(/[\s,/]+/).filter(Boolean);
    if (parts.length < 3) return null;
    var channel = function (part) {
      return part.charAt(part.length - 1) === "%" ? parseFloat(part) * 2.55 : parseFloat(part);
    };
    var rgb = parts.slice(0, 3).map(channel);
    if (rgb.some(function (n) { return !isFinite(n); })) return null;
    var alpha = 1;
    if (parts.length > 3) {
      alpha = parts[3].charAt(parts[3].length - 1) === "%" ? parseFloat(parts[3]) / 100 : parseFloat(parts[3]);
    }
    if (!isFinite(alpha)) return null;
    return { r: clamp(rgb[0], 0, 255), g: clamp(rgb[1], 0, 255), b: clamp(rgb[2], 0, 255), a: clamp(alpha, 0, 1) };
  }

  function blend(top, bottom) {
    var alpha = top.a + bottom.a * (1 - top.a);
    if (!alpha) return { r: 0, g: 0, b: 0, a: 0 };
    return {
      r: (top.r * top.a + bottom.r * bottom.a * (1 - top.a)) / alpha,
      g: (top.g * top.a + bottom.g * bottom.a * (1 - top.a)) / alpha,
      b: (top.b * top.a + bottom.b * bottom.a * (1 - top.a)) / alpha,
      a: alpha,
    };
  }

  function backgroundOf(node) {
    var layers = [];
    for (var el = node; el && el.nodeType === 1; el = el.parentElement) {
      var style = getComputedStyle(el);
      /* Gradients and images cannot be measured without guessing: skip. */
      if (style.backgroundImage && style.backgroundImage !== "none") return null;
      var color = parseColor(style.backgroundColor);
      if (color && color.a > 0) {
        layers.push(color);
        if (color.a >= 0.999) break;
      }
    }
    var body = parseColor(getComputedStyle(document.body).backgroundColor) || { r: 255, g: 255, b: 255, a: 1 };
    var result = body;
    for (var i = layers.length - 1; i >= 0; i -= 1) result = blend(layers[i], result);
    return result;
  }

  function opacityOf(node) {
    var value = 1;
    for (var el = node; el && el.nodeType === 1; el = el.parentElement) {
      var opacity = parseFloat(getComputedStyle(el).opacity);
      if (isFinite(opacity) && opacity >= 0 && opacity <= 1) value *= opacity;
    }
    return clamp(value, 0, 1);
  }

  function luminance(color) {
    var channel = function (value) {
      var scaled = value / 255;
      return scaled <= 0.04045 ? scaled / 12.92 : Math.pow((scaled + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b);
  }

  function contrast(a, b) {
    var values = [luminance(a), luminance(b)].sort(function (x, y) { return y - x; });
    return (values[0] + 0.05) / (values[1] + 0.05);
  }

  /* --------------------------- one page audit --------------------------- */

  function auditPage(options) {
    var opts = options || {};
    var scope = opts.root || document;
    var issues = [];
    var seen = new Set();

    function add(code, node, details) {
      var info = screenOf(node);
      var data = details || {};
      var definition = RULES[code];
      var pairs = Object.keys(data).map(function (key) { return key + "=" + data[key]; });
      issues.push({
        rule: code,
        code: code,
        type: definition.label,
        severity: definition.severity,
        confidence: data.confidence || "high",
        message: definition.message(data),
        hint: definition.hint,
        element: describe(node),
        selector: selectorOf(node),
        detail: clip(pairs.join("; "), 80),
        details: data,
        screen: info.key,
        screenLabel: info.label,
      });
    }

    /* Names and labels: hidden/aria-hidden text is ignored, placeholders and
     * input[type=button|submit|reset|image] are not treated as form fields. */
    var controls = "button, a[href], input[type='button'], input[type='submit'], input[type='reset'], [role='button'], [role='tab'], [role='menuitem'], [role='treeitem'], summary";
    var nodes = scope.querySelectorAll(controls);
    for (var i = 0; i < nodes.length; i += 1) {
      var control = nodes[i];
      if (!visible(control) || presentational(control)) continue;
      if (control.matches("[role='treeitem']")) continue; /* covered by the tree rules */
      if (!accessibleName(control)) add("control-name", control, {});
    }

    var fields = scope.querySelectorAll("input:not([type='hidden']):not([type='button']):not([type='submit']):not([type='reset']):not([type='image']), select, textarea, [role='textbox'], [role='combobox']");
    for (var f = 0; f < fields.length; f += 1) {
      var field = fields[f];
      if (!visible(field) || presentational(field)) continue;
      if (!hasFieldLabel(field)) add("field-label", field, { placeholder: field.getAttribute("placeholder") || field.name || "" });
    }

    var images = scope.querySelectorAll("img, input[type='image']");
    for (var im = 0; im < images.length; im += 1) {
      var image = images[im];
      if (!visible(image) || presentational(image)) continue;
      if (!image.hasAttribute("alt")) add("image-alt", image, { src: clip(image.getAttribute("src") || "", 60) });
    }

    /* Only visible ids count: templates and hidden panes produce phantom collisions. */
    var idCounts = new Map();
    var idFirst = new Map();
    var idNodes = scope.querySelectorAll("[id]");
    for (var d = 0; d < idNodes.length; d += 1) {
      var node = idNodes[d];
      var id = node.id;
      if (!id || !visible(node)) continue;
      idCounts.set(id, (idCounts.get(id) || 0) + 1);
      if (!idFirst.has(id)) idFirst.set(id, node);
    }
    idCounts.forEach(function (count, id) {
      if (count > 1) add("duplicate-id", idFirst.get(id), { id: id, count: count });
    });

    var tabindexes = scope.querySelectorAll("[tabindex]");
    for (var t = 0; t < tabindexes.length; t += 1) {
      var tabindex = Number(tabindexes[t].getAttribute("tabindex"));
      if (visible(tabindexes[t]) && tabindex > 0) add("positive-tabindex", tabindexes[t], { tabindex: tabindex });
    }

    /* Heading order is tracked per screen, not across the whole document. */
    var previousByScreen = new Map();
    var headings = scope.querySelectorAll("main h1, main h2, main h3, main h4, main h5, main h6, [role='main'] h1, [role='main'] h2, [role='main'] h3, [role='main'] h4, [role='main'] h5, [role='main'] h6, #view-root h1, #view-root h2, #view-root h3, #view-root h4, #view-root h5, #view-root h6");
    for (var h = 0; h < headings.length; h += 1) {
      var heading = headings[h];
      if (!visible(heading)) continue;
      var level = Number(heading.tagName.charAt(1));
      var screen = screenOf(heading).key;
      var previous = previousByScreen.get(screen);
      if (!previous && level !== 1) add("heading-order", heading, { level: level });
      else if (previous && level > previous + 1) add("heading-order", heading, { level: level, previous: previous });
      previousByScreen.set(screen, level);
    }

    /* Link validation is local: no fetch, no DNS, no navigation. Known routes
     * come from the navigation only, otherwise a bogus link would validate
     * itself and hide the defect. */
    var knownRoutes = new Set();
    var navLinks = document.querySelectorAll(".rail a.nav-link[href^='#/'], nav a[href^='#/'], a[data-nav][href^='#/']");
    for (var n = 0; n < navLinks.length; n += 1) knownRoutes.add(navLinks[n].getAttribute("href"));
    var links = scope.querySelectorAll("a[href]");
    for (var l = 0; l < links.length; l += 1) {
      var link = links[l];
      if (!visible(link) || presentational(link)) continue;
      var href = (link.getAttribute("href") || "").trim();
      if (!href || href === "#") {
        add("link-empty", link, { href: href || "(empty)" });
      } else {
        var scheme = href.match(/^([a-z][a-z0-9+.-]*):/i);
        /* Only executable schemes are defects: data: URLs are legitimate in an
         * offline tool that exports files without touching the network. */
        if (scheme && /^(javascript|vbscript)$/i.test(scheme[1])) add("link-scheme", link, { scheme: scheme[1] });
        if (href.charAt(0) === "#") {
          if (href.indexOf("#/") === 0) {
            if (knownRoutes.size && !knownRoutes.has(href) && !link.closest("nav, .rail")) {
              add("link-route", link, { href: href, confidence: "low" });
            }
          } else {
            var target = href.slice(1).split("?")[0].split("#")[0];
            try { target = decodeURIComponent(target); } catch (err) { /* keep raw target */ }
            if (target && !document.getElementById(target)) add("link-anchor", link, { target: clip(target, 60), confidence: "low" });
          }
        }
      }
      if (link.getAttribute("target") === "_blank" && !/\bnoopener\b/i.test(link.getAttribute("rel") || "")) {
        add("link-new-tab", link, {});
      }
    }

    /* Tables: captions, header cells and row-header scope. */
    var tables = scope.querySelectorAll("table");
    for (var tb = 0; tb < tables.length; tb += 1) {
      var table = tables[tb];
      if (!visible(table) || presentational(table)) continue;
      var caption = table.querySelector("caption");
      var heading = table.previousElementSibling;
      var titled = (caption && textOf(caption)) || attrName(table) ||
        (heading && HEADING.test(heading.tagName) && textOf(heading));
      if (!titled) add("table-caption", table, {});
      var headerCells = table.querySelectorAll("th, [role='columnheader'], [role='rowheader']");
      var dataCells = table.querySelectorAll("td, [role='cell']");
      if (dataCells.length && !headerCells.length) add("table-header", table, { cells: dataCells.length });
      for (var hc = 0; hc < headerCells.length; hc += 1) {
        var cell = headerCells[hc];
        var inBody = cell.tagName === "TH" && cell.parentElement && cell.parentElement.tagName !== "THEAD";
        if (inBody && !cell.hasAttribute("scope") && !cell.hasAttribute("headers")) add("table-scope", cell, {});
      }
    }

    /* Trees: widget name, item name and expanded state for items with a group. */
    var trees = scope.querySelectorAll("[role='tree'], [role='treegrid']");
    for (var tr = 0; tr < trees.length; tr += 1) {
      if (visible(trees[tr]) && !presentational(trees[tr]) && !attrName(trees[tr])) add("tree-name", trees[tr], {});
    }
    var treeitems = scope.querySelectorAll("[role='treeitem']");
    for (var ti = 0; ti < treeitems.length; ti += 1) {
      var item = treeitems[ti];
      if (!visible(item) || presentational(item)) continue;
      if (!accessibleName(item)) add("treeitem-name", item, {});
      var hasGroup = false;
      for (var childNode = 0; childNode < item.children.length; childNode += 1) {
        if (item.children[childNode].getAttribute("role") === "group") hasGroup = true;
      }
      if (hasGroup && !item.hasAttribute("aria-expanded")) add("tree-expanded", item, {});
    }

    /* Contrast: nearest opaque background, full opacity chain, disabled and
     * aria-hidden text exempt. Translucent results are marked low confidence. */
    var walker = document.createTreeWalker(scope.body || scope, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      var textNode = walker.currentNode;
      var text = textOf(textNode.nodeValue);
      var parent = textNode.parentElement;
      if (!text || !parent || seen.has(parent) || !visible(parent)) continue;
      if (parent.closest("svg, canvas, script, style, noscript") || isDisabled(parent)) continue;
      seen.add(parent);
      var style = getComputedStyle(parent);
      var foreground = parseColor(style.color);
      var background = backgroundOf(parent);
      var opacity = opacityOf(parent);
      if (!foreground || !background || opacity <= 0) continue;
      var combined = blend({ r: foreground.r, g: foreground.g, b: foreground.b, a: foreground.a * opacity }, background);
      var ratio = contrast(combined, background);
      var size = parseFloat(style.fontSize) || 16;
      var large = size >= 24 || (size >= 18.66 && Number(style.fontWeight) >= 700);
      var required = large ? 3 : 4.5;
      if (ratio < required) {
        add("contrast", parent, {
          ratio: ratio.toFixed(2),
          required: required,
          size: Math.round(size),
          text: clip(text, 40),
          confidence: opacity < 0.999 || foreground.a < 0.999 || background.a < 0.999 ? "low" : "high",
        });
      }
    }

    return {
      schema: VERSION,
      count: issues.length,
      issues: issues,
      screens: groupByScreen(issues, collectScreens()),
    };
  }

  /* ------------------------ per-screen report --------------------------- */

  function groupByScreen(issues, seeds) {
    var groups = new Map();
    function ensure(key, label) {
      if (!groups.has(key)) groups.set(key, { key: key, label: label || labelForScreen(key), count: 0, issues: [] });
      return groups.get(key);
    }
    (seeds || []).forEach(function (seed) { ensure(seed.key, seed.label); });
    (issues || []).forEach(function (issue) { ensure(issue.screen, issue.screenLabel).issues.push(issue); });
    var result = [];
    groups.forEach(function (group) {
      group.count = group.issues.length;
      result.push(group);
    });
    return result;
  }

  function pageIssues(options) {
    var result = auditPage(options);
    var issues = result.issues.slice();
    /* Legacy shape (an array of issues) is kept; .screens is the new view. */
    Object.defineProperty(issues, "screens", { value: result.screens, enumerable: false });
    return issues;
  }

  function normalizeRoute(route) {
    var value = String(route === null || route === undefined ? "" : route).trim();
    if (!value) return "";
    if (value.charAt(0) === "#") return value;
    return "#/" + value.replace(/^\/+/, "");
  }

  function navRoutes() {
    var routes = [];
    var links = document.querySelectorAll(".rail a.nav-link[href^='#/'], nav a[href^='#/'], a[data-nav][href^='#/']");
    if (!links.length) links = document.querySelectorAll("a[href^='#/']");
    for (var i = 0; i < links.length; i += 1) {
      var href = links[i].getAttribute("href");
      if (routes.indexOf(href) === -1) routes.push(href);
    }
    return routes;
  }

  function collectIssues(input, route) {
    var out = [];
    function decorate(issue, group) {
      var copy = Object.assign({}, issue);
      if (!copy.screen && group) copy.screen = group.key || group.screen;
      if (!copy.screenLabel && group) copy.screenLabel = group.label || group.screenLabel;
      if (route && !copy.route) copy.route = route;
      return copy;
    }
    if (!input) return out;
    if (Array.isArray(input)) {
      input.forEach(function (item) {
        if (Array.isArray(item)) out = out.concat(collectIssues(item, route));
        else if (item && Array.isArray(item.issues)) item.issues.forEach(function (issue) { out.push(decorate(issue, item)); });
        else if (item && typeof item === "object") out.push(decorate(item, null));
      });
    } else if (typeof input === "object") {
      if (Array.isArray(input.issues)) input.issues.forEach(function (issue) { out.push(decorate(issue, null)); });
      else if (Array.isArray(input.screens)) out = out.concat(collectIssues(input.screens, route));
      else {
        Object.keys(input).forEach(function (key) {
          if (key === "screens" || key === "summary" || key === "schema") return;
          out = out.concat(collectIssues(input[key], key));
        });
      }
    }
    return out;
  }

  /* ---------------------- local CSV, formula-safe ----------------------- */

  function csvCell(value) {
    var text = String(value === null || value === undefined ? "" : value)
      .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f]/g, "")
      .replace(/\s+/g, " ")
      .trim();
    /* Spreadsheet apps execute cells beginning with these characters. */
    if (/^[=+\-@\t\r\n]/.test(text)) text = "'" + text;
    return "\"" + text.replace(/"/g, "\"\"") + "\"";
  }

  function csvFrom(input) {
    var header = ["Screen", "Route", "Type", "Severity", "Code", "Description", "Selector", "Details", "Confidence", "Fix"];
    var lines = [header.map(csvCell).join(";")];
    collectIssues(input).forEach(function (issue) {
      lines.push([
        issue.screenLabel || issue.screen || "",
        issue.route || "",
        issue.type || issue.rule || "",
        issue.severity || "",
        issue.code || issue.rule || "",
        issue.message || issue.detail || "",
        issue.selector || issue.element || "",
        issue.detail || "",
        issue.confidence || "high",
        issue.hint || "",
      ].map(csvCell).join(";"));
    });
    return "\ufeff" + lines.join("\r\n");
  }

  function downloadCSV(input, filename) {
    if (typeof document === "undefined" || typeof Blob === "undefined" || typeof URL === "undefined" || !URL.createObjectURL) return null;
    var csv = csvFrom(input);
    var url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    var link = document.createElement("a");
    link.href = url;
    link.download = filename || "garbage-a11y-audit.csv";
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    return csv;
  }

  /* --------------------------- all routes ------------------------------- */

  function auditAll(routes, options) {
    var opts = options || {};
    var targets = [];
    var requested = Array.isArray(routes) && routes.length ? routes : navRoutes();
    for (var i = 0; i < requested.length; i += 1) {
      var route = normalizeRoute(requested[i]);
      if (route && targets.indexOf(route) === -1) targets.push(route);
    }
    var wait = opts.wait === undefined ? DEFAULT_WAIT : Math.max(0, Number(opts.wait) || 0);
    var report = {};
    var all = [];
    return new Promise(function (resolve) {
      function step(index) {
        if (index >= targets.length) {
          var screens = groupByScreen(all, []);
          Object.defineProperty(report, "screens", { value: screens, enumerable: false });
          Object.defineProperty(report, "summary", {
            value: { routes: targets.length, issues: all.length, screens: screens.length, schema: VERSION },
            enumerable: false,
          });
          resolve(report);
          return;
        }
        var route = targets[index];
        if (typeof location !== "undefined" && location.hash !== route) location.hash = route;
        setTimeout(function () {
          var result = auditPage(opts);
          var issues = result.issues.slice();
          Object.defineProperty(issues, "screens", { value: result.screens, enumerable: false });
          report[route] = issues;
          result.issues.forEach(function (issue) {
            var copy = Object.assign({ route: route }, issue);
            all.push(copy);
          });
          step(index + 1);
        }, wait);
      }
      step(0);
    });
  }

  /* ------------------------------- API ---------------------------------- */

  var api = auditAll;
  api.version = VERSION;
  api.page = pageIssues;
  api.screens = function (options) { return auditPage(options).screens; };
  api.csv = csvFrom;
  api.downloadCSV = downloadCSV;
  api.groupByScreen = groupByScreen;
  api.utils = {
    csvCell: csvCell,
    contrast: contrast,
    luminance: luminance,
    parseColor: parseColor,
    normalizeRoute: normalizeRoute,
    accessibleName: accessibleName,
    hasFieldLabel: hasFieldLabel,
    screenFromHash: screenFromHash,
  };

  root.garbageA11yAudit = api;
  root.garbageA11yAuditPage = pageIssues;
  root.garbageA11yAuditScreens = api.screens;
  root.garbageA11yAuditReport = auditAll;
  root.garbageA11yAuditCSV = csvFrom;
  root.garbageA11yAuditDownloadCSV = downloadCSV;

  /* Classic script only; the CommonJS guard lets a plain Node test import the
   * pure helpers without a DOM or a bundler. */
  if (typeof module !== "undefined" && module && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : typeof globalThis !== "undefined" ? globalThis : this);
