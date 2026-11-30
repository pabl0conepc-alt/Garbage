"""Static inspection of OpenDocument scripts and EPUB publications.

ODF modules/events and EPUB navigation, spine, external resources and OPF
metadata are read from ZIP members in memory.  Declarations are reported as
provided: nothing is executed, resolved over a network or extracted to disk.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Any
from xml.etree import ElementTree as ET

from ..errors import ValidationError
from ._common import (
    MAX_ITEMS,
    clean,
    digest,
    is_remote,
    iter_attrs,
    limit,
    local_name,
    member_text,
    namespace,
    note,
    open_zip,
    read_member,
    remote_urls,
    resolve_href,
    result,
    safe_xml,
    zip_names,
)

SCRIPT_NS = "urn:oasis:names:tc:opendocument:xmlns:script:1.0"
OPF_NS = "http://www.idpf.org/2007/opf"
DC_NS = "http://purl.org/dc/elements/1.1/"
_TEXT_SUFFIXES = (".xhtml", ".html", ".htm", ".xml", ".opf", ".ncx", ".css", ".svg", ".js")
_SPECIFICATION_URIS = ("www.w3.org/", "purl.org/dc/", "idpf.org/2007/", "oasis:names:tc:opendocument")
_SCRIPT_MEDIA = ("javascript", "python", "shell", "x-sh", "basic", "staroffice/basic")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_DOI_RE = re.compile(r"^10\.\d{4,9}/\S+$", re.IGNORECASE)
_ISBN_RE = re.compile(r"^(?:97[89])?\d{9}[\dXx]$")
_ISSN_RE = re.compile(r"^\d{7}[\dXx]$")


def _attr(element: ET.Element, name: str, *, ns: str = "") -> str:
    key = f"{{{ns}}}{name}" if ns else name
    return clean(element.attrib.get(key, ""), 800)


def _href(element: ET.Element) -> str:
    for key, value in element.attrib.items():
        if local_name(key).casefold() == "href":
            return clean(value, 800)
    return ""


def _checksum(value: str, kind: str) -> bool | None:
    text = value.strip()
    if kind == "uuid":
        # UUIDs have no check digit: validate the canonical 8-4-4-4-12 form
        # and tolerate the common urn:uuid:/UUID: prefixes, case-insensitively.
        candidate = re.sub(r"^(?:urn:uuid:|uuid:)", "", text, flags=re.IGNORECASE)
        return bool(_UUID_RE.fullmatch(candidate))
    text = re.sub(r"[\s-]", "", text)
    if kind == "isbn":
        if not _ISBN_RE.match(text):
            return False
        digits = [10 if char in "Xx" else int(char) for char in text]
        if len(digits) == 10:
            return sum((10 - index) * digit for index, digit in enumerate(digits)) % 11 == 0
        weighted = sum((1 if index % 2 == 0 else 3) * digit for index, digit in enumerate(digits[:12]))
        return (10 - weighted % 10) % 10 == digits[12]
    if kind == "issn":
        if not _ISSN_RE.match(text):
            return False
        digits = [10 if char in "Xx" else int(char) for char in text]
        return sum((8 - index) * digit for index, digit in enumerate(digits)) % 11 == 0
    if kind == "doi":
        return bool(_DOI_RE.match(text))
    return None


def classify_identifier(value: str) -> tuple[str, bool | None]:
    """Return (kind, valid) for a publication identifier as declared."""
    text = value.strip()
    lowered = text.casefold()
    if lowered.startswith(("urn:uuid:", "uuid:")) or _UUID_RE.match(text):
        return "uuid", _checksum(text, "uuid")
    if lowered.startswith("doi:") or _DOI_RE.match(text):
        return "doi", _checksum(re.sub(r"^doi:", "", text, flags=re.IGNORECASE), "doi")
    digits = re.sub(r"[\s-]", "", text)
    if _ISBN_RE.match(digits):
        return "isbn", _checksum(digits, "isbn")
    if _ISSN_RE.match(digits):
        return "issn", _checksum(digits, "issn")
    return "other", None


# ---------------------------------------------------------------------------
# G-0376: scripts declared in ODF packages


def analyse_odf_scripts(data: bytes) -> dict[str, Any]:
    """List ODF script modules, event listeners and script-like ZIP entries."""
    payload = result("odf", "G-0376")
    archive = open_zip(data)
    names = zip_names(archive)
    payload["member_count"] = len(names)
    mimetype = read_member(archive, "mimetype") or b""
    payload["mimetype"] = clean(mimetype[:200])
    if not payload["mimetype"].startswith("application/vnd.oasis.opendocument") and "content.xml" not in names:
        note(payload, "Container is not recognised as an OpenDocument package")

    modules: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    for location in ("content.xml", "styles.xml", "settings.xml", "meta.xml"):
        raw = read_member(archive, location)
        if raw is None:
            continue
        try:
            root = safe_xml(raw, label=location)
        except ValidationError as error:
            note(payload, f"{location}: {error}")
            continue
        for element in root.iter():
            name = local_name(element.tag)
            if name == "module":
                href = _href(element)
                inline = "".join(element.itertext()).strip()
                body = read_member(archive, href) if href else None
                size = len(body) if body is not None else (len(inline.encode("utf-8")) if inline else 0)
                modules.append({
                    "location": location,
                    "name": _attr(element, "name", ns=SCRIPT_NS) or _attr(element, "name"),
                    "href": href,
                    "language": _attr(element, "language", ns=SCRIPT_NS) or _attr(element, "language"),
                    "embedded_source": bool(inline),
                    "resolved": bool(body is not None or inline),
                    "size_bytes": min(size, MAX_ITEMS * 64),
                    "sha256": digest(body if body is not None else inline.encode("utf-8")) if (body is not None or inline) else "",
                })
            elif name == "event-listener":
                events.append({
                    "location": location,
                    "event": _attr(element, "event-name", ns=SCRIPT_NS) or _attr(element, "event-name"),
                    "href": _href(element),
                    "language": _attr(element, "language", ns=SCRIPT_NS) or _attr(element, "language"),
                })
    manifest = member_text(archive, "META-INF/manifest.xml")
    script_files: list[dict[str, Any]] = []
    if manifest:
        try:
            manifest_root = safe_xml(manifest, label="META-INF/manifest.xml")
        except ValidationError as error:
            note(payload, f"META-INF/manifest.xml: {error}")
        else:
            for element in manifest_root.iter():
                if local_name(element.tag) != "file-entry":
                    continue
                path = next(iter(iter_attrs(element, "full-path")), "")
                media = next(iter(iter_attrs(element, "media-type")), "")
                declared_script = any(word in media.casefold() for word in _SCRIPT_MEDIA)
                path_script = path.casefold().startswith(("scripts/", "basic/"))
                if not (declared_script or path_script):
                    continue
                body = read_member(archive, path)
                script_files.append({
                    "path": path,
                    "media_type": media,
                    "present": body is not None,
                    "size_bytes": len(body) if body is not None else 0,
                    "sha256": digest(body) if body is not None else "",
                })
    payload["declared_modules"] = modules[:MAX_ITEMS]
    payload["event_listeners"] = events[:MAX_ITEMS]
    payload["script_entries"] = script_files[:MAX_ITEMS]
    payload["counts"] = {
        "declared_modules": len(modules),
        "event_listeners": len(events),
        "script_entries": len(script_files),
    }
    if len(modules) + len(events) + len(script_files) >= MAX_ITEMS:
        limit(payload, f"Listings are capped at {MAX_ITEMS} items per kind")
    limit(payload, "Static declarations only: no script is executed, resolved or written to disk")
    return payload


# ---------------------------------------------------------------------------
# Shared EPUB context (G-0377 to G-0380)


@dataclass
class _EPUB:
    payload: dict[str, Any]
    archive: Any
    names: list[str]
    opf_path: str
    root: ET.Element | None
    manifest: dict[str, dict[str, str]] = field(default_factory=dict)
    spine: list[dict[str, str]] = field(default_factory=list)
    version: str = ""

    @property
    def name_set(self) -> set[str]:
        return set(self.names)


def _manifest_spine(root: ET.Element | None) -> tuple[dict[str, dict[str, str]], list[dict[str, str]]]:
    manifest: dict[str, dict[str, str]] = {}
    spine: list[dict[str, str]] = []
    if root is None:
        return manifest, spine
    for child in root.iter():
        kind = local_name(child.tag)
        if kind == "item" and namespace(child.tag) in ("", OPF_NS):
            identifier = clean(child.attrib.get("id", ""), 200)
            if identifier:
                manifest[identifier] = {
                    "href": clean(child.attrib.get("href", ""), 800),
                    "media_type": clean(child.attrib.get("media-type", ""), 200),
                    "properties": clean(child.attrib.get("properties", ""), 400),
                }
        elif kind == "itemref" and namespace(child.tag) in ("", OPF_NS):
            spine.append({
                "idref": clean(child.attrib.get("idref", ""), 200),
                "linear": clean(child.attrib.get("linear", "yes"), 20) or "yes",
            })
    return manifest, spine


def _epub_context(data: bytes, idea: str) -> _EPUB:
    payload = result("epub", idea)
    archive = open_zip(data)
    names = zip_names(archive)
    payload["member_count"] = len(names)
    mimetype = read_member(archive, "mimetype") or b""
    if clean(mimetype[:100]) != "application/epub+zip":
        note(payload, "ZIP mimetype is not application/epub+zip")
    container = member_text(archive, "META-INF/container.xml")
    opf_path = ""
    if container is None:
        note(payload, "META-INF/container.xml is missing")
    else:
        try:
            container_root = safe_xml(container, label="META-INF/container.xml")
        except ValidationError as error:
            note(payload, f"META-INF/container.xml: {error}")
        else:
            for element in container_root.iter():
                if local_name(element.tag) == "rootfile":
                    opf_path = clean(element.attrib.get("full-path", ""), 800)
                    break
    root = None
    if opf_path:
        opf_text = member_text(archive, opf_path)
        if opf_text is None:
            note(payload, f"OPF declared at {opf_path} is missing")
        else:
            try:
                root = safe_xml(opf_text, label="OPF")
            except ValidationError as error:
                note(payload, f"OPF: {error}")
    else:
        note(payload, "No OPF rootfile is declared")
    manifest, spine = _manifest_spine(root)
    version = clean(root.attrib.get("version", ""), 20) if root is not None else ""
    payload["opf_path"] = opf_path
    payload["version"] = version
    return _EPUB(payload, archive, names, opf_path, root, manifest, spine, version)


def _text_members(epub: _EPUB) -> list[str]:
    return [name for name in epub.names if name.lower().endswith(_TEXT_SUFFIXES)]


def _internal_targets(epub: _EPUB) -> dict[str, set[str]]:
    """Map each text member to the internal targets it mentions."""
    found: dict[str, set[str]] = {}
    for name in _text_members(epub):
        if name == epub.opf_path or name == "META-INF/container.xml":
            continue  # The OPF declaration is not a usage reference.
        text = member_text(epub.archive, name)
        if text is None:
            continue
        targets: set[str] = set()
        for match in re.finditer(r"\b(?:href|src|poster|data)\s*=\s*([\"'])(.{1,800}?)\1", text, re.IGNORECASE | re.DOTALL):
            href = match.group(2)
            if not is_remote(href) and not href.lstrip().startswith(("data:", "#", "mailto:", "tel:")):
                target = resolve_href(name, href)
                if target:
                    targets.add(target)
        for match in re.finditer(r"url\(\s*([\"']?)([^\"')]{1,800})\1\s*\)", text, re.IGNORECASE):
            href = match.group(2).strip()
            if not is_remote(href) and not href.startswith(("data:", "#")):
                target = resolve_href(name, href)
                if target:
                    targets.add(target)
        found[name] = targets
    return found


# ---------------------------------------------------------------------------
# G-0377: EPUB 3 navigation and internal references


def epub_navigation(data: bytes) -> dict[str, Any]:
    """Check the EPUB 3 nav document (or EPUB 2 NCX) and its internal links."""
    epub = _epub_context(data, "G-0377")
    payload = epub.payload
    names = epub.name_set
    nav_id = next((key for key, item in epub.manifest.items() if "nav" in item["properties"].casefold().split()), "")
    nav_path = ""
    if nav_id:
        nav_path = resolve_href(epub.opf_path, epub.manifest[nav_id]["href"])
    candidates = [name for name in names if posixpath.basename(name).casefold() in ("nav.xhtml", "navigation.xhtml", "toc.ncx")]
    if nav_path not in names:
        nav_path = next(
            (name for name in candidates if posixpath.basename(name).casefold() != "toc.ncx"), ""
        )
    ncx_path = next((name for name in names if posixpath.basename(name).casefold() == "toc.ncx"), "")
    kind = "epub3-nav" if nav_path and nav_path in names else ("epub2-ncx" if ncx_path else "none")
    payload["navigation"] = kind
    payload["nav_path"] = nav_path
    payload["ncx_path"] = ncx_path
    references: list[dict[str, str]] = []
    missing: list[str] = []
    if kind == "none":
        note(payload, "Neither an EPUB 3 nav document nor an EPUB 2 NCX was found")
    elif kind == "epub3-nav":
        text = member_text(epub.archive, nav_path) or ""
        try:
            nav_root = safe_xml(text.encode("utf-8", "replace"), label="nav document")
        except ValidationError as error:
            note(payload, f"nav document: {error}")
        else:
            navs = [element for element in nav_root.iter() if local_name(element.tag) == "nav"]
            types = [clean(value) for element in navs for value in iter_attrs(element, "type")]
            payload["nav_types"] = sorted(set(types))[:50]
            if not any("toc" in value.casefold() for value in types):
                note(payload, "No nav element declares epub:type=toc")
            for element in nav_root.iter():
                if local_name(element.tag) not in ("a", "link"):
                    continue
                href = _href(element)
                if not href or is_remote(href) or href.startswith("#"):
                    continue
                target = resolve_href(nav_path, href)
                present = target in names
                references.append({"from": nav_path, "href": href, "target": target, "present": present})
                if not present:
                    missing.append(target)
    else:
        text = member_text(epub.archive, ncx_path) or ""
        try:
            ncx_root = safe_xml(text.encode("utf-8", "replace"), label="NCX")
        except ValidationError as error:
            note(payload, f"NCX: {error}")
        else:
            for element in ncx_root.iter():
                if local_name(element.tag) != "content":
                    continue
                href = _href(element) or _attr(element, "src")
                if not href or is_remote(href) or href.startswith("#"):
                    continue
                target = resolve_href(ncx_path, href)
                present = target in names
                references.append({"from": ncx_path, "href": href, "target": target, "present": present})
                if not present:
                    missing.append(target)
            note(payload, "EPUB 2 NCX navigation is recognised; EPUB 3 nav checks do not apply")
    payload["references"] = references[:MAX_ITEMS]
    payload["missing_targets"] = sorted(set(missing))[:MAX_ITEMS]
    payload["counts"] = {"references": len(references), "missing": len(set(missing))}
    if len(references) >= MAX_ITEMS:
        limit(payload, f"Navigation references are capped at {MAX_ITEMS} items")
    limit(payload, "Internal references are matched against ZIP member names only; nothing is fetched")
    return payload


# ---------------------------------------------------------------------------
# G-0378: spine versus manifest


def epub_spine_manifest(data: bytes) -> dict[str, Any]:
    """Report manifest items absent from the spine and static orphans."""
    epub = _epub_context(data, "G-0378")
    payload = epub.payload
    spine_ids = {item["idref"] for item in epub.spine}
    unreferenced = sorted(set(epub.manifest) - spine_ids)
    targets: dict[str, set[str]] = _internal_targets(epub)
    mentioned: set[str] = set()
    for refs in targets.values():
        mentioned.update(refs)
    orphans = []
    for identifier in unreferenced:
        path = resolve_href(epub.opf_path, epub.manifest[identifier]["href"])
        if path and path not in mentioned:
            orphans.append(identifier)
    payload["manifest"] = [
        {"id": key, **item, "path": resolve_href(epub.opf_path, item["href"]), "in_spine": key in spine_ids}
        for key, item in sorted(epub.manifest.items())
    ][:MAX_ITEMS]
    payload["spine"] = epub.spine[:MAX_ITEMS]
    payload["unreferenced_by_spine"] = unreferenced[:MAX_ITEMS]
    payload["orphan_candidates"] = sorted(set(orphans))[:MAX_ITEMS]
    payload["counts"] = {
        "manifest": len(epub.manifest),
        "spine": len(epub.spine),
        "unreferenced_by_spine": len(unreferenced),
        "orphan_candidates": len(set(orphans)),
    }
    if len(epub.manifest) >= MAX_ITEMS:
        limit(payload, f"Manifest, spine and orphan lists are capped at {MAX_ITEMS} items")
    limit(payload, "Orphans are static candidates: CSS, scripts and runtime references may still use an item")
    return payload


# ---------------------------------------------------------------------------
# G-0379: remote fonts and external resources


def epub_external_resources(data: bytes) -> dict[str, Any]:
    """List externally declared fonts and other remote resources without fetching."""
    epub = _epub_context(data, "G-0379")
    payload = epub.payload
    resources: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def declared(url: str) -> bool:
        return any(marker in url.casefold() for marker in _SPECIFICATION_URIS)

    for name in _text_members(epub):
        text = member_text(epub.archive, name) or ""
        for url in remote_urls(text):
            if declared(url):
                continue
            key = (name, "url", url)
            if key not in seen:
                seen.add(key)
                resources.append({"member": name, "kind": "url", "value": url})
        if name.lower().endswith((".xhtml", ".html", ".htm", ".xml", ".opf", ".ncx", ".svg")):
            try:
                root = safe_xml(text.encode("utf-8", "replace"), label=name)
            except ValidationError:
                root = None
            if root is not None:
                for element in root.iter():
                    tag = local_name(element.tag)
                    for value in iter_attrs(element, "href", "src", "poster", "data"):
                        if not is_remote(value) or declared(value):
                            continue
                        kind = "font" if tag in ("font-face-uri", "font-face-src", "font") else tag
                        key = (name, kind, value)
                        if key not in seen:
                            seen.add(key)
                            resources.append({"member": name, "kind": kind, "value": value})
        if name.lower().endswith(".css"):
            for match in re.finditer(r"@font-face\s*\{([^{}]{0,2000})\}", text, re.IGNORECASE | re.DOTALL):
                for url in remote_urls(match.group(1)):
                    key = (name, "font", url)
                    if key not in seen:
                        seen.add(key)
                        resources.append({"member": name, "kind": "font", "value": url})
    fonts = [item for item in resources if item["kind"] == "font" or "@font-face" in item["value"].casefold()]
    payload["resources"] = resources[:MAX_ITEMS]
    payload["remote_fonts"] = fonts[:MAX_ITEMS]
    payload["counts"] = {"resources": len(resources), "remote_fonts": len(fonts)}
    if len(resources) >= MAX_ITEMS:
        limit(payload, f"External resource listings are capped at {MAX_ITEMS} items")
    limit(payload, "Remote references are declarations only; no font or resource is downloaded")
    return payload


# ---------------------------------------------------------------------------
# G-0380: OPF metadata and publication identifiers


def epub_opf_metadata(data: bytes) -> dict[str, Any]:
    """Read OPF metadata and checksum declared publication identifiers."""
    epub = _epub_context(data, "G-0380")
    payload = epub.payload
    identifiers: list[dict[str, Any]] = []
    metadata: dict[str, list[str]] = {}
    issues: list[str] = []
    if epub.root is None:
        note(payload, "OPF metadata is unavailable")
    else:
        unique = clean(epub.root.attrib.get("unique-identifier", ""), 200)
        payload["unique_identifier"] = unique
        for child in epub.root.iter():
            if namespace(child.tag) != DC_NS:
                continue
            name = local_name(child.tag)
            value = clean("".join(child.itertext()), 800)
            if not value:
                continue
            if name == "identifier":
                kind, valid = classify_identifier(value)
                scheme = _attr(child, "scheme", ns=OPF_NS)
                identifiers.append({
                    "id": clean(child.attrib.get("id", ""), 200),
                    "value": value,
                    "scheme": scheme,
                    "kind": kind,
                    "checksum_valid": valid,
                })
            else:
                bucket = metadata.setdefault(name, [])
                if len(bucket) < 50:
                    bucket.append(value)
        if unique and not any(item["id"] == unique for item in identifiers):
            issues.append("unique-identifier does not match a dc:identifier id")
        if not identifiers:
            issues.append("no dc:identifier is declared")
        if not metadata.get("title"):
            issues.append("no dc:title is declared")
        if not metadata.get("language"):
            issues.append("no dc:language is declared")
        for item in identifiers:
            if item["checksum_valid"] is False:
                issues.append(f"{item['kind']} identifier fails its check digit: {item['value']}")
        if not epub.version or not epub.version[0].isdigit():
            issues.append("OPF version is missing or not numeric")
    payload["identifiers"] = identifiers[:MAX_ITEMS]
    payload["metadata_counts"] = {key: len(value) for key, value in sorted(metadata.items())}
    payload["languages"] = metadata.get("language", [])[:50]
    payload["dates"] = metadata.get("date", [])[:50]
    payload["issues"] = issues[:MAX_ITEMS]
    note(payload, "Metadata is read as supplied; no identifier is resolved online")
    return payload


def analyse_epub(data: bytes) -> dict[str, Any]:
    """Combine the four EPUB checks into a single read-only report."""
    checks = (epub_navigation, epub_spine_manifest, epub_external_resources, epub_opf_metadata)
    combined = result("epub", "G-0377..G-0380")
    for check in checks:
        item = check(data)
        for entry in item.get("notes", []):
            note(combined, entry)
        for entry in item.get("limits", []):
            limit(combined, entry)
        for key, value in item.items():
            if key in {"format", "idea", "notes", "limits"}:
                continue
            combined.setdefault(check.__name__, {})[key] = value
    return combined
