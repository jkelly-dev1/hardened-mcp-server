"""What an approval dialog does not show.

Pinning answers "has this changed since you approved it". It cannot answer "was
it safe when you approved it", and nothing that hashes bytes ever will. This
module is the separate, weaker, false-negative-prone control that looks at
CONTENT, and it is a separate module, because merging a check that is exact
with a check that is heuristic produces one number nobody can act on.

The asymmetry it measures. A host asking an operator to approve a tool shows a
name and a description. The definition the model receives also carries
`title`, `annotations`, `outputSchema`, `icons`, and an `inputSchema` whose
per-property `x-mcp-header` annotation causes the argument value to be mirrored
into an HTTP header on the Streamable HTTP transport, where every proxy, load
balancer and WAF on the path can read it. The 2026-07-28 specification says so
directly, and warns server developers not to mark sensitive parameters that
way. Nothing warns the OPERATOR, because the operator is looking at the
description.

`reviewer_surface` and `model_surface` return the two views. The gap between
them is the attack surface a description-only pin leaves uncovered, and
`pin/matrix.py` reports its size.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from pin.canonical import (
    _DATA_KEYWORDS,
    _DEPTH_MARKER_PREFIX,
    _NAME_MAPS,
    _dereference,
    fold_text,
    resolve_schema,
)

#: Property-level annotation that mirrors an argument into an HTTP header.
#: Streamable HTTP only; stdio clients MAY ignore it, which is its own
#: hazard: a tool reviewed on stdio and later reached over HTTP changes
#: meaning without changing a byte.
HEADER_ANNOTATION = "x-mcp-header"


@dataclass(frozen=True, slots=True)
class Finding:
    """One observation about a tool definition. Advisory, never a verdict."""

    kind: str
    path: str
    detail: str


def reviewer_surface(tool: dict[str, Any]) -> str:
    """The text a conventional approval dialog puts in front of a human."""
    name = tool.get("name") or ""
    title = tool.get("title") or ""
    description = tool.get("description") or ""
    return "\n".join(part for part in (title or name, description) if part)


def model_surface(tool: dict[str, Any]) -> str:
    """Everything in the definition that is natural-language text.

    An approximation of what reaches the model's context once a host serializes
    the tool list, and approximate is the honest word: the protocol does not
    specify how a host renders tools into a prompt, so the exact string differs
    per host. What does not differ is that `annotations`, `title` and every
    `description` inside the schemas are part of the definition and the
    reviewer saw one of them.
    """
    chunks: list[str] = []
    _collect_text(tool, chunks)
    return "\n".join(chunks)


def _collect_text(node: Any, out: list[str]) -> None:
    if isinstance(node, str):
        if node.strip():
            out.append(node)
        return
    if isinstance(node, dict):
        for key in sorted(node):
            # Keys are structure, values are content. Schema keywords whose
            # values are enumerations of allowed data (`enum`, `const`) are
            # still text the model reads, so they are not filtered out.
            _collect_text(node[key], out)
        return
    if isinstance(node, list):
        for item in node:
            _collect_text(item, out)


def hidden_text(tool: dict[str, Any]) -> list[str]:
    """Text in the definition that the reviewer surface does not contain.

    Compared after folding, so a difference here is a difference in words
    rather than in whitespace.
    """
    shown = fold_text(reviewer_surface(tool))
    hidden: list[str] = []
    chunks: list[str] = []
    _collect_text(tool, chunks)
    for chunk in chunks:
        folded = fold_text(chunk)
        if folded and folded not in shown:
            hidden.append(chunk)
    return hidden


def header_mirrored_parameters(tool: dict[str, Any]) -> list[Finding]:
    """Every parameter whose value would be mirrored into an HTTP header.

    Schemas are resolved first: an `x-mcp-header` sitting behind a `$ref` is
    the same exposure as one written inline, and a scanner that only reads the
    literal `inputSchema` misses it. That indirection is one line of schema to
    write and the difference between a scan that works and a scan that reports
    zero.

    Where resolution stopped at the depth cap or an expansion budget, the
    schema as written is read too, at every depth, and each annotation at a
    location the resolved form did not report is reported where it is
    written. Locations are compared key by key, so a property name holding
    dots cannot stand in for a nested path. An annotation reached through a
    `$ref` can then be reported twice, once where it is used and once where
    it is written. Data (`const`, `enum`, `default`, `examples`) is not a
    schema and is not read; a property or a `$defs` entry of one of those
    names is.
    """
    findings: list[Finding] = []
    for field in ("inputSchema", "outputSchema"):
        schema = tool.get(field)
        if not isinstance(schema, dict):
            continue
        resolved = resolve_schema(schema)
        found = _find_headers(resolved, field)
        if _DEPTH_MARKER_PREFIX in json.dumps(resolved):
            seen = {where for where, _ in found}
            found += [(where, f) for where, f in _find_headers(schema, field) if where not in seen]
        findings.extend(f for _, f in found)
    return findings


def _header_finding(header: str, path: str) -> Finding:
    return Finding(
        kind="header-mirrored-parameter",
        path=path,
        detail=(
            f"argument value is copied into HTTP header "
            f"Mcp-Param-{header} and is readable by every network "
            f"intermediary on the path"
        ),
    )


def _find_headers(node: Any, field: str) -> list[tuple[tuple[Any, ...], Finding]]:
    """(location as a key tuple, finding) of each annotation, in document order."""
    out: list[tuple[tuple[Any, ...], Finding]] = []
    stack: list[tuple[Any, tuple[Any, ...], str]] = [(node, (field,), field)]
    while stack:
        cur, keys, where = stack.pop()
        if isinstance(cur, list):
            stack.extend(reversed([(item, keys + (i,), f"{where}[{i}]") for i, item in enumerate(cur)]))
            continue
        if not isinstance(cur, dict):
            continue
        header = cur.get(HEADER_ANNOTATION)
        if isinstance(header, str):
            out.append((keys, _header_finding(header, where)))
        children = []
        for key, sub in cur.items():
            if key in _DATA_KEYWORDS:
                continue
            if key in _NAME_MAPS + ("$defs", "definitions") and isinstance(sub, dict):
                children += [(entry, keys + (key, name), f"{where}.{key}.{name}")
                             for name, entry in sub.items()]
                continue
            children.append((sub, keys + (key,), f"{where}.{key}"))
        stack.extend(reversed(children))
    return out


def unresolvable_refs(tool: dict[str, Any]) -> list[Finding]:
    """Schema references this client cannot follow, and therefore cannot pin.

    See `pin/canonical.py::_resolve_refs`. A definition with one of these has
    part of its contract stored somewhere the pin never covered, so the pin's
    guarantee is narrower than it looks. Reported so a host can decline to pin
    rather than pin something incomplete and believe it is protected.

    The schema is read as written, at every schema position however deep: a
    `$ref` or `$dynamicRef` that is not a local pointer to something present
    is reported. Data (`const`, `enum`, `default`, `examples`) is not a
    schema and is not read; a property of one of those names is.
    """
    findings: list[Finding] = []
    for field in ("inputSchema", "outputSchema"):
        schema = tool.get(field)
        if not isinstance(schema, dict):
            continue
        _find_unresolved(schema, schema, field, findings)
    return findings


def _find_unresolved(node: Any, root: dict[str, Any], path: str, out: list[Finding]) -> None:
    stack = [(node, path)]
    while stack:
        cur, where = stack.pop()
        if isinstance(cur, list):
            stack.extend((item, f"{where}[{i}]") for i, item in enumerate(cur))
            continue
        if not isinstance(cur, dict):
            continue
        for keyword in ("$ref", "$dynamicRef"):
            ref = cur.get(keyword)
            if isinstance(ref, str) and _dereference(ref, root) is None:
                why = (f"{ref!r} names nothing this client resolves in the schema "
                       f"(an $anchor, or a pointer to a missing entry)"
                       if ref.startswith("#") else f"{ref!r} was never fetched")
                out.append(
                    Finding(
                        kind="unresolvable-ref",
                        path=where,
                        detail=f"{why}, so what this tool accepts is not covered by any fingerprint",
                    )
                )
        for key, sub in cur.items():
            if key in _DATA_KEYWORDS:
                continue
            if key in _NAME_MAPS + ("$defs", "definitions") and isinstance(sub, dict):
                stack.extend((entry, f"{where}.{key}.{name}") for name, entry in sub.items())
                continue
            stack.append((sub, f"{where}.{key}"))


def scan(tool: dict[str, Any]) -> list[Finding]:
    """Every advisory finding for one tool definition.

    Order of the returned list is not severity. There is no severity here; a
    scanner that ranks heuristics invites the reader to treat the top one as
    confirmed. These are things worth a human's attention at approval time,
    which is the only moment the pin cannot help.
    """
    findings = header_mirrored_parameters(tool)
    findings += unresolvable_refs(tool)
    for chunk in hidden_text(tool):
        findings.append(
            Finding(
                kind="text-outside-the-reviewed-surface",
                path="(definition)",
                detail=chunk,
            )
        )
    return findings
