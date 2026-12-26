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

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from pin.canonical import _DATA_KEYWORDS, _NAME_MAPS, _dereference, fold_text
from pin.fingerprint import _clip, _json, _render_path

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
    name, title, description = (
        value if isinstance(value, str) else ""
        for value in map(tool.get, ("name", "title", "description")))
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
    """Append every string value, and every key that is not a plain name.

    A key like `ticket_id` is structure. A key holding a sentence, which a
    property or a `$defs` entry can, is text the model reads. Schema keywords
    whose values are enumerations of allowed data (`enum`, `const`) are text
    too, so they are not filtered out.
    """
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if cur.strip():
                out.append(cur)
        elif isinstance(cur, dict):
            for key in sorted(cur, reverse=True):
                stack.append(cur[key])
                if not re.fullmatch(r"[A-Za-z0-9_.$/-]{0,64}", key):
                    stack.append(key)
        elif isinstance(cur, list):
            stack.extend(reversed(cur))


def hidden_text(tool: dict[str, Any]) -> list[str]:
    """Text in the definition that the reviewer surface does not contain.

    Compared after folding, so a difference here is a difference in words
    rather than in whitespace.
    """
    shown = fold_text(reviewer_surface(tool))
    chunks: list[str] = []
    _collect_text(tool, chunks)
    hidden: list[str] = []
    verdicts: dict[str, bool] = {}
    searched = 0
    for chunk in chunks:
        if chunk not in verdicts:
            folded = fold_text(chunk)
            # Each search reads the whole surface. Past the limit a text is
            # reported without being looked for, which errs toward showing it.
            searched += len(shown)
            verdicts[chunk] = bool(folded) and (searched > _MAX_SEARCHED_CHARS or folded not in shown)
        if verdicts[chunk]:
            hidden.append(chunk)
    return hidden


#: How many characters of the reviewer's surface `hidden_text` reads in all.
_MAX_SEARCHED_CHARS = 200_000_000


#: A place in a definition: (the place above it, the key or index here).
_Place = tuple[Any, Any]

#: How many places the walk below visits through references. A schema whose
#: references multiply is then read where it is written.
_MAX_FOLLOWED = 20_000
#: How many references deep it goes before a target is read once and not again.
_MAX_CHAIN = 64
#: The chain of a node that is given only if nothing has given it yet.
_ONCE: tuple[()] = ()


def _schemas(schema: dict[str, Any], field: str) -> Iterator[tuple[dict[str, Any], _Place, bool]]:
    """Every schema object in one field, the place it applies, and whether that
    is where it is written.

    A local `$ref` is followed to whatever it points at, data included, and
    what is there is given at the place of the reference: the parameter is
    what an annotation is about. It is given where it is written as well,
    except an entry of a `$defs` block that a reference reached: a block is not
    a place a parameter goes. Data is not a schema until a reference makes it
    one.
    """
    visited: set[int] = set()
    followed = 0
    # Each item: node, place, and the chain of targets being followed as
    # (the chain above, target, length). None is a node where it is written,
    # and _ONCE one that is given only if nothing has given it yet.
    stack: list[tuple[Any, _Place, Any]] = [(schema, (None, field), None)]
    later: list[tuple[Any, _Place, Any]] = []
    while stack or later:
        node, place, chain = stack.pop() if stack else later.pop()
        if isinstance(node, list):
            stack.extend(reversed([(item, (place, i), chain) for i, item in enumerate(node)]))
            continue
        if not isinstance(node, dict):
            continue
        if chain is _ONCE and id(node) in visited:
            continue
        if chain:
            if followed >= _MAX_FOLLOWED or chain[2] > _MAX_CHAIN:
                later.append((node, place, _ONCE))
                continue
            followed += 1
        visited.add(id(node))
        yield node, place, chain is None
        children: list[tuple[Any, _Place, Any]] = []
        blocks: list[tuple[Any, _Place, Any]] = []
        for key, sub in node.items():
            if key == "$ref" and isinstance(sub, str):
                target = _dereference(sub, schema)
                link = chain
                while link and link[1] is not target:
                    link = link[0]
                if isinstance(target, (dict, list)) and not link:
                    children.append((target, place, (chain, target, chain[2] + 1 if chain else 1)))
            elif key in _DATA_KEYWORDS:
                continue
            elif key in _NAME_MAPS and isinstance(sub, dict):
                into = blocks if key in ("$defs", "definitions") else children
                into.extend((entry, ((place, key), name), chain) for name, entry in sub.items())
            else:
                children.append((sub, (place, key), chain))
        stack.extend(reversed(children))
        # An entry is read where it is written only if nothing refers to it.
        later.extend(reversed([(entry, where, _ONCE) for entry, where, _ in blocks]))


def header_mirrored_parameters(tool: dict[str, Any]) -> list[Finding]:
    """Every parameter whose value would be mirrored into an HTTP header.

    An `x-mcp-header` sitting behind a `$ref` is the same exposure as one
    written inline, so it is reported at the parameter that uses it. That
    indirection is one line of schema to write and the difference between a
    scan that works and a scan that reports zero. One that nothing refers to
    is reported where it is written. Past the limits on following, a target is
    reported at one of the places that use it. Data (`const`, `enum`, `default`, `examples`) is read only
    where a `$ref` points into it.
    """
    return [
        Finding(
            kind="header-mirrored-parameter",
            path=_render_path(place),
            detail=(
                f"argument value is copied into HTTP header "
                f"Mcp-Param-{_shown_name(node[HEADER_ANNOTATION])} and is readable by every network "
                f"intermediary on the path"
            ),
        )
        for field, schema in _schema_fields(tool)
        for node, place, _ in _schemas(schema, field)
        if isinstance(node.get(HEADER_ANNOTATION), str)
    ]


def _shown_name(name: str) -> str:
    """A header name as it is, or as clipped ASCII JSON if it is not a plain one."""
    return name if re.fullmatch(r"[A-Za-z0-9_-]{1,80}", name) else _clip(_json(name))


def _schema_fields(tool: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    return [(field, tool[field]) for field in ("inputSchema", "outputSchema")
            if isinstance(tool.get(field), dict)]


def unresolvable_refs(tool: dict[str, Any]) -> list[Finding]:
    """Schema references this client cannot follow, and therefore cannot pin.

    See `pin/canonical.py::_resolve_refs`. A definition with one of these has
    part of its contract stored somewhere the pin never covered, so the pin's
    guarantee is narrower than it looks. Reported so a host can decline to pin
    rather than pin something incomplete and believe it is protected.

    Read at every place a schema applies, however deep: a `$ref`,
    `$dynamicRef` or `$recursiveRef` that is not a local pointer to something
    present is reported once, where it is written unless that is in a block
    or in data. Data (`const`, `enum`, `default`, `examples`) is read only
    where a `$ref` points into it.
    """
    findings: list[Finding] = []
    for field, schema in _schema_fields(tool):
        places: dict[int, tuple[dict[str, Any], _Place]] = {}
        for node, place, written in _schemas(schema, field):
            if written or id(node) not in places:
                places[id(node)] = (node, place)
        for node, place in places.values():
            for keyword in ("$ref", "$dynamicRef", "$recursiveRef"):
                ref = node.get(keyword)
                if isinstance(ref, str) and _dereference(ref, schema) is None:
                    shown = repr(ref if len(ref) <= _REF_LIMIT else ref[:_REF_LIMIT] + "...")
                    why = (f"{shown} names nothing this client resolves in the schema "
                           f"(an $anchor, or a pointer to a missing entry)"
                           if ref.startswith("#") else f"{shown} was never fetched")
                    findings.append(
                        Finding(
                            kind="unresolvable-ref",
                            path=_render_path(place),
                            detail=f"{why}, so what this tool accepts is not covered by any fingerprint",
                        )
                    )
    return findings


#: How much of one reference a finding shows.
_REF_LIMIT = 400


def scan(tool: dict[str, Any]) -> list[Finding]:
    """Every advisory finding for one tool definition.

    Order of the returned list is not severity. There is no severity here; a
    scanner that ranks heuristics invites the reader to treat the top one as
    confirmed. These are things worth a human's attention at approval time,
    which is the only moment the pin cannot help.
    """
    findings = header_mirrored_parameters(tool)
    findings += unresolvable_refs(tool)
    findings += [
        Finding(kind="field-is-not-text", path=field,
                detail="not a string, so what an approval dialog shows for it is up to the host")
        for field in ("name", "title", "description")
        if tool.get(field) is not None and not isinstance(tool[field], str)
    ]
    for chunk in hidden_text(tool):
        findings.append(
            Finding(
                kind="text-outside-the-reviewed-surface",
                path="(definition)",
                detail=chunk,
            )
        )
    return findings
