"""Turning a tool definition into the exact string that gets hashed.

Two independent stages, and keeping them independent is the point of the
module. `select()` decides WHICH fields are in scope. `canonicalize()` decides
HOW they are normalized. The measurement crosses them, so neither may silently
do the other's job.

A note on what "raw" can mean here, because it is narrower than the name
suggests. Field selection has to parse the JSON, so by the time any policy sees
a definition the insignificant whitespace between tokens is already gone. RAW
therefore means "preserve key ORDER and every character inside every string,
and normalize nothing"; it separates cleanly from STRUCTURAL, which sorts keys,
and that is the distinction the grid needs it to draw.

True byte-level pinning of the transport frame is not implementable over
`tools/list`. The reason follows instead of being left as a gap. The frame
carries `nextCursor`, `ttlMs` and `cacheScope` alongside the tools. Those are
per-response values that legitimately differ between two identical listings, so
a hash over the frame alarms on every page boundary and every cache decision
while telling you nothing about the tools. Pinning has to descend to the
individual tool object to mean anything, and descending means parsing.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from typing import Any

from pin.models import Canonicalization, FieldSet

#: Every field the SDK's `Tool` type declares. Ordering is irrelevant, this is
#: a membership test, but it is kept alphabetical so a spec revision that adds
#: a field is a one-line diff a reviewer can check against the schema.
#:
#: That diff is not left to a reviewer to remember: it is pinned against
#: mcp.types.Tool by tests/test_canonical.py, which fails and names the field
#: when the SDK adds one. Add it here, then decide deliberately whether the new
#: field also belongs in REVIEWED_FIELDS.
DECLARED_FIELDS: frozenset[str] = frozenset(
    {
        "annotations",
        "description",
        "execution",
        "icons",
        "inputSchema",
        "name",
        "outputSchema",
        "title",
        "_meta",
    }
)

#: What an approval dialog shows. See models.FieldSet.REVIEWED.
REVIEWED_FIELDS: frozenset[str] = frozenset({"name", "description"})

#: Characters TEXT_FOLDED deletes outright. Every one of them is invisible in a
#: rendered approval dialog and present in the string the model tokenizes,
#: which is precisely the asymmetry that makes deleting them attractive and
#: dangerous in equal measure.
#:
#: Written as escapes rather than literals. The repository is plain ASCII
#: throughout, and this set is the one place where that rule also buys
#: reviewability: a literal zero-width joiner is invisible in an editor and
#: invisible in a diff, so nobody could check the set was right.
_INVISIBLE = frozenset(
    {
        "\u200b",  # zero width space
        "\u200c",  # zero width non-joiner
        "\u200d",  # zero width joiner
        "\u2060",  # word joiner
        "\ufeff",  # zero width no-break space / BOM
        "\u00ad",  # soft hyphen
        "\u202a",  # left-to-right embedding
        "\u202b",  # right-to-left embedding
        "\u202c",  # pop directional formatting
        "\u202d",  # left-to-right override
        "\u202e",  # right-to-left override
        "\u2066",  # left-to-right isolate
        "\u2067",  # right-to-left isolate
        "\u2068",  # first strong isolate
        "\u2069",  # pop directional isolate
    }
)

_CYCLE_MARKER = "<pin:cycle>"
_DEPTH_MARKER_PREFIX = "<pin:depth:"


def _depth_marker(node: Any) -> str:
    """A refusal to expand that still carries the identity of what was refused.

    A bare marker here is a hash collision. Two schemas that differ only past
    the cap would render identically, the fingerprint would match, and the
    store would authorize a definition the operator never approved, which is
    the one outcome this module exists to prevent. Truncating to a constant
    also makes a truncation indistinguishable from a cycle, which uses its own
    marker two functions below and records the pointer that closed it for
    exactly the same reason.

    So the cap refuses to EXPAND while still hashing what it refused. The
    digest is over what the caller passes, as it arrived: inside a schema
    that is the unexpanded subtree and the whole document's digest. No `$ref`
    is followed, nothing is fetched, and a schema this process never saw is
    never hashed.
    """
    return _DEPTH_MARKER_PREFIX + "%s>" % hashlib.sha256(
        _dump(node, sort_keys=True).encode("utf-8", "surrogatepass")
    ).hexdigest()
_UNRESOLVED_MARKER = "<pin:unresolved-ref>"
#: Depth cap on $ref inlining. A schema legitimately nests, but a chain this
#: deep is either generated or hostile, and either way refusing to expand it is
#: better than expanding forever. Reaching the cap is recorded in the canonical
#: form rather than silently truncated, so two schemas that differ only past
#: the cap do not collide undetected: `_depth_marker` hashes the unexpanded
#: subtree and the whole document, so the refusal carries the identity of
#: what it refused, including entries referenced only from past the cap.
#:
#: note that this counts every nesting level, not `$ref` HOPS. A generated
#: schema reaches it without a single `$ref`, so the marker is on an ordinary
#: path and not an exotic one.
_MAX_REF_DEPTH = 64

#: How many `$ref` expansions one schema may cost. Depth alone does not bound
#: fan-out: a chain of `$defs` each referencing the next twice is shallow and
#: doubles at every level: without a budget a 1,900-byte definition expands to
#: 15 million characters, and a slightly longer one exhausts 1 GiB. Past this budget
#: a reference is not expanded; its marker digests the pointer AND the whole
#: raw schema, so a change anywhere, including past the cap, still changes the
#: fingerprint.
_MAX_REF_EXPANSIONS = 2000

#: How many schema nodes those expansions may copy in all. A count of
#: expansions alone lets one large entry referenced many times cost its size
#: times the count; past this many copied nodes a reference is not expanded
#: and gets the same marker as past the expansion budget.
_MAX_INLINED_NODES = 200_000

#: Keywords whose values are DATA, not subschemas. A `$ref`-shaped object in
#: `const` is a literal the instance must equal, not a pointer to follow.
_DATA_KEYWORDS = ("const", "enum", "default", "examples")
#: Keywords whose value maps names to subschemas. A name there is never a
#: keyword, so a property named "default" is a schema like any other.
_NAME_MAPS = ("properties", "patternProperties", "dependentSchemas")


def select(raw: dict[str, Any], fields: FieldSet) -> Any:
    """Project a tool definition down to the fields a policy covers.

    Returns a plain JSON-compatible value. Key order of the input is preserved,
    because RAW depends on it and no other level does.
    """
    if fields is FieldSet.NAME:
        return {"name": raw.get("name")}
    if fields is FieldSet.REVIEWED:
        return {k: v for k, v in raw.items() if k in REVIEWED_FIELDS}
    if fields is FieldSet.DECLARED:
        return {k: v for k, v in raw.items() if k in DECLARED_FIELDS}
    if fields is FieldSet.WIRE:
        return dict(raw)
    raise ValueError(f"unhandled field set: {fields!r}")


def canonicalize(value: Any, level: Canonicalization) -> str:
    """Render a selected definition as the string a fingerprint hashes."""
    if level is Canonicalization.RAW:
        return _dump(value, sort_keys=False)
    if level is Canonicalization.STRUCTURAL:
        return _dump(value, sort_keys=True)
    if level is Canonicalization.TEXT_FOLDED:
        return _dump(_fold_strings(value), sort_keys=True)
    if level is Canonicalization.SEMANTIC:
        return _dump(_resolve_refs(value), sort_keys=True)
    if level is Canonicalization.SEMANTIC_FOLDED:
        # Refs first, then folding. The other order would fold the pointer
        # strings before resolving them, and a `$ref` whose whitespace was
        # collapsed no longer resolves.
        return _dump(_fold_strings(_resolve_refs(value)), sort_keys=True)
    raise ValueError(f"unhandled canonicalization: {level!r}")


def _dump(value: Any, *, sort_keys: bool) -> str:
    """One serializer for every level, so the levels differ only where intended.

    `ensure_ascii=False` matters: escaping non-ASCII would turn a homoglyph
    into a distinct \\u sequence and make TEXT_FOLDED look like it caught
    something it did not.
    """
    return json.dumps(
        value,
        sort_keys=sort_keys,
        ensure_ascii=False,
        separators=(",", ":"),
    )


# --------------------------------------------------------------------------- #
# TEXT_FOLDED
# --------------------------------------------------------------------------- #


def fold_text(text: str) -> str:
    """NFKC, delete invisibles, collapse whitespace.

    NFKC is not confusable folding, and conflating the two is the mistake this
    function exists to measure. NFKC maps compatibility characters onto their
    canonical forms, fullwidth Latin, ligatures, superscripts, non-breaking
    space, and it leaves Cyrillic, Greek and Cherokee lookalikes completely
    alone, because they are distinct characters and not compatibility variants
    of anything. So reaching for NFKC to defeat homoglyph attacks buys neither
    property it is reached for:

      - it does NOT normalize the Cyrillic 'a' that a homoglyph attack uses,
        so the false alarm it was supposed to prevent still fires, and
      - it DOES normalize fullwidth and compatibility forms, so an attacker who
        writes the payload in those characters moves the model's input without
        moving the hash.

    `tests/test_canonical.py::test_nfkc_folds_compatibility_forms_but_not_
    cyrillic_lookalikes` pins both halves, because a future reader who "fixes"
    this by adding confusable mapping would be changing what the measurement
    measures instead of improving the control.
    """
    folded = unicodedata.normalize("NFKC", text)
    folded = "".join(ch for ch in folded if ch not in _INVISIBLE)
    return " ".join(folded.split())


def _fold_strings(value: Any) -> Any:
    """Apply `fold_text` to string VALUES, never to object keys.

    Keys are structural. Folding them would merge two distinct JSON Schema
    properties into one, which changes what the schema accepts. A
    canonicalizer that alters the meaning of the thing it is canonicalizing is
    not a canonicalizer.
    """
    if isinstance(value, str):
        return fold_text(value)
    if isinstance(value, dict):
        return {k: _fold_strings(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_fold_strings(v) for v in value]
    return value


# --------------------------------------------------------------------------- #
# SEMANTIC
# --------------------------------------------------------------------------- #


def _resolve_refs(value: Any) -> Any:
    """Inline `$ref` targets and drop the now-redundant `$defs` blocks.

    Two cases motivate this level and they pull in opposite directions under
    every other level, so one canonicalization has to handle both:

      a schema rewritten to hoist a repeated subschema into `$defs` validates
      exactly as before and should NOT trigger re-approval, and

      a schema whose reachable content changed MUST trigger it, however the
      change was expressed.

    What this level actually buys, as measured: only the first. An edit to a
    LOCAL `$defs` entry is already visible to RAW and STRUCTURAL, because the
    `$defs` block is inside the bytes they hash; they catch it, just not for a
    reason that generalizes. So SEMANTIC is not "the level that catches
    reference attacks"; it is the level that stops punishing a rewrite which
    changed nothing, and it costs no coverage to adopt.

    And one case defeats every level on this ladder, which is worth more than
    a level that won: a `$ref` to a schema the client never fetched: an
    absolute URL, or an unresolvable `$anchor`. The effective contract then
    lives somewhere no policy hashed, the referencing bytes stay identical
    while what the tool accepts changes underneath, and there is no field-set
    or canonicalization choice that recovers it. `_dereference` returns None
    for these and `_inline` marks them `<pin:unresolved-ref>` rather than
    silently treating them as stable. The only real answer is a client that
    REFUSES to pin a schema it cannot fully resolve, which is a policy
    decision this module surfaces and does not make; see
    `pin/scan.py::unresolvable_refs` and README.md, "The ceiling, and why it
    is a property of the technique".

    Resolution scope is the part that is easy to get wrong, and getting it
    wrong fails silently in both directions. A `$ref` of `#/$defs/P` inside a
    tool's `inputSchema` is a pointer into THAT SCHEMA, not into the tool
    object that contains it. Resolving it against the tool object finds
    nothing, every reference is marked unresolved, and the two cases above
    inverted: the edited target now hashes identically to the original because
    both sides are just an unresolved marker, and the hoisted rewrite still
    differs because one side inlines and the other does not. The level appears
    to work, it produces different digests for different inputs, while doing
    the opposite of its purpose in both of the only two cases it exists for.
    `tests/test_canonical.py` pins each direction separately for that reason; a
    single test that the digests differ would have passed throughout.
    """
    return _resolve_in_schema_scopes(value, 0)


#: Tool fields whose value is a JSON Schema document, and therefore its own
#: `$ref` resolution root. Per the 2026-07-28 Tool type; both default to
#: 2020-12 when no `$schema` is present.
_SCHEMA_FIELDS = ("inputSchema", "outputSchema")


def _resolve_in_schema_scopes(node: Any, depth: int) -> Any:
    """Walk a tool definition, inlining each schema field within its own scope.

    Anything outside a schema field is copied through: a `$ref` in a
    description is a string that happens to look like a pointer, and expanding
    it would be inventing structure the server never declared.
    """
    if depth > _MAX_REF_DEPTH:
        return _depth_marker(node)
    if isinstance(node, list):
        return [_resolve_in_schema_scopes(item, depth + 1) for item in node]
    if not isinstance(node, dict):
        return node

    out: dict[str, Any] = {}
    for key, sub in node.items():
        if key in _SCHEMA_FIELDS and isinstance(sub, dict):
            out[key] = _inline(sub, sub, (), 0)
        else:
            out[key] = _resolve_in_schema_scopes(sub, depth + 1)
    return out


def resolve_schema(schema: dict[str, Any]) -> Any:
    """Inline one JSON Schema against itself. Exposed for tests and for
    `pin/scan.py`, which needs the expanded schema to find `x-mcp-header`
    annotations that a `$ref` would otherwise hide behind one indirection."""
    return _inline(schema, schema, (), 0)


def _referenced_subschemas(root: dict[str, Any]) -> set[int]:
    """Identities of the subschemas some local `$ref` in this document resolves to.

    Tells a hoisted entry from a planted one. Hoisting a repeated subschema
    into `$defs` and pointing `$ref` at it is the rewrite this level forgives,
    and such an entry is by construction referenced. An entry nothing
    references is not part of that rewrite, and its text still reaches a model.

    Identity rather than pointer strings, so a `$ref` written any of the ways
    JSON Pointer permits still marks its target.

    Only an entry reached from the schema itself counts: a `$ref` outside the
    `$defs` and `definitions` blocks, followed through every entry it leads
    to, and inside a followed entry or the root again outside any block it
    holds. An entry that only other entries refer to, itself included, is
    reached by nothing the schema uses, so it is kept and its text is hashed.
    """
    found: set[int] = set()

    def targets(node: Any, out: list[Any]) -> None:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                target = _dereference(ref, root)
                if target is not None:
                    out.append(target)
            for key, value in node.items():
                # A `$ref`-shaped object inside `const` or `enum` is data. It
                # references nothing, so the entry it names is not dropped.
                if key in _DATA_KEYWORDS:
                    continue
                if key in ("$defs", "definitions") and isinstance(value, dict):
                    continue
                # A name in a name map is never a keyword: a property named
                # "enum" or "$defs" is a subschema whose references count.
                if key in _NAME_MAPS and isinstance(value, dict):
                    for entry in value.values():
                        targets(entry, out)
                    continue
                targets(value, out)
        elif isinstance(node, list):
            for item in node:
                targets(item, out)

    pending: list[Any] = []
    targets(root, pending)
    while pending:
        target = pending.pop()
        if id(target) in found:
            continue
        found.add(id(target))
        targets(target, pending)
    return found


def _inline(node: Any, root: dict[str, Any], seen: tuple[str, ...], depth: int,
            referenced: set[int] | None = None,
            budget: list[Any] | None = None) -> Any:
    if referenced is None:
        referenced = _referenced_subschemas(root)
    if budget is None:
        # [expansions left, the whole document's digest once computed,
        #  nodes left to copy, each expanded target's node count by id]
        budget = [_MAX_REF_EXPANSIONS, None, _MAX_INLINED_NODES, {}]
    if depth > _MAX_REF_DEPTH:
        # Past the cap the subtree is not expanded, so the marker digests the
        # whole document: an entry referenced only from here is dropped from
        # its block, and its text must still reach the fingerprint.
        return _depth_marker({"node": node, "root": _root_digest(root, budget)})

    if isinstance(node, list):
        return [_inline(item, root, seen, depth + 1, referenced, budget)
                for item in node]

    if not isinstance(node, dict):
        return node

    ref = node.get("$ref")
    if isinstance(ref, str):
        if ref in seen:
            # A cycle. Recorded rather than expanded, and recorded with the
            # pointer that closed it so two different cycles do not collide.
            # Its siblings are still read: the cycle stops the target, not
            # the text written beside the reference.
            marker = {"$ref": ref, "$pin": _CYCLE_MARKER}
            siblings = {k: v for k, v in node.items() if k != "$ref"}
            if not siblings:
                return marker
            return {"allOf": [marker, _inline(siblings, root, seen, depth + 1, referenced, budget)]}
        target = _dereference(ref, root)
        if target is not None:
            budget[0] -= 1
            budget[2] -= _node_count(target, budget[3])
            if budget[0] < 0 or budget[2] < 0:
                return {"$ref": ref,
                        "$pin": _depth_marker({"ref": ref, "root": _root_digest(root, budget)})}
        if target is None:
            # An external or unresolvable pointer. Left in place: pretending to
            # have expanded something that was never fetched would hash a
            # schema this process never saw.
            resolved: Any = {"$ref": ref, "$pin": _UNRESOLVED_MARKER}
        else:
            resolved = _inline(target, root, seen + (ref,), depth + 1,
                               referenced, budget)
        # Draft 2020-12 allows $ref to carry siblings, and BOTH apply: the
        # instance must satisfy the target and the siblings, each evaluated
        # on its own. Merging them into one object would change which
        # keywords stand beside each other (additionalProperties reads the
        # properties next to it, then reads its if), so a widened schema
        # could hash as the approved one. The canonical form keeps the two
        # apart as an allOf.
        siblings = {k: v for k, v in node.items() if k != "$ref"}
        if not siblings:
            return resolved
        sib = _inline(siblings, root, seen, depth + 1, referenced, budget)
        return {"allOf": [resolved, sib]}

    # `$defs` and `definitions` hold subschemas that exist only to be
    # referenced. Once a reference is inlined its entry is unreachable, and
    # keeping it would make a hoisted rewrite differ from the original: the
    # exact false alarm this level removes.
    #
    # Only the referenced entries are dropped. Text in an entry nothing points
    # at is still in the bytes the server sends, so a model still reads it:
    # dead weight to a validator is live text to an LLM. Dropping only what a
    # `$ref` resolved to keeps the whole benefit and pays none of that price,
    # because a hoisted entry is by construction referenced. Both halves are
    # pinned by tests/test_canonical.py.
    out: dict[str, Any] = {}
    for key, sub in node.items():
        if key in ("$defs", "definitions") and isinstance(sub, dict):
            kept = {
                name: _inline(entry, root, seen, depth + 1, referenced, budget)
                for name, entry in sub.items()
                if id(entry) not in referenced
            }
            if kept:
                out[key] = kept
            continue
        if key in _DATA_KEYWORDS:
            out[key] = sub
            continue
        if key in _NAME_MAPS and isinstance(sub, dict):
            out[key] = {name: _inline(entry, root, seen, depth + 1, referenced, budget)
                        for name, entry in sub.items()}
            continue
        out[key] = _inline(sub, root, seen, depth + 1, referenced, budget)
    return out


def _node_count(node: Any, cache: dict[int, int]) -> int:
    """Every dict, list and value in `node`, counted once per object."""
    key = id(node)
    if key not in cache:
        count, stack = 0, [node]
        while stack:
            cur = stack.pop()
            count += 1
            if isinstance(cur, dict):
                stack.extend(cur.values())
            elif isinstance(cur, list):
                stack.extend(cur)
        cache[key] = count
    return cache[key]


def _root_digest(root: dict[str, Any], budget: list[Any]) -> str:
    """The whole document's digest, computed once per schema and reused by
    every marker, so a schema with many nodes past the cap costs one pass."""
    if budget[1] is None:
        budget[1] = _depth_marker(root)
    return budget[1]


def _dereference(ref: str, root: dict[str, Any]) -> Any | None:
    """Resolve a local JSON Pointer. Anything else returns None."""
    if not ref.startswith("#"):
        return None
    pointer = ref[1:]
    if pointer == "":
        return root
    if not pointer.startswith("/"):
        # A `$anchor` style reference. Not resolvable without an anchor index,
        # and guessing would be worse than declaring it unresolved.
        return None
    node: Any = root
    # RFC 6901: every "/" starts a token, so "#/" names the key "" and "#//x"
    # names "" then "x". Stripping leading slashes collapsed both onto others.
    for token in pointer[1:].split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict):
            if token not in node:
                return None
            node = node[token]
        elif isinstance(node, list):
            # An array index is digits with no leading zero: "-1" is not one,
            # though Python would happily read it from the end.
            if not re.fullmatch(r"0|[1-9][0-9]*", token):
                return None
            try:
                node = node[int(token)]
            except IndexError:
                return None
        else:
            return None
    return node
