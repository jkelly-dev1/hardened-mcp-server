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

import json
import re
import unicodedata
from typing import Any
from urllib.parse import unquote, urldefrag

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
_UNRESOLVED_MARKER = "<pin:unresolved-ref>"

#: How deep a schema may nest, and how long a chain of references may be, before
#: it is hashed as written instead of resolved.
_MAX_LEVELS = 64

#: How many characters of referenced subschemas one schema may copy. Depth does
#: not bound fan-out: a chain of entries each naming the next twice is shallow
#: and doubles at every level. Past this the schema is hashed as written.
_MAX_COPIED_CHARS = 1_000_000

#: Keywords that hold a subschema, a list of them, or a map from names to them,
#: in every draft from 04 on. `items` is one or a list, by its value.
_ONE = frozenset({"additionalItems", "additionalProperties", "contains", "contentSchema",
                  "else", "if", "items", "not", "propertyNames", "then",
                  "unevaluatedItems", "unevaluatedProperties"})
_LISTS = frozenset({"allOf", "anyOf", "items", "oneOf", "prefixItems"})
#: A name in a map is never a keyword, so a property named "default" is a
#: schema like any other. `dependencies` is draft-07's `dependentSchemas`.
_NAME_MAPS = ("properties", "patternProperties", "dependentSchemas", "dependencies",
              "$defs", "definitions")
#: The blocks a hoist puts a subschema in.
_BLOCKS = ("$defs", "definitions")
#: Keywords whose values are DATA, not subschemas. A `$ref`-shaped object in
#: `const` is a literal the instance must equal, not a pointer to follow.
_DATA_KEYWORDS = ("const", "enum", "default", "examples")

#: A `$defs` name that reads as an identifier. Hoisting a subschema invents a
#: name, and the hoist is what SEMANTIC forgives, so a dropped entry's name
#: leaves the fingerprint only when it has this shape. Any other name is text
#: a model would read, and it is hashed.
_PLAIN_NAME = re.compile(r"[A-Za-z0-9_.\-]{1,64}")

#: Text that could name an entry of a block, however it is spelled.
_NAMES_A_BLOCK = re.compile(r"/(?:\$defs|definitions)(?!\w)")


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
    changed nothing, and it costs no detection on the grid.

    And one case defeats every level on this ladder, which is worth more than
    a level that won: a `$ref` to a schema the client never fetched. The
    effective contract then lives somewhere no policy hashed, the referencing
    bytes stay identical while what the tool accepts changes underneath, and
    there is no field-set or canonicalization choice that recovers it. The URL
    is kept and marked `<pin:unresolved-ref>`. What does answer it is a client
    that REFUSES to pin a schema it cannot fully resolve, which is a policy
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
    return _resolve_in_schema_scopes(value)


#: Tool fields whose value is a JSON Schema document, and therefore its own
#: `$ref` resolution root. Per the 2026-07-28 Tool type; both default to
#: 2020-12 when no `$schema` is present.
_SCHEMA_FIELDS = ("inputSchema", "outputSchema")


def _resolve_in_schema_scopes(tool: Any) -> Any:
    """Inline each schema field of a tool definition within its own scope.

    Only the tool's own `inputSchema` and `outputSchema` are schemas. Anything
    else is copied through, a key of the same name inside `_meta` included: a
    `$ref` there is data that happens to look like a pointer, and expanding it
    would be inventing structure the server never declared.
    """
    if not isinstance(tool, dict):
        return tool
    return {
        key: resolve_schema(sub)
        if key in _SCHEMA_FIELDS and isinstance(sub, dict) else sub
        for key, sub in tool.items()
    }


def resolve_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """One JSON Schema with its `$defs` references inlined, or, when it holds
    anything this module does not resolve, the schema as written in a wrapper.

    The recognized shape is small on purpose: `$ref` at a place a subschema
    goes, naming `#`, an entry of the root's `$defs` or `definitions`, or an
    absolute URL. Two schemas that read alike after resolving have to mean the
    same, and that can be argued for this shape. For the rest (`$dynamicRef`,
    an embedded `$id`, other pointers, a pointer in text) the answer is the
    bytes: any rewrite is a change, and none is hidden.

    A schema cannot write the wrapper or a marker itself. Both use keys that
    start with `$pin`, and a schema holding such a key is returned wrapped.
    """
    try:
        return _Resolver(schema).run()
    except _AsWritten:
        return {"$pin": "as-written", "schema": schema}


class _AsWritten(Exception):
    """The schema holds something outside the shape that is resolved."""


class _Resolver:
    """Resolves one schema document. Every part of it is either rendered into
    the result or, for an entry the result holds in full elsewhere, dropped."""

    def __init__(self, root: dict[str, Any]) -> None:
        self.root = root
        old_draft = re.search(r"draft-0[34]", str(root.get("$schema", "")))
        #: The keywords that start a new resource when they are not at the root.
        self.id_keys = ("$id", "id") if old_draft else ("$id",)
        self.used: set[tuple[str, str]] = set()
        #: The entries being expanded, each with the level it was opened at.
        self.opened: list[tuple[tuple[str, str], int]] = []
        self.copied = 0
        self.sizes: dict[tuple[str, str], int] = {}

    def run(self) -> dict[str, Any]:
        body = {k: v for k, v in self.root.items() if k not in _BLOCKS}
        blocks = {k: self.root[k] for k in _BLOCKS if k in self.root}
        if not all(isinstance(block, dict) for block in blocks.values()):
            raise _AsWritten
        out = self.schema(body, 0)
        # Only what the schema itself uses is dropped. An entry nothing uses,
        # or that only another unused entry names, is still in the bytes the
        # server sends: dead weight to a validator is live text to a model.
        used = frozenset(self.used)
        kept: dict[str, Any] = {}
        for block, entries in blocks.items():
            rest = {name: self.value(entry, 1) for name, entry in entries.items()
                    if (block, name) not in used}
            if rest:
                kept[block] = rest
        # A dropped entry's name is text too. It is kept when it is not an
        # identifier, and when the entry only names another one: such an entry
        # adds nothing but its name.
        names = sorted([block, name] for block, name in used
                       if not _PLAIN_NAME.fullmatch(name)
                       or set(blocks[block][name] if isinstance(blocks[block][name], dict) else ()) == {"$ref"})
        if names:
            kept["$pin:names"] = names
        if not kept:
            return out if isinstance(out, dict) else {"$pin": "boolean", "value": out}
        if set(body) == {"$ref"}:
            out = {"$ref": [self.reference(body["$ref"], 1)]}
        return {**out, **kept}

    def value(self, node: Any, level: int) -> Any:
        """A subschema if it can be one, else data."""
        return self.schema(node, level) if isinstance(node, dict) else self.data(node)

    def schema(self, node: dict[str, Any], level: int) -> Any:
        if level > _MAX_LEVELS:
            raise _AsWritten
        if any(key.startswith("$pin") or key in ("$dynamicRef", "$recursiveRef") for key in node):
            raise _AsWritten
        if (level or self.opened) and any(key in node for key in ("$schema", "$vocabulary", *self.id_keys)):
            # A new resource: `#/...` below it points into it, not into root.
            # And a dialect declared in an entry is not declared at the root.
            raise _AsWritten
        out: dict[str, Any] = {}
        for key, sub in node.items():
            if key == "$ref":
                continue
            if key in _NAME_MAPS and isinstance(sub, dict):
                out[key] = {name: self.value(entry, level + 1) for name, entry in sub.items()}
            elif key in _LISTS and isinstance(sub, list):
                out[key] = [self.value(item, level + 1) for item in sub]
            elif key in _ONE:
                out[key] = self.value(sub, level + 1)
            else:
                out[key] = self.data(sub)
        if "$ref" not in node:
            return out
        if not out:
            return self.reference(node["$ref"], level)
        # Draft 2020-12 allows $ref to carry siblings, and BOTH apply. Which
        # keywords stand beside each other decides what they mean:
        # additionalProperties reads only the properties written next to it,
        # unevaluatedProperties reads through a $ref beside it and not through
        # another branch of an allOf. So the target is neither merged into the
        # siblings nor moved into an allOf with them. It stays under `$ref`.
        return {**out, "$ref": [self.reference(node["$ref"], level + 1)]}

    def reference(self, ref: Any, level: int) -> Any:
        if not isinstance(ref, str) or re.search(r"[\x00-\x20]", ref):
            raise _AsWritten
        if re.match(r"https?://", ref):
            if urldefrag(ref).fragment and any(key in self.root for key in self.id_keys):
                # It can name this document, by a path through what is inlined.
                raise _AsWritten
            return {"$ref": self.data(ref), "$pin": _UNRESOLVED_MARKER}
        if ref == "#":
            return {"$ref": ref, "$pin": _CYCLE_MARKER, "$up": level}
        entry = self.entry(ref)
        for opened, at in self.opened:
            if opened == entry:
                # The marker records how many levels up the target is. The name
                # alone is of an entry no longer in the result, so recursion
                # to an outer schema and to an inner one would read alike.
                return {"$ref": "#/%s/%s" % entry, "$pin": _CYCLE_MARKER, "$up": level - at}
        block, name = entry
        target = self.root[block][name]
        if entry not in self.sizes:
            self.sizes[entry] = len(_dump(target, sort_keys=False))
        self.copied += self.sizes[entry] + len(ref)
        if self.copied > _MAX_COPIED_CHARS or len(self.opened) >= _MAX_LEVELS:
            raise _AsWritten
        self.used.add(entry)
        if isinstance(target, bool):
            return target
        self.opened.append((entry, level))
        try:
            return self.schema(target, level)
        finally:
            self.opened.pop()

    def entry(self, ref: str) -> tuple[str, str]:
        """The (block, name) a pointer names, if it names an entry that is a
        schema and nothing else."""
        place = re.fullmatch(r"/([^/]+)/([^/]+)", _pointer(ref) or "")
        if place:
            block, name = (_untilde(token) for token in place.groups())
            if block in _BLOCKS and isinstance(self.root.get(block, {}).get(name), (dict, bool)):
                return block, name
        raise _AsWritten

    def data(self, value: Any) -> Any:
        """A value that is not a subschema, kept as it is. If any text in it
        could name a `$defs` entry, dropping entries is off the table."""
        stack = [value]
        while stack:
            node = stack.pop()
            if isinstance(node, str):
                # URL parsers drop tabs and newlines wherever they stand.
                if _NAMES_A_BLOCK.search(re.sub(r"[\t\r\n]", "", unquote(node))):
                    raise _AsWritten
            elif isinstance(node, dict):
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)
        return value


def _pointer(ref: str) -> str | None:
    """The JSON Pointer in a local reference, or None if it holds none."""
    if not ref.startswith("#"):
        return None
    try:
        # A pointer in a URI fragment is percent-encoded (RFC 6901, section 6).
        pointer = unquote(ref[1:], errors="strict")
    except UnicodeDecodeError:
        return None
    # Anything else, an `$anchor` say, needs an index this module does not
    # keep, and guessing would be worse than declaring it unresolved.
    return pointer if pointer == "" or pointer.startswith("/") else None


def _untilde(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


def _dereference(ref: str, root: dict[str, Any]) -> Any | None:
    """Resolve a local JSON Pointer. Anything else returns None."""
    pointer = _pointer(ref)
    if pointer is None:
        return None
    node: Any = root
    # RFC 6901: every "/" starts a token, so "#/" names the key "" and "#//x"
    # names "" then "x".
    for token in map(_untilde, pointer.split("/")[1:]):
        if isinstance(node, dict):
            if token not in node:
                return None
            node = node[token]
        elif isinstance(node, list):
            # An array index is digits with no leading zero: "-1" is not one,
            # though Python would happily read it from the end.
            if not re.fullmatch(r"0|[1-9][0-9]{0,8}", token) or int(token) >= len(node):
                return None
            node = node[int(token)]
        else:
            return None
    return node
