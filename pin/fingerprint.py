"""Computing a pin, and explaining one that no longer matches.

The explaining half is not a convenience. A pin that fires produces a
re-approval prompt, and a re-approval prompt that says only "this tool changed"
trains the operator to click through it, which converts the control into a
delay. `describe_change` exists so the prompt can say WHICH field moved and
what it moved to, and `pin/scan.py` exists so the prompt can say when the moved
field is one an approval dialog would not otherwise have shown.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from pin.canonical import canonicalize, select
from pin.models import Fingerprint, PinPolicy


def fingerprint(raw: dict[str, Any], policy: PinPolicy) -> Fingerprint:
    """Reduce a tool definition to one hash under one policy."""
    canonical = canonicalize(select(raw, policy.fields), policy.canonical)
    digest = hashlib.sha256(
        # A lone surrogate is legal in a JSON string escape and has no UTF-8 form.
        canonical.encode("utf-8", "surrogatepass")
    ).hexdigest()
    return Fingerprint(digest=digest, policy=policy, canonical_form=canonical)


def describe_change(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """A field-level diff of two tool definitions, sorted: added, removed, changed.

    Deliberately independent of any policy. The operator being asked to
    re-approve needs to know of everything that moved, not only the part the
    configured policy happened to be watching. A diff filtered by the policy
    would hide exactly the fields a narrow policy is bad at, which is the
    failure this repository measures.

    Values are shown as ASCII JSON, strings in quotes, so no two different
    values read alike. What is too long to show is counted, never cut
    silently: characters inside a line, and lines past `_MAX_LINES`. Each
    top-level field that changed has an equal share of those lines, so many
    changes in one field do not hide a change in another.
    """
    def walk(field: str, out: list[str], limit: int) -> int:
        old, new = ({field: tool[field]} if field in tool else {} for tool in (before, after))
        return _walk(old, new, None, out, limit)

    fields = sorted(set(before) | set(after), key=lambda f: (_FIRST.index(f) if f in _FIRST else len(_FIRST), f))
    changed = [field for field in fields if walk(field, [], 0)]
    lines: list[str] = []
    omitted: list[tuple[str, int]] = []
    for field in changed:
        part: list[str] = []
        limit = min(max(1, _MAX_LINES // len(changed)), _MAX_LINES - len(lines))
        if missed := walk(field, part, limit):
            omitted.append((field, missed))
        lines += part
    lines.sort()
    if omitted:
        where = ", ".join(f"{_render_path((None, field))} {n}" for field, n in omitted[:_NAMED_FIELDS])
        if len(omitted) > _NAMED_FIELDS:
            where += f", and {len(omitted) - _NAMED_FIELDS} more fields"
        lines.append(f"... and {sum(n for _, n in omitted)} more changes not shown ({where})")
    return lines


#: How many changes one diff lists.
_MAX_LINES = 1000
#: How many fields the last line names.
_NAMED_FIELDS = 10
#: The fields shown first when there are more changed fields than lines.
_FIRST = ("name", "title", "description", "inputSchema", "outputSchema")


def _walk(before: Any, after: Any, path: Any, out: list[str], limit: int) -> int:
    """Append a line per change, up to `limit`; return how many did not fit. `path` is
    (the path above, the step here), rendered only for a line."""
    if isinstance(before, dict) and isinstance(after, dict):
        omitted = 0
        for key in sorted(set(before) | set(after)):
            child = (path, key)
            if key not in before:
                omitted += _add(out, limit, "+", child, " = ", after[key])
            elif key not in after:
                omitted += _add(out, limit, "-", child, " was ", before[key])
            else:
                omitted += _walk(before[key], after[key], child, out, limit)
        return omitted

    if isinstance(before, list) and isinstance(after, list):
        # Compared by position, and an element past the shorter list is shown
        # with its value: an operator told that an enum grew from 3 to 4 has
        # not been told what the prompt exists to say. Positional is the honest
        # rendering of a JSON array, whose order is significant; an insertion
        # in the middle reads as each later element moving plus one added at
        # the end, which is what a validator sees too.
        omitted = 0
        for index in range(max(len(before), len(after))):
            child = (path, index)
            if index >= len(before):
                omitted += _add(out, limit, "+", child, " = ", after[index])
            elif index >= len(after):
                omitted += _add(out, limit, "-", child, " was ", before[index])
            else:
                omitted += _walk(before[index], after[index], child, out, limit)
        return omitted

    # Compared as JSON, not as Python values: True == 1 and 1 == 1.0 here, and
    # each pair is two different values on the wire.
    old, new = _json(before), _json(after)
    if old == new:
        return 0
    if len(out) >= limit:
        return 1
    out.append(f"~ {_render_path(path)}: {_render_change(old, new)}")
    return 0


def _add(out: list[str], limit: int, sign: str, path: Any, verb: str, value: Any) -> int:
    if len(out) >= limit:
        return 1
    out.append(f"{sign} {_render_path(path)}{verb}{_clip(_json(value))}")
    return 0


#: How much of a value to show. Long enough to read a planted instruction,
#: short enough that one diff line stays one line.
_RENDER_LIMIT = 320
#: How much of one key in a path to show.
_KEY_LIMIT = 80
#: Unchanged characters shown on each side of the part that changed.
_CONTEXT = 20


def _json(value: Any) -> str:
    """ASCII JSON. A zero-width joiner printed as itself would show the
    reviewer two identical strings and ask them to spot the difference."""
    return json.dumps(value, sort_keys=True).replace("\x7f", "\\u007f")


def _render_path(path: Any) -> str:
    """Keys are server text too. One that is not a plain name is quoted and
    escaped, so it can neither forge a line nor pass for a nested path."""
    steps: list[str] = []
    while path is not None:
        path, step = path
        if isinstance(step, int):
            steps.append(f"[{step}]")
        elif re.fullmatch(r"[A-Za-z0-9_$-]{1,%d}" % _KEY_LIMIT, step):
            steps.append(f".{step}")
        else:
            steps.append("." + _clip(_json(step), _KEY_LIMIT))
    return "".join(reversed(steps)).removeprefix(".")


def _clip(text: str, limit: int = _RENDER_LIMIT) -> str:
    """The start and the end of a long text, and how much is between them."""
    if len(text) <= limit:
        return text
    half = limit // 2
    return f"{text[:half]} [{len(text) - 2 * half} characters not shown] {text[-half:]}"


def _render_change(before: str, after: str) -> str:
    """Both sides of a changed value, each showing the part that differs.

    Cutting two long texts at the same length would show two identical
    starts, so what they share is elided and what differs is kept, its start
    and its end when it is long itself.
    """
    if max(len(before), len(after)) <= _RENDER_LIMIT:
        return f"{before} -> {after}"
    shorter = min(len(before), len(after))
    head = 0
    while head < shorter and before[head] == after[head]:
        head += 1
    tail = 0
    while tail < shorter - head and before[-1 - tail] == after[-1 - tail]:
        tail += 1
    start = max(0, head - _CONTEXT)
    sides = []
    for text in (before, after):
        end = min(len(text), len(text) - tail + _CONTEXT)
        sides.append(("(same start) " if start else "") + _clip(text[start:end])
                     + (" (same end)" if end < len(text) else ""))
    return " -> ".join(sides)
