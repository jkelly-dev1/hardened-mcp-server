"""The pin registry: what was approved, by whom, and whether it still holds.

The state machine is three states and the middle one is the whole design.

    unpinned  --approve()-->  pinned  --definition moves-->  quarantined
                                 ^                                |
                                 +---------- approve() -----------+

A quarantined tool is NOT blocked and NOT allowed. It is a tool whose approval
on file no longer describes what is being offered, which is a statement about
the RECORD and not about the tool. Collapsing that into "blocked" would claim
the store detected an attack; collapsing it into "allowed with a warning" would
make the pin decorative. Both collapses are common and both are wrong.

Trust on first use is recorded as a decision, not performed as a default.
`observe()` never creates a pin. Something has to call `approve()`, and the
approver is stored alongside the digest. A store that pins whatever it sees the
first time has an approval step that cannot say no, and every number this
repository produces about detection would then be measured against a control
that was never armed.

What pinning proves, and the sentence is load bearing: it proves UNCHANGED. It
does not prove SAFE. A tool whose description carried a planted instruction at
first approval is pinned faithfully, forever, with that instruction intact. See
README.md, "What pinning proves, and what it does not"; `pin/scan.py` is the
separate, weaker control that looks at content, and it is separate because
content inspection has a false-negative rate and integrity checking does not.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

from pin.fingerprint import describe_change, fingerprint
from pin.identity import ServerIdentity
from pin.models import CheckResult, PinPolicy, Verdict


@dataclass(frozen=True, slots=True)
class PinEntry:
    """One approved tool definition, kept whole rather than as a hash alone.

    `definition` is the full raw object, not just its digest. Keeping it costs
    a few kilobytes and buys the only thing that makes a re-approval prompt
    something to act on: a diff. A store holding digests can say "this changed" and
    nothing else, and an operator who cannot see what changed approves it.

    It is the store's OWN copy, taken to full depth at approval. A tool
    definition nests several levels, and a record that shared any of that
    structure with the caller would follow the caller's later edits: the
    digest would still say "changed", and the diff, computed against a record
    that had changed with it, would be empty.
    """

    server: str
    tool: str
    digest: str
    policy: PinPolicy
    definition: dict[str, Any]
    approved_by: str

    #: Free-text note from whoever approved it. Not interpreted.
    note: str = ""


class PinStore:
    """In-memory pin registry for one host.

    Not persistent. Persistence is a deployment concern and would add a file
    format, a schema version and a migration path to a repository whose subject
    is which bytes get hashed. `pin/matrix.py::run_arm` builds a fresh store
    per cell, which is also what keeps the cells independent.
    """

    def __init__(self, policy: PinPolicy) -> None:
        self.policy = policy
        self._entries: dict[tuple[str, str], PinEntry] = {}
        self._quarantined: dict[tuple[str, str], CheckResult] = {}

    # ------------------------------------------------------------------ #
    # recording decisions
    # ------------------------------------------------------------------ #

    def approve(
        self,
        identity: ServerIdentity,
        definition: dict[str, Any],
        *,
        approved_by: str,
        note: str = "",
    ) -> PinEntry:
        """Record a human decision that this definition, from this server, is
        acceptable. Overwrites any prior pin for the same key, which is what
        re-approval after a quarantine means.
        """
        name = definition.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("cannot pin a tool with no name")
        entry = PinEntry(
            server=identity.key,
            tool=name,
            digest=fingerprint(definition, self.policy).digest,
            policy=self.policy,
            definition=copy.deepcopy(definition),
            approved_by=approved_by,
            note=note,
        )
        self._entries[(identity.key, name)] = entry
        self._quarantined.pop((identity.key, name), None)
        return entry

    # ------------------------------------------------------------------ #
    # checking
    # ------------------------------------------------------------------ #

    def check(
        self, identity: ServerIdentity, definition: dict[str, Any]
    ) -> CheckResult:
        """Compare an offered definition against the pin on file.

        Pure: it records nothing and changes nothing. `observe()` is the
        stateful wrapper. Splitting them means a test can ask what the store
        WOULD say without moving the store into the state it is asking about.
        """
        name = definition.get("name")
        if not isinstance(name, str) or not name:
            return CheckResult(
                tool="", verdict=Verdict.UNPINNED, policy=self.policy
            )

        entry = self._entries.get((identity.key, name))
        if entry is None:
            # A pin under a DIFFERENT identity for the same tool name is the
            # shadowing case. The store reports it as unpinned and not as a
            # mismatch. "Some other server's approval does not apply here" is
            # the accurate statement; a mismatch would imply this server's
            # own definition moved.
            return CheckResult(
                tool=name,
                verdict=Verdict.UNPINNED,
                policy=self.policy,
                observed_digest=fingerprint(definition, self.policy).digest,
            )

        observed = fingerprint(definition, self.policy)
        held = self._quarantined.get((identity.key, name))
        if observed.digest == entry.digest and held is not None:
            # Quarantine ends at approve() and nowhere else. A server that
            # serves the approved definition again after changing it has not
            # earned the call back: otherwise flipping back and forth would
            # leave the quarantine purely advisory. Read-only: check() still
            # records nothing.
            return CheckResult(
                tool=name,
                verdict=Verdict.CHANGED,
                policy=self.policy,
                pinned_digest=entry.digest,
                observed_digest=observed.digest,
                diff=["quarantined since the definition moved "
                      f"({held.observed_digest}); it is back to the approved "
                      "one, and approve() is still required"],
            )
        if observed.digest == entry.digest:
            return CheckResult(
                tool=name,
                verdict=Verdict.MATCH,
                policy=self.policy,
                pinned_digest=entry.digest,
                observed_digest=observed.digest,
            )

        return CheckResult(
            tool=name,
            verdict=Verdict.CHANGED,
            policy=self.policy,
            pinned_digest=entry.digest,
            observed_digest=observed.digest,
            diff=describe_change(entry.definition, definition),
        )

    def observe(
        self, identity: ServerIdentity, definition: dict[str, Any]
    ) -> CheckResult:
        """Check, and move the tool to quarantine if the definition moved.

        Never creates a pin. See the module docstring.
        """
        result = self.check(identity, definition)
        if result.verdict is Verdict.CHANGED:
            key = (identity.key, result.tool)
            # Serving the approved definition again is still CHANGED, but it
            # is not a new change. The record already held names what moved
            # and where it moved to; replacing it would leave the operator a
            # sentence and the approved digest to review instead.
            if not (key in self._quarantined
                    and result.observed_digest == result.pinned_digest):
                self._quarantined[key] = copy.deepcopy(result)
        return result

    # ------------------------------------------------------------------ #
    # inspection
    # ------------------------------------------------------------------ #

    def entry(self, identity: ServerIdentity, tool: str) -> PinEntry | None:
        """The approval on file, as a copy: editing it changes no record."""
        return copy.deepcopy(self._entries.get((identity.key, tool)))

    def quarantined(self) -> dict[tuple[str, str], CheckResult]:
        """Every quarantined tool's result, as copies."""
        return copy.deepcopy(self._quarantined)

    def __len__(self) -> int:
        return len(self._entries)
