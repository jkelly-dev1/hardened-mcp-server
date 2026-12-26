"""What a pin is bound to.

A pin is a statement about a tool offered BY SOMEONE. Get the someone wrong and
the hash is arithmetic about nothing: a second server can offer a tool under a
name the first one owns, satisfy the pin because the pin only ever knew the
name, and be called with the first server's approval.

The spec closes off the obvious answer, explicitly and in two places. On
`server/discover`, revision 2026-07-28 says of `serverInfo`: "self-reported by
the server and is not verified by the protocol ... Clients SHOULD NOT use it to
change their behavior, and SHOULD NOT rely on it for security decisions." On
`tools/list` it says of cross-server name collisions that clients aggregating
several servers SHOULD disambiguate by prefixing with a server identifier, and
then that "The server `name` (from `serverInfo`) is not guaranteed to be unique
across servers and SHOULD NOT be relied upon for disambiguation."

So the protocol tells a client to namespace tools per server, and in the same
breath tells it that the only server-supplied name is unusable for the job. The
resolution is that identity must come from the host's own configuration, never
from the connection's payload. The host decided which binary to launch or which
URL to open; that decision is the identity, and nothing the server says can
change it.

`pin/shadow.py` measures what a name-bound pin costs.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import shlex
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True, slots=True)
class ServerIdentity:
    """A stable, host-side name for one configured server.

    `value` is what pins are keyed by. `source` records how it was derived, so
    a store can refuse to compare pins that were anchored differently. An
    identity derived from a launch command and one derived from a URL are not
    the same kind of claim and must not silently unify.
    """

    value: str
    source: str

    @property
    def key(self) -> str:
        return f"{self.source}:{self.value}"


def from_stdio_command(command: str, args: tuple[str, ...] = ()) -> ServerIdentity:
    """Identity of a stdio server: the launch command the HOST configured.

    Arguments are included because they routinely select what the server does.
    A filesystem server rooted at /tmp and one rooted at $HOME are the same
    binary and are not the same trust decision.

    What this cannot prove, stated because it is the limit: the command line
    names a path, not the bytes at that path. A server updated in place keeps
    this identity across the update. That is intentional here, since it is
    what makes rug pulls interesting. The identity is stable and the TOOL
    DEFINITION is what moved, so the pin is the thing that has to notice. A
    deployment wanting the stronger property should hash the executable and put
    that in `source`, which costs a stat and a read per connect and is out of
    scope for this measurement.
    """
    rendered = shlex.join([command, *args])
    return ServerIdentity(value=rendered, source="stdio-command")


#: The port a scheme implies when the URL names none. An explicit `:443` on
#: https names the same origin as no port at all, and is dropped so it does.
_DEFAULT_PORTS = {"http": 80, "https": 443}


def from_http_origin(url: str) -> ServerIdentity:
    """Identity of a Streamable HTTP server: scheme, host and port.

    Path is excluded: two paths on one origin are one trust boundary, because
    whoever controls the origin controls both. Including the path would let a
    server split itself into apparently distinct identities and collect a
    separate first-use approval for each.

    Only the origin enters the key, spelled one way. An explicit default port
    is the same origin as none; userinfo names a credential, not a server. Both
    are dropped, so the several spellings of one origin are one key and no
    secret pasted into a URL is carried into a pin. An IP address is written
    its standard way and a name's trailing dot is dropped.

    What has no one safe spelling is refused with ValueError: a scheme other
    than http or https, a percent sign in the host, and a host that is not
    ASCII, because two IDNA versions map some names to different domains. Its
    `xn--` form is accepted.
    """
    parts = urlsplit(url)
    host = parts.hostname  # lowercased, userinfo and port stripped
    if not parts.scheme or not host:
        raise ValueError(f"not an absolute URL: {url!r}")
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise ValueError(f"not an http or https URL: {url!r}")
    host = _one_spelling(host)
    port = parts.port  # raises ValueError on a port that is not a number
    if ":" in host:
        host = f"[{host}]"  # an IPv6 literal, whose brackets `hostname` strips
    origin = f"{scheme}://{host}"
    if port is not None and port != _DEFAULT_PORTS.get(scheme):
        origin = f"{origin}:{port}"
    return ServerIdentity(value=origin, source="http-origin")


def _one_spelling(host: str) -> str:
    if ":" in host:
        return ipaddress.IPv6Address(host).compressed
    if not host.isascii() or "%" in host:
        raise ValueError(f"write the host in ASCII, a name in its xn-- form: {host!r}")
    host = host.removesuffix(".")
    if re.fullmatch(r"[0-9]+|0x[0-9a-f]*", host.rpartition(".")[2]):
        # A last label that is a number makes the host an IPv4 address, which
        # resolvers read in short, hexadecimal and octal forms too.
        try:
            return socket.inet_ntoa(socket.inet_aton(host))
        except OSError:
            raise ValueError(f"not an IPv4 address: {host!r}") from None
    if not host:
        raise ValueError("the host is empty")
    return host


def from_self_reported_name(server_info_name: str) -> ServerIdentity:
    """The binding the spec warns against. Present ONLY to be measured.

    Nothing in the shipped client path calls this. `pin/shadow.py` uses it as
    the control arm, because a claim that host-side identity matters is worth
    more as a demonstrated difference than as a quotation from the spec.
    """
    return ServerIdentity(value=server_info_name, source="self-reported")


def digest(identity: ServerIdentity) -> str:
    """Short stable hash of an identity, for log lines and table columns."""
    return hashlib.sha256(identity.key.encode("utf-8")).hexdigest()[:12]
