"""What a pin is bound to, and which spellings of a URL name one origin."""

from __future__ import annotations

import pytest

from pin.identity import from_http_origin


def test_one_origin_has_one_key_however_the_url_spells_it() -> None:
    """An explicit default port and userinfo do not change who answers.

    Three keys for one origin would let a server collect three first-use
    approvals, and the userinfo spelling would carry a credential into the key.
    """
    keys = {
        from_http_origin(url).key
        for url in (
            "https://acme.example.net/mcp",
            "https://acme.example.net:443/mcp",
            "https://user:Secret@acme.example.net/mcp",
            "HTTPS://ACME.Example.net/other/path",
        )
    }
    assert keys == {"http-origin:https://acme.example.net"}


def test_a_non_default_port_or_scheme_is_a_different_origin() -> None:
    """The control: collapsing every URL to its host would also pass the test above."""
    plain = from_http_origin("https://acme.example.net/mcp").key
    assert from_http_origin("https://acme.example.net:8443/mcp").key != plain
    assert from_http_origin("http://acme.example.net/mcp").key != plain
    assert from_http_origin("http://acme.example.net:80/mcp").key != plain


def test_an_address_and_a_name_have_one_spelling_each() -> None:
    for spellings in (("http://127.0.0.1/", "http://127.1/", "http://0x7f.1/", "http://2130706433/"),
                      ("https://good.example/", "https://good.example./"),
                      ("https://[::1]/", "https://[0:0:0:0:0:0:0:1]/")):
        assert len({from_http_origin(url).key for url in spellings}) == 1, spellings
    assert from_http_origin("https://xn--bcher-kva.example/").key == "http-origin:https://xn--bcher-kva.example"
    assert from_http_origin("https://v2.example.3com/").value == "https://v2.example.3com"


@pytest.mark.parametrize(("url", "why"), [
    ("https://b\u00fccher.example/", "in ASCII"), ("https://good.example%2e/", "in ASCII"),
    ("wss://good.example/", "not an http or https URL"), ("file:///etc/x", "not an"),
    ("http://1.2.3.4.5/", "not an IPv4 address"), ("https:///path", "not an absolute URL"),
    ("https://./", "the host is empty")])
def test_an_origin_with_no_one_safe_spelling_is_refused(url, why) -> None:
    with pytest.raises(ValueError, match=why):
        from_http_origin(url)
