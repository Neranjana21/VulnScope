"""Strict host, IP and port grammars (PS-08). Everything from a file is hostile."""

from __future__ import annotations

import pytest

from vulnscope.adapters.common import canonical_host, host_kind, parse_port

GOOD = {
    "www.corp.test": "www.corp.test",
    "WWW.Corp.TEST": "www.corp.test",
    "a-b.corp.test": "a-b.corp.test",
    "xn--80ak6aa92e.test": "xn--80ak6aa92e.test",
    "localhost": "localhost",
    "192.0.2.10": "192.0.2.10",
    "198.51.100.255": "198.51.100.255",
    "2001:db8::1": "2001:db8::1",
    "2001:DB8:0:0:0:0:0:1": "2001:db8::1",
}

BAD = [
    "",
    " ",
    "a.corp.test.",  # trailing dot
    ".corp.test",
    "a..corp.test",
    "*.corp.test",  # wildcard
    "a*.corp.test",
    "www.corp.test\r\nX-Injected: 1",  # CRLF
    "www.corp.test\n",
    "www.corp.test\x00",
    "user@www.corp.test",  # userinfo
    "user:pw@www.corp.test",
    "www.corp.test:8080",  # port
    "http://www.corp.test",
    "www.corp.test/path",
    "www.corp.test?x=1",
    "www.corp.test#frag",
    "www corp.test",
    "www.corp.test ",
    "ｗｗｗ.corp.test",  # fullwidth letters
    "www。corp.test",  # ideographic full stop
    "www․corp.test",  # one dot leader
    "w\u200bww.corp.test",  # zero width space
    "www.corp.test\u202e",  # bidi override
    "bücher.test",  # raw IDN: only punycode is accepted
    "-a.corp.test",
    "a-.corp.test",
    "a_b.corp.test",
    "a" * 64 + ".test",
    ("a" * 60 + ".") * 5 + "test",
    "127.1",  # numeric short form
    "0x7f.1",
    "0x7f000001",
    "2130706433",  # decimal IPv4
    "017700000001",
    "017.0.0.1",  # octal-looking
    "192.000.002.001",  # leading zeros
    "192.0.2.256",
    "192.0.2",
    "192.0.2.1.5",
    "[2001:db8::1]",  # brackets
    "2001:db8::1%eth0",  # scope id
    "2001:db8::1/64",
    "2001:db8:::1",
    "::ffff:192.0.2.1.1",
    "192.0.2.0/24",
    None,
    5,
    b"www.corp.test",
]


@pytest.mark.parametrize(("text", "expected"), sorted(GOOD.items()))
def test_good_hosts_are_canonicalised(text: str, expected: str) -> None:
    assert canonical_host(text) == expected


@pytest.mark.parametrize("text", BAD, ids=[repr(b)[:40] for b in BAD])
def test_bad_hosts_are_rejected(text: object) -> None:
    assert canonical_host(text) is None


def test_host_kind() -> None:
    assert host_kind("192.0.2.1") == "ip"
    assert host_kind("2001:db8::1") == "ip"
    assert host_kind("www.corp.test") == "name"


def test_overlong_names_rejected_and_total_cap() -> None:
    assert canonical_host("a." * 130 + "test") is None


@pytest.mark.parametrize("value", [1, 80, 65535, "1", "443", "65535"])
def test_good_ports(value: object) -> None:
    assert parse_port(value) == int(str(value))


@pytest.mark.parametrize(
    "value", [0, 65536, -1, "0", "65536", "08x", " 80", "80 ", "٨٠", "1e2", "80.0", True, None, 8.0]
)
def test_bad_ports(value: object) -> None:
    assert parse_port(value) is None
