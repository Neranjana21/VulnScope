"""Property: whatever text goes in, ``canonical_host`` never raises, only ever returns a
canonical ASCII host or an IP literal, and is idempotent."""

from __future__ import annotations

import ipaddress

from hypothesis import given, settings
from hypothesis import strategies as st

from vulnscope.adapters.common import canonical_host, host_kind


@settings(max_examples=400, deadline=None)
@given(st.text(max_size=300))
def test_total_ascii_and_idempotent(text: str) -> None:
    out = canonical_host(text)
    if out is None:
        return
    assert out.isascii()
    assert out == out.lower()
    assert all(c.isalnum() or c in ".-:" for c in out)
    assert canonical_host(out) == out
    if host_kind(out) == "ip":
        ipaddress.ip_address(out)
    else:
        assert not out.endswith(".")
        assert 1 <= len(out) <= 253


@settings(max_examples=200, deadline=None)
@given(st.binary(max_size=64))
def test_non_str_never_raises(data: bytes) -> None:
    assert canonical_host(data) is None
