"""A resolver that never does DNS: it answers only from the supplied files.

Fed by A/AAAA and CNAME records of the DNS JSON import and by the name-to-address pairs of
an Nmap import. An unknown name raises ``ResolutionError`` (recorded as RESOLUTION_FAILED),
so a name nobody supplied an address for is never guessed or looked up.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from vulnscope.adapters.common import ImportResult, host_kind
from vulnscope.policy.resolver import ResolutionError

MAX_CNAME_DEPTH = 8


class OfflineResolver:
    def __init__(
        self,
        addresses: Mapping[str, Iterable[str]],
        cnames: Mapping[str, str] | None = None,
    ) -> None:
        self._addresses = {k: tuple(dict.fromkeys(v)) for k, v in addresses.items()}
        self._cnames = dict(cnames or {})

    @classmethod
    def from_results(cls, results: Iterable[ImportResult]) -> OfflineResolver:
        addresses: dict[str, dict[str, None]] = {}
        cnames: dict[str, str] = {}
        for result in results:
            for record in result.records:
                if host_kind(record.host) == "name":
                    bucket = addresses.setdefault(record.host, {})
                    for address in record.addresses:
                        bucket[address] = None
            for alias, target in result.cnames:
                cnames.setdefault(alias, target)
        return cls({k: tuple(v) for k, v in addresses.items() if v}, cnames)

    def resolve(self, hostname: str) -> tuple[str, ...]:
        name = hostname
        for _ in range(MAX_CNAME_DEPTH + 1):
            found = self._addresses.get(name)
            if found:
                return found
            target = self._cnames.get(name)
            if target is None:
                break
            name = target
        raise ResolutionError("no address in the supplied files")
