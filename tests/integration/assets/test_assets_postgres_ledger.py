"""Import scope decisions through decide_and_record into the real Postgres ledger of a
disposable task database. Offline: the resolver is the file-fed one; nothing is sent."""

from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

_UNIT = str(Path(__file__).resolve().parents[2] / "unit" / "assets")
if _UNIT not in sys.path:
    sys.path.append(_UNIT)

from assets_support import FixedClock, make_view  # noqa: E402

from vulnscope.adapters.ct_json import parse_ct_json  # noqa: E402
from vulnscope.adapters.dns_json import parse_dns_json  # noqa: E402
from vulnscope.assets.inventory import build_inventory  # noqa: E402
from vulnscope.ledger.postgres_backend import PostgresChainBackend  # noqa: E402
from vulnscope.ledger.verify import verify  # noqa: E402

pytestmark = pytest.mark.integration


async def test_import_decisions_are_chained_and_the_chain_verifies(engine: AsyncEngine) -> None:
    eid = f"asset-{uuid.uuid4().hex[:12]}"
    view = make_view(engagement_id=eid)
    ct = parse_ct_json(
        json.dumps(
            [{"name_value": "www.corp.test\nsecret.corp.test\nmetadata.google.internal"}]
        ).encode()
    )
    dns = parse_dns_json(
        json.dumps([{"name": "www.corp.test", "type": "A", "value": "198.51.100.7"}]).encode()
    )
    backend = PostgresChainBackend(engine)
    inv = await build_inventory(
        [ct, dns],
        engagement=view,
        clock=FixedClock(),
        chain_backend=backend,
        ledger_note="postgres task ledger",
    )
    chain = f"engagement:{eid}"
    entries = [e async for e in backend.read(chain)]
    assert len(entries) == len(inv.assets) == 4
    assert [e.seq for e in entries] == sorted(a.decision_seq for a in inv.assets)
    assert {e.kind for e in entries} == {"policy.decision"}
    by_host = {a.host: a for a in inv.assets}
    assert by_host["www.corp.test"].label == "in-scope"
    assert by_host["secret.corp.test"].label == "excluded"
    assert by_host["metadata.google.internal"].label == "denied"
    for entry in entries:
        assert entry.payload["action"]["kind"] == "dns"
        assert str(entry.payload["action"]["adapter"]).startswith("import.")
    result = await verify(chain, backend)
    assert result.result == "ok"
