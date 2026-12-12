"""Rate-limit evidence for the exposed-files indicator (ADR-0019, owner decision: own run).

The policy burst is 5 requests per run (the store resets per run, BL-S1-F4). The exposed-files
check is therefore its own run with its own store: its four requests all pass. Appended to the
three requests of the default step1b run (header HEAD plus the two SQL GETs) in ONE store, the
sixth request is refused with RuleId.RATE. That is why step1b's default run does not call it.

Uses the real guarded path and a listener that this test process binds on 127.0.0.1:3000.
"""

from __future__ import annotations

from devpath import targets, transport
from lab_fake import FakeLabApp
from test_devpath_transport import Harness

from vulnscope.policy.types import RuleId

FILE_SHAPES = (
    targets.FILE_CONTROL,
    targets.FILE_GIT_HEAD,
    targets.FILE_ENV,
    targets.FILE_FTP,
)


async def _file_requests(harness: Harness, outcomes: list[tuple[bool, RuleId]]) -> None:
    for shape in FILE_SHAPES:
        decision, _ = await transport.guarded_probe(
            target=targets.JUICE_SHOP,
            shape=shape,
            fresh_view=harness.fresh_view,
            deps=harness.deps,
            run_id="run-rl",
        )
        outcomes.append((decision.allowed, decision.rule_id))


async def test_the_four_requests_of_their_own_run_are_all_allowed() -> None:
    harness = Harness()
    outcomes: list[tuple[bool, RuleId]] = []
    with FakeLabApp():
        await _file_requests(harness, outcomes)
    assert outcomes == [(True, RuleId.ALLOW)] * 4


async def test_appended_to_the_three_default_requests_the_sixth_is_refused() -> None:
    harness = Harness()
    outcomes: list[tuple[bool, RuleId]] = []
    with FakeLabApp():
        head, _ = await transport.guarded_head(
            stub=targets.JUICE_SHOP,
            fresh_view=harness.fresh_view,
            deps=harness.deps,
            run_id="run-rl",
        )
        outcomes.append((head.allowed, head.rule_id))
        for shape in (targets.SQL_CONTROL, targets.SQL_PROBE):
            decision, _ = await transport.guarded_get(
                target=targets.JUICE_SHOP,
                shape=shape,
                fresh_view=harness.fresh_view,
                deps=harness.deps,
                run_id="run-rl",
            )
            outcomes.append((decision.allowed, decision.rule_id))
        await _file_requests(harness, outcomes)
    assert len(outcomes) == 7
    assert outcomes[:5] == [(True, RuleId.ALLOW)] * 5
    assert outcomes[5] == (False, RuleId.RATE)  # request 6
