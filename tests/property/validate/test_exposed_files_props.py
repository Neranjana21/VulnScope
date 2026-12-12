"""ADR-0019 hypothesis checks: any status and media combination gives a closed-vocabulary result;
never an indicator for a non-200 or for a response equal to the control."""

from __future__ import annotations

from typing import get_args

from hypothesis import given, settings
from hypothesis import strategies as st

from vulnscope.validate import exposed_files as ef
from vulnscope.validate.types import MediaType, ProbeResponse

media = st.sampled_from(get_args(MediaType))
statuses = st.one_of(st.just(200), st.integers(min_value=100, max_value=599))
responses = st.builds(ProbeResponse, status=statuses, media=media)
usable_controls = st.one_of(
    st.builds(ProbeResponse, status=st.sampled_from([200, 404, 410]), media=media)
)
paths = st.sampled_from(ef.PATH_NAMES)
KNOWN_REASONS = set(ef.PATH_REASONS)


@settings(max_examples=400, deadline=None)
@given(path=paths, control=usable_controls, response=responses)
def test_a_path_result_is_always_in_the_closed_vocabulary(
    path: ef.PathName, control: ProbeResponse, response: ProbeResponse
) -> None:
    got = ef.classify_path(path, control, response)
    assert got.name == path
    if got.outcome == "issue":
        assert got.reason is None
    else:
        assert got.reason in KNOWN_REASONS


@settings(max_examples=400, deadline=None)
@given(path=paths, control=usable_controls, response=responses)
def test_never_indicated_for_a_non_200_or_for_the_control_twin(
    path: ef.PathName, control: ProbeResponse, response: ProbeResponse
) -> None:
    got = ef.classify_path(path, control, response)
    if got.outcome == "issue":
        assert response.status == 200
        assert not (control.status == 200 and control.media == response.media)
        # fail closed: an absent or unrecognised media class is never an indicator
        assert response.media not in ("absent", "other")
        if path != "ftp":
            assert response.media in ("plain", "octet", "json")


@settings(max_examples=300, deadline=None)
@given(control=usable_controls, by_path=st.tuples(responses, responses, responses))
def test_evaluate_is_total_and_its_evidence_round_trips(
    control: ProbeResponse, by_path: tuple[ProbeResponse, ProbeResponse, ProbeResponse]
) -> None:
    result = ef.evaluate(control, dict(zip(ef.PATH_NAMES, by_path, strict=True)))
    assert tuple(p.name for p in result.paths) == ef.PATH_NAMES
    issues = [p for p in result.paths if p.outcome == "issue"]
    assert (result.outcome == "issue") == bool(issues)
    if result.outcome == "issue":
        evidence = ef.build_evidence(result)
        assert ef.parse_indicator_excerpt(evidence.excerpt) == result.paths
    else:
        assert result.reason in KNOWN_REASONS


@settings(max_examples=300, deadline=None)
@given(control=responses)
def test_an_unusable_control_never_yields_paths(control: ProbeResponse) -> None:
    stopped = ef.control_stop(control)
    assert (stopped is None) == (control.status in (200, 404, 410))
    if stopped is not None:
        assert (stopped.outcome, stopped.reason, stopped.paths) == (
            "inconclusive",
            "control_unusable",
            (),
        )
