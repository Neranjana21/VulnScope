"""ADR-0019: the pure exposed-files classifier. Inputs are a status and one media type from a
closed set per request; nothing else about a response reaches this package."""

from __future__ import annotations

import dataclasses
import hashlib
from typing import get_args

import pytest

from vulnscope.validate import exposed_files as ef
from vulnscope.validate.types import MediaType, ProbeResponse

MEDIA = get_args(MediaType)
PATHS = ("git_head", "env", "ftp")


def r(status: int, media: str = "html") -> ProbeResponse:
    return ProbeResponse(status=status, media=media)  # type: ignore[arg-type]


def test_the_closed_sets_are_pinned() -> None:
    assert MEDIA == ("html", "plain", "json", "octet", "other", "absent")
    assert ef.PATH_NAMES == PATHS
    assert ef.PATH_TEXT == {"git_head": "/.git/HEAD", "env": "/.env", "ftp": "/ftp/"}


def test_the_response_repr_holds_only_the_status_and_the_media_class() -> None:
    assert repr(r(200, "plain")) == "ProbeResponse(status=200, media='plain')"


UNREC = ("inconclusive", "media_type_unrecognised")
# (path, control, response) -> (outcome, reason)
TABLE = {
    "redirect": ("git_head", r(404), r(302), ("inconclusive", "redirect_not_followed")),
    "redirect-301": ("env", r(404), r(301), ("inconclusive", "redirect_not_followed")),
    "forbidden": ("env", r(404), r(403), ("no_issue", "access_denied")),
    "unauthorized": ("ftp", r(404), r(401), ("no_issue", "access_denied")),
    "not-found": ("git_head", r(404), r(404), ("no_issue", "not_found")),
    "gone": ("git_head", r(404), r(410), ("no_issue", "not_found")),
    "method-405": ("env", r(404), r(405), ("inconclusive", "method_not_supported")),
    "method-501": ("env", r(404), r(501), ("inconclusive", "method_not_supported")),
    "server-error": ("env", r(404), r(500), ("inconclusive", "server_error")),
    "bad-gateway": ("env", r(404), r(502), ("inconclusive", "server_error")),
    "no-content": ("env", r(404), r(204), ("inconclusive", "unexpected_status")),
    "partial": ("env", r(404), r(206), ("inconclusive", "unexpected_status")),
    "bad-request": ("env", r(404), r(400), ("inconclusive", "unexpected_status")),
    "informational": ("env", r(404), r(199), ("inconclusive", "unexpected_status")),
    # 200 and the control is a 404: distinct
    "git-plain": ("git_head", r(404), r(200, "plain"), ("issue", None)),
    "env-plain": ("env", r(404), r(200, "plain"), ("issue", None)),
    "env-octet": ("env", r(404), r(200, "octet"), ("issue", None)),
    "env-absent": ("env", r(404), r(200, "absent"), UNREC),
    "git-absent": ("git_head", r(404), r(200, "absent"), UNREC),
    "env-other": ("env", r(404), r(200, "other"), UNREC),
    "git-other": ("git_head", r(404), r(200, "other"), UNREC),
    "git-json": ("git_head", r(404), r(200, "json"), ("issue", None)),
    "ftp-absent": ("ftp", r(404), r(200, "absent"), UNREC),
    "ftp-other": ("ftp", r(404), r(200, "other"), UNREC),
    "ftp-plain-vs-404": ("ftp", r(404), r(200, "plain"), ("issue", None)),
    "env-absent-vs-200-html": (
        "env", r(200, "html"), r(200, "absent"), UNREC,
    ),
    "ftp-other-vs-200-html": (
        "ftp", r(200, "html"), r(200, "other"), UNREC,
    ),
    "ftp-other-same": (
        "ftp", r(200, "other"), r(200, "other"),
        ("inconclusive", "indistinguishable_from_fallback"),
    ),
    "git-html-vs-404": ("git_head", r(404), r(200, "html"), ("no_issue", "html_not_a_file")),
    "env-html-vs-404": ("env", r(404), r(200, "html"), ("no_issue", "html_not_a_file")),
    "ftp-html-vs-404": ("ftp", r(404), r(200, "html"), ("issue", None)),
    "ftp-json-vs-404": ("ftp", r(404), r(200, "json"), ("issue", None)),
    # control is a 200 (a catch-all server)
    "git-same": ("git_head", r(200, "html"), r(200, "html"), ("no_issue", "same_as_fallback")),
    "env-same": ("env", r(200, "html"), r(200, "html"), ("no_issue", "same_as_fallback")),
    "git-same-plain": (
        "git_head", r(200, "plain"), r(200, "plain"), ("no_issue", "same_as_fallback"),
    ),
    "ftp-same": (
        "ftp", r(200, "html"), r(200, "html"),
        ("inconclusive", "indistinguishable_from_fallback"),
    ),
    "git-differs": ("git_head", r(200, "html"), r(200, "plain"), ("issue", None)),
    "env-differs": ("env", r(200, "html"), r(200, "octet"), ("issue", None)),
    "env-html-differs": ("env", r(200, "plain"), r(200, "html"), ("no_issue", "html_not_a_file")),
    "ftp-differs": ("ftp", r(200, "plain"), r(200, "html"), ("issue", None)),
    "env-absent-same": (
        "env", r(200, "absent"), r(200, "absent"), ("no_issue", "same_as_fallback"),
    ),
}  # fmt: skip


@pytest.mark.parametrize("name", TABLE)
def test_every_classification_row(name: str) -> None:
    path, control, response, expected = TABLE[name]
    got = ef.classify_path(path, control, response)  # type: ignore[arg-type]
    assert (got.name, got.outcome, got.reason) == (path, *expected)


@pytest.mark.parametrize(
    ("control", "usable"),
    [(r(200), True), (r(200, "absent"), True), (r(404), True), (r(410), True)]
    + [(r(s), False) for s in (100, 204, 206, 301, 302, 304, 400, 401, 403, 405, 429, 500, 503)],
)
def test_the_control_must_be_a_clean_200_or_404_or_410(
    control: ProbeResponse, usable: bool
) -> None:
    stopped = ef.control_stop(control)
    if usable:
        assert stopped is None
    else:
        assert stopped is not None
        assert (stopped.outcome, stopped.reason, stopped.paths) == (
            "inconclusive",
            "control_unusable",
            (),
        )


def _all(control: ProbeResponse, **by_path: ProbeResponse) -> ef.ExposedResult:
    base = {name: r(404) for name in PATHS} | by_path
    return ef.evaluate(control, base)  # type: ignore[arg-type]


def test_juice_shop_style_fallback_is_never_an_indicator() -> None:
    """The owner's hand check: three paths 200 text/html, the control the same."""
    result = _all(r(200), git_head=r(200), env=r(200), ftp=r(200))
    assert result.outcome == "inconclusive"
    assert [(p.name, p.outcome, p.reason) for p in result.paths] == [
        ("git_head", "no_issue", "same_as_fallback"),
        ("env", "no_issue", "same_as_fallback"),
        ("ftp", "inconclusive", "indistinguishable_from_fallback"),
    ]


def test_all_not_found_is_no_issue() -> None:
    result = _all(r(404))
    assert (result.outcome, result.reason) == ("no_issue", "not_found")


def test_one_indicated_path_makes_the_run_an_issue_even_if_another_is_inconclusive() -> None:
    result = _all(r(404), env=r(200, "plain"), ftp=r(500))
    assert (result.outcome, result.reason) == ("issue", None)
    assert [p.outcome for p in result.paths] == ["no_issue", "issue", "inconclusive"]


def test_evaluate_needs_exactly_the_three_paths() -> None:
    for missing in PATHS:
        bad = {name: r(404) for name in PATHS if name != missing}
        with pytest.raises(ValueError):
            ef.evaluate(r(404), bad)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        ef.evaluate(r(404), {**{n: r(404) for n in PATHS}, "other": r(404)})  # type: ignore[arg-type]


def test_evaluate_refuses_an_unusable_control() -> None:
    with pytest.raises(ValueError):
        _all(r(500))


def test_a_media_value_outside_the_closed_set_is_refused() -> None:
    with pytest.raises(ValueError):
        ef.classify_path("env", r(404), r(200, "text/html"))


# --- evidence ---


def _issue() -> ef.ExposedResult:
    return _all(r(404), git_head=r(200, "plain"), env=r(200, "plain"))


def test_the_excerpt_is_built_only_from_our_constants() -> None:
    evidence = ef.build_evidence(_issue())
    assert evidence.excerpt.split("\n") == [
        "/.git/HEAD: indicated",
        "/.env: indicated",
        "/ftp/: not_found",
    ]
    assert evidence.content_sha256 == hashlib.sha256(evidence.excerpt.encode()).hexdigest()


def test_the_excerpt_round_trips_through_the_parser() -> None:
    result = _issue()
    assert ef.parse_excerpt(ef.build_evidence(result).excerpt) == result.paths


@pytest.mark.parametrize(
    "text",
    [
        "",
        "/.env: indicated",
        "/.git/HEAD: indicated\n/.env: indicated",
        "/.env: indicated\n/.git/HEAD: indicated\n/ftp/: not_found",
        "/.git/HEAD: indicated\n/.env: indicated\n/ftp/: not_found\n",
        "/.git/HEAD: indicated\n/.env: indicated\n/ftp/: not_found\nx",
        "/.git/HEAD: indicated\n/.env: indicated\n/ftp/: made_up",
        "/.git/HEAD: indicated\n/.env: indicated\n/ftp/: indicated: x",
        "/.git/HEAD:  indicated\n/.env: indicated\n/ftp/: not_found",
        "/.git/HEAD: not_found\n/.env: not_found\n/ftp/: not_found",  # no indicator at all
        "/.git/HEAD: INDICATED\n/.env: indicated\n/ftp/: not_found",
        "/.git/HEAD: indicated\r\n/.env: indicated\r\n/ftp/: not_found",
    ],
)
def test_a_forged_or_unlisted_excerpt_does_not_parse_as_an_indicator(text: str) -> None:
    assert ef.parse_indicator_excerpt(text) is None


def test_the_indicator_parser_accepts_the_built_excerpt() -> None:
    assert ef.parse_indicator_excerpt(ef.build_evidence(_issue()).excerpt) is not None


def test_a_path_code_that_does_not_belong_to_the_path_is_refused() -> None:
    # git/env can never be "indistinguishable_from_fallback"; ftp can never be html_not_a_file
    for text in (
        "/.git/HEAD: indistinguishable_from_fallback\n/.env: indicated\n/ftp/: not_found",
        "/.git/HEAD: indicated\n/.env: indicated\n/ftp/: html_not_a_file",
        "/.git/HEAD: indicated\n/.env: indicated\n/ftp/: same_as_fallback",
    ):
        assert ef.parse_indicator_excerpt(text) is None


@pytest.mark.parametrize(
    "mutate",
    [
        lambda x: dataclasses.replace(x, outcome="no_issue"),
        lambda x: dataclasses.replace(x, reason="not_found"),
        lambda x: dataclasses.replace(x, paths=x.paths[:2]),
        lambda x: dataclasses.replace(x, paths=x.paths[::-1]),
        lambda x: dataclasses.replace(
            x, paths=(dataclasses.replace(x.paths[0], reason="made up"), *x.paths[1:])
        ),
        lambda x: dataclasses.replace(
            x, paths=(dataclasses.replace(x.paths[0], outcome="issue", reason="x"), *x.paths[1:])
        ),
    ],
)
def test_build_evidence_rejects_a_forged_result(mutate: object) -> None:
    forged = mutate(_issue())  # type: ignore[operator]
    with pytest.raises(ValueError):
        ef.build_evidence(forged)


def test_only_an_issue_has_evidence() -> None:
    for result in (_all(r(404)), _all(r(200), git_head=r(200), env=r(200), ftp=r(200))):
        with pytest.raises(ValueError):
            ef.build_evidence(result)


def test_the_run_reason_vocabulary_is_closed() -> None:
    assert set(ef.PATH_REASONS) == {
        "redirect_not_followed",
        "access_denied",
        "not_found",
        "method_not_supported",
        "server_error",
        "unexpected_status",
        "same_as_fallback",
        "indistinguishable_from_fallback",
        "html_not_a_file",
        "media_type_unrecognised",
    }
    assert "control_unusable" in ef.RUN_REASONS
