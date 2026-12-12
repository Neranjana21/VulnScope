"""Exposed-files and listing indicator (ADR-0019). Pure and read-only.

The input per request is a status and one media class from a closed set: no header value,
length or body reaches this package. A path is an indicator only if it answered 200, that
answer is distinct from the answer to a control request for an unknown path, and (for the
two dotfile paths) it is not an HTML page and its media class is a recognised one (a
missing or unknown Content-Type is inconclusive, never an indicator). Anything else is
"not indicated" or "inconclusive" with a reason from a closed set. It never claims the
application is safe, and it never says the contents were read: they were not retrieved.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Literal, get_args

from vulnscope.validate.types import MediaType, Outcome, ProbeResponse, RedactedEvidence

PathName = Literal["git_head", "env", "ftp"]
PATH_NAMES: tuple[PathName, ...] = get_args(PathName)
# The only path texts that exist. The sender holds the same texts as its own constants.
PATH_TEXT: Final[Mapping[str, str]] = {"git_head": "/.git/HEAD", "env": "/.env", "ftp": "/ftp/"}

PathReason = Literal[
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
]
PATH_REASONS: tuple[PathReason, ...] = get_args(PathReason)
ExposedReason = Literal[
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
    "control_unusable",
]
RUN_REASONS: tuple[ExposedReason, ...] = get_args(ExposedReason)

_NO_ISSUE: Final = frozenset({"access_denied", "not_found", "same_as_fallback", "html_not_a_file"})
# Fail closed: a 200 is an indicator only if its media class is a recognised one that differs
# from the control. A missing or unrecognised Content-Type is never enough on its own.
_FILE_MEDIA: Final = frozenset({"plain", "octet", "json"})
_LISTING_MEDIA: Final = frozenset({"html", "plain", "octet", "json"})
_MEDIA: Final = frozenset(get_args(MediaType))
_INDICATED: Final = "indicated"
_REJECTED: Final = "check result is outside the closed vocabulary"
_BAD_INPUT: Final = "input is outside the closed vocabulary"


@dataclass(frozen=True)
class PathResult:
    """``outcome`` ``issue`` has no reason; every other result has one."""

    name: PathName
    outcome: Outcome
    reason: PathReason | None


@dataclass(frozen=True)
class ExposedResult:
    """Run result. ``paths`` is empty only for ``control_unusable``."""

    outcome: Outcome
    reason: ExposedReason | None
    paths: tuple[PathResult, ...]


def _checked(response: ProbeResponse) -> ProbeResponse:
    if (
        not isinstance(response, ProbeResponse)
        or type(response.status) is not int
        or response.media not in _MEDIA
    ):
        raise ValueError(_BAD_INPUT)
    return response


def control_stop(control: ProbeResponse) -> ExposedResult | None:
    """None only for a clean 200, 404 or 410 control: only then may a path be requested."""
    if _checked(control).status in (200, 404, 410):
        return None
    return ExposedResult("inconclusive", "control_unusable", ())


def _non_200(status: int) -> PathReason:
    if 300 <= status < 400:
        return "redirect_not_followed"
    if status in (401, 403):
        return "access_denied"
    if status in (404, 410):
        return "not_found"
    if status in (405, 501):
        return "method_not_supported"
    if 500 <= status < 600:
        return "server_error"
    return "unexpected_status"


def classify_path(name: PathName, control: ProbeResponse, response: ProbeResponse) -> PathResult:
    if name not in PATH_NAMES:
        raise ValueError(_BAD_INPUT)
    _checked(control)
    if _checked(response).status != 200:
        reason = _non_200(response.status)
        return PathResult(name, _outcome_of(reason), reason)
    twin = control.status == 200 and control.media == response.media
    if twin:
        if name == "ftp":
            return PathResult(name, "inconclusive", "indistinguishable_from_fallback")
        return PathResult(name, "no_issue", "same_as_fallback")
    if name != "ftp" and response.media == "html":
        return PathResult(name, "no_issue", "html_not_a_file")
    recognised = _LISTING_MEDIA if name == "ftp" else _FILE_MEDIA
    if response.media not in recognised:
        return PathResult(name, "inconclusive", "media_type_unrecognised")
    return PathResult(name, "issue", None)


def _outcome_of(reason: PathReason) -> Outcome:
    return "no_issue" if reason in _NO_ISSUE else "inconclusive"


def _path_valid(item: PathResult) -> bool:
    if item.outcome == "issue":
        return item.reason is None
    if item.reason not in PATH_REASONS or item.outcome != _outcome_of(item.reason):
        return False
    # git/env can never be "indistinguishable"; ftp can never be html_not_a_file or "same".
    if item.name == "ftp":
        return item.reason not in ("html_not_a_file", "same_as_fallback")
    return item.reason != "indistinguishable_from_fallback"


def _derive(paths: tuple[PathResult, ...]) -> tuple[Outcome, ExposedReason | None]:
    for wanted in ("issue", "inconclusive", "no_issue"):
        for item in paths:
            if item.outcome == wanted:
                return item.outcome, item.reason
    raise ValueError(_REJECTED)  # unreachable for three valid paths


def evaluate(control: ProbeResponse, by_path: Mapping[PathName, ProbeResponse]) -> ExposedResult:
    """The control must already be usable (``control_stop`` is None) and every path present."""
    if control_stop(control) is not None or set(by_path) != set(PATH_NAMES):
        raise ValueError(_BAD_INPUT)
    paths = tuple(classify_path(name, control, by_path[name]) for name in PATH_NAMES)
    outcome, reason = _derive(paths)
    return ExposedResult(outcome, reason, paths)


def _line(item: PathResult) -> str:
    return f"{PATH_TEXT[item.name]}: {_INDICATED if item.outcome == 'issue' else item.reason}"


def _consistent(result: ExposedResult) -> bool:
    if not isinstance(result.paths, tuple) or len(result.paths) != len(PATH_NAMES):
        return False
    for name, item in zip(PATH_NAMES, result.paths, strict=True):
        if not isinstance(item, PathResult) or item.name != name or not _path_valid(item):
            return False
    return (result.outcome, result.reason) == _derive(result.paths)


def build_evidence(result: ExposedResult) -> RedactedEvidence:
    """Only an indicator has evidence; its excerpt is built from constants of this module."""
    if not _consistent(result) or result.outcome != "issue":
        raise ValueError(_REJECTED)
    excerpt = "\n".join(_line(item) for item in result.paths)
    return RedactedEvidence(
        excerpt=excerpt, content_sha256=hashlib.sha256(excerpt.encode("utf-8")).hexdigest()
    )


def parse_excerpt(text: str) -> tuple[PathResult, ...] | None:
    """The three path results an excerpt states, or None unless it is exactly the text
    ``build_evidence`` writes for a consistent result."""
    lines = text.split("\n")
    if len(lines) != len(PATH_NAMES):
        return None
    found: list[PathResult] = []
    for name, line in zip(PATH_NAMES, lines, strict=True):
        prefix = PATH_TEXT[name] + ": "
        if not line.startswith(prefix):
            return None
        word = line[len(prefix) :]
        if word == _INDICATED:
            item = PathResult(name, "issue", None)
        elif word in PATH_REASONS:
            reason: PathReason = word  # type: ignore[assignment]
            item = PathResult(name, _outcome_of(reason), reason)
        else:
            return None
        if not _path_valid(item):
            return None
        found.append(item)
    return tuple(found)


def parse_indicator_excerpt(text: str) -> tuple[PathResult, ...] | None:
    """As ``parse_excerpt``, and at least one path must be indicated."""
    parsed = parse_excerpt(text)
    if parsed is None or not any(item.outcome == "issue" for item in parsed):
        return None
    return parsed
