"""STEP 1 DEVELOPMENT PATH: no gateway, no worker, not the security boundary.

ADR-0014: the one lab app target besides our own stub. It is a sealed marker with no
state. The sender compares it by identity and takes the port from the constant below,
never from the object, the command line, the environment, a file or the database.

The port cannot identify the application: whatever listens on it receives the request.
"""

from __future__ import annotations

from typing import Final

JUICE_SHOP_PORT: Final = 3000


class LabTarget:
    """Only the object ``JUICE_SHOP`` is accepted; any other instance is refused."""

    __slots__ = ()


JUICE_SHOP: Final = LabTarget()


class RequestShape:
    """ADR-0016: which fixed request to send. A sealed marker with no state: the sender
    compares it by identity and takes the method and path from its own constants, never
    from the object. Only the three objects below are accepted."""

    __slots__ = ()


HEAD_ROOT: Final = RequestShape()  # HEAD / (both targets)
SQL_CONTROL: Final = RequestShape()  # the harmless control GET (JUICE_SHOP only)
SQL_PROBE: Final = RequestShape()  # the one fixed probe GET (JUICE_SHOP only)

# ADR-0019: the four HEAD requests of the exposed-files indicator (JUICE_SHOP only). The path
# texts are constants of the sender; no object here carries a path or a method.
FILE_CONTROL: Final = RequestShape()  # HEAD of one unknown path, always first
FILE_GIT_HEAD: Final = RequestShape()
FILE_ENV: Final = RequestShape()
FILE_FTP: Final = RequestShape()
FILE_SHAPES: Final = (FILE_CONTROL, FILE_GIT_HEAD, FILE_ENV, FILE_FTP)  # identity use only
