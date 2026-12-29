"""Describe errors in logs without repeating database error text.

That text can hold SQL, row values and connection details. An error that wraps
or follows a database error would also print it in a traceback.
"""

from collections.abc import Iterator
from logging import Logger
from pathlib import Path
from traceback import walk_tb

import psycopg
from sqlalchemy.exc import SQLAlchemyError

_SOURCE = Path(__file__).parents[1]


def _error_chain(error: BaseException) -> Iterator[BaseException]:
    """Yield the errors that a traceback of this one would print."""
    link: BaseException | None = error
    seen: set[int] = set()
    while link is not None and id(link) not in seen:
        seen.add(id(link))
        yield link
        link = link.__cause__ or (None if link.__suppress_context__ else link.__context__)


def _location(error: BaseException) -> str:
    """Return the innermost application file and line that the error passed through."""
    location = ""
    for frame, line in walk_tb(error.__traceback__):
        path = Path(frame.f_code.co_filename)
        if path.is_relative_to(_SOURCE):
            location = f" at {path.relative_to(_SOURCE.parent)}:{line}"
    return location


def is_database_error(error: BaseException) -> bool:
    """Whether a traceback of this error would include a database error."""
    return any(isinstance(link, (SQLAlchemyError, psycopg.Error)) for link in _error_chain(error))


def describe_error(error: BaseException) -> str:
    """Name each error in the chain by type and location only."""
    return " from ".join(type(link).__name__ + _location(link) for link in _error_chain(error))


def error_text(error: BaseException) -> str:
    """Return the error message, or only types and locations for a database error."""
    return describe_error(error) if is_database_error(error) else str(error)


def log_exception(logger: Logger, message: str, error: BaseException) -> None:
    """Log an error with its traceback, unless that would print database error text."""
    logger.error(
        "%s: %s",
        message,
        error_text(error),
        exc_info=None if is_database_error(error) else error,
        stacklevel=2,
    )
