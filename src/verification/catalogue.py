"""Fixed, code-defined verification catalogue.

The observation chooses NOTHING here: not the method, not the payload, not
the expected result. A category maps to exactly one method name, and each
method generates its own probes from a cryptographic random source.

Payloads are inert: letters, digits and the four characters " ' < > whose
encoding (or lack of it) is what we want to observe. No script, no event
handlers, no tags, nothing executable.
"""

import secrets
from dataclasses import dataclass

from src.verification.models import Category

# Category -> the ONE verification method that handles it.
METHOD_FOR_CATEGORY: dict[Category, str] = {
    Category.REFLECTED_INPUT: "reflected_input",
    Category.SQL_ERROR: "sql_error",
}

# The characters whose unencoded reflection we look for.
PROBE_SPECIAL_CHARACTERS = "\"'<>"

# The ONLY characters the SQL error probe appends to its inert marker. A lone
# single quote breaks an unparameterised string literal; a doubled quote is a
# VALID escaped quote (the control, which a correct query handles cleanly).
# There are deliberately NO SQL keywords, comments (-- /* */), semicolons,
# UNION, boolean logic or time functions: nothing that reads data, enumerates,
# or changes state.
SQL_PROBE_QUOTE = "'"
SQL_CONTROL_QUOTES = "''"


@dataclass(frozen=True)
class ReflectionProbe:
    """One unique probe: "<prefix>\"'<><suffix>".

    prefix/suffix are unpredictable markers (2 letters + 16 random hex). The
    full payload must appear EXACTLY in a response for an unencoded
    reflection; the prefix alone shows the input came back in some form.
    """

    prefix: str
    suffix: str

    @property
    def payload(self) -> str:
        return f"{self.prefix}{PROBE_SPECIAL_CHARACTERS}{self.suffix}"


def new_reflection_probe() -> ReflectionProbe:
    """A fresh probe from `secrets` (not `random`): unguessable by a target."""
    return ReflectionProbe(prefix="sx" + secrets.token_hex(8), suffix="xs" + secrets.token_hex(8))


@dataclass(frozen=True)
class SqlErrorProbe:
    """One unguessable marker and the three inert values built from it."""

    marker: str  # "sx" + 16 random hex

    @property
    def baseline(self) -> str:  # a plain, harmless value (no quote)
        return self.marker

    @property
    def probe(self) -> str:  # marker + a single quote (may break a SQL string)
        return self.marker + SQL_PROBE_QUOTE

    @property
    def control(self) -> str:  # marker + a VALID doubled quote (should stay clean)
        return self.marker + SQL_CONTROL_QUOTES


def new_sql_error_probe() -> SqlErrorProbe:
    return SqlErrorProbe(marker="sx" + secrets.token_hex(8))
