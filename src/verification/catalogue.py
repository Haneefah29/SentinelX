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
}

# The characters whose unencoded reflection we look for.
PROBE_SPECIAL_CHARACTERS = "\"'<>"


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
