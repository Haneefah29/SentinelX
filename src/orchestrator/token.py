"""AssessmentToken: proof that an HTTP client belongs to a live assessment.

Why a token? `SafeHttpClient` must only exist inside an assessment opened by
the NetworkGate, because that is what guarantees one budget and one shared
concurrency limit per assessment. Python cannot make a constructor private,
so the client instead demands a token, and checks it on every request.

What makes the token hard to forge in ordinary code:

* Validity is decided by the ISSUER, not by the token's own fields:
  `is_valid()` asks the gate "is this exact object your live token?"
  (an identity check). A token built by hand, even one pointing at the real
  gate with the right ids, is not that object, so it is invalid.
* Copying, deep-copying and pickling are refused, so a valid token cannot be
  duplicated into a second "valid-looking" object.
* When the assessment ends the gate forgets the token, so it becomes
  invalid permanently. A closed token never becomes valid again.

(Code that deliberately reaches into the gate's private attributes could
still cheat; tests/test_network_boundary.py scans the source for that.)

This module deliberately knows nothing about the gate class, so the HTTP
client can import it without creating an import cycle.
"""

import asyncio


class AssessmentToken:
    __slots__ = ("assessment_id", "target_id", "_issuer", "_loop", "__weakref__")

    def __init__(self, issuer, assessment_id: str, target_id: str, loop: asyncio.AbstractEventLoop):
        self.assessment_id = assessment_id
        self.target_id = target_id
        self._issuer = issuer  # must provide `_has_issued(token) -> bool`
        self._loop = loop

    @property
    def loop(self) -> asyncio.AbstractEventLoop:
        """The event loop that owns this assessment."""
        return self._loop

    def is_valid(self) -> bool:
        """True only while the issuing gate holds THIS object as its live token."""
        check = getattr(self._issuer, "_has_issued", None)
        return bool(check is not None and check(self))

    def __repr__(self) -> str:
        return f"AssessmentToken(assessment_id={self.assessment_id!r}, valid={self.is_valid()})"

    # -- no duplicates ------------------------------------------------------
    def __copy__(self):
        raise TypeError("AssessmentToken cannot be copied.")

    def __deepcopy__(self, memo):
        raise TypeError("AssessmentToken cannot be copied.")

    def __reduce__(self):
        raise TypeError("AssessmentToken cannot be pickled.")
