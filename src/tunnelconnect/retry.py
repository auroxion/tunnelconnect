"""Coming back after a drop, without a person watching at 3am.

An unstable config used to mean a red disc and a human getting up to check it.
This is the policy for coming back on its own: how long to wait between
attempts, and which failures are worth waiting for at all.

It retries for as long as the app is connected to the idea, which is what the
mobile clients behind this kind of profile do: there is no give-up timer. The
backoff is what keeps that from being a spin - never sooner than
:data:`MIN_DELAY_SECONDS`, never later than the last entry of
:data:`BACKOFF_SECONDS` - and the kill switch stays up throughout, so a retry
window never leaks.

The one thing it will not do is retry a failure a retry cannot fix: a config the
server rejects, a core that is not installed, a profile that is not there.
Trying all night at those is not resilience, it is a machine with no internet
and no explanation.
"""

from __future__ import annotations

import random

#: The delay before each attempt, in order. The last value repeats, forever.
BACKOFF_SECONDS: tuple[float, ...] = (2.0, 5.0, 15.0, 30.0, 60.0)

#: No attempt starts sooner than this, however fast the failure came back, so a
#: failure that is instant cannot turn into a spin.
MIN_DELAY_SECONDS = 2.0

#: How far either way a delay may move, so two machines on the same profile do
#: not retry in step and hammer a server together.
JITTER_FRACTION = 0.2

#: After this many failed rounds the window stops being coy: it says that the
#: internet stays blocked until the tunnel comes up or the person disconnects,
#: and puts Disconnect in front of them.
PLAIN_WARNING_AFTER = 3

#: Short labels from ``classify_failure`` that another attempt cannot fix.
PERMANENT = frozenset({
    "needs a core",
    "bad config",
    "password rejected",
    "needs wintun",
    "no TUN device",
    "kill switch",
    "needs elevation",
    "no profile",
})

#: Words in the reason line that mean the server has decided, not the network.
#: A retry with the same profile would be rejected the same way, so these stop
#: the loop instead of feeding it. An auth rejection is included on purpose: the
#: credentials are what is wrong, and no amount of waiting changes them.
PERMANENT_MARKERS = (
    "expired",
    "unauthorized",
    "unauthorised",
    "forbidden",
    "403",
    "401",
    "invalid user",
    "invalid uuid",
    "authentication",
    "not authorised",
    "not authorized",
    "no such user",
    "account disabled",
    "quota exceeded",
)


def base_delay(attempt: int) -> float:
    """The unjittered delay before ``attempt``, counting the first retry as 1."""
    index = max(0, attempt - 1)
    if index >= len(BACKOFF_SECONDS):
        return BACKOFF_SECONDS[-1]
    return BACKOFF_SECONDS[index]


def delay_for(attempt: int, roll: float | None = None) -> float:
    """The delay before ``attempt``, jittered and never under the minimum.

    ``roll`` is a value in [0, 1) from the caller's random source; tests pass one
    so a schedule can be pinned.
    """
    if roll is None:
        roll = random.random()
    factor = 1.0 - JITTER_FRACTION + (2.0 * JITTER_FRACTION * roll)
    return max(MIN_DELAY_SECONDS, base_delay(attempt) * factor)


def worth_retrying(short: str, reason: str = "") -> bool:
    """Whether another attempt could plausibly succeed.

    A retry fixes a network that wobbled: a timeout, a refused connection, a
    name that did not resolve, a tunnel that stopped passing traffic, a helper
    that died. It cannot fix what the server or the machine has decided: an
    expired or rejected config, a core that is not installed, a profile that is
    not there. Those are told apart by the failure's own label first and its
    words second, and are reported once instead of being retried.
    """
    if (short or "").strip().lower() in {label.lower() for label in PERMANENT}:
        return False
    lowered = (reason or "").lower()
    return not any(marker in lowered for marker in PERMANENT_MARKERS)


def says_plainly(attempt: int) -> bool:
    """Whether the window should spell out the cost of still retrying."""
    return attempt >= PLAIN_WARNING_AFTER
