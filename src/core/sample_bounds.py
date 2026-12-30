"""Distribution-free sample-size bounds for bounded scores."""

from __future__ import annotations

import math


def half_width(n: int, delta: float) -> float:
    """Return the Hoeffding half-width for a mean of ``n`` values in [0, 1].

    With probability at least ``1 - delta`` the sample mean lies within the
    returned distance of the true mean.
    Rescale by the score range to express the width in native units.
    """

    if n < 1:
        raise ValueError("n must be at least 1")
    if not 0 < delta < 1:
        raise ValueError("delta must be strictly between 0 and 1")
    return math.sqrt(math.log(2 / delta) / (2 * n))
