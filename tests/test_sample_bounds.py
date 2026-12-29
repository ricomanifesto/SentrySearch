import pytest

from src.core.sample_bounds import half_width


@pytest.mark.parametrize(
    ("n", "expected"),
    [(20, 0.304)],
)
def test_two_sided_half_width_matches_hoeffding_pins(n, expected):
    assert half_width(n, 0.05) == pytest.approx(expected, abs=0.001)


@pytest.mark.parametrize("n", [0])
def test_half_width_rejects_empty_samples(n):
    with pytest.raises(ValueError):
        half_width(n, 0.05)
