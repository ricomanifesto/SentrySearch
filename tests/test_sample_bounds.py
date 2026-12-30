import pytest

from src.core.sample_bounds import half_width


def test_two_sided_half_width_matches_hoeffding_pins():
    assert half_width(20, 0.05) == pytest.approx(0.304, abs=0.001)


def test_half_width_rejects_empty_samples():
    with pytest.raises(ValueError):
        half_width(0, 0.05)
