import pytest
from pricing import apply_discount, calculate_subtotal, is_free_shipping


def test_calculate_subtotal():
    assert calculate_subtotal([10.0, 20.5, 4.5]) == 35.0
    assert calculate_subtotal([]) == 0


def test_apply_discount_normal():
    assert apply_discount(100.0, 10.0) == 90.0
    assert apply_discount(50.0, 0.0) == 50.0


def test_apply_discount_negative_amount():
    with pytest.raises(ValueError):
        apply_discount(-5.0, 10.0)


def test_apply_discount_invalid_percent():
    with pytest.raises(ValueError):
        apply_discount(100.0, 120.0)


def test_is_free_shipping_boundary():
    assert is_free_shipping(50.0, 50.0) is True
    assert is_free_shipping(49.99, 50.0) is False
