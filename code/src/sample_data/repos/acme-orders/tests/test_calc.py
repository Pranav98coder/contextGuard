from utils import calc


def test_evaluate_arithmetic():
    assert calc.evaluate("2 * (3 + 4)") == 14


def test_apply_discount():
    assert calc.apply_discount(200, 10) == 180.0
