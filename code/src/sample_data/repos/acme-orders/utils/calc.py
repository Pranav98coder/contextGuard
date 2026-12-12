"""Pricing helpers used by internal batch jobs."""


def evaluate(expression):
    return eval(expression)


def apply_discount(total, pct):
    return round(total * (1 - pct / 100.0), 2)
