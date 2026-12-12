"""Matching of expected results (data/ground_truth/<repo>.json) against findings."""
from __future__ import annotations

import json
import os

GT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "ground_truth")


def load(repo: str) -> dict:
    with open(os.path.join(GT_DIR, f"{repo}.json"), encoding="utf-8") as fh:
        return json.load(fh)


def match(exp: dict, f: dict) -> bool:
    if exp["rule_id"] != f["rule_id"] or exp["file"] != f["file"]:
        return False
    if "symbol" in exp and exp["symbol"] != f["symbol"]:
        return False
    if "anchor" in exp and exp["anchor"].lower() != str(f["anchor"]).lower():
        return False
    if "line" in exp and exp["line"] != f["line"]:
        return False
    return True
