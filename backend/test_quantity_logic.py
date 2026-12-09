"""Stock-quantity logic, tested straight from the shipped source.

The helper functions live inside the FastAPI module, which needs a database
and a web stack to import. These tests read server.py, pull out the pure
helpers and run them against a small in-memory stock table, so the code that
ships is the code that is under test - no copy, no duplication.
"""
import ast
import asyncio
import math
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

SERVER = Path(__file__).parent / "server.py"

WANTED = {
    "_coerce_quantity",
    "_num",
    "_requires_whole_units",
    "_stock_row_defect",
    "_apply_stock_delta",
}


class _HTTPException(Exception):
    """Stand-in for fastapi.HTTPException (fastapi is not installed here)."""

    def __init__(self, status_code: int = 500, detail: str = ""):
        self.status_code = status_code
        self.detail = detail
        super().__init__(detail)


def _load_helpers():
    tree = ast.parse(SERVER.read_text())
    ns: Dict[str, Any] = {
        "math": math,
        "uuid": uuid,
        "datetime": datetime,
        "timezone": timezone,
        "Any": Any,
        "Dict": Dict,
        "Optional": Optional,
        "HTTPException": _HTTPException,
    }
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in WANTED:
            exec(compile(ast.Module([node], []), str(SERVER), "exec"), ns)
        elif isinstance(node, ast.Assign) and any(
            getattr(t, "id", "") == "_COUNTED_UNITS" for t in node.targets
        ):
            exec(compile(ast.Module([node], []), str(SERVER), "exec"), ns)
    missing = WANTED - set(ns)
    assert not missing, f"helpers missing from server.py: {missing}"
    return ns


HELPERS = _load_helpers()


# ── a tiny in-memory stock table ─────────────────────────────────────────────
class _Row(dict):
    pass


class _Collection:
    def __init__(self, rows=None):
        self.rows = rows or []

    async def find_one(self, query, _projection=None):
        for row in self.rows:
            if all(row.get(k) == v for k, v in query.items()):
                return row
        return None

    async def update_one(self, query, update):
        row = await self.find_one(query)
        if row is None:
            return
        row.update(update.get("$set", {}))

    async def insert_one(self, doc):
        self.rows.append(_Row(doc))


class _DB:
    def __init__(self, rows=None):
        self.inventory_stock = _Collection(rows)


# ── coercion ─────────────────────────────────────────────────────────────────
def test_coerce_quantity_accepts_only_real_numbers():
    coerce = HELPERS["_coerce_quantity"]
    assert coerce(159) == 159.0
    assert coerce(159.0) == 159.0
    assert coerce("159") == 159.0
    assert coerce(" 1,234 ") == 1234.0
    assert coerce(0.159) == 0.159

    assert coerce(None) is None
    assert coerce("") is None
    assert coerce("abc") is None
    assert coerce(True) is None
    assert coerce(float("nan")) is None
    assert coerce(float("inf")) is None


def test_num_still_defaults_instead_of_raising():
    num = HELPERS["_num"]
    assert num("500") == 500.0
    assert num("rubbish", 7.0) == 7.0
    assert num(None) == 0.0


# ── counted units ────────────────────────────────────────────────────────────
def test_counted_units_need_whole_numbers():
    whole = HELPERS["_requires_whole_units"]
    assert whole("pcs") is True
    assert whole("Tin") is True
    assert whole("carton") is True
    assert whole("kg") is False
    assert whole("litre") is False
    assert whole(None) is False


# ── corruption detection ─────────────────────────────────────────────────────
def test_a_fractional_level_for_a_counted_unit_is_a_defect():
    defect = HELPERS["_stock_row_defect"]
    assert defect({"quantity": 0.159}, "tin")
    assert defect({"quantity": "159"}, "tin")
    assert defect({"quantity": -1}, "tin")
    assert defect({"quantity": "nonsense"}, "tin")
    assert defect({"quantity": 159}, "tin") is None
    assert defect({"quantity": 159.5}, "kg") is None


# ── the single write path ────────────────────────────────────────────────────
def test_apply_stock_delta_always_stores_a_number():
    db = _DB([_Row({"stock_id": "s1", "product_id": "p1",
                    "warehouse_id": "wh1", "quantity": 15})])
    level = asyncio.run(HELPERS["_apply_stock_delta"](db, "p1", "wh1", 159))
    assert level == 174
    assert db.inventory_stock.rows[0]["quantity"] == 174
    assert isinstance(db.inventory_stock.rows[0]["quantity"], (int, float))


def test_apply_stock_delta_heals_a_text_row():
    db = _DB([_Row({"stock_id": "s1", "product_id": "p1",
                    "warehouse_id": "wh1", "quantity": "15"})])
    level = asyncio.run(HELPERS["_apply_stock_delta"](db, "p1", "wh1", 159))
    assert level == 174
    assert db.inventory_stock.rows[0]["quantity"] == 174


def test_apply_stock_delta_refuses_to_go_below_zero():
    db = _DB([_Row({"stock_id": "s1", "product_id": "p1",
                    "warehouse_id": "wh1", "quantity": 10})])
    with pytest.raises(_HTTPException) as excinfo:
        asyncio.run(HELPERS["_apply_stock_delta"](db, "p1", "wh1", -50))
    assert excinfo.value.status_code == 400
    assert db.inventory_stock.rows[0]["quantity"] == 10


def test_apply_stock_delta_creates_the_row_when_it_is_missing():
    db = _DB()
    level = asyncio.run(HELPERS["_apply_stock_delta"](db, "p1", "wh1", 159))
    assert level == 159
    row = db.inventory_stock.rows[0]
    assert row["quantity"] == 159
    assert row["stock_id"].startswith("stock_")


def test_the_old_bug_cannot_come_back():
    """A text level must never turn an adjustment into a concatenation."""
    db = _DB([_Row({"stock_id": "s1", "product_id": "p1",
                    "warehouse_id": "wh1", "quantity": "0."})])
    level = asyncio.run(HELPERS["_apply_stock_delta"](db, "p1", "wh1", 159))
    assert level == 159
    assert db.inventory_stock.rows[0]["quantity"] == 159
