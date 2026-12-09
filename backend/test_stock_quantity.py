"""Stock quantity integrity — the "0.159" regression.

An adjustment of 159 used to be stored as 0.159: the mobile client sent
whatever `parseFloat()` made of the text in the field, and the Adjust Stock
form kept a stale "0." in front of the number the user typed. The decimal
level then failed every stock check ("available 0.159" against a request for
159) and the sales order could not be created.

These tests lock the fix in:
  * the number that was sent is the number that is stored,
  * a counted unit (tin, pcs...) cannot hold a fraction,
  * a measured unit (kg, litre...) still can,
  * a level corrupted by the old bug is rebuilt from the movement ledger.
"""
import pytest

from acceptance_base import hdr, ok  # noqa: E402


def _make_product(world, sku, name, unit):
    body = ok(world["c"].post("/api/products", headers=hdr(world, "sa"), json={
        "sku": sku, "name": name, "category": "packaging", "unit": unit,
        "cost_price": 10.0, "selling_price": 20.0, "reorder_level": 5}))
    return body["product_id"]


def _level(world, product_id, warehouse_id="wh_lagos"):
    rows = [x for x in ok(world["c"].get("/api/inventory", headers=hdr(world, "sa")))
            if x["product_id"] == product_id and x["warehouse_id"] == warehouse_id]
    return rows[0]["quantity"] if rows else None


def _sync_db(world):
    """The synchronous view of the mock database, for writing test fixtures."""
    srv = world["srv"]
    client = getattr(srv.client, "_AsyncMongoMockClient__client", None)
    if client is not None:
        return client["bizcore_acceptance"]
    return world["db"]


def _adjust(world, product_id, quantity, warehouse_id="wh_lagos"):
    return world["c"].post("/api/inventory/adjust", headers=hdr(world, "sa"), json={
        "product_id": product_id, "warehouse_id": warehouse_id,
        "type": "adjustment", "quantity": quantity})


def test_adjustment_stores_the_number_that_was_sent(world):
    product_id = _make_product(world, "QA-TIN-001", "QA Tin", "tin")

    r = _adjust(world, product_id, 159)
    body = ok(r)
    assert body["quantity"] == 159, body

    level = _level(world, product_id)
    assert level == 159, f"the level must be the number that was sent: {level}"
    assert isinstance(level, (int, float)), f"a level is never text: {level!r}"


def test_counted_unit_refuses_a_fraction(world):
    product_id = _make_product(world, "QA-TIN-002", "QA Tin Two", "tin")
    ok(_adjust(world, product_id, 159))
    before = _level(world, product_id)

    r = _adjust(world, product_id, 0.159)
    assert r.status_code == 422, r.text
    assert "whole number" in r.json()["detail"], r.text
    assert _level(world, product_id) == before, "a refused adjustment must not move the level"


def test_measured_unit_still_accepts_a_fraction(world):
    product_id = _make_product(world, "QA-KG-001", "QA Tomatoes", "kg")
    ok(_adjust(world, product_id, 10))
    before = _level(world, product_id)

    ok(_adjust(world, product_id, 0.159))
    assert _level(world, product_id) == before + 0.159


def test_a_corrupted_level_is_rebuilt_from_the_ledger(world):
    product_id = _make_product(world, "QA-TIN-003", "QA Tin Three", "tin")
    ok(_adjust(world, product_id, 159))

    # Reproduce the old corruption: the row says 0.159 while the ledger
    # (the sum of every movement) says 159.
    _sync_db(world).inventory_stock.update_one(
        {"product_id": product_id, "warehouse_id": "wh_lagos"},
        {"$set": {"quantity": 0.159}})
    assert _level(world, product_id) == 0.159

    # A sales order cannot be created against that level.
    r = world["c"].post("/api/agent-quotations", headers=hdr(world, "rep"), json={
        "items": [{"product_id": product_id, "quantity": 10, "unit_price": 20.0}]})
    assert r.status_code == 400, r.text
    assert "available 0.159" in r.json()["detail"], r.text

    # The dry run reports the row without touching it.
    report = ok(world["c"].post("/api/inventory/reconcile", headers=hdr(world, "sa"),
                                json={"product_id": product_id}))
    assert report["applied"] is False
    row = next(r for r in report["rows"] if r["product_id"] == product_id)
    assert row["stored"] == 0.159, row
    assert row["ledger_total"] == 159, row
    assert "fractional" in (row["defect"] or ""), row
    assert _level(world, product_id) == 0.159, "a dry run must not change anything"

    # Applying rebuilds the level from the ledger.
    report = ok(world["c"].post("/api/inventory/reconcile", headers=hdr(world, "sa"),
                                json={"product_id": product_id, "apply": True}))
    assert report["rebuilt"] == 1, report
    assert _level(world, product_id) == 159

    # And the sales order now finds the stock.
    r = world["c"].post("/api/agent-quotations", headers=hdr(world, "rep"), json={
        "items": [{"product_id": product_id, "quantity": 10, "unit_price": 20.0}]})
    assert r.status_code == 200, r.text


def test_a_level_is_never_stored_as_text(world):
    product_id = _make_product(world, "QA-TIN-004", "QA Tin Four", "tin")
    ok(_adjust(world, product_id, 159))

    stored = _sync_db(world).inventory_stock.find_one(
        {"product_id": product_id, "warehouse_id": "wh_lagos"})
    assert isinstance(stored["quantity"], (int, float)), stored
    assert stored["quantity"] == 159, stored


def test_reconcile_needs_the_inventory_permission(world):
    r = world["c"].post("/api/inventory/reconcile", headers=hdr(world, "viewer"),
                        json={"apply": True})
    assert r.status_code == 403, r.text
