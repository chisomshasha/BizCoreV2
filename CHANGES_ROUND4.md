# CHANGES — Round 4: the "0.159" stock quantity

## The symptom

> Adding 159 units of stock does not display as 159 — a "0." appears in front of
> the number. Sales orders then fail with *insufficient stock*, because the
> stock level has become a decimal.

## The mechanism

Three things lined up, all in the stock-adjustment path:

1. **The Adjust Stock form was never cleared.** `adjustData` (quantity,
   warehouse, notes) was reset only *after a successful* adjustment. Closing
   the modal, or opening it for another product, kept whatever was there.
   A leftover `"0."` in the quantity field stayed in front of the next
   number the user typed: the field read `"0.159"`.

2. **`parseFloat()` reinterprets a malformed string instead of failing.**
   `parseFloat("0.159")` is `0.159` — so the client posted `0.159` and the
   server stored it as a genuine stock level. The quantity the user typed
   (159) was never the quantity that was sent.

3. **A counted unit could hold a fraction.** Nothing on the server objected to
   a level of 0.159 tins. Every stock check then compared `0.159` against the
   requested 159 and refused the sales order.

The same stale form also carried the **previous warehouse** forward, so the
stock could land in a branch the sales order was not looking at — the other
half of "the system cannot find stock".

Reproduced exactly:

```
stale "0."  +  typed "159"  ->  field "0.159"  ->  parseFloat -> 0.159
stale "."    +  typed "159"  ->  field ".159"   ->  parseFloat -> 0.159
stale "0"    +  typed "159"  ->  field "0159"   ->  parseFloat -> 159
```

## The fix

### Mobile client

| File | Change |
|---|---|
| `frontend/src/utils/quantity.ts` | **New.** `sanitizeQuantityText()`, `parseQuantity()`, `formatQuantity()`, `isCountedUnit()` — the number in the field is the number that is sent. |
| `frontend/app/(tabs)/inventory.tsx` | The form is reset every time it is opened and closed; the quantity field is sanitised as it is typed; a counted unit has no decimal separator (and the numeric keypad); the quantity is validated before it is posted; the new stock level is shown in the confirmation. |
| `frontend/src/components/ThemedComponents.tsx` | `Input`/`Button` accept a `testID`; `Input` accepts the `number-pad` keyboard. |

### API

| File | Change |
|---|---|
| `backend/server.py` | `_coerce_quantity()` accepts only unambiguous numbers (rejects text, NaN, Infinity, thousands separators are tolerated). |
| | `_requires_whole_units()` — a counted unit (`pcs`, `tin`, `carton`, …) cannot hold a fraction; measured units (`kg`, `litre`, …) still can. |
| | `_apply_stock_delta()` — **one** write path for every stock movement (adjust, GRN, purchase-order receipt, goods release, warehouse transfer, BOM production, offline sync). The stored level is always a number, a legacy text row heals itself, and the level can never go below zero. |
| | `POST /api/inventory/adjust` validates the quantity (422 for a non-number, a zero, or a fraction of a counted unit) and returns the new level. |
| | The GRN now records its movement in `stock_transactions` — it used to credit the stock without a ledger entry, which made the ledger useless as a source of truth. |
| | `POST /api/inventory/reconcile` — rebuilds a level from the movement ledger. Dry run by default. |
| | The "insufficient stock" messages now name the warehouse and show both numbers. |

## Repairing the levels that are already wrong

Rows that were written by the old bug hold a decimal (or text) level. The
startup repair now rebuilds text rows from the ledger, and the reconcile
endpoint rebuilds the rest:

```
# 1. see what is wrong (nothing is written)
POST /api/inventory/reconcile            {"apply": false}

# 2. rebuild the rows that are demonstrably corrupt
POST /api/inventory/reconcile            {"apply": true}
```

A row is only rewritten when the ledger proves what the level should be: the
level is the sum of every movement recorded for that product in that
warehouse. A row without any movement history is reported and left alone —
the server never invents stock.

## Tests

| Test | Covers |
|---|---|
| `frontend/__tests__/quantity.test.tsx` | The helpers: a typed 159 can never become 0.159. |
| `frontend/__tests__/stock-adjustment.test.tsx` | The screen: the form starts empty, and the payload is the number that was typed. |
| `backend/test_quantity_logic.py` | The shipped helpers (read straight out of `server.py`): coercion, counted units, corruption detection, the single write path. |
| `backend/test_stock_quantity.py` | The API end to end: a fraction is refused for a counted unit, a level is never text, and a corrupted level is rebuilt from the ledger so the sales order can be created. |
