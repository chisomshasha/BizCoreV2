/**
 * Stock-quantity helpers.
 *
 * The stock adjustment field is a free-text input, and it used to be piped
 * straight into `parseFloat()`. `parseFloat()` does not reject a malformed
 * value - it reinterprets it: "0.159" becomes 0.159 and ".159" becomes 0.159.
 *
 * Combined with a form that was never cleared between adjustments, a leftover
 * "0." stayed in the field and the next number was appended to it: a user who
 * typed 159 stored 0.159. That decimal stock level then failed every
 * sales-order stock check ("available 0.159" against a request for 159) and
 * the stock landed in the warehouse that was still selected from the previous
 * adjustment.
 *
 * These helpers keep the text in the field and the number in the database in
 * step:
 *   - `sanitizeQuantityText` keeps only what can be part of a number,
 *   - `parseQuantity` refuses anything that is not a number,
 *   - `formatQuantity` renders a level without float noise.
 */

/**
 * Units that are counted rather than measured. A stock level of 0.159 tins is
 * not a number the business can act on. Keep in step with the backend's
 * `_COUNTED_UNITS` in backend/server.py.
 */
const COUNTED_UNITS = new Set([
  'pc', 'pcs', 'piece', 'pieces', 'unit', 'units', 'item', 'items',
  'tin', 'tins', 'can', 'cans', 'carton', 'cartons', 'box', 'boxes',
  'bag', 'bags', 'sack', 'sacks', 'sachet', 'sachets', 'packet', 'packets',
  'pack', 'packs', 'bottle', 'bottles', 'jar', 'jars', 'crate', 'crates',
  'roll', 'rolls', 'bundle', 'bundles', 'dozen', 'set', 'sets', 'pair',
  'pairs', 'tray', 'trays', 'pallet', 'pallets', 'keg', 'basket',
  'baskets', 'sleeve', 'slip', 'slips', 'pouch', 'pouches', 'barrel',
]);

export interface QuantityOptions {
  /** Allow a decimal separator (measured units such as kg or litre). */
  allowDecimal?: boolean;
}

/** True when the unit is counted, so the level has to be a whole number. */
export function isCountedUnit(unit?: string | null): boolean {
  if (!unit || typeof unit !== 'string') return false;
  return COUNTED_UNITS.has(unit.trim().toLowerCase());
}

/**
 * Reduce free text to something that can only be a number.
 *
 * Strips thousand separators and any character that cannot be part of a
 * number, keeps at most one decimal separator, drops leading zeros
 * ("0159" -> "159") and turns a leading dot into an explicit "0." so the
 * field always shows what will be sent.
 */
export function sanitizeQuantityText(
  text: string,
  options: QuantityOptions = {}
): string {
  const { allowDecimal = true } = options;
  const cleaned = String(text ?? '')
    .replace(/[s, ']/g, '')
    .replace(/[^0-9.-]/g, '');

  let out = '';
  let seenDot = false;
  for (const ch of cleaned) {
    if (ch === '-') {
      if (out === '') out = '-';
      continue;
    }
    if (ch === '.') {
      if (!allowDecimal || seenDot) continue;
      seenDot = true;
      out += '.';
      continue;
    }
    out += ch;
  }

  if (out === '' || out === '-') return out;

  const negative = out.startsWith('-');
  const body = negative ? out.slice(1) : out;
  const [intPart, fracPart] = body.split('.');
  const stripped = intPart.replace(/^0+/, '');
  const cleanInt = stripped === '' ? '0' : stripped;
  const rebuilt = fracPart !== undefined ? `${cleanInt}.${fracPart}` : cleanInt;
  const result = (negative ? '-' : '') + rebuilt;
  return result.slice(0, 15);
}

/**
 * Parse the text of a quantity field.
 *
 * Returns null when the text is not a number - the caller must then tell the
 * user instead of storing a re-interpreted value.
 */
export function parseQuantity(
  text: string,
  options: QuantityOptions = {}
): number | null {
  const cleaned = sanitizeQuantityText(text, options);
  if (!cleaned || cleaned === '-') return null;
  if (!/^-?\d+(\.\d+)?$/.test(cleaned)) return null;
  const value = Number(cleaned);
  if (!Number.isFinite(value)) return null;
  return value;
}

/** Render a stock level: 159 -> "159", 159.5 -> "159.5", no float noise. */
export function formatQuantity(value: unknown): string {
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(n)) return '0';
  const rounded = Math.round((n + Number.EPSILON) * 1000) / 1000;
  if (Number.isInteger(rounded)) return rounded.toLocaleString();
  return rounded.toLocaleString(undefined, { maximumFractionDigits: 3 });
}
