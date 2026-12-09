/**
 * Regression tests for the stock-quantity bug.
 *
 * A stock adjustment of 159 used to be stored as 0.159: the Adjust Stock
 * form was never cleared, a leftover "0." stayed in the quantity field, and
 * `parseFloat("0.159")` read the whole thing as a fraction. The decimal
 * level then broke every sales-order stock check ("available 0.159").
 */
import {
  formatQuantity,
  isCountedUnit,
  parseQuantity,
  sanitizeQuantityText,
} from '../src/utils/quantity';

describe('sanitizeQuantityText', () => {
  it('keeps a plain number as typed', () => {
    expect(sanitizeQuantityText('159')).toBe('159');
    expect(sanitizeQuantityText('-50')).toBe('-50');
  });

  it('drops leading zeros so the field cannot read as an octal-looking value', () => {
    expect(sanitizeQuantityText('0159')).toBe('159');
    expect(sanitizeQuantityText('000')).toBe('0');
  });

  it('strips thousand separators and stray characters', () => {
    expect(sanitizeQuantityText('1,234')).toBe('1234');
    expect(sanitizeQuantityText('12abc34')).toBe('1234');
    expect(sanitizeQuantityText(' 159 ')).toBe('159');
  });

  it('keeps at most one decimal separator', () => {
    expect(sanitizeQuantityText('1.2.3')).toBe('1.23');
  });

  it('makes a leading dot explicit instead of silent', () => {
    expect(sanitizeQuantityText('.159')).toBe('0.159');
  });

  it('removes the decimal separator for a counted unit', () => {
    // "0.159" must never reach the API as 0.159 for a product counted in tins.
    expect(sanitizeQuantityText('0.159', { allowDecimal: false })).toBe('159');
    expect(sanitizeQuantityText('12.5', { allowDecimal: false })).toBe('125');
  });
});

describe('parseQuantity', () => {
  it('reads the number the user typed', () => {
    expect(parseQuantity('159')).toBe(159);
    expect(parseQuantity('-50')).toBe(-50);
  });

  it('refuses text that is not a number', () => {
    expect(parseQuantity('')).toBeNull();
    expect(parseQuantity('abc')).toBeNull();
    expect(parseQuantity('-')).toBeNull();
  });

  it('never turns a typed 159 into 0.159', () => {
    // The old failure: the field kept a stale "0." and parseFloat read the
    // concatenation as a fraction.
    expect(parseFloat('0.' + '159')).toBe(0.159);
    // The whole field is sanitised, so the stale prefix cannot survive and
    // the number that is sent is the number the user typed.
    expect(sanitizeQuantityText('0.' + '159', { allowDecimal: false })).toBe('159');
    expect(parseQuantity('0.159', { allowDecimal: false })).toBe(159);
  });

  it('keeps a fraction for a measured unit', () => {
    expect(parseQuantity('0.159')).toBe(0.159);
    expect(parseQuantity('12.5')).toBe(12.5);
  });
});

describe('isCountedUnit', () => {
  it('recognises counted units', () => {
    expect(isCountedUnit('pcs')).toBe(true);
    expect(isCountedUnit('Tin')).toBe(true);
    expect(isCountedUnit('carton')).toBe(true);
  });

  it('leaves measured and unknown units alone', () => {
    expect(isCountedUnit('kg')).toBe(false);
    expect(isCountedUnit('litre')).toBe(false);
    expect(isCountedUnit(undefined)).toBe(false);
  });
});

describe('formatQuantity', () => {
  it('shows a whole level without decimals', () => {
    expect(formatQuantity(159)).toBe('159');
    expect(formatQuantity(159.0)).toBe('159');
    expect(formatQuantity('159')).toBe('159');
  });

  it('keeps a fraction visible', () => {
    expect(formatQuantity(0.159)).toBe('0.159');
  });

  it('survives rubbish input', () => {
    expect(formatQuantity(undefined)).toBe('0');
    expect(formatQuantity(NaN)).toBe('0');
  });
});
