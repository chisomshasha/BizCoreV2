/**
 * The Adjust Stock form must store the number the user typed.
 *
 * Before the fix the form kept whatever the previous adjustment left behind:
 * a leftover "0." in the quantity field turned the next number into "0.159"
 * and `parseFloat` stored 0.159 units. The decimal level then failed every
 * sales-order stock check ("available 0.159" against a request for 159).
 */
import React from 'react';
import { fireEvent, screen, waitFor } from '@testing-library/react-native';

import InventoryScreen from '../app/(tabs)/inventory';

import { renderScreen } from './utils';
import { mockGetWith } from './payloads';

const { get: mockGet, post: mockPost } = global.mockApi;

beforeEach(() => {
  jest.clearAllMocks();
  mockGet.mockImplementation(async (url: string) => ({ data: mockGetWith(url) }));
  mockPost.mockImplementation(async () => ({ data: {} }));
});

/** Open the Adjust Stock form for the seeded product (unit: tin). */
async function openAdjustForm() {
  renderScreen(<InventoryScreen />);
  await waitFor(() => expect(screen.getByText('Tomato Paste')).toBeTruthy());
  // The product card opens the detail sheet, whose "Adjust Stock" button
  // opens the adjustment form.
  fireEvent.press(screen.getByText('Tomato Paste'));
  await waitFor(() => expect(screen.getByTestId('open-adjust')).toBeTruthy());
  fireEvent.press(screen.getByTestId('open-adjust'));
  await waitFor(() => expect(screen.getByTestId('adjust-quantity')).toBeTruthy());
}

function adjustPayload() {
  const call = mockPost.mock.calls.find((c: any[]) => c[0] === '/inventory/adjust');
  return call ? call[1] : null;
}

describe('Adjust Stock', () => {
  it('stores the quantity that was typed', async () => {
    await openAdjustForm();

    fireEvent.changeText(screen.getByTestId('adjust-quantity'), '159');
    fireEvent.press(screen.getByTestId('adjust-warehouse-wh_lagos'));
    fireEvent.press(screen.getByTestId('adjust-submit'));

    await waitFor(() => expect(adjustPayload()).not.toBeNull());
    expect(adjustPayload().quantity).toBe(159);
  });

  it('never stores 0.159 for a product counted in whole tins', async () => {
    await openAdjustForm();

    // The exact text that used to reach the server: the field kept a stale
    // "0." and the number the user typed was appended to it.
    fireEvent.changeText(screen.getByTestId('adjust-quantity'), '0.159');
    fireEvent.press(screen.getByTestId('adjust-warehouse-wh_lagos'));
    fireEvent.press(screen.getByTestId('adjust-submit'));

    await waitFor(() => expect(adjustPayload()).not.toBeNull());
    expect(adjustPayload().quantity).toBe(159);
  });

  it('starts empty every time the form is opened', async () => {
    await openAdjustForm();

    fireEvent.changeText(screen.getByTestId('adjust-quantity'), '159');
    expect(screen.getByTestId('adjust-quantity').props.value).toBe('159');

    // Close the form and open it again: it must start from scratch, not
    // from the previous entry.
    fireEvent.press(screen.getByTestId('adjust-close'));
    fireEvent.press(screen.getAllByText('Tomato Paste')[0]);
    await waitFor(() => expect(screen.getByTestId('open-adjust')).toBeTruthy());
    fireEvent.press(screen.getByTestId('open-adjust'));

    await waitFor(() =>
      expect(screen.getByTestId('adjust-quantity').props.value).toBe('')
    );
  });
});
