import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { WalletTracerWorkspace } from './WalletTracerWorkspace';

function mockEmptyWatchlist() {
  return new Response(JSON.stringify({ items: [] }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('WalletTracerWorkspace', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('looks up an address, renders balance cards, switches chains, and handles empty/error states', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(mockEmptyWatchlist())
      .mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          address: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
          family: 'evm',
          queried_chain: null,
          warnings: [],
          cached: false,
          chains: [
            {
              balance: {
                chain: 'ethereum',
                chain_label: 'Ethereum',
                chain_id: 1,
                symbol: 'ETH',
                balance: '1.25',
                balance_wei: '1250000000000000000',
                explorer_url: 'https://etherscan.io/address/0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
              },
              transactions: {
                chain: 'ethereum',
                address: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
                page: 1,
                page_size: 25,
                has_more: false,
                items: [
                  {
                    hash: '0xabc1234567890abcdef',
                    timestamp: '2026-12-17T10:00:00Z',
                    from: '0x1111111111111111111111111111111111111111',
                    to: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
                    value: '0.5',
                    symbol: 'ETH',
                    fee: '0.00021',
                    status: 'success',
                    direction: 'in',
                    block: 100,
                    explorer_url: 'https://etherscan.io/tx/0xabc1234567890abcdef',
                    tx_type: 'native',
                  },
                ],
              },
            },
            {
              balance: {
                chain: 'base',
                chain_label: 'Base',
                chain_id: 8453,
                symbol: 'ETH',
                balance: '0.1',
                balance_wei: '100000000000000000',
                explorer_url: 'https://basescan.org/address/0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
              },
              transactions: {
                chain: 'base',
                address: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
                page: 1,
                page_size: 25,
                has_more: false,
                items: [],
              },
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    render(<WalletTracerWorkspace onUnauthorized={() => {}} />);
    fireEvent.change(screen.getByLabelText('Wallet address'), {
      target: { value: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Lookup' }));

    expect(await screen.findByText('1.25 ETH')).toBeTruthy();
    expect(screen.getByText('0.1 ETH')).toBeTruthy();
    expect(screen.getByText('IN')).toBeTruthy();
    expect(screen.getByText('0.5 ETH')).toBeTruthy();
    expect(fetchSpy).toHaveBeenCalledWith(
      '/api/wallet/lookup?address=0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045',
      expect.objectContaining({ credentials: 'same-origin' }),
    );

    fireEvent.click(screen.getByRole('tab', { name: 'Base' }));
    await waitFor(() => {
      expect(screen.getByText('No transactions found on Base for this page.')).toBeTruthy();
    });
  });

  it('shows empty and error states cleanly', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(mockEmptyWatchlist())
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            address: '0x0000000000000000000000000000000000000001',
            family: 'evm',
            queried_chain: null,
            warnings: [],
            cached: false,
            chains: [],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ detail: 'Invalid EVM address.' }),
          { status: 422, headers: { 'Content-Type': 'application/json' } },
        ),
      );

    render(<WalletTracerWorkspace onUnauthorized={() => {}} />);
    fireEvent.change(screen.getByLabelText('Wallet address'), {
      target: { value: '0x0000000000000000000000000000000000000001' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Lookup' }));
    expect(await screen.findByText('No wallet activity found')).toBeTruthy();

    fireEvent.change(screen.getByLabelText('Wallet address'), {
      target: { value: 'bad' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Lookup' }));
    expect(await screen.findByText('Invalid EVM address.')).toBeTruthy();
  });

  it('renders a Tron balance card with TRX + USDT and Tronscan links', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(mockEmptyWatchlist())
      .mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          address: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
          family: 'tron',
          queried_chain: null,
          warnings: [],
          cached: false,
          chains: [
            {
              balance: {
                chain: 'tron',
                chain_label: 'Tron',
                chain_id: 0,
                symbol: 'TRX',
                balance: '12.5',
                balance_wei: '12500000',
                explorer_url: 'https://tronscan.org/#/address/TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
                token_balances: [
                  {
                    symbol: 'USDT',
                    balance: '250.05',
                    contract_address: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
                  },
                ],
              },
              transactions: {
                chain: 'tron',
                address: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
                page: 1,
                page_size: 25,
                has_more: false,
                items: [
                  {
                    hash: 'tx_tron_usdt_1',
                    timestamp: '2026-12-17T12:00:00Z',
                    from: 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL',
                    to: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
                    value: '250.05',
                    symbol: 'USDT',
                    fee: '0',
                    status: 'success',
                    direction: 'in',
                    block: 102,
                    explorer_url: 'https://tronscan.org/#/transaction/tx_tron_usdt_1',
                    tx_type: 'trc20',
                  },
                ],
              },
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    render(<WalletTracerWorkspace onUnauthorized={() => {}} />);
    fireEvent.change(screen.getByLabelText('Wallet address'), {
      target: { value: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Lookup' }));

    expect(await screen.findByText('12.5 TRX')).toBeTruthy();
    expect(screen.getByText('USDT: 250.05')).toBeTruthy();
    expect(screen.getByText('250.05 USDT')).toBeTruthy();
    const explorerLink = screen.getByRole('link', { name: 'Explorer ↗' });
    expect(explorerLink.getAttribute('href')).toBe('https://tronscan.org/#/address/TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t');
  });

  it('renders a Bitcoin balance card with confirmed/unconfirmed BTC, unconfirmed badge, and mempool.space links', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(mockEmptyWatchlist())
      .mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
          family: 'bitcoin',
          queried_chain: null,
          warnings: [],
          cached: false,
          chains: [
            {
              balance: {
                chain: 'bitcoin',
                chain_label: 'Bitcoin',
                chain_id: 0,
                symbol: 'BTC',
                balance: '1.25',
                balance_wei: '125000000',
                explorer_url: 'https://mempool.space/address/bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
                confirmed_balance: '1.2',
                unconfirmed_balance: '0.05',
              },
              transactions: {
                chain: 'bitcoin',
                address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
                page: 1,
                page_size: 25,
                has_more: false,
                items: [
                  {
                    hash: 'btc_tx_unconf_1',
                    timestamp: '',
                    from: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
                    to: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
                    value: '0.05',
                    symbol: 'BTC',
                    fee: '0.00002',
                    status: 'unconfirmed',
                    direction: 'in',
                    block: 0,
                    explorer_url: 'https://mempool.space/tx/btc_tx_unconf_1',
                    tx_type: 'native',
                  },
                ],
              },
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    render(<WalletTracerWorkspace onUnauthorized={() => {}} />);
    fireEvent.change(screen.getByLabelText('Wallet address'), {
      target: { value: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Lookup' }));

    expect(await screen.findByText('1.25 BTC')).toBeTruthy();
    expect(screen.getByText('Confirmed: 1.2 · Unconfirmed: 0.05 BTC')).toBeTruthy();
    expect(screen.getByText('unconfirmed')).toBeTruthy();
    expect(screen.getByText('Pending')).toBeTruthy();
    const explorerLink = screen.getByRole('link', { name: 'Explorer ↗' });
    expect(explorerLink.getAttribute('href')).toBe('https://mempool.space/address/bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
  });

  it('renders a Solana balance card with SPL tokens and Solscan links', async () => {
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(mockEmptyWatchlist())
      .mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          address: 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg',
          family: 'solana',
          queried_chain: null,
          warnings: [],
          cached: false,
          chains: [
            {
              balance: {
                chain: 'solana',
                chain_label: 'Solana',
                chain_id: 0,
                symbol: 'SOL',
                balance: '4.2',
                balance_wei: '4200000000',
                explorer_url: 'https://solscan.io/account/vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg',
                token_balances: [
                  {
                    symbol: 'USDC',
                    balance: '99.5',
                    contract_address: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
                  },
                ],
              },
              transactions: {
                chain: 'solana',
                address: 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg',
                page: 1,
                page_size: 10,
                has_more: false,
                items: [
                  {
                    hash: 'sol_sig_1',
                    timestamp: '2026-12-17T14:00:00Z',
                    from: '9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM',
                    to: 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg',
                    value: '99.5',
                    symbol: 'USDC',
                    fee: '0.000005',
                    status: 'success',
                    direction: 'in',
                    block: 300,
                    explorer_url: 'https://solscan.io/tx/sol_sig_1',
                    tx_type: 'spl',
                  },
                ],
              },
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    render(<WalletTracerWorkspace onUnauthorized={() => {}} />);
    fireEvent.change(screen.getByLabelText('Wallet address'), {
      target: { value: 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Lookup' }));

    expect(await screen.findByText('4.2 SOL')).toBeTruthy();
    expect(screen.getByText('USDC: 99.5')).toBeTruthy();
    expect(screen.getByText('99.5 USDC')).toBeTruthy();
    const explorerLink = screen.getByRole('link', { name: 'Explorer ↗' });
    expect(explorerLink.getAttribute('href')).toBe('https://solscan.io/account/vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg');
  });

  it('loads watchlist on mount without auto-checking, and checks on Check now / Check all', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            items: [
              {
                id: 'watch-1',
                address: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
                family: 'tron',
                label: 'Treasury',
                last_seen_tx_hash: 'tx_0',
                last_seen_timestamp: '2026-12-17T10:00:00Z',
                last_checked_at: '2026-12-17T10:00:00Z',
                created_at: '2026-12-17T10:00:00Z',
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            entry: {
              id: 'watch-1',
              address: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
              family: 'tron',
              label: 'Treasury',
              last_seen_tx_hash: 'tx_1',
              last_seen_timestamp: '2026-12-17T12:00:00Z',
              last_checked_at: '2026-12-17T12:01:00Z',
              created_at: '2026-12-17T10:00:00Z',
            },
            balances: [
              {
                chain: 'tron',
                chain_label: 'Tron',
                chain_id: 0,
                symbol: 'TRX',
                balance: '42',
                balance_wei: '42000000',
                explorer_url: 'https://tronscan.org/#/address/TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
              },
            ],
            new_transactions: [
              {
                hash: 'tx_1',
                timestamp: '2026-12-17T12:00:00Z',
                from: 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL',
                to: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
                value: '10',
                symbol: 'TRX',
                fee: '0',
                status: 'success',
                direction: 'in',
                block: 100,
                explorer_url: 'https://tronscan.org/#/transaction/tx_1',
              },
            ],
            has_new_activity: true,
            warnings: [],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );

    render(<WalletTracerWorkspace onUnauthorized={() => {}} />);
    expect(await screen.findByText('Treasury')).toBeTruthy();
    // Should NOT have auto-checked on mount
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(screen.queryByText('New activity (1)')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Check now' }));
    expect(await screen.findByText('New activity (1)')).toBeTruthy();
    expect(screen.getByText('Tron: 42 TRX')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Check all' })).toBeTruthy();
  });
});
