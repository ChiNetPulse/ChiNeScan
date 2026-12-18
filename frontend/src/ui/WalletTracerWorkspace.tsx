import { useCallback, useEffect, useState } from 'react';
import { api, ApiError, UnauthorizedError } from '../api';
import type {
  ChainWalletResult,
  WalletLookupResult,
  WalletWatchCheckResult,
  WalletWatchEntry,
} from '../types';

function shortHex(value: string): string {
  if (!value) return '—';
  if (value.length <= 14) return value;
  return `${value.slice(0, 8)}…${value.slice(-6)}`;
}

function formatAge(isoTimestamp: string): string {
  if (!isoTimestamp) return '—';
  const ts = Date.parse(isoTimestamp);
  if (Number.isNaN(ts)) return isoTimestamp;
  const diffSeconds = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSeconds < 60) return `${diffSeconds}s ago`;
  const diffMinutes = Math.floor(diffSeconds / 60);
  if (diffMinutes < 60) return `${diffMinutes}m ago`;
  const diffHours = Math.floor(diffMinutes / 60);
  if (diffHours < 24) return `${diffHours}h ago`;
  const diffDays = Math.floor(diffHours / 24);
  if (diffDays < 30) return `${diffDays}d ago`;
  return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' }).format(new Date(ts));
}

function safeExternalHref(url: string): string | undefined {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' ? parsed.toString() : undefined;
  } catch {
    return undefined;
  }
}

export function WalletTracerWorkspace({ onUnauthorized }: { onUnauthorized: () => void }) {
  const [address, setAddress] = useState('');
  const [busy, setBusy] = useState(false);
  const [pageBusy, setPageBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<WalletLookupResult | null>(null);
  const [activeChain, setActiveChain] = useState<string>('');
  const [copiedKey, setCopiedKey] = useState<string>('');
  const [watchlist, setWatchlist] = useState<WalletWatchEntry[]>([]);
  const [watchChecks, setWatchChecks] = useState<Record<string, WalletWatchCheckResult>>({});
  const [watchBusyId, setWatchBusyId] = useState<string>('');
  const [checkAllBusy, setCheckAllBusy] = useState(false);
  const [watchError, setWatchError] = useState('');
  const [watchLabel, setWatchLabel] = useState('');

  const checkWatchEntry = useCallback(async (id: string) => {
    setWatchBusyId(id);
    try {
      const checked = await api.walletWatchCheck(id);
      setWatchChecks((prev) => ({ ...prev, [id]: checked }));
      setWatchlist((prev) => prev.map((item) => (item.id === id ? checked.entry : item)));
    } catch (reason) {
      if (reason instanceof UnauthorizedError) onUnauthorized();
    } finally {
      setWatchBusyId((current) => (current === id ? '' : current));
    }
  }, [onUnauthorized]);

  const checkAllWatchEntries = useCallback(async () => {
    if (watchlist.length === 0 || checkAllBusy) return;
    setCheckAllBusy(true);
    try {
      for (let i = 0; i < watchlist.length; i += 1) {
        await checkWatchEntry(watchlist[i].id);
        if (i + 1 < watchlist.length) {
          await new Promise<void>((resolve) => {
            window.setTimeout(resolve, 350);
          });
        }
      }
    } finally {
      setCheckAllBusy(false);
    }
  }, [checkAllBusy, checkWatchEntry, watchlist]);

  useEffect(() => {
    let active = true;
    api.walletWatchlist().then((res) => {
      if (!active) return;
      setWatchlist(res.items);
    }).catch((reason: unknown) => {
      if (reason instanceof UnauthorizedError) onUnauthorized();
    });
    return () => { active = false; };
  }, [onUnauthorized]);

  async function watchCurrentResult() {
    if (!result) return;
    setWatchError('');
    const allTxs = result.chains.flatMap((c) => c.transactions.items);
    allTxs.sort((a, b) => b.timestamp.localeCompare(a.timestamp) || b.block - a.block);
    const newest = allTxs[0];
    try {
      const created = await api.walletWatchAdd({
        address: result.address,
        label: watchLabel.trim() || `${result.family.toUpperCase()} wallet`,
        last_seen_tx_hash: newest?.hash ?? null,
        last_seen_timestamp: newest?.timestamp || null,
      });
      setWatchLabel('');
      setWatchlist((prev) => [created, ...prev]);
    } catch (reason) {
      if (reason instanceof UnauthorizedError) onUnauthorized();
      else setWatchError(reason instanceof ApiError || reason instanceof Error ? reason.message : 'Failed to watch wallet.');
    }
  }

  async function removeWatch(id: string) {
    try {
      await api.walletWatchDelete(id);
      setWatchlist((prev) => prev.filter((item) => item.id !== id));
    } catch (reason) {
      if (reason instanceof UnauthorizedError) onUnauthorized();
    }
  }

  async function renameWatch(id: string, currentLabel: string) {
    const next = window.prompt('Watchlist label', currentLabel);
    if (next === null) return;
    try {
      const updated = await api.walletWatchRename(id, next.trim());
      setWatchlist((prev) => prev.map((item) => (item.id === id ? updated : item)));
    } catch (reason) {
      if (reason instanceof UnauthorizedError) onUnauthorized();
    }
  }

  async function copyValue(key: string, value: string) {
    try {
      await navigator.clipboard?.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((current) => (current === key ? '' : current));
      }, 1500);
    } catch {
      // Clipboard API may be unavailable in restricted contexts.
    }
  }

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = address.trim();
    if (!trimmed) return;
    setError('');
    setResult(null);
    setActiveChain('');
    setBusy(true);
    try {
      const data = await api.walletLookup({ address: trimmed });
      setResult(data);
      setActiveChain(data.chains[0]?.balance.chain ?? '');
    } catch (reason) {
      if (reason instanceof UnauthorizedError) onUnauthorized();
      else setError(reason instanceof ApiError || reason instanceof Error ? reason.message : 'Wallet lookup failed.');
    } finally {
      setBusy(false);
    }
  }

  async function loadPage(chainKey: string, nextPage: number) {
    if (!result || nextPage < 1) return;
    setPageBusy(true);
    setError('');
    try {
      const paged = await api.walletLookup({
        address: result.address,
        chain: chainKey,
        page: nextPage,
      });
      const updatedChain = paged.chains[0];
      if (!updatedChain) return;
      setResult((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          chains: prev.chains.map((item) => (item.balance.chain === chainKey ? updatedChain : item)),
        };
      });
    } catch (reason) {
      if (reason instanceof UnauthorizedError) onUnauthorized();
      else setError(reason instanceof ApiError || reason instanceof Error ? reason.message : 'Failed to load page.');
    } finally {
      setPageBusy(false);
    }
  }

  const selectedChain: ChainWalletResult | undefined = result?.chains.find(
    (entry) => entry.balance.chain === activeChain,
  ) ?? result?.chains[0];

  return (
    <div className="workspace-stack">
      <section className="panel-card" aria-label="Wallet Tracer">
        <div>
          <h2>Wallet Tracer</h2>
          <p>Inspect live balances and transaction history for EVM (Ethereum, BNB Chain, Polygon, Arbitrum, Base, Optimism, Avalanche), Tron (TRX + TRC-20), Bitcoin (BTC), and Solana (SOL + SPL) addresses. Results are fetched live and not stored.</p>
        </div>
        <form className="security-assessment-form" onSubmit={submit}>
          <label>
            Wallet address (EVM, Tron, Bitcoin, or Solana)
            <input
              aria-label="Wallet address"
              value={address}
              onChange={(event) => setAddress(event.target.value)}
              placeholder="0x..., T..., bc1..., or Solana base58"
              maxLength={128}
              required
            />
          </label>
          {error && (
            <div className="alert-error" role="alert">
              <strong>Wallet lookup failed</strong>
              <p>{error}</p>
            </div>
          )}
          <button className="primary-button" type="submit" disabled={busy || !address.trim()}>
            {busy ? 'Looking up wallet…' : 'Lookup'}
          </button>
          {busy && <p role="status">Querying blockchain explorer…</p>}
        </form>
      </section>

      {result && result.warnings.length > 0 && (
        <section className="panel-card" aria-label="Chain warnings">
          <strong>Partial chain warnings</strong>
          <ul>
            {result.warnings.map((warning) => (
              <li key={warning}>{warning}</li>
            ))}
          </ul>
        </section>
      )}

      {result && result.chains.length === 0 && (
        <section className="panel-card" aria-label="No wallet activity">
          <h3>No wallet activity found</h3>
          <p>No native balance or recent transactions were found for <code>{result.address}</code> on the supported chains.</p>
        </section>
      )}

      {result && result.chains.length > 0 && (
        <>
          <section className="panel-card" aria-label="Chain balances">
            <div className="section-header-row">
              <h3>Active chains ({result.chains.length})</h3>
              <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
                <input
                  aria-label="Watchlist label"
                  value={watchLabel}
                  onChange={(event) => setWatchLabel(event.target.value)}
                  placeholder="Optional label"
                  maxLength={80}
                />
                <button
                  type="button"
                  className="primary-button"
                  onClick={() => void watchCurrentResult()}
                  disabled={watchlist.some((w) => w.address.toLowerCase() === result.address.toLowerCase())}
                >
                  {watchlist.some((w) => w.address.toLowerCase() === result.address.toLowerCase()) ? 'Watching' : 'Watch'}
                </button>
                <button
                  type="button"
                  className="ghost-button"
                  onClick={() => void copyValue('address', result.address)}
                >
                  {copiedKey === 'address' ? 'Copied address' : 'Copy address'}
                </button>
              </div>
            </div>
            {watchError && <p className="alert-error" role="alert">{watchError}</p>}
            <div className="kpi-grid">
              {result.chains.map((entry) => {
                const isSelected = entry.balance.chain === selectedChain?.balance.chain;
                const explorerHref = safeExternalHref(entry.balance.explorer_url);
                return (
                  <div
                    key={entry.balance.chain}
                    className={`panel-card ${isSelected ? 'is-selected' : ''}`}
                    style={{
                      cursor: 'pointer',
                      borderColor: isSelected ? 'var(--accent, #5eead4)' : undefined,
                    }}
                    onClick={() => setActiveChain(entry.balance.chain)}
                  >
                    <div className="eyebrow">{entry.balance.chain_label}</div>
                    <strong style={{ fontSize: '1.2rem' }}>
                      {entry.balance.balance} {entry.balance.symbol}
                    </strong>
                    {entry.balance.unconfirmed_balance && entry.balance.unconfirmed_balance !== '0' && (
                      <div style={{ marginTop: '0.35rem' }}>
                        <small>
                          Confirmed: {entry.balance.confirmed_balance ?? entry.balance.balance} · Unconfirmed: {entry.balance.unconfirmed_balance} {entry.balance.symbol}
                        </small>
                      </div>
                    )}
                    {entry.balance.token_balances && entry.balance.token_balances.length > 0 && (
                      <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginTop: '0.35rem' }}>
                        {entry.balance.token_balances.map((tok) => (
                          <small key={`${entry.balance.chain}-${tok.symbol}-${tok.contract_address ?? ''}`}>
                            {tok.symbol}: {tok.balance}
                          </small>
                        ))}
                      </div>
                    )}
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '0.5rem', gap: '0.5rem' }}>
                      <small>{entry.transactions.items.length} tx{entry.transactions.items.length === 1 ? '' : 's'} shown</small>
                      {explorerHref && (
                        <a
                          href={explorerHref}
                          target="_blank"
                          rel="noopener noreferrer"
                          onClick={(event) => event.stopPropagation()}
                        >
                          Explorer ↗
                        </a>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </section>

          {selectedChain && (
            <section className="panel-card" aria-label="Transaction history">
              <div role="tablist" aria-label="Active EVM chains" style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginBottom: '1rem' }}>
                {result.chains.map((entry) => {
                  const selected = entry.balance.chain === selectedChain.balance.chain;
                  return (
                    <button
                      key={entry.balance.chain}
                      type="button"
                      role="tab"
                      aria-selected={selected}
                      className={selected ? 'primary-button' : 'ghost-button'}
                      onClick={() => setActiveChain(entry.balance.chain)}
                    >
                      {entry.balance.chain_label}
                    </button>
                  );
                })}
              </div>

              {selectedChain.transactions.items.length === 0 ? (
                <p>No transactions found on {selectedChain.balance.chain_label} for this page.</p>
              ) : (
                <div style={{ overflowX: 'auto' }}>
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Hash</th>
                        <th>Age</th>
                        <th>Direction</th>
                        <th>From</th>
                        <th>To</th>
                        <th>Value</th>
                        <th>Fee</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {selectedChain.transactions.items.map((tx, idx) => {
                        const txHref = safeExternalHref(tx.explorer_url);
                        const rowKey = `${tx.hash}-${tx.tx_type ?? 'native'}-${idx}`;
                        return (
                          <tr key={rowKey}>
                            <td>
                              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                                {txHref ? (
                                  <a href={txHref} target="_blank" rel="noopener noreferrer" title={tx.hash}>
                                    <code>{shortHex(tx.hash)}</code>
                                  </a>
                                ) : (
                                  <code title={tx.hash}>{shortHex(tx.hash)}</code>
                                )}
                                <button
                                  type="button"
                                  className="ghost-button"
                                  aria-label={`Copy hash ${tx.hash}`}
                                  onClick={() => void copyValue(`hash-${rowKey}`, tx.hash)}
                                >
                                  {copiedKey === `hash-${rowKey}` ? 'Copied' : 'Copy'}
                                </button>
                              </span>
                            </td>
                            <td title={tx.timestamp || 'Pending confirmation'}>
                              {tx.timestamp ? formatAge(tx.timestamp) : 'Pending'}
                            </td>
                            <td>
                              <span className={`badge badge-${tx.direction}`}>{tx.direction.toUpperCase()}</span>
                            </td>
                            <td>
                              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                                <code title={tx.from}>{shortHex(tx.from)}</code>
                                {tx.from && (
                                  <button
                                    type="button"
                                    className="ghost-button"
                                    aria-label={`Copy from ${tx.from}`}
                                    onClick={() => void copyValue(`from-${rowKey}`, tx.from)}
                                  >
                                    {copiedKey === `from-${rowKey}` ? 'Copied' : 'Copy'}
                                  </button>
                                )}
                              </span>
                            </td>
                            <td>
                              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                                <code title={tx.to}>{shortHex(tx.to)}</code>
                                {tx.to && (
                                  <button
                                    type="button"
                                    className="ghost-button"
                                    aria-label={`Copy to ${tx.to}`}
                                    onClick={() => void copyValue(`to-${rowKey}`, tx.to)}
                                  >
                                    {copiedKey === `to-${rowKey}` ? 'Copied' : 'Copy'}
                                  </button>
                                )}
                              </span>
                            </td>
                            <td>
                              {tx.value} {tx.symbol}
                            </td>
                            <td>{tx.fee}</td>
                            <td>
                              <span className={`badge badge-${tx.status}`}>{tx.status}</span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}

              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '1rem' }}>
                <span>Page {selectedChain.transactions.page}</span>
                <div style={{ display: 'flex', gap: '0.5rem' }}>
                  <button
                    type="button"
                    className="ghost-button"
                    disabled={pageBusy || selectedChain.transactions.page <= 1}
                    onClick={() => void loadPage(selectedChain.balance.chain, selectedChain.transactions.page - 1)}
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    className="ghost-button"
                    disabled={pageBusy || !selectedChain.transactions.has_more}
                    onClick={() => void loadPage(selectedChain.balance.chain, selectedChain.transactions.page + 1)}
                  >
                    Next
                  </button>
                </div>
              </div>
            </section>
          )}
        </>
      )}

      <section className="panel-card" aria-label="Watchlist">
        <div className="section-header-row">
          <h3>Watchlist ({watchlist.length}/25)</h3>
          {watchlist.length > 0 && (
            <button
              type="button"
              className="ghost-button"
              disabled={checkAllBusy || Boolean(watchBusyId)}
              onClick={() => void checkAllWatchEntries()}
            >
              {checkAllBusy ? 'Checking all…' : 'Check all'}
            </button>
          )}
        </div>
        {watchlist.length === 0 ? (
          <p>No watched wallets yet. Look up an address and click Watch to track new activity.</p>
        ) : (
          <div className="workspace-stack">
            {watchlist.map((entry) => {
              const check = watchChecks[entry.id];
              return (
                <div key={entry.id} className="panel-card" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '1rem', flexWrap: 'wrap' }}>
                  <div>
                    <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
                      <strong>{entry.label || shortHex(entry.address)}</strong>
                      <span className="badge">{entry.family.toUpperCase()}</span>
                      {check?.has_new_activity && (
                        <span className="badge badge-in">
                          New activity ({check.new_transactions.length})
                        </span>
                      )}
                    </div>
                    <div>
                      <code>{entry.address}</code>
                    </div>
                    {check && check.balances.length > 0 && (
                      <small>
                        {check.balances.map((b) => `${b.chain_label}: ${b.balance} ${b.symbol}`).join(' · ')}
                      </small>
                    )}
                  </div>
                  <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="ghost-button"
                      disabled={watchBusyId === entry.id}
                      onClick={() => void checkWatchEntry(entry.id)}
                    >
                      {watchBusyId === entry.id ? 'Checking…' : 'Check now'}
                    </button>
                    <button
                      type="button"
                      className="ghost-button"
                      onClick={() => void renameWatch(entry.id, entry.label)}
                    >
                      Rename
                    </button>
                    <button
                      type="button"
                      className="ghost-button"
                      onClick={() => void removeWatch(entry.id)}
                    >
                      Remove
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
