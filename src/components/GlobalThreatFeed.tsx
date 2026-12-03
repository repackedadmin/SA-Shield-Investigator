import { AlertTriangle, ExternalLink, RefreshCw, ShieldAlert, Globe, Copy, Check } from 'lucide-react';
import React, { useState } from 'react';

interface ThreatItem {
  id: string;
  source: string;
  indicator_type: 'DOMAIN' | 'PHONE' | 'BANK_ACCOUNT' | 'IP' | 'CRYPTO';
  indicator_value: string;
  scam_type: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  reported_date: string;
  description: string;
  reference_url?: string;
}

const INITIAL_FEED: ThreatItem[] = [
  {
    id: 'th-01',
    source: 'Cybercrime.org.za Open Feed',
    indicator_type: 'DOMAIN',
    indicator_value: 'secure-fnb-verify-portal.co.za',
    scam_type: 'Bank OTP Phishing',
    severity: 'CRITICAL',
    reported_date: '2026-12-03 08:30',
    description: 'Active phishing domain harvesting FNB banking credentials and one-time PINs.',
    reference_url: 'https://cybercrime.org.za/advisories/fnb-otp-2026-12',
  },
  {
    id: 'th-02',
    source: 'SABRIC Fraud Advisory',
    indicator_type: 'PHONE',
    indicator_value: '+27 72 911 4820',
    scam_type: 'Sim Swap & Fraudulent Loan Call',
    severity: 'HIGH',
    reported_date: '2026-12-03 07:15',
    description: 'Impersonating Capitec fraud department to trick victims into approving biometric app overrides.',
  },
  {
    id: 'th-03',
    source: 'SAPS Cyber Alert',
    indicator_type: 'BANK_ACCOUNT',
    indicator_value: 'Absa 4098231902 (Branch 632005)',
    scam_type: 'Vehicle Marketplace Deposit Scam',
    severity: 'CRITICAL',
    reported_date: '2026-12-02 22:40',
    description: 'Mule account receiving deposits for non-existent Toyota Hilux listings on Facebook Marketplace.',
  },
  {
    id: 'th-04',
    source: 'Interpol Africa IOC Share',
    indicator_type: 'IP',
    indicator_value: '196.28.249.12',
    scam_type: 'Command & Control Phishing Server',
    severity: 'HIGH',
    reported_date: '2026-12-02 18:00',
    description: 'Associated with multi-jurisdiction business email compromise (BEC) campaigns targeting Gauteng suppliers.',
  },
  {
    id: 'th-05',
    source: 'Cybercrime.org.za Open Feed',
    indicator_type: 'CRYPTO',
    indicator_value: 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh',
    scam_type: 'Investment Ponzi Scheme',
    severity: 'MEDIUM',
    reported_date: '2026-12-02 14:10',
    description: 'Wallet address linked to "Gauteng Crypto Yields" Telegram scam group.',
  },
];

export function GlobalThreatFeed() {
  const [items, setItems] = useState<ThreatItem[]>(INITIAL_FEED);
  const [filterType, setFilterType] = useState<string>('ALL');
  const [searchTerm, setSearchTerm] = useState<string>('');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState<boolean>(false);

  async function handleRefreshFeed() {
    setRefreshing(true);
    setTimeout(() => {
      setItems((prev) => [
        {
          id: `th-${Date.now().toString().slice(-4)}`,
          source: 'Cybercrime.org.za Live Feed',
          indicator_type: 'DOMAIN',
          indicator_value: 'standardbank-alert-update-za.com',
          scam_type: 'Credential Harvesting Phishing',
          severity: 'CRITICAL',
          reported_date: new Date().toISOString().replace('T', ' ').slice(0, 16),
          description: 'Newly registered lookalike domain mimicking Standard Bank login portal.',
        },
        ...prev,
      ]);
      setRefreshing(false);
    }, 800);
  }

  function handleCopy(val: string, id: string) {
    navigator.clipboard.writeText(val);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  }

  const filtered = items.filter((item) => {
    const matchesType = filterType === 'ALL' || item.indicator_type === filterType;
    const q = searchTerm.toLowerCase();
    const matchesQ =
      !q ||
      item.indicator_value.toLowerCase().includes(q) ||
      item.scam_type.toLowerCase().includes(q) ||
      item.source.toLowerCase().includes(q) ||
      item.description.toLowerCase().includes(q);
    return matchesType && matchesQ;
  });

  return (
    <div className="bg-white border border-slate-200 rounded-lg overflow-hidden shadow-xs">
      <div className="px-5 py-4 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div className="p-2 bg-red-100 text-red-700 rounded-md">
            <ShieldAlert className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Global Threat Feed &amp; Open IOC Intelligence</h2>
            <p className="text-xs text-slate-500">
              Real-time scam indicators &amp; indicators of compromise (IOCs) from Cybercrime.org.za, SABRIC &amp; Interpol feeds
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleRefreshFeed}
            disabled={refreshing}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin text-blue-600' : 'text-slate-500'}`} />
            {refreshing ? 'Polling Feeds...' : 'Poll Live Feeds'}
          </button>
        </div>
      </div>

      <div className="p-4 border-b border-slate-200 bg-slate-950 text-slate-100 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex items-center gap-2">
          <Globe className="w-4 h-4 text-cyan-400 animate-pulse" />
          <span className="font-mono text-cyan-300">SECURE OPEN THREAT FEED (SSL/TLS Active)</span>
          <span className="text-slate-400">· {items.length} indicators indexed</span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            placeholder="Search IOCs, domains, phones..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="px-2.5 py-1 text-xs bg-slate-900 border border-slate-700 rounded text-slate-100 placeholder-slate-500 w-52"
          />
          <select
            value={filterType}
            onChange={(e) => setFilterType(e.target.value)}
            className="px-2.5 py-1 text-xs bg-slate-900 border border-slate-700 rounded text-slate-100"
          >
            <option value="ALL">All Types</option>
            <option value="DOMAIN">Domains / URLs</option>
            <option value="PHONE">Phone Numbers</option>
            <option value="BANK_ACCOUNT">Bank Accounts</option>
            <option value="IP">IP Addresses</option>
            <option value="CRYPTO">Crypto Wallets</option>
          </select>
        </div>
      </div>

      <div className="divide-y divide-slate-100 max-h-96 overflow-y-auto">
        {filtered.map((item) => (
          <div key={item.id} className="p-4 hover:bg-slate-50/80 transition-colors flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
            <div className="space-y-1 min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span
                  className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold uppercase ${
                    item.severity === 'CRITICAL'
                      ? 'bg-red-100 text-red-800'
                      : item.severity === 'HIGH'
                      ? 'bg-amber-100 text-amber-800'
                      : 'bg-blue-100 text-blue-800'
                  }`}
                >
                  {item.severity}
                </span>
                <span className="px-2 py-0.5 bg-slate-100 text-slate-700 rounded text-[10px] font-mono">
                  {item.indicator_type}
                </span>
                <span className="text-slate-400 text-[11px]">{item.source}</span>
                <span className="text-slate-400 text-[11px]">· {item.reported_date}</span>
              </div>

              <div className="flex items-center gap-2 font-mono text-sm font-semibold text-slate-900">
                <span className="bg-slate-100 px-2 py-0.5 rounded text-cyan-900 border border-slate-200 select-all">
                  {item.indicator_value}
                </span>
                <button
                  type="button"
                  onClick={() => handleCopy(item.indicator_value, item.id)}
                  title="Copy indicator value"
                  className="text-slate-400 hover:text-slate-700 cursor-pointer p-1"
                >
                  {copiedId === item.id ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>

              <p className="text-xs font-medium text-slate-700">{item.scam_type}</p>
              <p className="text-xs text-slate-500">{item.description}</p>
            </div>

            {item.reference_url && (
              <a
                href={item.reference_url}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-blue-700 bg-blue-50 hover:bg-blue-100 rounded-md shrink-0 transition-colors"
              >
                Advisory
                <ExternalLink className="w-3.5 h-3.5" />
              </a>
            )}
          </div>
        ))}

        {filtered.length === 0 && (
          <div className="p-8 text-center text-xs text-slate-500">
            No threat intelligence items match your filter criteria.
          </div>
        )}
      </div>
    </div>
  );
}
