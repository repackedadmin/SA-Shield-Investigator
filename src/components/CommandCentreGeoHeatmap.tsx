import React, { useState } from 'react';
import { Activity, AlertTriangle, Compass, Flame, Layers, MapPin, Radio, ShieldAlert } from 'lucide-react';
import { Investigation } from '../types/investigation';

interface Props {
  onSelectInvestigation?: (id: string, tab?: 'detail' | 'map' | 'export') => void;
}

interface ProvinceHotspot {
  id: string;
  name: string;
  code: string;
  major_metro: string;
  incident_count: number;
  verified_loss_zar: number;
  critical_threats: number;
  dominant_vector: string;
  primary_bank_mule: string;
  coordinates: { x: number; y: number }; // Relative percentage on SVG map
  severity: 'CRITICAL' | 'HIGH' | 'ELEVATED';
  summary: string;
}

const SA_PROVINCE_HOTSPOTS: ProvinceHotspot[] = [
  {
    id: 'prov-gp',
    name: 'Gauteng',
    code: 'GP',
    major_metro: 'Johannesburg / Pretoria / Sandton',
    incident_count: 342,
    verified_loss_zar: 14250000,
    critical_threats: 28,
    dominant_vector: 'School Fee BEC, ATM Mule Cash-Out & FNB/Capitec Smishing',
    primary_bank_mule: 'FNB / Capitec Branches (Centurion, Rosebank, Pretoria CBD)',
    coordinates: { x: 62, y: 38 },
    severity: 'CRITICAL',
    summary: 'Primary national epicenter for business email compromise, bilingual school fee invoicing, and rapid ATM mule cash-outs.',
  },
  {
    id: 'prov-wc',
    name: 'Western Cape',
    code: 'WC',
    major_metro: 'Cape Town / Stellenbosch / Bellville',
    incident_count: 218,
    verified_loss_zar: 9150000,
    critical_threats: 19,
    dominant_vector: 'Conveyancing & Property Attorney BEC, Marketplace Deposit Scams',
    primary_bank_mule: 'Standard Bank / Absa (Century City & Stellenbosch)',
    coordinates: { x: 22, y: 76 },
    severity: 'CRITICAL',
    summary: 'High incidence of conveyancing email compromise targeting property deposits and online marketplace vehicle deposit frauds.',
  },
  {
    id: 'prov-kzn',
    name: 'KwaZulu-Natal',
    code: 'KZN',
    major_metro: 'Durban / Umhlanga / Pietermaritzburg',
    incident_count: 184,
    verified_loss_zar: 6800000,
    critical_threats: 15,
    dominant_vector: 'SIM-Swap Syndicates & WhatsApp Vishing Lures',
    primary_bank_mule: 'Capitec / Nedbank (Durban CBD & Pinetown)',
    coordinates: { x: 74, y: 64 },
    severity: 'HIGH',
    summary: 'Active hub for SIM-swap syndicates targeting mobile banking authentication and WhatsApp business account takeovers.',
  },
  {
    id: 'prov-ec',
    name: 'Eastern Cape',
    code: 'EC',
    major_metro: 'Gqeberha (Port Elizabeth) / East London',
    incident_count: 94,
    verified_loss_zar: 3100000,
    critical_threats: 8,
    dominant_vector: 'SARS eFiling Tax Refund Phishing & Social Grant Loan Lures',
    primary_bank_mule: 'FNB / TymeBank Kiosks (Gqeberha)',
    coordinates: { x: 52, y: 84 },
    severity: 'ELEVATED',
    summary: 'Targeted victim demographic for SARS tax rebate phishing kits and municipal tender advance-fee scams.',
  },
  {
    id: 'prov-fs',
    name: 'Free State',
    code: 'FS',
    major_metro: 'Bloemfontein / Welkom',
    incident_count: 62,
    verified_loss_zar: 1850000,
    critical_threats: 5,
    dominant_vector: 'Agricultural Equipment Marketplace Deposit Fraud',
    primary_bank_mule: 'Absa / Standard Bank (Bloemfontein)',
    coordinates: { x: 50, y: 50 },
    severity: 'ELEVATED',
    summary: 'Frequent staging ground for cloned agricultural machinery and tractor deposit scams targeting rural buyers.',
  },
  {
    id: 'prov-mp',
    name: 'Mpumalanga',
    code: 'MP',
    major_metro: 'Nelspruit (Mbombela) / Witbank (eMalahleni)',
    incident_count: 78,
    verified_loss_zar: 2400000,
    critical_threats: 7,
    dominant_vector: 'Cross-Border Smishing Relays & Localized SIM Registration Fraud',
    primary_bank_mule: 'Capitec (Nelspruit)',
    coordinates: { x: 76, y: 34 },
    severity: 'HIGH',
    summary: 'Border-adjacent hub used for bulk RICA SIM registration proxies and cross-border relay C2 nodes.',
  },
  {
    id: 'prov-lim',
    name: 'Limpopo',
    code: 'LIM',
    major_metro: 'Polokwane / Tzaneen',
    incident_count: 55,
    verified_loss_zar: 1450000,
    critical_threats: 4,
    dominant_vector: 'Municipal Tender Scam Mandates & Loan Fraud',
    primary_bank_mule: 'FNB / Nedbank (Polokwane)',
    coordinates: { x: 64, y: 18 },
    severity: 'ELEVATED',
    summary: 'Targeted campaigns impersonating provincial department procurement officers and municipal tender boards.',
  },
  {
    id: 'prov-nw',
    name: 'North West',
    code: 'NW',
    major_metro: 'Rustenburg / Mahikeng',
    incident_count: 48,
    verified_loss_zar: 1200000,
    critical_threats: 3,
    dominant_vector: 'Mining Payroll & Supplier Invoice Interception',
    primary_bank_mule: 'Standard Bank (Rustenburg)',
    coordinates: { x: 44, y: 36 },
    severity: 'ELEVATED',
    summary: 'Mining sector supplier BEC and payroll redirection attacks originating from regional proxy nodes.',
  },
  {
    id: 'prov-nc',
    name: 'Northern Cape',
    code: 'NC',
    major_metro: 'Kimberley / Upington',
    incident_count: 24,
    verified_loss_zar: 650000,
    critical_threats: 2,
    dominant_vector: 'Low-Volume Smishing & Retail Voucher Fraud',
    primary_bank_mule: 'Capitec (Kimberley)',
    coordinates: { x: 30, y: 46 },
    severity: 'ELEVATED',
    summary: 'Low-density victim volume with sporadic smishing waves targeting regional retail banking clients.',
  },
];

export function CommandCentreGeoHeatmap({}: Props) {
  const [selectedProvince, setSelectedProvince] = useState<ProvinceHotspot>(SA_PROVINCE_HOTSPOTS[0]);
  const [filterSeverity, setFilterSeverity] = useState<string>('ALL');
  const [activeLayer, setActiveLayer] = useState<'LOSS' | 'INCIDENTS' | 'THREATS'>('LOSS');

  const filteredProvinces = SA_PROVINCE_HOTSPOTS.filter((p) => {
    if (filterSeverity !== 'ALL' && p.severity !== filterSeverity) return false;
    return true;
  });

  const totalLoss = SA_PROVINCE_HOTSPOTS.reduce((acc, p) => acc + p.verified_loss_zar, 0);
  const totalIncidents = SA_PROVINCE_HOTSPOTS.reduce((acc, p) => acc + p.incident_count, 0);

  return (
    <section
      aria-label="South African Regional Cybercrime Heatmap"
      className="bg-white border border-slate-200 rounded-lg overflow-hidden"
    >
      {/* Header Bar */}
      <div className="px-5 py-4 border-b border-slate-200 bg-slate-900 text-white flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded-md bg-cyan-500/15 border border-cyan-400/30 flex items-center justify-center text-cyan-400 shrink-0">
            <MapPin className="w-4 h-4" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-sm font-semibold text-white">
                South African Regional Cybercrime &amp; Scam Call Hotspot Heatmap
              </h2>
              <span className="inline-flex items-center gap-1.5 text-[11px] font-mono text-cyan-300">
                <span className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse" />
                9 PROVINCES LIVE TELEMETRY
              </span>
            </div>
            <p className="text-xs text-slate-300 mt-0.5">
              Geospatial telemetry mapping regional fraud concentrations, mule bank routing hubs, and scam call origin clusters across South Africa
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Layer switcher */}
          <div className="flex items-center bg-slate-800 p-0.5 rounded border border-slate-700 text-xs">
            {[
              { id: 'LOSS', label: 'Verified Loss (ZAR)' },
              { id: 'INCIDENTS', label: 'Incident Volume' },
              { id: 'THREATS', label: 'Critical Threat Nodes' },
            ].map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveLayer(tab.id as any)}
                className={`px-2.5 py-1 rounded text-xs font-medium cursor-pointer transition-colors ${
                  activeLayer === tab.id ? 'bg-cyan-600 text-white shadow-2xs' : 'text-slate-300 hover:text-white'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <select
            value={filterSeverity}
            onChange={(e) => setFilterSeverity(e.target.value)}
            aria-label="Filter Severity"
            className="px-2.5 py-1 rounded bg-slate-800 border border-slate-700 text-xs text-white font-mono"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical Hotspots</option>
            <option value="HIGH">High Severity</option>
            <option value="ELEVATED">Elevated</option>
          </select>
        </div>
      </div>

      {/* Main Content: Map Visualisation & Details Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-0 divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
        {/* Left: Interactive SVG Map / Hotspot Canvas (7 Cols) */}
        <div className="lg:col-span-7 p-5 bg-slate-950 text-slate-100 flex flex-col justify-between relative min-h-[460px]">
          <div className="flex items-center justify-between text-xs text-slate-400 border-b border-slate-800 pb-2.5">
            <span className="font-mono flex items-center gap-1.5">
              <Compass className="w-3.5 h-3.5 text-cyan-400" />
              SADC / Republic of South Africa Geospatial Grid
            </span>
            <span className="font-mono text-[11px] text-emerald-400">
              Total Impact: R {(totalLoss / 1000000).toFixed(1)}M across {totalIncidents} tracked cases
            </span>
          </div>

          {/* Stylized SVG South Africa Map Container */}
          <div className="relative my-auto py-4 flex items-center justify-center">
            <svg
              viewBox="0 0 500 420"
              className="w-full max-w-[440px] h-auto drop-shadow-2xl"
              style={{ filter: 'drop-shadow(0 10px 20px rgba(0,0,0,0.4))' }}
            >
              <defs>
                <linearGradient id="mapBgGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stopColor="#0B192C" />
                  <stop offset="100%" stopColor="#030712" />
                </linearGradient>
                <radialGradient id="hotspotGlow" cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stopColor="#EF4444" stopOpacity="0.8" />
                  <stop offset="100%" stopColor="#EF4444" stopOpacity="0" />
                </radialGradient>
              </defs>

              {/* Base SA Country Polygon Silhouette */}
              <path
                d="M120,40 C180,30 320,35 380,50 C440,65 470,110 450,170 C430,230 400,280 430,340 C450,380 390,400 340,380 C290,360 270,390 220,380 C170,370 120,340 90,290 C60,240 80,180 70,130 C60,80 80,50 120,40 Z"
                fill="url(#mapBgGrad)"
                stroke="#1E293B"
                strokeWidth="2.5"
              />

              {/* Internal Provincial Connection Lines / Geodesic Grid */}
              <g stroke="#334155" strokeWidth="1" strokeDasharray="3 3" opacity="0.4">
                <line x1="310" y1="160" x2="380" y2="270" />
                <line x1="310" y1="160" x2="110" y2="320" />
                <line x1="310" y1="160" x2="250" y2="210" />
                <line x1="110" y1="320" x2="250" y2="210" />
                <line x1="380" y1="270" x2="360" y2="350" />
              </g>

              {/* Render Provincial Hotspot Markers */}
              {filteredProvinces.map((prov) => {
                const isSelected = selectedProvince.id === prov.id;
                const radius =
                  activeLayer === 'LOSS'
                    ? Math.max(12, Math.min(28, Math.sqrt(prov.verified_loss_zar / 20000)))
                    : activeLayer === 'INCIDENTS'
                    ? Math.max(12, Math.min(26, prov.incident_count / 10))
                    : Math.max(12, Math.min(26, prov.critical_threats * 1.2));

                const color =
                  prov.severity === 'CRITICAL'
                    ? '#EF4444'
                    : prov.severity === 'HIGH'
                    ? '#F59E0B'
                    : '#06B6D4';

                return (
                  <g
                    key={prov.id}
                    onClick={() => setSelectedProvince(prov)}
                    className="cursor-pointer transition-transform hover:scale-110"
                  >
                    {/* Outer Pulse Ring for Selected / Critical */}
                    {(isSelected || prov.severity === 'CRITICAL') && (
                      <circle
                        cx={prov.coordinates.x * 4.6}
                        cy={prov.coordinates.y * 3.8}
                        r={radius + 8}
                        fill="none"
                        stroke={color}
                        strokeWidth="1.5"
                        opacity="0.6"
                        className="animate-ping"
                      />
                    )}

                    {/* Hotspot Core Circle */}
                    <circle
                      cx={prov.coordinates.x * 4.6}
                      cy={prov.coordinates.y * 3.8}
                      r={radius}
                      fill={color}
                      fillOpacity={isSelected ? '0.9' : '0.65'}
                      stroke={isSelected ? '#FFFFFF' : color}
                      strokeWidth={isSelected ? '2.5' : '1'}
                    />

                    {/* Inner Identifier */}
                    <text
                      x={prov.coordinates.x * 4.6}
                      y={prov.coordinates.y * 3.8 + 3.5}
                      fontSize="9.5"
                      fontWeight="bold"
                      fill="#FFFFFF"
                      textAnchor="middle"
                      fontFamily="monospace"
                    >
                      {prov.code}
                    </text>

                    {/* Label Badge */}
                    <text
                      x={prov.coordinates.x * 4.6}
                      y={prov.coordinates.y * 3.8 - radius - 4}
                      fontSize="9"
                      fill={isSelected ? '#67E8F9' : '#94A3B8'}
                      textAnchor="middle"
                      fontFamily="sans-serif"
                      fontWeight={isSelected ? 'bold' : 'normal'}
                    >
                      {prov.name}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400 font-mono border-t border-slate-800 pt-2.5">
            <span className="flex items-center gap-2">
              <span className="inline-block w-3 h-3 rounded-full bg-red-500" /> Critical Hotspot
              <span className="inline-block w-3 h-3 rounded-full bg-amber-500 ml-2" /> High Severity
              <span className="inline-block w-3 h-3 rounded-full bg-cyan-400 ml-2" /> Elevated
            </span>
            <span>Click any province marker to inspect regional vectors</span>
          </div>
        </div>

        {/* Right: Selected Province Deep Dive & Hotspot Details (5 Cols) */}
        <div className="lg:col-span-5 p-5 bg-white flex flex-col justify-between text-xs space-y-4">
          <div>
            <div className="flex items-center justify-between pb-3 border-b border-slate-200">
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="text-sm font-bold text-slate-900">{selectedProvince.name} Province</h3>
                  <span
                    className={`px-2 py-0.5 text-[10px] font-mono font-bold rounded ${
                      selectedProvince.severity === 'CRITICAL'
                        ? 'bg-red-700 text-white'
                        : selectedProvince.severity === 'HIGH'
                        ? 'bg-amber-600 text-white'
                        : 'bg-cyan-700 text-white'
                    }`}
                  >
                    {selectedProvince.severity} SEVERITY
                  </span>
                </div>
                <p className="text-slate-500 text-[11px] mt-0.5">Major Metros: {selectedProvince.major_metro}</p>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3 my-4">
              <div className="p-3 bg-slate-50 border border-slate-200 rounded">
                <p className="text-[10px] font-mono uppercase text-slate-500">Verified Impact</p>
                <p className="text-base font-semibold font-mono tabular-nums text-slate-900 mt-0.5">
                  R {(selectedProvince.verified_loss_zar / 1000000).toFixed(2)}M
                </p>
                <p className="text-[10px] text-slate-500 mt-0.5">{selectedProvince.incident_count} recorded cases</p>
              </div>
              <div className="p-3 bg-slate-50 border border-slate-200 rounded">
                <p className="text-[10px] font-mono uppercase text-slate-500">Critical Threat Nodes</p>
                <p className="text-base font-semibold font-mono tabular-nums text-red-700 mt-0.5">
                  {selectedProvince.critical_threats} active indicators
                </p>
                <p className="text-[10px] text-slate-500 mt-0.5">Mule routing hubs active</p>
              </div>
            </div>

            <div className="space-y-3">
              <div>
                <p className="text-[10px] font-mono uppercase text-slate-500 font-semibold mb-1">
                  Dominant Fraud Vector
                </p>
                <p className="font-semibold text-slate-900 bg-slate-50 p-2.5 rounded border border-slate-200">
                  {selectedProvince.dominant_vector}
                </p>
              </div>

              <div>
                <p className="text-[10px] font-mono uppercase text-slate-500 font-semibold mb-1">
                  Primary Bank Mule &amp; Cash-Out Hubs
                </p>
                <p className="font-mono text-slate-800 bg-slate-50 p-2.5 rounded border border-slate-200">
                  {selectedProvince.primary_bank_mule}
                </p>
              </div>

              <div>
                <p className="text-[10px] font-mono uppercase text-slate-500 font-semibold mb-1">
                  Regional Intelligence Summary
                </p>
                <p className="text-slate-600 leading-relaxed bg-slate-50 p-2.5 rounded border border-slate-200">
                  {selectedProvince.summary}
                </p>
              </div>
            </div>
          </div>

          <div className="pt-3 border-t border-slate-200 flex items-center justify-between text-slate-500 text-[11px]">
            <span>Telemetry Source: SAPS DPCI &amp; SABRIC Interbank Feed</span>
            <span className="font-mono text-cyan-800 font-semibold">Geo-Coordinate Ref: SA-GEO-v4</span>
          </div>
        </div>
      </div>
    </section>
  );
}
