import React, { useId, useMemo, useState } from 'react';
import { EntityActivityPoint } from '../types/investigation';

interface Props {
  points?: EntityActivityPoint[];
  totalCount?: number;
  recent7dCount?: number;
  windowLabel?: string;
  width?: number;
  height?: number;
  showMetric?: boolean;
  compact?: boolean;
}

function formatShortDate(dateStr: string): string {
  if (!dateStr || dateStr.length < 10) return dateStr;
  const parts = dateStr.split('-');
  if (parts.length !== 3) return dateStr;
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const mIdx = Number(parts[1]) - 1;
  const day = Number(parts[2]);
  if (Number.isNaN(mIdx) || mIdx < 0 || mIdx > 11 || Number.isNaN(day)) return dateStr;
  return `${day} ${months[mIdx]}`;
}

export function EntityActivitySparkline({
  points,
  totalCount = 0,
  recent7dCount = 0,
  windowLabel = '14d',
  width = 96,
  height = 24,
  showMetric = true,
  compact = false,
}: Props) {
  const gradId = useId().replace(/:/g, '');
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const safePoints = useMemo<EntityActivityPoint[]>(() => {
    if (Array.isArray(points) && points.length >= 2) return points;
    if (Array.isArray(points) && points.length === 1) {
      return [
        { date: points[0].date, count: 0 },
        points[0],
      ];
    }
    return [
      { date: '', count: 0 },
      { date: '', count: 0 },
    ];
  }, [points]);

  const { linePath, areaPath, coords, maxCount, peakPoint, hasActivity } = useMemo(() => {
    const padX = 3;
    const padY = 3;
    const plotW = Math.max(10, width - padX * 2);
    const plotH = Math.max(6, height - padY * 2);
    const counts = safePoints.map((p) => p.count || 0);
    const maxVal = Math.max(...counts, 0);
    const active = maxVal > 0;

    let bestPeak = safePoints[0];
    for (const pt of safePoints) {
      if ((pt.count || 0) >= (bestPeak?.count || 0)) bestPeak = pt;
    }

    const stepX = safePoints.length > 1 ? plotW / (safePoints.length - 1) : plotW;
    const pts = safePoints.map((p, idx) => {
      const x = padX + idx * stepX;
      const ratio = active ? (p.count || 0) / maxVal : 0;
      const y = active ? padY + plotH - ratio * plotH : height - padY - 1;
      return { x, y, point: p };
    });

    // Build smooth cubic bezier sparkline path (monotone-friendly tension)
    let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
    for (let i = 1; i < pts.length; i++) {
      const prev = pts[i - 1];
      const curr = pts[i];
      const cpX = ((prev.x + curr.x) / 2).toFixed(1);
      d += ` C ${cpX} ${prev.y.toFixed(1)}, ${cpX} ${curr.y.toFixed(1)}, ${curr.x.toFixed(1)} ${curr.y.toFixed(1)}`;
    }

    const baselineY = (height - padY).toFixed(1);
    const area = `${d} L ${pts[pts.length - 1].x.toFixed(1)} ${baselineY} L ${pts[0].x.toFixed(1)} ${baselineY} Z`;

    return {
      linePath: d,
      areaPath: area,
      coords: pts,
      maxCount: maxVal,
      peakPoint: bestPeak,
      hasActivity: active,
    };
  }, [safePoints, width, height]);

  const activeCoord = hoverIdx !== null ? coords[hoverIdx] : null;
  const lastNonZeroIdx = useMemo(() => {
    for (let i = coords.length - 1; i >= 0; i--) {
      if ((coords[i].point.count || 0) > 0) return i;
    }
    return coords.length - 1;
  }, [coords]);

  const strokeColor = !hasActivity ? '#CBD5E1' : recent7dCount > 0 ? '#0891B2' : '#475569';
  const fillColor = !hasActivity ? '#CBD5E1' : recent7dCount > 0 ? '#06B6D4' : '#64748B';
  const seriesTotal = useMemo(
    () => safePoints.reduce((acc, p) => acc + (p.count || 0), 0),
    [safePoints]
  );
  const displayTotal = seriesTotal > 0 ? seriesTotal : totalCount;

  const ariaSummary = hasActivity
    ? `Entity addition timeline (${windowLabel === 'span' ? 'case history' : 'last 14 days'}): ${displayTotal} entities added, ${recent7dCount} in last 7 days, peak ${maxCount} on ${peakPoint?.date || 'active day'}.`
    : 'No entity additions recorded yet.';

  function handleMouseMove(e: React.MouseEvent<SVGSVGElement>) {
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width <= 0 || coords.length === 0) return;
    const relX = ((e.clientX - rect.left) / rect.width) * width;
    let closest = 0;
    let minDist = Infinity;
    for (let i = 0; i < coords.length; i++) {
      const dist = Math.abs(coords[i].x - relX);
      if (dist < minDist) {
        minDist = dist;
        closest = i;
      }
    }
    setHoverIdx(closest);
  }

  return (
    <div
      className="relative inline-flex items-center gap-2 select-none"
      onClick={(e) => e.stopPropagation()}
    >
      <div className="relative">
        <svg
          width={width}
          height={height}
          viewBox={`0 0 ${width} ${height}`}
          role="img"
          aria-label={ariaSummary}
          onMouseMove={handleMouseMove}
          onMouseLeave={() => setHoverIdx(null)}
          className="overflow-visible block cursor-crosshair"
        >
          <defs>
            <linearGradient id={`spark-${gradId}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={fillColor} stopOpacity={hasActivity ? 0.22 : 0.04} />
              <stop offset="100%" stopColor={fillColor} stopOpacity={0} />
            </linearGradient>
          </defs>

          {/* Subtle baseline */}
          <line
            x1={2}
            y1={height - 3}
            x2={width - 2}
            y2={height - 3}
            stroke="#E2E8F0"
            strokeWidth={1}
          />

          {/* Area fill */}
          {hasActivity && <path d={areaPath} fill={`url(#spark-${gradId})`} />}

          {/* Sparkline curve */}
          <path
            d={linePath}
            fill="none"
            stroke={strokeColor}
            strokeWidth={hasActivity ? 1.6 : 1.2}
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeDasharray={hasActivity ? undefined : '2 2'}
          />

          {/* Hover guide + active point */}
          {activeCoord ? (
            <>
              <line
                x1={activeCoord.x}
                y1={2}
                x2={activeCoord.x}
                y2={height - 2}
                stroke="#94A3B8"
                strokeWidth={0.8}
                strokeDasharray="2 2"
              />
              <circle
                cx={activeCoord.x}
                cy={activeCoord.y}
                r={2.8}
                fill="#FFFFFF"
                stroke={strokeColor}
                strokeWidth={1.6}
              />
            </>
          ) : (
            hasActivity &&
            coords[lastNonZeroIdx] && (
              <circle
                cx={coords[lastNonZeroIdx].x}
                cy={coords[lastNonZeroIdx].y}
                r={2.2}
                fill={strokeColor}
              />
            )
          )}
        </svg>

        {/* Interactive Scrub Tooltip */}
        {activeCoord && activeCoord.point.date && (
          <div className="pointer-events-none absolute bottom-full left-1/2 -translate-x-1/2 mb-1.5 z-50 px-2 py-1 rounded bg-[#0B192C] text-white text-[10px] font-mono tabular-nums whitespace-nowrap shadow-lg border border-slate-700">
            <span className="text-slate-300">{formatShortDate(activeCoord.point.date)}:</span>{' '}
            <span className="text-cyan-300 font-semibold">
              +{activeCoord.point.count} {activeCoord.point.count === 1 ? 'entity' : 'entities'}
            </span>
          </div>
        )}
      </div>

      {showMetric && (
        <div
          className={`font-mono tabular-nums leading-tight ${compact ? 'text-[10px]' : 'text-[11px]'} text-right shrink-0`}
          title={ariaSummary}
        >
          {hasActivity ? (
            recent7dCount > 0 ? (
              <span className="text-cyan-800 font-semibold">+{recent7dCount} / 7d</span>
            ) : (
              <span className="text-slate-500">{displayTotal} total</span>
            )
          ) : (
            <span className="text-slate-400">0 / 14d</span>
          )}
        </div>
      )}
    </div>
  );
}
