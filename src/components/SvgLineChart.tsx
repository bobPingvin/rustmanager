import { memo, useId } from 'react';

interface SeriesData {
  data: number[];
  stroke: string;
  fill?: string;
  strokeWidth?: number;
  dashed?: boolean;
}

interface SvgLineChartProps {
  series: SeriesData[];
  max?: number;
  height?: number;
  showGrid?: boolean;
  compact?: boolean;
  yUnit?: string;
  className?: string;
}

function buildPath(points: { x: number; y: number }[]): string {
  if (points.length === 0) return '';
  if (points.length === 1) return `M ${points[0].x} ${points[0].y}`;
  let d = `M ${points[0].x.toFixed(2)} ${points[0].y.toFixed(2)}`;
  for (let i = 1; i < points.length; i++) {
    const prev = points[i - 1];
    const curr = points[i];
    const midX = (prev.x + curr.x) / 2;
    d += ` C ${midX.toFixed(2)} ${prev.y.toFixed(2)}, ${midX.toFixed(2)} ${curr.y.toFixed(2)}, ${curr.x.toFixed(2)} ${curr.y.toFixed(2)}`;
  }
  return d;
}

export const SvgLineChart = memo(function SvgLineChart({
  series,
  max = 100,
  height = 140,
  showGrid = true,
  compact = false,
  className = '',
}: SvgLineChartProps) {
  const uid = useId().replace(/:/g, '');
  const viewW = 600;
  const viewH = 160;
  const padTop = compact ? 6 : 10;
  const padBottom = compact ? 4 : 8;
  const usableH = viewH - padTop - padBottom;

  const computedMax = Math.max(1, max);

  const buildSeriesCoords = (arr: number[]) => {
    const slots = Math.max(arr.length, 2);
    const step = viewW / (slots - 1);
    return arr.map((v, idx) => {
      const clamped = Math.max(0, Math.min(computedMax, v));
      const x = idx * step;
      const y = padTop + usableH - (clamped / computedMax) * usableH;
      return { x, y };
    });
  };

  return (
    <div className={`relative w-full overflow-hidden ${className}`} style={{ height }}>
      <svg
        viewBox={`0 0 ${viewW} ${viewH}`}
        preserveAspectRatio="none"
        className="w-full h-full block"
        aria-hidden="true"
      >
        <defs>
          {series.map((s, idx) =>
            s.fill ? (
              <linearGradient
                key={`grad-${idx}`}
                id={`rm-grad-${uid}-${idx}`}
                x1="0"
                y1="0"
                x2="0"
                y2="1"
              >
                <stop offset="0%" stopColor={s.fill} stopOpacity="0.28" />
                <stop offset="100%" stopColor={s.fill} stopOpacity="0.01" />
              </linearGradient>
            ) : null
          )}
        </defs>

        {showGrid && (
          <g stroke="#27272a" strokeWidth="1" vectorEffect="non-scaling-stroke">
            {[0.25, 0.5, 0.75].map((ratio) => {
              const y = padTop + usableH * ratio;
              return (
                <line
                  key={`h-${ratio}`}
                  x1="0"
                  y1={y}
                  x2={viewW}
                  y2={y}
                  strokeDasharray={compact ? '3 4' : '4 6'}
                />
              );
            })}
            {!compact &&
              [0.2, 0.4, 0.6, 0.8].map((ratio) => {
                const x = viewW * ratio;
                return (
                  <line
                    key={`v-${ratio}`}
                    x1={x}
                    y1={padTop}
                    x2={x}
                    y2={viewH - padBottom}
                    strokeOpacity="0.55"
                  />
                );
              })}
          </g>
        )}

        {series.map((s, idx) => {
          const coords = buildSeriesCoords(s.data);
          if (coords.length < 2) return null;
          const linePath = buildPath(coords);
          const first = coords[0];
          const last = coords[coords.length - 1];
          const areaPath = `${linePath} L ${last.x.toFixed(2)} ${(viewH - padBottom).toFixed(2)} L ${first.x.toFixed(2)} ${(viewH - padBottom).toFixed(2)} Z`;

          return (
            <g key={`series-${idx}`}>
              {s.fill && <path d={areaPath} fill={`url(#rm-grad-${uid}-${idx})`} />}
              <path
                d={linePath}
                fill="none"
                stroke={s.stroke}
                strokeWidth={s.strokeWidth ?? (compact ? 1.5 : 1.75)}
                strokeLinejoin="round"
                strokeLinecap="round"
                strokeDasharray={s.dashed ? '4 4' : undefined}
                vectorEffect="non-scaling-stroke"
              />
            </g>
          );
        })}
      </svg>
    </div>
  );
});
