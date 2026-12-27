import { useMemo } from 'react';
import { SystemStats, TelemetryPoint } from '../types/system';
import { formatFreqGhz, formatPercent, formatSpeed, formatUptime } from '../lib/format';
import { SvgLineChart } from './SvgLineChart';

interface PerformanceViewProps {
  stats: SystemStats;
  history: TelemetryPoint[];
}

export function PerformanceView({ stats, history }: PerformanceViewProps) {
  const cpuTotalSeries = useMemo(() => history.map((p) => p.cpuTotal), [history]);
  const ramSeries = useMemo(() => history.map((p) => p.ramPercent), [history]);
  const diskReadSeries = useMemo(() => history.map((p) => p.diskReadMbS), [history]);
  const diskWriteSeries = useMemo(() => history.map((p) => p.diskWriteMbS), [history]);

  const diskMax = useMemo(() => {
    const peak = Math.max(
      12,
      ...diskReadSeries,
      ...diskWriteSeries,
      stats.diskReadMbS,
      stats.diskWriteMbS
    );
    return Math.ceil(peak * 1.25);
  }, [diskReadSeries, diskWriteSeries, stats.diskReadMbS, stats.diskWriteMbS]);

  const avgCpu = useMemo(() => {
    if (cpuTotalSeries.length === 0) return 0;
    return cpuTotalSeries.reduce((sum, v) => sum + v, 0) / cpuTotalSeries.length;
  }, [cpuTotalSeries]);

  const ramFreeGb = Math.max(0, stats.ramTotalGb - stats.ramUsedGb);

  return (
    <div className="h-full overflow-auto p-3 @lg:p-4 space-y-4">
      {/* Header summary */}
      <div className="flex flex-wrap items-baseline justify-between gap-2 pb-1 border-b border-zinc-800/80">
        <div className="min-w-0">
          <h1 className="text-base font-semibold text-zinc-100">Производительность системы</h1>
          <p className="text-xs text-zinc-400 font-mono mt-0.5 break-words">{stats.cpuBrand}</p>
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs font-mono tabular-nums text-zinc-400">
          <span>Окно: 60 сек</span>
          <span aria-hidden="true" className="text-zinc-700">·</span>
          <span>Аптайм: {formatUptime(stats.uptimeSec)}</span>
        </div>
      </div>

      {/* Main CPU Chart Card */}
      <section className="bg-[#111114] border border-zinc-800 rounded-md p-3 @lg:p-4">
        <div className="flex flex-wrap items-start justify-between gap-3 mb-3">
          <div className="min-w-0">
            <div className="text-xs font-medium text-zinc-400">Центральный процессор (общая нагрузка)</div>
            <div className="mt-1 flex flex-wrap items-baseline gap-x-3 gap-y-1">
              <span className="font-mono tabular-nums text-2xl font-semibold text-zinc-100 leading-none">
                {formatPercent(stats.cpuTotal)}
              </span>
              <span className="font-mono tabular-nums text-xs text-zinc-500 whitespace-nowrap">
                Средняя за 60с: {formatPercent(avgCpu)}
              </span>
            </div>
          </div>

          <div className="grid grid-cols-2 @md:flex @md:flex-wrap items-center gap-x-5 gap-y-2 text-left @md:text-right font-mono tabular-nums">
            <div>
              <div className="text-[11px] text-zinc-500">Частота</div>
              <div className="text-sm text-zinc-200 whitespace-nowrap">{formatFreqGhz(stats.cpuFreqMhz)}</div>
            </div>
            <div>
              <div className="text-[11px] text-zinc-500">Ядра / Потоки</div>
              <div className="text-sm text-zinc-200 whitespace-nowrap">{stats.cpuCores.length} лог.</div>
            </div>
            <div>
              <div className="text-[11px] text-zinc-500">Процессы</div>
              <div className="text-sm text-zinc-200 whitespace-nowrap">{stats.processCount}</div>
            </div>
            <div>
              <div className="text-[11px] text-zinc-500">Потоки ОС</div>
              <div className="text-sm text-zinc-200 whitespace-nowrap">{stats.threadCount}</div>
            </div>
          </div>
        </div>

        <div className="bg-[#09090b] border border-zinc-800/80 rounded p-1.5">
          <SvgLineChart
            series={[
              {
                data: cpuTotalSeries,
                stroke: stats.cpuTotal >= 75 ? '#f87171' : '#38bdf8',
                fill: stats.cpuTotal >= 75 ? '#ef4444' : '#38bdf8',
                strokeWidth: 2,
              },
            ]}
            max={100}
            height={176}
          />
        </div>

        <div className="mt-1.5 flex items-center justify-between text-[10px] font-mono tabular-nums text-zinc-500">
          <span>60 секунд назад</span>
          <span>30 секунд</span>
          <span>Сейчас</span>
        </div>
      </section>

      {/* Per-Core Mini Graphs Grid */}
      <section>
        <div className="flex items-center justify-between mb-2">
          <h2 className="text-xs font-medium text-zinc-300">
            Нагрузка по логическим ядрам ({stats.cpuCores.length})
          </h2>
          <span className="text-[11px] font-mono tabular-nums text-zinc-500">0–100%</span>
        </div>
        <div className="grid grid-cols-2 @md:grid-cols-3 @2xl:grid-cols-4 @5xl:grid-cols-6 gap-2.5">
          {stats.cpuCores.map((coreVal, idx) => {
            const coreHistory = history.map((pt) => pt.cpuCores[idx] ?? 0);
            const high = coreVal >= 75;
            const warn = coreVal >= 45;
            return (
              <div
                key={`core-${idx}`}
                className="bg-[#18181b] border border-zinc-800 rounded-md p-2.5"
              >
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-[11px] font-mono text-zinc-400">Ядро {idx}</span>
                  <span
                    className={`text-[11px] font-mono tabular-nums font-medium ${
                      high ? 'text-red-400' : warn ? 'text-amber-300' : 'text-zinc-200'
                    }`}
                  >
                    {formatPercent(coreVal)}
                  </span>
                </div>
                <div className="bg-[#09090b] border border-zinc-800/70 rounded overflow-hidden">
                  <SvgLineChart
                    series={[
                      {
                        data: coreHistory,
                        stroke: high ? '#f87171' : warn ? '#fbbf24' : '#38bdf8',
                        fill: high ? '#ef4444' : warn ? '#f59e0b' : '#38bdf8',
                        strokeWidth: 1.5,
                      },
                    ]}
                    max={100}
                    height={54}
                    compact
                  />
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Bottom Dual Row: RAM & Disk I/O */}
      <div className="grid grid-cols-1 @4xl:grid-cols-2 gap-4">
        {/* RAM Section */}
        <section className="bg-[#111114] border border-zinc-800 rounded-md p-3 @lg:p-4 flex flex-col min-w-0">
          <div className="flex flex-wrap items-start justify-between gap-2 mb-3">
            <div className="min-w-0">
              <div className="text-xs font-medium text-zinc-400">Оперативная память (RAM)</div>
              <div className="mt-1 flex flex-wrap items-baseline gap-x-2.5 gap-y-1">
                <span className="font-mono tabular-nums text-lg @lg:text-xl font-semibold text-zinc-100 leading-none whitespace-nowrap">
                  {stats.ramUsedGb.toFixed(2)} / {stats.ramTotalGb.toFixed(0)} ГБ
                </span>
                <span className="font-mono tabular-nums text-xs text-zinc-400 whitespace-nowrap">
                  ({formatPercent(stats.ramPercent)})
                </span>
              </div>
            </div>
          </div>

          <div className="bg-[#09090b] border border-zinc-800/80 rounded p-1.5">
            <SvgLineChart
              series={[
                {
                  data: ramSeries,
                  stroke: '#e4e4e7',
                  fill: '#a1a1aa',
                  strokeWidth: 1.8,
                },
              ]}
              max={100}
              height={144}
            />
          </div>

          <div className="mt-3 grid grid-cols-2 @sm:grid-cols-3 gap-2 pt-3 border-t border-zinc-800/70 font-mono tabular-nums">
            <div className="min-w-0">
              <div className="text-[11px] text-zinc-500">Доступно</div>
              <div className="text-xs text-zinc-200 whitespace-nowrap">{ramFreeGb.toFixed(2)} ГБ</div>
            </div>
            <div className="min-w-0">
              <div className="text-[11px] text-zinc-500">Кэшировано</div>
              <div className="text-xs text-zinc-200 whitespace-nowrap">{stats.ramCachedGb.toFixed(2)} ГБ</div>
            </div>
            <div className="min-w-0 col-span-2 @sm:col-span-1">
              <div className="text-[11px] text-zinc-500">Файл подкачки</div>
              <div className="text-xs text-zinc-200 whitespace-nowrap">
                {stats.swapUsedGb.toFixed(2)} / {stats.swapTotalGb.toFixed(0)} ГБ
              </div>
            </div>
          </div>
        </section>

        {/* Disk I/O Section */}
        <section className="bg-[#111114] border border-zinc-800 rounded-md p-3 @lg:p-4 flex flex-col min-w-0">
          <div className="flex flex-wrap items-start justify-between gap-2 mb-3">
            <div className="min-w-0">
              <div className="text-xs font-medium text-zinc-400">Дисковая подсистема (I/O)</div>
              <div className="mt-1 flex flex-wrap items-baseline gap-x-3 gap-y-1">
                <span className="font-mono tabular-nums text-lg @lg:text-xl font-semibold text-zinc-100 leading-none whitespace-nowrap">
                  {formatSpeed(stats.diskReadMbS + stats.diskWriteMbS)}
                </span>
                <span className="text-[11px] font-mono text-zinc-500 whitespace-nowrap">
                  Шкала до {diskMax} МБ/с
                </span>
              </div>
            </div>
            <div className="flex items-center gap-3 text-[11px] font-mono tabular-nums shrink-0">
              <span className="text-sky-400">Чтение</span>
              <span className="text-amber-400">Запись</span>
            </div>
          </div>

          <div className="bg-[#09090b] border border-zinc-800/80 rounded p-1.5">
            <SvgLineChart
              series={[
                {
                  data: diskReadSeries,
                  stroke: '#38bdf8',
                  fill: '#38bdf8',
                  strokeWidth: 1.8,
                },
                {
                  data: diskWriteSeries,
                  stroke: '#fbbf24',
                  fill: '#f59e0b',
                  strokeWidth: 1.5,
                  dashed: true,
                },
              ]}
              max={diskMax}
              height={144}
            />
          </div>

          <div className="mt-3 grid grid-cols-2 @sm:grid-cols-3 gap-2 pt-3 border-t border-zinc-800/70 font-mono tabular-nums">
            <div className="min-w-0">
              <div className="text-[11px] text-zinc-500">Чтение</div>
              <div className="text-xs text-sky-300 whitespace-nowrap">{formatSpeed(stats.diskReadMbS)}</div>
            </div>
            <div className="min-w-0">
              <div className="text-[11px] text-zinc-500">Запись</div>
              <div className="text-xs text-amber-300 whitespace-nowrap">{formatSpeed(stats.diskWriteMbS)}</div>
            </div>
            <div className="min-w-0 col-span-2 @sm:col-span-1">
              <div className="text-[11px] text-zinc-500">Суммарно</div>
              <div className="text-xs text-zinc-200 whitespace-nowrap">
                {formatSpeed(stats.diskReadMbS + stats.diskWriteMbS)}
              </div>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
