import { useMemo, useState } from 'react';
import { Eye, Info, RefreshCw, XCircle } from 'lucide-react';
import { GpuHistoryPoint, GpuSnapshot, ProcessInfo } from '../types/system';
import { formatMb, formatPercent } from '../lib/format';
import { SvgLineChart } from './SvgLineChart';
import { ThreatIcon } from './ThreatIcon';
import { ProcessIcon } from './ProcessIcon';

interface GpuViewProps {
  snapshot: GpuSnapshot | null;
  history: GpuHistoryPoint[];
  processes: ProcessInfo[];
  iconMap: Record<string, string | null>;
  loading: boolean;
  onRefresh: () => void;
  onInspectProcess: (pid: number) => void;
  onKillProcess: (proc: ProcessInfo) => void;
}

export function GpuView({
  snapshot,
  history,
  processes,
  iconMap,
  loading,
  onRefresh,
  onInspectProcess,
  onKillProcess,
}: GpuViewProps) {
  const [selectedIndex, setSelectedIndex] = useState(0);

  const procByPid = useMemo(() => {
    const map = new Map<number, ProcessInfo>();
    for (const p of processes) map.set(p.pid, p);
    return map;
  }, [processes]);

  const gpuSeries = useMemo(() => history.map((p) => p.utilizationGpu), [history]);
  const memCtrlSeries = useMemo(() => history.map((p) => p.utilizationMem), [history]);
  const tempSeries = useMemo(() => history.map((p) => p.temperatureC), [history]);
  const powerSeries = useMemo(() => history.map((p) => p.powerDrawW), [history]);

  const device = useMemo(() => {
    if (!snapshot || snapshot.devices.length === 0) return null;
    return snapshot.devices[selectedIndex] ?? snapshot.devices[0];
  }, [snapshot, selectedIndex]);

  const powerMax = useMemo(() => {
    const limit = device?.powerLimitW ?? 0;
    const peak = Math.max(100, limit, ...powerSeries, device?.powerDrawW ?? 0);
    return Math.ceil(peak * 1.15);
  }, [device?.powerLimitW, device?.powerDrawW, powerSeries]);

  const normalizedPowerSeries = useMemo(() => {
    if (powerMax <= 0) return [];
    return powerSeries.map((w) => (w / powerMax) * 100);
  }, [powerSeries, powerMax]);

  const vramPercent = useMemo(() => {
    if (!device || device.vramUsedMb === null || !device.vramTotalMb) return null;
    return Math.max(0, Math.min(100, (device.vramUsedMb / device.vramTotalMb) * 100));
  }, [device]);

  const sortedGpuProcesses = useMemo(() => {
    if (!snapshot) return [];
    return [...snapshot.processes].sort((a, b) => b.vramMb - a.vramMb);
  }, [snapshot]);

  if (!snapshot) {
    return (
      <div className="h-full flex items-center justify-center p-6">
        <div className="bg-[#111114] border border-zinc-800 rounded-md px-5 py-4 text-center">
          <div className="text-sm font-medium text-zinc-200">Опрос видеоадаптеров...</div>
          <div className="mt-1 text-xs font-mono text-zinc-500">
            Чтение датчиков nvidia-smi / Windows GPU Counters
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="h-full overflow-auto p-3 @lg:p-4 space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3 pb-2 border-b border-zinc-800/80">
        <div className="min-w-0 flex-1">
          <h1 className="text-base font-semibold text-zinc-100 break-words">
            {device ? device.name : 'Видеокарта (GPU)'}
          </h1>
          <p className="text-xs text-zinc-400 font-mono mt-0.5 break-words">
            {device ? (
              <>
                {device.vendor} · Драйвер: {device.driverVersion || '—'} · Источник:{' '}
                {device.sensorsSource}
              </>
            ) : (
              'Графический адаптер не обнаружен'
            )}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0 flex-wrap">
          {snapshot.devices.length > 1 && (
            <div className="flex items-center bg-[#18181b] border border-zinc-800 rounded-md p-0.5">
              {snapshot.devices.map((d, idx) => (
                <button
                  key={`${d.index}-${d.name}`}
                  type="button"
                  onClick={() => setSelectedIndex(idx)}
                  className={`px-2 py-1 rounded text-xs font-mono cursor-pointer transition-colors ${
                    (snapshot.devices[selectedIndex] ? selectedIndex : 0) === idx
                      ? 'bg-[#202024] text-zinc-100 border border-zinc-700/70'
                      : 'text-zinc-400 border border-transparent hover:text-zinc-200'
                  }`}
                >
                  GPU {d.index}
                </button>
              ))}
            </div>
          )}

          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium bg-[#18181b] border border-zinc-800 text-zinc-300 hover:bg-[#202024] hover:text-zinc-100 transition-colors cursor-pointer disabled:opacity-50"
          >
            <RefreshCw size={12} className={loading ? 'animate-spin' : ''} />
            <span>Обновить</span>
          </button>
        </div>
      </div>

      {snapshot.note && (
        <div className="flex items-start gap-2 bg-[#141418] border border-zinc-800 rounded-md px-3 py-2 text-xs text-zinc-400">
          <Info size={14} className="text-sky-400 shrink-0 mt-0.5" />
          <span>{snapshot.note}</span>
        </div>
      )}

      {device && (
        <>
          {/* KPI Strip */}
          <div className="grid grid-cols-2 @2xl:grid-cols-3 @4xl:grid-cols-5 gap-2.5">
            <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2.5 min-w-0 overflow-hidden">
              <div className="text-[11px] text-zinc-500 truncate">Загрузка ядра</div>
              <div
                className={`mt-1 font-mono tabular-nums text-lg @lg:text-xl font-semibold leading-none truncate ${
                  (device.utilizationGpu ?? 0) >= 85
                    ? 'text-red-400'
                    : (device.utilizationGpu ?? 0) >= 55
                    ? 'text-amber-300'
                    : 'text-sky-400'
                }`}
              >
                {device.utilizationGpu !== null ? formatPercent(device.utilizationGpu) : '—'}
              </div>
            </div>

            <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2.5 min-w-0 overflow-hidden">
              <div className="text-[11px] text-zinc-500 truncate">Видеопамять (VRAM)</div>
              <div className="mt-1 font-mono tabular-nums text-lg @lg:text-xl font-semibold text-zinc-100 leading-none truncate">
                {device.vramUsedMb !== null
                  ? formatMb(device.vramUsedMb)
                  : device.vramTotalMb !== null
                  ? formatMb(device.vramTotalMb)
                  : '—'}
              </div>
              {device.vramUsedMb !== null && device.vramTotalMb !== null && (
                <div className="mt-1 text-[10px] font-mono tabular-nums text-zinc-500 truncate">
                  из {formatMb(device.vramTotalMb)}{' '}
                  {vramPercent !== null ? `(${vramPercent.toFixed(0)}%)` : ''}
                </div>
              )}
            </div>

            <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2.5 min-w-0 overflow-hidden">
              <div className="text-[11px] text-zinc-500 truncate">Температура</div>
              <div
                className={`mt-1 font-mono tabular-nums text-lg @lg:text-xl font-semibold leading-none truncate ${
                  device.temperatureC === null
                    ? 'text-zinc-500'
                    : device.temperatureC >= 80
                    ? 'text-red-400'
                    : device.temperatureC >= 68
                    ? 'text-amber-400'
                    : 'text-emerald-400'
                }`}
              >
                {device.temperatureC !== null ? `${device.temperatureC.toFixed(0)} °C` : '—'}
              </div>
            </div>

            <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2.5 min-w-0 overflow-hidden">
              <div className="text-[11px] text-zinc-500 truncate">Питание</div>
              <div className="mt-1 font-mono tabular-nums text-lg @lg:text-xl font-semibold text-zinc-100 leading-none truncate">
                {device.powerDrawW !== null ? `${device.powerDrawW.toFixed(0)} Вт` : '—'}
              </div>
              {device.powerLimitW !== null && (
                <div className="mt-1 text-[10px] font-mono tabular-nums text-zinc-500 truncate">
                  Лимит: {device.powerLimitW.toFixed(0)} Вт
                </div>
              )}
            </div>

            <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2.5 min-w-0 overflow-hidden col-span-2 @2xl:col-span-2 @4xl:col-span-1">
              <div className="text-[11px] text-zinc-500 truncate">Частота ядра</div>
              <div className="mt-1 font-mono tabular-nums text-lg @lg:text-xl font-semibold text-zinc-100 leading-none truncate">
                {device.clockCoreMhz !== null ? `${device.clockCoreMhz} МГц` : '—'}
              </div>
              {device.clockMemMhz !== null && (
                <div className="mt-1 text-[10px] font-mono tabular-nums text-zinc-500 truncate">
                  Память: {device.clockMemMhz} МГц
                </div>
              )}
            </div>
          </div>

          {/* Charts Row */}
          <div className="grid grid-cols-1 @4xl:grid-cols-2 gap-4">
            <section className="bg-[#111114] border border-zinc-800 rounded-md p-3 @lg:p-4 min-w-0">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                <div>
                  <div className="text-xs font-medium text-zinc-300">
                    Загрузка GPU и контроллера памяти
                  </div>
                  <div className="text-[11px] font-mono text-zinc-500 mt-0.5">
                    Окно: 60 сек · 0–100%
                  </div>
                </div>
                <div className="flex items-center gap-3 text-[11px] font-mono tabular-nums">
                  <span className="text-sky-400">
                    Ядро {device.utilizationGpu !== null ? formatPercent(device.utilizationGpu) : '—'}
                  </span>
                  <span className="text-violet-400">
                    Память{' '}
                    {device.utilizationMem !== null ? formatPercent(device.utilizationMem) : '—'}
                  </span>
                </div>
              </div>
              <div className="bg-[#09090b] border border-zinc-800/80 rounded p-1.5">
                <SvgLineChart
                  series={[
                    {
                      data: gpuSeries,
                      stroke: (device.utilizationGpu ?? 0) >= 85 ? '#f87171' : '#38bdf8',
                      fill: (device.utilizationGpu ?? 0) >= 85 ? '#ef4444' : '#38bdf8',
                      strokeWidth: 2,
                    },
                    {
                      data: memCtrlSeries,
                      stroke: '#a78bfa',
                      fill: '#8b5cf6',
                      strokeWidth: 1.5,
                      dashed: true,
                    },
                  ]}
                  max={100}
                  height={150}
                />
              </div>
            </section>

            <section className="bg-[#111114] border border-zinc-800 rounded-md p-3 @lg:p-4 min-w-0">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                <div>
                  <div className="text-xs font-medium text-zinc-300">
                    Температура и энергопотребление
                  </div>
                  <div className="text-[11px] font-mono text-zinc-500 mt-0.5">
                    Температура 0–100 °C · Мощность до {powerMax} Вт
                  </div>
                </div>
                <div className="flex items-center gap-3 text-[11px] font-mono tabular-nums">
                  <span className="text-orange-400">
                    {device.temperatureC !== null ? `${device.temperatureC.toFixed(0)} °C` : '—'}
                  </span>
                  <span className="text-emerald-400">
                    {device.powerDrawW !== null ? `${device.powerDrawW.toFixed(0)} Вт` : '—'}
                  </span>
                </div>
              </div>
              <div className="bg-[#09090b] border border-zinc-800/80 rounded p-1.5">
                <SvgLineChart
                  series={[
                    {
                      data: tempSeries,
                      stroke: (device.temperatureC ?? 0) >= 80 ? '#ef4444' : '#fb923c',
                      fill: '#f97316',
                      strokeWidth: 2,
                    },
                    {
                      data: normalizedPowerSeries,
                      stroke: '#34d399',
                      strokeWidth: 1.5,
                      dashed: true,
                    },
                  ]}
                  max={100}
                  height={150}
                />
              </div>
            </section>
          </div>

          {/* Hardware Specs Grid */}
          <section className="bg-[#111114] border border-zinc-800 rounded-md p-3 @lg:p-4">
            <h2 className="text-xs font-medium text-zinc-300 mb-3">Параметры адаптера</h2>
            <div className="grid grid-cols-2 @md:grid-cols-3 @2xl:grid-cols-4 gap-2.5 font-mono tabular-nums">
              <div className="bg-[#18181b] border border-zinc-800/80 rounded px-3 py-2 min-w-0 overflow-hidden">
                <div className="text-[10px] text-zinc-500 font-sans truncate">Производитель</div>
                <div className="mt-0.5 text-xs text-zinc-200 truncate">{device.vendor}</div>
              </div>
              <div className="bg-[#18181b] border border-zinc-800/80 rounded px-3 py-2 min-w-0 overflow-hidden">
                <div className="text-[10px] text-zinc-500 font-sans truncate">Версия драйвера</div>
                <div className="mt-0.5 text-xs text-zinc-200 truncate">{device.driverVersion || '—'}</div>
              </div>
              <div className="bg-[#18181b] border border-zinc-800/80 rounded px-3 py-2 min-w-0 overflow-hidden">
                <div className="text-[10px] text-zinc-500 font-sans truncate">Режим питания (P-State)</div>
                <div className="mt-0.5 text-xs text-zinc-200 truncate">{device.pstate ?? '—'}</div>
              </div>
              <div className="bg-[#18181b] border border-zinc-800/80 rounded px-3 py-2 min-w-0 overflow-hidden">
                <div className="text-[10px] text-zinc-500 font-sans truncate">Интерфейс PCIe</div>
                <div className="mt-0.5 text-xs text-zinc-200 truncate">
                  {device.pcieGen && device.pcieWidth
                    ? `Gen${device.pcieGen} x${device.pcieWidth}`
                    : '—'}
                </div>
              </div>
              <div
                className="bg-[#18181b] border border-zinc-800/80 rounded px-3 py-2 min-w-0 overflow-hidden"
                title={
                  device.fanSpeedPct !== null && device.fanSpeedPct <= 0.1
                    ? 'Вентиляторы остановлены в простое (режим Zero-RPM) либо датчик оборотов недоступен'
                    : undefined
                }
              >
                <div className="text-[10px] text-zinc-500 font-sans truncate">Вентилятор</div>
                <div className="mt-0.5 text-xs text-zinc-200 truncate">
                  {device.fanSpeedPct === null
                    ? '—'
                    : device.fanSpeedPct <= 0.1
                    ? '0% (стоп)'
                    : `${device.fanSpeedPct.toFixed(0)}%`}
                </div>
              </div>
              <div className="bg-[#18181b] border border-zinc-800/80 rounded px-3 py-2 min-w-0 overflow-hidden">
                <div className="text-[10px] text-zinc-500 font-sans truncate">Частота памяти</div>
                <div className="mt-0.5 text-xs text-zinc-200 truncate">
                  {device.clockMemMhz !== null ? `${device.clockMemMhz} МГц` : '—'}
                </div>
              </div>
              <div className="bg-[#18181b] border border-zinc-800/80 rounded px-3 py-2 min-w-0 overflow-hidden">
                <div className="text-[10px] text-zinc-500 font-sans truncate">Разрешение / Гц</div>
                <div className="mt-0.5 text-xs text-zinc-200 truncate">
                  {device.resolution
                    ? `${device.resolution}${device.refreshHz ? ` @ ${device.refreshHz} Гц` : ''}`
                    : '—'}
                </div>
              </div>
              <div className="bg-[#18181b] border border-zinc-800/80 rounded px-3 py-2 min-w-0 overflow-hidden">
                <div className="text-[10px] text-zinc-500 font-sans truncate">Объём VRAM</div>
                <div className="mt-0.5 text-xs text-zinc-200 truncate">
                  {device.vramTotalMb !== null ? formatMb(device.vramTotalMb) : '—'}
                </div>
              </div>
            </div>
          </section>

          {/* Processes using GPU */}
          <section className="bg-[#111114] border border-zinc-800 rounded-md overflow-hidden">
            <div className="px-4 py-2.5 border-b border-zinc-800 flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-xs font-medium text-zinc-300">
                Процессы на видеокарте ({sortedGpuProcesses.length})
              </h2>
              {device.vramTotalMb !== null && (
                <span className="text-[11px] font-mono tabular-nums text-zinc-500 whitespace-nowrap">
                  Всего доступно: {formatMb(device.vramTotalMb)}
                </span>
              )}
            </div>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[560px] border-collapse text-left text-xs">
                <thead className="bg-[#141418] border-b border-zinc-800 text-[11px] text-zinc-400">
                  <tr>
                    <th className="py-2 pl-4 pr-2 font-medium">Процесс</th>
                    <th className="py-2 px-2 font-medium text-right">PID</th>
                    <th className="py-2 px-2 font-medium">Движок</th>
                    <th className="py-2 px-2 font-medium text-right">Видеопамять</th>
                    <th className="py-2 px-2 font-medium w-40">Доля VRAM</th>
                    <th className="py-2 pl-2 pr-4 font-medium text-right">Действия</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/60">
                  {sortedGpuProcesses.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-8 text-center text-xs text-zinc-500">
                        Активные процессы на GPU не обнаружены или недоступны через текущий драйвер
                      </td>
                    </tr>
                  ) : (
                    sortedGpuProcesses.map((gp) => {
                      const proc = procByPid.get(gp.pid);
                      const pct =
                        device.vramTotalMb && device.vramTotalMb > 0
                          ? Math.min(100, (gp.vramMb / device.vramTotalMb) * 100)
                          : 0;
                      const isDanger = proc?.threatLevel === 'danger';
                      return (
                        <tr
                          key={`${gp.pid}-${gp.engine}`}
                          className={`transition-colors ${
                            isDanger
                              ? 'bg-red-950/20 hover:bg-red-950/35'
                              : 'hover:bg-[#18181b]/80'
                          }`}
                        >
                          <td className="py-2 pl-4 pr-2">
                            <div className="flex items-center gap-1.5">
                              <ProcessIcon
                                name={gp.processName}
                                exePath={proc?.exePath}
                                iconUrl={proc?.exePath ? iconMap[proc.exePath] : null}
                                threatLevel={proc?.threatLevel}
                                size={16}
                              />
                              {proc && <ThreatIcon level={proc.threatLevel} />}
                              <button
                                type="button"
                                onClick={() => proc && onInspectProcess(gp.pid)}
                                className={`font-medium truncate max-w-[220px] ${
                                  proc
                                    ? 'text-zinc-200 hover:text-sky-300 cursor-pointer'
                                    : 'text-zinc-400 cursor-default'
                                }`}
                              >
                                {gp.processName}
                              </button>
                            </div>
                          </td>
                          <td className="py-2 px-2 text-right font-mono tabular-nums text-zinc-400">
                            {gp.pid}
                          </td>
                          <td className="py-2 px-2 font-mono text-[11px] text-zinc-400">
                            {gp.engine}
                          </td>
                          <td className="py-2 px-2 text-right font-mono tabular-nums text-zinc-100">
                            {formatMb(gp.vramMb)}
                          </td>
                          <td className="py-2 px-2">
                            <div className="flex items-center gap-2">
                              <div className="flex-1 h-1.5 bg-zinc-800 rounded overflow-hidden">
                                <div
                                  className={`h-full rounded ${
                                    isDanger ? 'bg-red-500' : 'bg-sky-500'
                                  }`}
                                  style={{ width: `${Math.max(1, pct)}%` }}
                                />
                              </div>
                              <span className="w-10 text-right font-mono tabular-nums text-[10px] text-zinc-500">
                                {pct.toFixed(1)}%
                              </span>
                            </div>
                          </td>
                          <td className="py-2 pl-2 pr-4 text-right whitespace-nowrap">
                            {proc && (
                              <div className="inline-flex items-center gap-1">
                                <button
                                  type="button"
                                  onClick={() => onInspectProcess(gp.pid)}
                                  className="p-1 rounded text-zinc-400 hover:text-sky-300 hover:bg-zinc-800/80 cursor-pointer"
                                  title="Открыть инспектор процесса"
                                >
                                  <Eye size={13} />
                                </button>
                                {!proc.isSystemCritical && (
                                  <button
                                    type="button"
                                    onClick={() => onKillProcess(proc)}
                                    className="p-1 rounded text-zinc-400 hover:text-red-400 hover:bg-red-950/40 cursor-pointer"
                                    title="Завершить процесс"
                                  >
                                    <XCircle size={13} />
                                  </button>
                                )}
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
