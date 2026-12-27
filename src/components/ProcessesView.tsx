import { memo, useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Network,
  OctagonX,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import {
  ProcessFilter,
  ProcessInfo,
  SortDirection,
  SortField,
  SystemStats,
  TelemetryPoint,
} from '../types/system';
import { formatMb, formatPercent, formatSpeed } from '../lib/format';
import { ThreatIcon } from './ThreatIcon';
import { ProcessIcon } from './ProcessIcon';
import { SvgLineChart } from './SvgLineChart';

interface ProcessesViewProps {
  stats: SystemStats;
  history: TelemetryPoint[];
  iconMap: Record<string, string | null>;
  selectedPid: number | null;
  onSelectProcess: (pid: number) => void;
  onContextMenuProcess: (pid: number, x: number, y: number) => void;
  onKillProcess: (proc: ProcessInfo) => void;
  onJumpToSecurity: () => void;
}

function getCpuHeatClass(cpu: number): string {
  if (cpu >= 25) return 'bg-red-950/55 text-red-200';
  if (cpu >= 10) return 'bg-amber-950/40 text-amber-200';
  if (cpu >= 4) return 'bg-sky-950/30 text-zinc-100';
  return 'text-zinc-300';
}

function getRamHeatClass(ramMb: number): string {
  if (ramMb >= 2000) return 'bg-red-950/45 text-red-200';
  if (ramMb >= 1000) return 'bg-amber-950/35 text-amber-200';
  if (ramMb >= 400) return 'bg-zinc-800/45 text-zinc-100';
  return 'text-zinc-300';
}

interface ProcessRowProps {
  proc: ProcessInfo;
  iconUrl: string | null | undefined;
  isSelected: boolean;
  onSelect: (pid: number) => void;
  onContextMenu: (pid: number, x: number, y: number) => void;
  onKill: (proc: ProcessInfo) => void;
}

const ProcessRow = memo(function ProcessRow({
  proc,
  iconUrl,
  isSelected,
  onSelect,
  onContextMenu,
  onKill,
}: ProcessRowProps) {
  const diskTotal = proc.diskReadMbS + proc.diskWriteMbS;
  const poolConn = proc.tcpConnections.find((c) => c.isSuspiciousPort);
  const rowTint = isSelected
    ? 'bg-[#202024]'
    : proc.threatLevel === 'danger'
    ? 'bg-red-950/20 hover:bg-red-950/35'
    : proc.threatLevel === 'warning'
    ? 'bg-amber-950/12 hover:bg-amber-950/25'
    : 'hover:bg-[#1a1a1f]';

  return (
    <tr
      onClick={() => onSelect(proc.pid)}
      onContextMenu={(e) => {
        e.preventDefault();
        onContextMenu(proc.pid, e.clientX, e.clientY);
      }}
      className={`h-[38px] cursor-pointer group ${rowTint}`}
    >
      <td className="px-2.5 py-1.5 text-center">
        <ThreatIcon level={proc.threatLevel} size={14} />
      </td>
      <td className="px-2.5 py-1.5 min-w-0">
        <div className="flex items-center gap-2 min-w-0">
          <ProcessIcon
            name={proc.name}
            exePath={proc.exePath}
            iconUrl={iconUrl}
            threatLevel={proc.threatLevel}
            size={20}
          />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5 min-w-0">
              <span
                className={`font-medium truncate ${
                  proc.threatLevel === 'danger'
                    ? 'text-red-200'
                    : proc.threatLevel === 'warning'
                    ? 'text-amber-200'
                    : 'text-zinc-100'
                }`}
              >
                {proc.name}
              </span>
              {proc.childCount > 0 && (
                <span
                  className="text-[10px] font-mono tabular-nums text-zinc-500 shrink-0"
                  title={`Дочерних процессов: ${proc.childCount}`}
                >
                  ({proc.childCount})
                </span>
              )}
              {proc.threatLevel === 'danger' && (
                <span className="text-[10px] font-medium text-red-400 shrink-0 whitespace-nowrap">
                  · Угроза
                </span>
              )}
              {proc.threatLevel === 'warning' && (
                <span className="text-[10px] font-medium text-amber-400 shrink-0 whitespace-nowrap">
                  · Риск
                </span>
              )}
            </div>
            <div className="text-[10px] font-mono text-zinc-500 truncate leading-tight">
              {proc.exePath || 'Нет пути'}
            </div>
          </div>
        </div>
      </td>
      <td className="px-2.5 py-1.5 text-right font-mono tabular-nums text-zinc-400">
        {proc.pid}
      </td>
      <td
        className={`px-2.5 py-1.5 text-right font-mono tabular-nums relative ${getCpuHeatClass(
          proc.cpuUsage
        )}`}
      >
        <span>{formatPercent(proc.cpuUsage)}</span>
        {proc.cpuUsage >= 0.5 && (
          <span
            className={`absolute bottom-0 left-0 h-[2px] ${
              proc.cpuUsage >= 25
                ? 'bg-red-500/80'
                : proc.cpuUsage >= 10
                ? 'bg-amber-400/70'
                : 'bg-sky-400/60'
            }`}
            style={{ width: `${Math.min(100, proc.cpuUsage * 1.4)}%` }}
          />
        )}
      </td>
      <td
        className={`px-2.5 py-1.5 text-right font-mono tabular-nums ${getRamHeatClass(
          proc.memoryMb
        )}`}
      >
        {formatMb(proc.memoryMb)}
      </td>
      <td className="px-2.5 py-1.5 text-right font-mono tabular-nums text-zinc-400">
        {formatSpeed(diskTotal)}
      </td>
      <td className="px-2.5 py-1.5 text-right font-mono tabular-nums">
        {proc.tcpConnections.length === 0 ? (
          <span className="text-zinc-600">—</span>
        ) : poolConn ? (
          <span
            className="text-red-400 font-semibold"
            title="Обнаружен подозрительный порт майнинг-пула"
          >
            :{poolConn.remotePort}
          </span>
        ) : (
          <span className="text-sky-400">{proc.tcpConnections.length} TCP</span>
        )}
      </td>
      <td
        className="px-2.5 py-1.5 text-right"
        onClick={(e) => e.stopPropagation()}
      >
        <button
          type="button"
          onClick={() => onKill(proc)}
          className={`inline-flex items-center justify-center w-6 h-6 rounded cursor-pointer ${
            proc.threatLevel === 'danger'
              ? 'text-red-400 hover:bg-red-600/25 hover:text-red-200'
              : 'text-zinc-500 hover:bg-zinc-800 hover:text-red-300'
          }`}
          title={`Завершить ${proc.name} (PID ${proc.pid})`}
          aria-label={`Завершить процесс ${proc.name}`}
        >
          <OctagonX size={14} />
        </button>
      </td>
    </tr>
  );
});

export function ProcessesView({
  stats,
  history,
  iconMap,
  selectedPid,
  onSelectProcess,
  onContextMenuProcess,
  onKillProcess,
  onJumpToSecurity,
}: ProcessesViewProps) {
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<ProcessFilter>('all');
  const [sortField, setSortField] = useState<SortField>('cpuUsage');
  const [sortDir, setSortDir] = useState<SortDirection>('desc');

  const handleSort = (field: SortField) => {
    if (sortField === field) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDir(field === 'name' ? 'asc' : 'desc');
    }
  };

  const threatAndWarningCount = stats.threatCount + stats.warningCount;
  const totalDiskSpeed = stats.diskReadMbS + stats.diskWriteMbS;

  const filteredProcesses = useMemo(() => {
    const q = search.trim().toLowerCase();

    return stats.processes
      .filter((p) => {
        if (filter === 'threats' && p.threatLevel === 'safe') return false;
        if (filter === 'network' && p.tcpConnections.length === 0) return false;
        if (filter === 'high-cpu' && p.cpuUsage < 3.0) return false;
        if (filter === 'high-ram' && p.memoryMb < 350) return false;

        if (!q) return true;
        return (
          p.name.toLowerCase().includes(q) ||
          String(p.pid).includes(q) ||
          p.exePath.toLowerCase().includes(q) ||
          p.cmdLine.toLowerCase().includes(q) ||
          p.user.toLowerCase().includes(q) ||
          p.tcpConnections.some(
            (c) => `${c.remoteIp}:${c.remotePort}`.includes(q)
          )
        );
      })
      .sort((a, b) => {
        let cmp = 0;
        switch (sortField) {
          case 'name':
            cmp = a.name.localeCompare(b.name);
            break;
          case 'pid':
            cmp = a.pid - b.pid;
            break;
          case 'cpuUsage':
            cmp = a.cpuUsage - b.cpuUsage;
            break;
          case 'memoryMb':
            cmp = a.memoryMb - b.memoryMb;
            break;
          case 'diskTotal':
            cmp = a.diskReadMbS + a.diskWriteMbS - (b.diskReadMbS + b.diskWriteMbS);
            break;
          case 'threatScore':
            cmp = a.threatScore - b.threatScore;
            break;
          case 'tcpCount':
            cmp = a.tcpConnections.length - b.tcpConnections.length;
            break;
        }
        if (cmp === 0) cmp = a.pid - b.pid;
        return sortDir === 'asc' ? cmp : -cmp;
      });
  }, [stats.processes, search, filter, sortField, sortDir]);

  const cpuSparkData = useMemo(() => history.slice(-30).map((p) => p.cpuTotal), [history]);
  const ramSparkData = useMemo(() => history.slice(-30).map((p) => p.ramPercent), [history]);

  const renderSortIcon = (field: SortField) => {
    if (sortField !== field) {
      return <ArrowUpDown size={12} className="text-zinc-600 shrink-0" />;
    }
    return sortDir === 'asc' ? (
      <ArrowUp size={12} className="text-sky-400 shrink-0" />
    ) : (
      <ArrowDown size={12} className="text-sky-400 shrink-0" />
    );
  };

  return (
    <div className="flex flex-col h-full min-h-0 overflow-y-auto">
      {/* Top KPI Strip */}
      <div className="px-3 @lg:px-4 pt-3 @lg:pt-4 pb-2.5 grid grid-cols-2 @2xl:grid-cols-3 @4xl:grid-cols-5 gap-2.5 shrink-0">
        <div className="bg-[#18181b] border border-zinc-800 rounded-md px-3 py-2 flex flex-col justify-between min-w-0 overflow-hidden">
          <div className="flex items-center justify-between gap-2 min-w-0">
            <span className="text-[11px] font-medium text-zinc-400 whitespace-nowrap">CPU</span>
            <span className="font-mono tabular-nums text-[11px] text-zinc-500 whitespace-nowrap truncate">
              {(stats.cpuFreqMhz / 1000).toFixed(2)} ГГц
            </span>
          </div>
          <div className="mt-1 flex items-end justify-between gap-2 min-w-0">
            <span
              className={`font-mono tabular-nums text-base @lg:text-lg font-semibold leading-none whitespace-nowrap ${
                stats.cpuTotal >= 75
                  ? 'text-red-400'
                  : stats.cpuTotal >= 45
                  ? 'text-amber-300'
                  : 'text-zinc-100'
              }`}
            >
              {formatPercent(stats.cpuTotal)}
            </span>
            <div className="hidden @xl:block w-14 h-6 shrink-0">
              <SvgLineChart
                series={[{ data: cpuSparkData, stroke: '#38bdf8', fill: '#38bdf8', strokeWidth: 1.5 }]}
                max={100}
                height={24}
                showGrid={false}
                compact
              />
            </div>
          </div>
        </div>

        <div className="bg-[#18181b] border border-zinc-800 rounded-md px-3 py-2 flex flex-col justify-between min-w-0 overflow-hidden">
          <div className="flex items-center justify-between gap-2 min-w-0">
            <span className="text-[11px] font-medium text-zinc-400 whitespace-nowrap">RAM</span>
            <span className="font-mono tabular-nums text-[11px] text-zinc-500 whitespace-nowrap">
              {formatPercent(stats.ramPercent)}
            </span>
          </div>
          <div className="mt-1 flex items-end justify-between gap-2 min-w-0">
            <span className="font-mono tabular-nums text-base @lg:text-lg font-semibold leading-none text-zinc-100 whitespace-nowrap truncate">
              {stats.ramUsedGb.toFixed(1)}
              <span className="text-xs font-normal text-zinc-500">
                {' '}
                / {stats.ramTotalGb.toFixed(0)} ГБ
              </span>
            </span>
            <div className="hidden @5xl:block w-12 h-6 shrink-0">
              <SvgLineChart
                series={[{ data: ramSparkData, stroke: '#e4e4e7', fill: '#a1a1aa', strokeWidth: 1.5 }]}
                max={100}
                height={24}
                showGrid={false}
                compact
              />
            </div>
          </div>
        </div>

        <div className="bg-[#18181b] border border-zinc-800 rounded-md px-3 py-2 flex flex-col justify-between min-w-0 overflow-hidden">
          <div className="flex items-center justify-between gap-2 min-w-0">
            <span className="text-[11px] font-medium text-zinc-400 whitespace-nowrap">Диск</span>
            <span className="font-mono tabular-nums text-[10px] text-zinc-500 whitespace-nowrap truncate">
              {stats.diskReadMbS.toFixed(1)} / {stats.diskWriteMbS.toFixed(1)}
            </span>
          </div>
          <div className="mt-1 flex items-baseline justify-between gap-2 min-w-0">
            <span className="font-mono tabular-nums text-base @lg:text-lg font-semibold leading-none text-zinc-100 whitespace-nowrap truncate">
              {totalDiskSpeed.toFixed(1)}
              <span className="text-xs font-normal text-zinc-500"> МБ/с</span>
            </span>
          </div>
        </div>

        <div className="bg-[#18181b] border border-zinc-800 rounded-md px-3 py-2 flex flex-col justify-between min-w-0 overflow-hidden">
          <div className="flex items-center justify-between gap-2 min-w-0">
            <span className="text-[11px] font-medium text-zinc-400 whitespace-nowrap truncate">
              Процессы и TCP
            </span>
          </div>
          <div className="mt-1 flex items-baseline justify-between gap-2 min-w-0">
            <span className="font-mono tabular-nums text-base @lg:text-lg font-semibold leading-none text-zinc-100 shrink-0">
              {stats.processCount}
            </span>
            <span className="font-mono tabular-nums text-[10px] text-zinc-500 whitespace-nowrap truncate">
              {stats.networkConnCount} TCP · {stats.threadCount} пот.
            </span>
          </div>
        </div>

        <button
          type="button"
          onClick={onJumpToSecurity}
          className={`text-left border rounded-md px-3 py-2 flex flex-col justify-between min-w-0 overflow-hidden transition-colors cursor-pointer col-span-2 @2xl:col-span-2 @4xl:col-span-1 ${
            stats.threatCount > 0
              ? 'bg-red-950/35 border-red-900/80 hover:bg-red-950/55'
              : stats.warningCount > 0
              ? 'bg-amber-950/25 border-amber-900/70 hover:bg-amber-950/40'
              : 'bg-[#18181b] border-zinc-800 hover:bg-[#202024]'
          }`}
        >
          <span className="text-[11px] font-medium text-zinc-400 whitespace-nowrap flex items-center justify-between gap-1 min-w-0">
            <span className="truncate">Счётчик угроз</span>
            {stats.threatCount > 0 && <ShieldAlert size={13} className="text-red-400 shrink-0" />}
          </span>
          <div className="mt-1 flex items-baseline justify-between gap-2 min-w-0">
            <span
              className={`font-mono tabular-nums text-base @lg:text-lg font-semibold leading-none shrink-0 ${
                stats.threatCount > 0
                  ? 'text-red-400'
                  : stats.warningCount > 0
                  ? 'text-amber-300'
                  : 'text-emerald-400'
              }`}
            >
              {stats.threatCount}
            </span>
            <span className="font-mono tabular-nums text-[11px] text-zinc-400 whitespace-nowrap truncate">
              {stats.warningCount > 0 ? `+${stats.warningCount} подозр.` : 'проверка ОК'}
            </span>
          </div>
        </button>
      </div>

      {/* Search & Filter Toolbar */}
      <div className="px-3 @lg:px-4 pb-2.5 flex flex-wrap items-center justify-between gap-2 shrink-0">
        <div className="relative flex-1 min-w-[180px] @3xl:max-w-md">
          <Search
            size={14}
            className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-500 pointer-events-none"
          />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Поиск по имени, PID, пути, cmd или IP:порт..."
            className="w-full h-8 pl-8 pr-8 bg-[#111114] border border-zinc-800 rounded-md text-[12px] text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-zinc-600 font-mono transition-colors"
          />
          {search && (
            <button
              type="button"
              onClick={() => setSearch('')}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-200 p-0.5 cursor-pointer"
              aria-label="Очистить поиск"
            >
              <X size={13} />
            </button>
          )}
        </div>

        <div className="flex items-center gap-1 p-0.5 bg-[#111114] border border-zinc-800 rounded-md max-w-full overflow-x-auto">
          <button
            type="button"
            onClick={() => setFilter('all')}
            className={`px-2.5 py-1 rounded text-[12px] font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
              filter === 'all' ? 'bg-[#202024] text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            Все
          </button>

          <button
            type="button"
            onClick={() => setFilter('threats')}
            className={`px-2.5 py-1 rounded text-[12px] font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer flex items-center gap-1.5 ${
              filter === 'threats'
                ? 'bg-red-950/70 text-red-200 border border-red-800/60'
                : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            <span>Угрозы и майнеры</span>
            {threatAndWarningCount > 0 && (
              <span className="font-mono tabular-nums text-[10px] font-semibold px-1.5 py-0.25 rounded bg-red-600/30 text-red-300 leading-tight">
                {threatAndWarningCount}
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => setFilter('network')}
            className={`px-2.5 py-1 rounded text-[12px] font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer flex items-center gap-1 ${
              filter === 'network' ? 'bg-[#202024] text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            <Network size={12} />
            <span>С сетью</span>
          </button>

          <button
            type="button"
            onClick={() => setFilter('high-cpu')}
            className={`px-2.5 py-1 rounded text-[12px] font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
              filter === 'high-cpu' ? 'bg-[#202024] text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            Высокий CPU
          </button>

          <button
            type="button"
            onClick={() => setFilter('high-ram')}
            className={`px-2.5 py-1 rounded text-[12px] font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
              filter === 'high-ram' ? 'bg-[#202024] text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'
            }`}
          >
            Высокая RAM
          </button>
        </div>
      </div>

      {/* Dense Sortable Process Table */}
      <div className="flex-1 min-h-[240px] px-3 @lg:px-4 pb-3 @lg:pb-4 flex flex-col">
        <div className="flex-1 min-h-0 bg-[#111114] border border-zinc-800 rounded-md overflow-hidden flex flex-col">
          <div className="flex-1 overflow-auto rm-scroll-contain">
            <table className="w-full border-collapse text-left table-fixed min-w-[680px]">
              <thead className="sticky top-0 z-10 bg-[#18181b] border-b border-zinc-800 text-[11px] font-medium text-zinc-400 select-none">
                <tr>
                  <th className="w-10 px-2.5 py-2 text-center">
                    <button
                      type="button"
                      onClick={() => handleSort('threatScore')}
                      className="inline-flex items-center justify-center hover:text-zinc-100 cursor-pointer"
                      title="Сортировать по уровню угрозы"
                    >
                      Щит
                    </button>
                  </th>
                  <th className="px-2.5 py-2 w-[34%]">
                    <button
                      type="button"
                      onClick={() => handleSort('name')}
                      className="inline-flex items-center gap-1.5 hover:text-zinc-100 cursor-pointer"
                    >
                      <span>Процесс</span>
                      {renderSortIcon('name')}
                    </button>
                  </th>
                  <th className="px-2.5 py-2 w-[74px] text-right">
                    <button
                      type="button"
                      onClick={() => handleSort('pid')}
                      className="inline-flex items-center justify-end gap-1 hover:text-zinc-100 cursor-pointer ml-auto"
                    >
                      <span>PID</span>
                      {renderSortIcon('pid')}
                    </button>
                  </th>
                  <th className="px-2.5 py-2 w-[96px] text-right">
                    <button
                      type="button"
                      onClick={() => handleSort('cpuUsage')}
                      className="inline-flex items-center justify-end gap-1 hover:text-zinc-100 cursor-pointer ml-auto"
                    >
                      <span>CPU</span>
                      {renderSortIcon('cpuUsage')}
                    </button>
                  </th>
                  <th className="px-2.5 py-2 w-[104px] text-right">
                    <button
                      type="button"
                      onClick={() => handleSort('memoryMb')}
                      className="inline-flex items-center justify-end gap-1 hover:text-zinc-100 cursor-pointer ml-auto"
                    >
                      <span>RAM</span>
                      {renderSortIcon('memoryMb')}
                    </button>
                  </th>
                  <th className="px-2.5 py-2 w-[98px] text-right">
                    <button
                      type="button"
                      onClick={() => handleSort('diskTotal')}
                      className="inline-flex items-center justify-end gap-1 hover:text-zinc-100 cursor-pointer ml-auto"
                    >
                      <span>Диск</span>
                      {renderSortIcon('diskTotal')}
                    </button>
                  </th>
                  <th className="px-2.5 py-2 w-[82px] text-right">
                    <button
                      type="button"
                      onClick={() => handleSort('tcpCount')}
                      className="inline-flex items-center justify-end gap-1 hover:text-zinc-100 cursor-pointer ml-auto"
                    >
                      <span>Сеть</span>
                      {renderSortIcon('tcpCount')}
                    </button>
                  </th>
                  <th className="px-2.5 py-2 w-[54px] text-right">Стоп</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70 text-[12px]">
                {filteredProcesses.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="py-12 px-4 text-center text-zinc-500">
                      <p className="text-sm text-zinc-400">
                        {filter === 'threats'
                          ? 'Подозрительные процессы и майнеры не обнаружены'
                          : 'По текущему фильтру процессы не найдены'}
                      </p>
                      <button
                        type="button"
                        onClick={() => {
                          setSearch('');
                          setFilter('all');
                        }}
                        className="mt-3 px-3 py-1.5 rounded-md border border-zinc-700 text-xs text-zinc-300 hover:bg-[#202024] cursor-pointer"
                      >
                        Сбросить фильтры
                      </button>
                    </td>
                  </tr>
                ) : (
                  filteredProcesses.map((proc) => (
                    <ProcessRow
                      key={proc.pid}
                      proc={proc}
                      iconUrl={proc.exePath ? iconMap[proc.exePath] : null}
                      isSelected={selectedPid === proc.pid}
                      onSelect={onSelectProcess}
                      onContextMenu={onContextMenuProcess}
                      onKill={onKillProcess}
                    />
                  ))
                )}
              </tbody>
            </table>
          </div>
          <div className="px-3 py-1.5 bg-[#141418] border-t border-zinc-800 flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-500 font-mono tabular-nums shrink-0">
            <span className="truncate">
              Показано {filteredProcesses.length} из {stats.processCount} процессов
            </span>
            <span className="hidden @xl:inline whitespace-nowrap">
              ЛКМ — инспектор · ПКМ — меню действий
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
