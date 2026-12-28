import { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  CheckCircle2,
  Copy,
  Eye,
  Info,
  RefreshCw,
  Router,
  Search,
  ShieldAlert,
  Wifi,
  WifiOff,
  XCircle,
} from 'lucide-react';
import {
  NetworkDiagnostics,
  NetworkHealthStatus,
  NetworkHistoryPoint,
  NetworkSnapshot,
  NetworkSocket,
  ProcessInfo,
  ProcessNetworkSummary,
} from '../types/system';
import { formatNetSpeedKbS, formatTrafficMb } from '../lib/format';
import { SvgLineChart } from './SvgLineChart';
import { ThreatIcon } from './ThreatIcon';
import { ProcessIcon } from './ProcessIcon';

type NetworkViewMode = 'sockets' | 'processes' | 'diagnostics';
type SocketFilter = 'all' | 'external' | 'established' | 'listen' | 'udp' | 'suspicious';
type SocketSortField = 'processName' | 'pid' | 'protocol' | 'localPort' | 'remoteIp' | 'state';
type ProcessSortField = 'processName' | 'pid' | 'tcpCount' | 'udpCount' | 'externalCount' | 'traffic';

interface NetworkViewProps {
  snapshot: NetworkSnapshot | null;
  history: NetworkHistoryPoint[];
  diagnostics: NetworkDiagnostics | null;
  diagLoading: boolean;
  processes: ProcessInfo[];
  iconMap: Record<string, string | null>;
  loading: boolean;
  onRefresh: () => void;
  onRunDiagnostics: () => void;
  onInspectProcess: (pid: number) => void;
  onKillProcess: (proc: ProcessInfo) => void;
  onCopyText: (label: string, value: string) => void;
}

const STATE_CLASS: Record<string, string> = {
  ESTABLISHED: 'text-emerald-400',
  LISTEN: 'text-sky-400',
  TIME_WAIT: 'text-zinc-500',
  CLOSE_WAIT: 'text-amber-400',
  SYN_SENT: 'text-amber-300',
  SYN_RCVD: 'text-amber-300',
  BOUND: 'text-zinc-400',
};

const HEALTH_META: Record<
  NetworkHealthStatus,
  { label: string; textClass: string; borderClass: string; bgClass: string }
> = {
  healthy: {
    label: 'Сеть в норме',
    textClass: 'text-emerald-400',
    borderClass: 'border-zinc-800',
    bgClass: 'bg-[#111114]',
  },
  degraded: {
    label: 'Частичный доступ',
    textClass: 'text-amber-400',
    borderClass: 'border-amber-800/70',
    bgClass: 'bg-amber-950/20',
  },
  dns_failure: {
    label: 'Сбой DNS',
    textClass: 'text-amber-400',
    borderClass: 'border-amber-800/70',
    bgClass: 'bg-amber-950/20',
  },
  isp_outage: {
    label: 'Обрыв у провайдера',
    textClass: 'text-red-400',
    borderClass: 'border-red-800/70',
    bgClass: 'bg-red-950/25',
  },
  router_unreachable: {
    label: 'Роутер не отвечает',
    textClass: 'text-red-400',
    borderClass: 'border-red-800/70',
    bgClass: 'bg-red-950/25',
  },
  adapter_disconnected: {
    label: 'Нет связи с роутером',
    textClass: 'text-red-400',
    borderClass: 'border-red-800/70',
    bgClass: 'bg-red-950/25',
  },
};

function formatDurationSec(sec: number | null): string {
  if (sec === null) return '—';
  if (sec < 60) return `${sec} с`;
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  if (m < 60) return s > 0 ? `${m} м ${s} с` : `${m} м`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return `${h} ч ${remM} м`;
}

export function NetworkView({
  snapshot,
  history,
  diagnostics,
  diagLoading,
  processes,
  iconMap,
  loading,
  onRefresh,
  onRunDiagnostics,
  onInspectProcess,
  onKillProcess,
  onCopyText,
}: NetworkViewProps) {
  const [mode, setMode] = useState<NetworkViewMode>('sockets');
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<SocketFilter>('all');
  const [socketSort, setSocketSort] = useState<{ field: SocketSortField; dir: 'asc' | 'desc' }>({
    field: 'state',
    dir: 'asc',
  });
  const [procSort, setProcSort] = useState<{ field: ProcessSortField; dir: 'asc' | 'desc' }>({
    field: 'traffic',
    dir: 'desc',
  });

  const procByPid = useMemo(() => {
    const map = new Map<number, ProcessInfo>();
    for (const p of processes) map.set(p.pid, p);
    return map;
  }, [processes]);

  const rxSeries = useMemo(() => history.map((p) => p.rxKbS), [history]);
  const txSeries = useMemo(() => history.map((p) => p.txKbS), [history]);

  const chartMax = useMemo(() => {
    const peak = Math.max(
      128,
      ...rxSeries,
      ...txSeries,
      snapshot?.totalRxKbS ?? 0,
      snapshot?.totalTxKbS ?? 0
    );
    return Math.ceil(peak * 1.2);
  }, [rxSeries, txSeries, snapshot?.totalRxKbS, snapshot?.totalTxKbS]);

  const filteredSockets = useMemo<NetworkSocket[]>(() => {
    if (!snapshot) return [];
    const q = search.trim().toLowerCase();
    const list = snapshot.sockets.filter((s) => {
      if (filter === 'external' && !s.isExternal) return false;
      if (filter === 'established' && s.state !== 'ESTABLISHED') return false;
      if (filter === 'listen' && s.state !== 'LISTEN') return false;
      if (filter === 'udp' && s.protocol !== 'UDP') return false;
      if (filter === 'suspicious' && !s.isSuspiciousPort) return false;
      if (!q) return true;
      return (
        s.processName.toLowerCase().includes(q) ||
        String(s.pid).includes(q) ||
        s.remoteIp.toLowerCase().includes(q) ||
        s.localIp.toLowerCase().includes(q) ||
        String(s.remotePort).includes(q) ||
        String(s.localPort).includes(q) ||
        s.state.toLowerCase().includes(q) ||
        s.protocol.toLowerCase().includes(q)
      );
    });

    const mult = socketSort.dir === 'asc' ? 1 : -1;
    list.sort((a, b) => {
      if (a.isSuspiciousPort !== b.isSuspiciousPort) return a.isSuspiciousPort ? -1 : 1;
      switch (socketSort.field) {
        case 'pid':
          return (a.pid - b.pid) * mult;
        case 'localPort':
          return (a.localPort - b.localPort) * mult;
        case 'protocol':
          return a.protocol.localeCompare(b.protocol) * mult;
        case 'remoteIp':
          return (
            `${a.remoteIp}:${a.remotePort}`.localeCompare(`${b.remoteIp}:${b.remotePort}`) * mult
          );
        case 'state':
          return a.state.localeCompare(b.state) * mult;
        case 'processName':
        default:
          return a.processName.localeCompare(b.processName) * mult;
      }
    });
    return list;
  }, [snapshot, search, filter, socketSort]);

  const filteredProcesses = useMemo<ProcessNetworkSummary[]>(() => {
    if (!snapshot) return [];
    const q = search.trim().toLowerCase();
    const list = snapshot.perProcess.filter((p) => {
      if (!q) return true;
      return p.processName.toLowerCase().includes(q) || String(p.pid).includes(q);
    });
    const mult = procSort.dir === 'asc' ? 1 : -1;
    list.sort((a, b) => {
      if (a.hasSuspiciousPort !== b.hasSuspiciousPort) return a.hasSuspiciousPort ? -1 : 1;
      switch (procSort.field) {
        case 'pid':
          return (a.pid - b.pid) * mult;
        case 'tcpCount':
          return (a.tcpCount - b.tcpCount) * mult;
        case 'udpCount':
          return (a.udpCount - b.udpCount) * mult;
        case 'externalCount':
          return (a.externalCount - b.externalCount) * mult;
        case 'processName':
          return a.processName.localeCompare(b.processName) * mult;
        case 'traffic':
        default: {
          const ta = (a.rxKbS ?? 0) + (a.txKbS ?? 0);
          const tb = (b.rxKbS ?? 0) + (b.txKbS ?? 0);
          if (ta !== tb) return (ta - tb) * mult;
          return (
            (a.externalCount + a.tcpCount + a.udpCount - (b.externalCount + b.tcpCount + b.udpCount)) *
            mult
          );
        }
      }
    });
    return list;
  }, [snapshot, search, procSort]);

  const filteredIncidents = useMemo(() => {
    if (!diagnostics) return [];
    const q = search.trim().toLowerCase();
    if (!q) return diagnostics.incidents;
    return diagnostics.incidents.filter(
      (inc) =>
        inc.title.toLowerCase().includes(q) ||
        inc.detail.toLowerCase().includes(q) ||
        inc.source.toLowerCase().includes(q)
    );
  }, [diagnostics, search]);

  const dangerIncidentsCount = useMemo(
    () =>
      diagnostics?.incidents.filter((i) => i.severity === 'danger' || i.severity === 'warning')
        .length ?? 0,
    [diagnostics]
  );

  const toggleSocketSort = (field: SocketSortField) => {
    setSocketSort((prev) =>
      prev.field === field ? { field, dir: prev.dir === 'asc' ? 'desc' : 'asc' } : { field, dir: 'asc' }
    );
  };

  const toggleProcSort = (field: ProcessSortField) => {
    setProcSort((prev) =>
      prev.field === field
        ? { field, dir: prev.dir === 'asc' ? 'desc' : 'asc' }
        : { field, dir: field === 'processName' ? 'asc' : 'desc' }
    );
  };

  const renderSortIcon = (active: boolean, dir: 'asc' | 'desc') => {
    if (!active) return <ArrowUpDown size={11} className="text-zinc-600 shrink-0" />;
    return dir === 'asc' ? (
      <ArrowUp size={11} className="text-sky-400 shrink-0" />
    ) : (
      <ArrowDown size={11} className="text-sky-400 shrink-0" />
    );
  };

  if (!snapshot) {
    return (
      <div className="h-full flex items-center justify-center p-6">
        <div className="bg-[#111114] border border-zinc-800 rounded-md px-5 py-4 text-center">
          <div className="text-sm font-medium text-zinc-200">Чтение таблицы сокетов...</div>
          <div className="mt-1 text-xs font-mono text-zinc-500">
            Опрос TCP/UDP и сетевых интерфейсов
          </div>
        </div>
      </div>
    );
  }

  const healthMeta = diagnostics ? HEALTH_META[diagnostics.overallStatus] : null;
  const isOutage = diagnostics && diagnostics.overallStatus !== 'healthy';

  return (
    <div className="h-full overflow-y-auto flex flex-col">
      {/* Top Section: Header + KPI + Connection Health + Chart */}
      <div className="p-3 @lg:p-4 pb-3 border-b border-zinc-800/80 space-y-3 shrink-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
              <h1 className="text-base font-semibold text-zinc-100">Сетевые подключения</h1>
              {diagnostics && healthMeta && (
                <span
                  className={`inline-flex items-center gap-1.5 text-xs font-medium ${healthMeta.textClass}`}
                >
                  {isOutage ? (
                    <WifiOff size={13} className="shrink-0" />
                  ) : (
                    <CheckCircle2 size={13} className="shrink-0" />
                  )}
                  <span>{healthMeta.label}</span>
                </span>
              )}
            </div>
            <p className="text-xs text-zinc-400 font-mono tabular-nums mt-0.5 break-words">
              Принято: {formatTrafficMb(snapshot.totalRxMb)} · Отправлено:{' '}
              {formatTrafficMb(snapshot.totalTxMb)} · Адаптеров: {snapshot.interfaces.length}
              {diagnostics?.wifi?.ssid ? (
                <>
                  {' '}
                  · Wi-Fi: {diagnostics.wifi.ssid}
                  {diagnostics.wifi.band ? ` (${diagnostics.wifi.band})` : ''}
                </>
              ) : diagnostics?.connectionType &&
                diagnostics.connectionType !== 'Нет активного подключения' ? (
                <>
                  {' '}
                  · {diagnostics.connectionType}
                  {diagnostics.gatewayIp ? ` (${diagnostics.gatewayIp})` : ''}
                </>
              ) : null}
              {diagnostics?.vpnActive && diagnostics.vpnName && (
                <> · VPN: {diagnostics.vpnName}</>
              )}
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onRunDiagnostics}
              disabled={diagLoading}
              className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium bg-[#18181b] border border-zinc-800 text-zinc-300 hover:bg-[#202024] hover:text-zinc-100 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
              title="Проверить шлюз, внешний IP, DNS и журнал событий Windows"
            >
              <Activity size={12} className={diagLoading ? 'animate-pulse text-sky-400' : ''} />
              <span>Проверить канал</span>
            </button>
            <button
              type="button"
              onClick={onRefresh}
              disabled={loading}
              className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium bg-[#18181b] border border-zinc-800 text-zinc-300 hover:bg-[#202024] hover:text-zinc-100 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
            >
              <RefreshCw size={12} className={loading ? 'animate-spin' : ''} />
              <span>Обновить</span>
            </button>
          </div>
        </div>

        {/* Live 4-Hop Path Monitor + Outage Diagnosis */}
        {diagnostics && (
          <div className="space-y-2">
            <div className="grid grid-cols-1 @lg:grid-cols-2 @4xl:grid-cols-4 gap-2">
              {diagnostics.hops.map((hop, idx) => (
                <div
                  key={hop.id}
                  className={`rounded-md border px-3 py-2 min-w-0 ${
                    hop.ok
                      ? 'bg-[#111114] border-zinc-800'
                      : 'bg-red-950/20 border-red-800/70'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-[11px]">
                    <span className="text-zinc-400 truncate">
                      {idx + 1}. {hop.label}
                    </span>
                    <span
                      className={`font-mono tabular-nums shrink-0 inline-flex items-center gap-1 ${
                        hop.ok ? 'text-emerald-400' : 'text-red-400'
                      }`}
                    >
                      {hop.ok ? (
                        <CheckCircle2 size={11} className="shrink-0" />
                      ) : (
                        <XCircle size={11} className="shrink-0" />
                      )}
                      {hop.ok
                        ? hop.latencyMs !== null
                          ? `${hop.latencyMs} мс`
                          : 'OK'
                        : 'Обрыв'}
                    </span>
                  </div>
                  <div className="mt-0.5 text-xs font-mono text-zinc-100 truncate" title={hop.target}>
                    {hop.target}
                  </div>
                  <div className="mt-0.5 text-[11px] text-zinc-400 truncate" title={hop.detail}>
                    {hop.detail}
                  </div>
                </div>
              ))}
            </div>

            {isOutage && healthMeta && (
              <div
                className={`rounded-md border ${healthMeta.borderClass} ${healthMeta.bgClass} px-3.5 py-2.5 flex flex-col @2xl:flex-row @2xl:items-center justify-between gap-3`}
              >
                <div className="flex items-start gap-2.5 min-w-0">
                  <AlertTriangle size={15} className={`${healthMeta.textClass} shrink-0 mt-0.5`} />
                  <div className="min-w-0 space-y-1">
                    <div className="text-xs font-semibold text-zinc-100">
                      {diagnostics.diagnosisTitle}
                    </div>
                    <div className="text-xs text-zinc-300 leading-relaxed">
                      {diagnostics.diagnosisSummary}
                    </div>
                    {diagnostics.probableCauses[0] && (
                      <div className="text-[11px] text-zinc-400 leading-relaxed">
                        {diagnostics.probableCauses[0]}
                      </div>
                    )}
                  </div>
                </div>
                {mode !== 'diagnostics' && (
                  <button
                    type="button"
                    onClick={() => setMode('diagnostics')}
                    className="self-start @2xl:self-center px-3 py-1.5 rounded-md text-xs font-medium bg-[#18181b] border border-zinc-700 text-zinc-100 hover:bg-[#202024] transition-colors cursor-pointer whitespace-nowrap shrink-0"
                  >
                    Причины и журнал сбоев
                  </button>
                )}
              </div>
            )}
          </div>
        )}

        {/* KPI Strip */}
        <div className="grid grid-cols-2 @2xl:grid-cols-3 @4xl:grid-cols-5 gap-2.5">
          <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2 min-w-0 overflow-hidden">
            <div className="text-[11px] text-zinc-500 truncate">Входящий (RX)</div>
            <div className="mt-0.5 font-mono tabular-nums text-base @lg:text-lg font-semibold text-sky-400 leading-tight truncate">
              {formatNetSpeedKbS(snapshot.totalRxKbS)}
            </div>
          </div>
          <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2 min-w-0 overflow-hidden">
            <div className="text-[11px] text-zinc-500 truncate">Исходящий (TX)</div>
            <div className="mt-0.5 font-mono tabular-nums text-base @lg:text-lg font-semibold text-amber-400 leading-tight truncate">
              {formatNetSpeedKbS(snapshot.totalTxKbS)}
            </div>
          </div>
          <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2 min-w-0 overflow-hidden">
            <div className="text-[11px] text-zinc-500 truncate">Сокеты TCP / UDP</div>
            <div className="mt-0.5 font-mono tabular-nums text-base @lg:text-lg font-semibold text-zinc-100 leading-tight truncate">
              {snapshot.tcpCount}
              <span className="text-zinc-600 text-sm mx-1">/</span>
              <span className="text-zinc-300">{snapshot.udpCount}</span>
            </div>
          </div>
          <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2 min-w-0 overflow-hidden">
            <div className="text-[11px] text-zinc-500 truncate">Внешние IP</div>
            <div className="mt-0.5 font-mono tabular-nums text-base @lg:text-lg font-semibold text-zinc-100 leading-tight">
              {snapshot.externalCount}
            </div>
          </div>
          <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2 min-w-0 overflow-hidden col-span-2 @2xl:col-span-2 @4xl:col-span-1">
            <div className="text-[11px] text-zinc-500 truncate">Подозрительные</div>
            <div
              className={`mt-0.5 font-mono tabular-nums text-base @lg:text-lg font-semibold leading-tight ${
                snapshot.suspiciousCount > 0 ? 'text-red-400' : 'text-emerald-400'
              }`}
            >
              {snapshot.suspiciousCount}
            </div>
          </div>
        </div>

        {/* Chart + Interfaces */}
        <div className="grid grid-cols-1 @3xl:grid-cols-3 gap-3">
          <div className="@3xl:col-span-2 bg-[#111114] border border-zinc-800 rounded-md p-3 min-w-0">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
              <div className="text-xs font-medium text-zinc-300 min-w-0">
                Скорость сети за 60 сек{' '}
                <span className="text-zinc-500 font-mono font-normal whitespace-nowrap">
                  (до {formatNetSpeedKbS(chartMax)})
                </span>
              </div>
              <div className="flex items-center gap-3 text-[11px] font-mono tabular-nums shrink-0">
                <span className="text-sky-400">RX (вход.)</span>
                <span className="text-amber-400">TX (исход.)</span>
              </div>
            </div>
            <div className="bg-[#09090b] border border-zinc-800/80 rounded p-1">
              <SvgLineChart
                series={[
                  { data: rxSeries, stroke: '#38bdf8', fill: '#38bdf8', strokeWidth: 1.8 },
                  {
                    data: txSeries,
                    stroke: '#fbbf24',
                    fill: '#f59e0b',
                    strokeWidth: 1.5,
                    dashed: true,
                  },
                ]}
                max={chartMax}
                height={104}
              />
            </div>
          </div>

          <div className="bg-[#111114] border border-zinc-800 rounded-md p-3 flex flex-col min-w-0">
            <div className="text-xs font-medium text-zinc-300 mb-2">Сетевые интерфейсы</div>
            <div className="space-y-1.5 overflow-auto max-h-[112px] pr-1">
              {snapshot.interfaces.length === 0 ? (
                <div className="text-xs text-zinc-500 font-mono py-2">Интерфейсы не найдены</div>
              ) : (
                snapshot.interfaces.map((iface) => (
                  <div
                    key={iface.name}
                    className="bg-[#18181b] border border-zinc-800/90 rounded px-2.5 py-1.5"
                  >
                    <div className="text-[11px] text-zinc-200 truncate" title={iface.name}>
                      {iface.name}
                    </div>
                    <div className="mt-0.5 flex items-center justify-between text-[10px] font-mono tabular-nums">
                      <span className="text-sky-400">↓ {formatNetSpeedKbS(iface.rxKbS)}</span>
                      <span className="text-amber-400">↑ {formatNetSpeedKbS(iface.txKbS)}</span>
                      <span className="text-zinc-500">{formatTrafficMb(iface.totalRxMb + iface.totalTxMb)}</span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>

        {/* Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex flex-wrap items-center bg-[#18181b] border border-zinc-800 rounded-md p-0.5">
              <button
                type="button"
                onClick={() => setMode('sockets')}
                className={`px-2.5 py-1 rounded text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                  mode === 'sockets'
                    ? 'bg-[#202024] text-zinc-100 border border-zinc-700/70'
                    : 'text-zinc-400 border border-transparent hover:text-zinc-200'
                }`}
              >
                Сокеты ({snapshot.sockets.length})
              </button>
              <button
                type="button"
                onClick={() => setMode('processes')}
                className={`px-2.5 py-1 rounded text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                  mode === 'processes'
                    ? 'bg-[#202024] text-zinc-100 border border-zinc-700/70'
                    : 'text-zinc-400 border border-transparent hover:text-zinc-200'
                }`}
              >
                По процессам ({snapshot.perProcess.length})
              </button>
              <button
                type="button"
                onClick={() => setMode('diagnostics')}
                className={`px-2.5 py-1 rounded text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                  mode === 'diagnostics'
                    ? 'bg-[#202024] text-zinc-100 border border-zinc-700/70'
                    : isOutage
                      ? 'text-red-300 border border-transparent hover:text-red-200'
                      : 'text-zinc-400 border border-transparent hover:text-zinc-200'
                }`}
              >
                Диагностика и сбои
                {dangerIncidentsCount > 0 ? ` (${dangerIncidentsCount})` : ''}
              </button>
            </div>

            {mode === 'sockets' && (
              <div className="flex flex-wrap items-center gap-1">
                {(
                  [
                    { id: 'all', label: 'Все' },
                    { id: 'external', label: 'Внешние' },
                    { id: 'established', label: 'ESTABLISHED' },
                    { id: 'listen', label: 'LISTEN' },
                    { id: 'udp', label: 'UDP' },
                    { id: 'suspicious', label: 'Подозрит.' },
                  ] as { id: SocketFilter; label: string }[]
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setFilter(item.id)}
                    className={`px-2 py-1 rounded text-[11px] font-medium border transition-colors cursor-pointer whitespace-nowrap ${
                      filter === item.id
                        ? item.id === 'suspicious'
                          ? 'bg-red-950/40 text-red-300 border-red-800/70'
                          : 'bg-[#202024] text-zinc-100 border-zinc-700'
                        : 'bg-[#18181b] text-zinc-400 border-zinc-800 hover:text-zinc-200'
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="relative w-full @2xl:w-64">
            <Search
              size={13}
              className="absolute left-2.5 top-1/2 -translate-y-1/2 text-zinc-500 pointer-events-none"
            />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={
                mode === 'diagnostics'
                  ? 'Фильтр по событиям и причинам...'
                  : 'Поиск IP, порт, процесс, PID...'
              }
              className="w-full pl-8 pr-3 py-1.5 bg-[#18181b] border border-zinc-800 rounded-md text-xs text-zinc-200 placeholder:text-zinc-500 focus:outline-none focus:border-sky-500/60"
            />
          </div>
        </div>

        {mode === 'processes' && !snapshot.perProcessTrafficSupported && (
          <div className="flex items-start gap-2 bg-[#141418] border border-zinc-800 rounded-md px-3 py-2 text-[11px] text-zinc-400">
            <Info size={13} className="text-sky-400 shrink-0 mt-0.5" />
            <span>
              Общая скорость адаптеров (RX/TX) и число открытых сокетов по процессам собираются в
              реальном времени. Точный учёт байт/сек отдельно на каждый процесс в Windows требует
              драйвер/ETW-трассировку ядра, поэтому в колонках скорости указано «—».
            </span>
          </div>
        )}
      </div>

      {/* Main Content Area */}
      <div className="flex-1 min-h-[260px] overflow-auto rm-scroll-contain">
        {mode === 'sockets' ? (
          <table className="w-full min-w-[700px] border-collapse text-left text-xs">
            <thead className="sticky top-0 z-10 bg-[#141418] border-b border-zinc-800 text-[11px] text-zinc-400 select-none">
              <tr>
                <th className="py-2 pl-4 pr-2 font-medium whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleSocketSort('protocol')}
                    className="inline-flex items-center gap-1 cursor-pointer hover:text-zinc-200"
                  >
                    Протокол {renderSortIcon(socketSort.field === 'protocol', socketSort.dir)}
                  </button>
                </th>
                <th className="py-2 px-2 font-medium whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleSocketSort('processName')}
                    className="inline-flex items-center gap-1 cursor-pointer hover:text-zinc-200"
                  >
                    Процесс {renderSortIcon(socketSort.field === 'processName', socketSort.dir)}
                  </button>
                </th>
                <th className="py-2 px-2 font-medium text-right whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleSocketSort('pid')}
                    className="inline-flex items-center gap-1 cursor-pointer hover:text-zinc-200"
                  >
                    PID {renderSortIcon(socketSort.field === 'pid', socketSort.dir)}
                  </button>
                </th>
                <th className="py-2 px-2 font-medium whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleSocketSort('localPort')}
                    className="inline-flex items-center gap-1 cursor-pointer hover:text-zinc-200"
                  >
                    Локальный адрес{' '}
                    {renderSortIcon(socketSort.field === 'localPort', socketSort.dir)}
                  </button>
                </th>
                <th className="py-2 px-2 font-medium whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleSocketSort('remoteIp')}
                    className="inline-flex items-center gap-1 cursor-pointer hover:text-zinc-200"
                  >
                    Удалённый адрес{' '}
                    {renderSortIcon(socketSort.field === 'remoteIp', socketSort.dir)}
                  </button>
                </th>
                <th className="py-2 px-2 font-medium whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleSocketSort('state')}
                    className="inline-flex items-center gap-1 cursor-pointer hover:text-zinc-200"
                  >
                    Состояние {renderSortIcon(socketSort.field === 'state', socketSort.dir)}
                  </button>
                </th>
                <th className="py-2 pl-2 pr-4 font-medium text-right whitespace-nowrap">
                  Действия
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60">
              {filteredSockets.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-xs text-zinc-500">
                    Сокеты по заданному фильтру не найдены
                  </td>
                </tr>
              ) : (
                filteredSockets.map((s, idx) => {
                  const proc = procByPid.get(s.pid);
                  const remoteDisplay =
                    s.remotePort > 0 ? `${s.remoteIp}:${s.remotePort}` : s.remoteIp;
                  const localDisplay = `${s.localIp}:${s.localPort}`;
                  return (
                    <tr
                      key={`${s.protocol}-${s.pid}-${s.localIp}-${s.localPort}-${s.remoteIp}-${s.remotePort}-${idx}`}
                      className={`group transition-colors ${
                        s.isSuspiciousPort
                          ? 'bg-red-950/20 hover:bg-red-950/35'
                          : 'hover:bg-[#18181b]/80'
                      }`}
                    >
                      <td className="py-1.5 pl-4 pr-2 font-mono tabular-nums whitespace-nowrap">
                        <span
                          className={
                            s.protocol === 'TCP' ? 'text-sky-400' : 'text-violet-400'
                          }
                        >
                          {s.protocol}
                        </span>
                      </td>
                      <td className="py-1.5 px-2 max-w-[200px]">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <ProcessIcon
                            name={s.processName}
                            exePath={proc?.exePath}
                            iconUrl={proc?.exePath ? iconMap[proc.exePath] : null}
                            threatLevel={proc?.threatLevel}
                            size={16}
                          />
                          {proc ? (
                            <ThreatIcon level={proc.threatLevel} />
                          ) : s.isSuspiciousPort ? (
                            <ShieldAlert size={13} className="text-red-400 shrink-0" />
                          ) : null}
                          <button
                            type="button"
                            onClick={() => proc && onInspectProcess(s.pid)}
                            className={`truncate font-medium ${
                              proc
                                ? 'text-zinc-200 hover:text-sky-300 cursor-pointer'
                                : 'text-zinc-400 cursor-default'
                            }`}
                          >
                            {s.processName}
                          </button>
                        </div>
                      </td>
                      <td className="py-1.5 px-2 text-right font-mono tabular-nums text-zinc-400 whitespace-nowrap">
                        {s.pid}
                      </td>
                      <td className="py-1.5 px-2 font-mono tabular-nums text-zinc-300 whitespace-nowrap">
                        {localDisplay}
                      </td>
                      <td className="py-1.5 px-2 font-mono tabular-nums whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <span
                            className={
                              s.isSuspiciousPort
                                ? 'text-red-300 font-semibold'
                                : s.isExternal
                                ? 'text-zinc-100'
                                : 'text-zinc-500'
                            }
                          >
                            {remoteDisplay}
                          </span>
                          {s.remoteIp !== '*' && s.remoteIp !== '0.0.0.0' && (
                            <button
                              type="button"
                              onClick={() => onCopyText('Адрес', remoteDisplay)}
                              className="opacity-0 group-hover:opacity-100 text-zinc-500 hover:text-zinc-200 transition-opacity cursor-pointer"
                              title="Скопировать IP:порт"
                            >
                              <Copy size={11} />
                            </button>
                          )}
                        </div>
                      </td>
                      <td
                        className={`py-1.5 px-2 font-mono text-[11px] whitespace-nowrap ${
                          STATE_CLASS[s.state] ?? 'text-zinc-400'
                        }`}
                      >
                        {s.state}
                        {s.isSuspiciousPort && (
                          <span className="ml-1.5 text-[10px] text-red-400 font-semibold">
                            ПУЛ/ПОРТ
                          </span>
                        )}
                      </td>
                      <td className="py-1.5 pl-2 pr-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          {proc && (
                            <>
                              <button
                                type="button"
                                onClick={() => onInspectProcess(s.pid)}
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
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        ) : mode === 'processes' ? (
          <table className="w-full min-w-[680px] border-collapse text-left text-xs">
            <thead className="sticky top-0 z-10 bg-[#141418] border-b border-zinc-800 text-[11px] text-zinc-400 select-none">
              <tr>
                <th className="py-2 pl-4 pr-2 font-medium whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleProcSort('processName')}
                    className="inline-flex items-center gap-1 cursor-pointer hover:text-zinc-200"
                  >
                    Процесс {renderSortIcon(procSort.field === 'processName', procSort.dir)}
                  </button>
                </th>
                <th className="py-2 px-2 font-medium text-right whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleProcSort('pid')}
                    className="inline-flex items-center gap-1 cursor-pointer hover:text-zinc-200"
                  >
                    PID {renderSortIcon(procSort.field === 'pid', procSort.dir)}
                  </button>
                </th>
                <th className="py-2 px-2 font-medium text-right whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleProcSort('tcpCount')}
                    className="inline-flex items-center gap-1 cursor-pointer hover:text-zinc-200"
                  >
                    TCP {renderSortIcon(procSort.field === 'tcpCount', procSort.dir)}
                  </button>
                </th>
                <th className="py-2 px-2 font-medium text-right whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleProcSort('udpCount')}
                    className="inline-flex items-center gap-1 cursor-pointer hover:text-zinc-200"
                  >
                    UDP {renderSortIcon(procSort.field === 'udpCount', procSort.dir)}
                  </button>
                </th>
                <th className="py-2 px-2 font-medium text-right whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleProcSort('externalCount')}
                    className="inline-flex items-center gap-1 cursor-pointer hover:text-zinc-200"
                  >
                    Внешние {renderSortIcon(procSort.field === 'externalCount', procSort.dir)}
                  </button>
                </th>
                <th className="py-2 px-2 font-medium text-right whitespace-nowrap">LISTEN</th>
                <th className="py-2 px-2 font-medium text-right whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleProcSort('traffic')}
                    className="inline-flex items-center gap-1 cursor-pointer hover:text-zinc-200"
                  >
                    RX (вход.) {renderSortIcon(procSort.field === 'traffic', procSort.dir)}
                  </button>
                </th>
                <th className="py-2 px-2 font-medium text-right whitespace-nowrap">TX (исход.)</th>
                <th className="py-2 pl-2 pr-4 font-medium text-right whitespace-nowrap">
                  Действия
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60">
              {filteredProcesses.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-10 text-center text-xs text-zinc-500">
                    Процессы с сетевой активностью не найдены
                  </td>
                </tr>
              ) : (
                filteredProcesses.map((row) => {
                  const proc = procByPid.get(row.pid);
                  return (
                    <tr
                      key={row.pid}
                      className={`transition-colors ${
                        row.hasSuspiciousPort
                          ? 'bg-red-950/20 hover:bg-red-950/35'
                          : 'hover:bg-[#18181b]/80'
                      }`}
                    >
                      <td className="py-1.5 pl-4 pr-2 max-w-[220px]">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <ProcessIcon
                            name={row.processName}
                            exePath={proc?.exePath}
                            iconUrl={proc?.exePath ? iconMap[proc.exePath] : null}
                            threatLevel={proc?.threatLevel}
                            size={16}
                          />
                          {proc ? (
                            <ThreatIcon level={proc.threatLevel} />
                          ) : row.hasSuspiciousPort ? (
                            <ShieldAlert size={13} className="text-red-400 shrink-0" />
                          ) : null}
                          <button
                            type="button"
                            onClick={() => proc && onInspectProcess(row.pid)}
                            className={`truncate font-medium ${
                              proc
                                ? 'text-zinc-200 hover:text-sky-300 cursor-pointer'
                                : 'text-zinc-400 cursor-default'
                            }`}
                          >
                            {row.processName}
                          </button>
                        </div>
                      </td>
                      <td className="py-1.5 px-2 text-right font-mono tabular-nums text-zinc-400">
                        {row.pid}
                      </td>
                      <td className="py-1.5 px-2 text-right font-mono tabular-nums text-sky-400">
                        {row.tcpCount}
                      </td>
                      <td className="py-1.5 px-2 text-right font-mono tabular-nums text-violet-400">
                        {row.udpCount}
                      </td>
                      <td
                        className={`py-1.5 px-2 text-right font-mono tabular-nums ${
                          row.externalCount > 0 ? 'text-zinc-100' : 'text-zinc-500'
                        }`}
                      >
                        {row.externalCount}
                      </td>
                      <td className="py-1.5 px-2 text-right font-mono tabular-nums text-zinc-400">
                        {row.listenCount}
                      </td>
                      <td className="py-1.5 px-2 text-right font-mono tabular-nums text-sky-300">
                        {row.rxKbS === null ? (
                          <span className="text-zinc-600">—</span>
                        ) : (
                          formatNetSpeedKbS(row.rxKbS)
                        )}
                      </td>
                      <td className="py-1.5 px-2 text-right font-mono tabular-nums text-amber-300">
                        {row.txKbS === null ? (
                          <span className="text-zinc-600">—</span>
                        ) : (
                          formatNetSpeedKbS(row.txKbS)
                        )}
                      </td>
                      <td className="py-1.5 pl-2 pr-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          {proc && (
                            <>
                              <button
                                type="button"
                                onClick={() => onInspectProcess(row.pid)}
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
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        ) : !diagnostics ? (
          <div className="py-12 text-center text-xs text-zinc-500 font-mono">
            Запуск проверки канала, роутера, DNS и системного журнала Windows...
          </div>
        ) : (
          <div className="p-3 @lg:p-4 space-y-4">
            {/* Diagnosis Summary & Wi-Fi Link Metrics */}
            <div className="grid grid-cols-1 @4xl:grid-cols-2 gap-3">
              {/* Left: Diagnosis & Causes */}
              <div className="bg-[#111114] border border-zinc-800 rounded-md p-3.5 space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-zinc-400">
                      Заключение по каналу · {diagnostics.connectionType}
                    </div>
                    <h2 className="mt-0.5 text-sm font-semibold text-zinc-100">
                      {diagnostics.diagnosisTitle}
                    </h2>
                  </div>
                  <Router size={16} className="text-zinc-500 shrink-0 mt-0.5" />
                </div>

                <p className="text-xs text-zinc-300 leading-relaxed">
                  {diagnostics.diagnosisSummary}
                </p>

                {diagnostics.probableCauses.length > 0 && (
                  <div className="pt-2 border-t border-zinc-800/80 space-y-1.5">
                    <div className="text-[11px] font-medium text-zinc-400">
                      На что указывают данные
                    </div>
                    <ul className="space-y-1 text-xs text-zinc-300 list-disc pl-4">
                      {diagnostics.probableCauses.map((c, idx) => (
                        <li key={idx} className="leading-relaxed">
                          {c}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {diagnostics.recommendations.length > 0 && (
                  <div className="pt-2 border-t border-zinc-800/80 space-y-1.5">
                    <div className="text-[11px] font-medium text-zinc-400">Что проверить</div>
                    <ul className="space-y-1 text-xs text-zinc-300 list-disc pl-4">
                      {diagnostics.recommendations.map((r, idx) => (
                        <li key={idx} className="leading-relaxed">
                          {r}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                <div className="pt-2 border-t border-zinc-800/80 text-[11px] text-zinc-500 leading-relaxed">
                  {diagnostics.wifi ? (
                    <>
                      Если роутер полностью отключается по питанию или перегревается, компьютер
                      видит исчезновение сети из эфира — точную причину (питание или нагрев)
                      подскажут индикаторы на самом роутере и записи{' '}
                      <span className="font-mono text-zinc-400">WLAN 8003</span> ниже.
                    </>
                  ) : (
                    <>
                      При обрыве проводного линка проверьте индикаторы питания/LAN на роутере и
                      записи <span className="font-mono text-zinc-400">Event 27 / 4202</span>{' '}
                      (физический линк) или <span className="font-mono text-zinc-400">DHCP 1001</span>{' '}
                      в журнале ниже.
                    </>
                  )}
                </div>
              </div>

              {/* Right: Wi-Fi Radio or Ethernet & VPN Telemetry */}
              <div className="bg-[#111114] border border-zinc-800 rounded-md p-3.5 space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-zinc-400">
                      {diagnostics.wifi
                        ? 'Радиоэфир и параметры подключения'
                        : 'Параметры физического подключения'}
                    </div>
                    <div className="mt-0.5 text-sm font-semibold text-zinc-100 truncate">
                      {diagnostics.adapterName ?? 'Сетевой адаптер не определён'}
                    </div>
                  </div>
                  {diagnostics.wifi ? (
                    <Wifi size={16} className="text-sky-400 shrink-0 mt-0.5" />
                  ) : (
                    <Router size={16} className="text-sky-400 shrink-0 mt-0.5" />
                  )}
                </div>

                {diagnostics.wifi ? (
                  <div className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
                    <div>
                      <div className="text-[11px] text-zinc-500">Состояние Wi-Fi</div>
                      <div className="font-mono text-zinc-200">{diagnostics.wifi.state}</div>
                    </div>
                    <div>
                      <div className="text-[11px] text-zinc-500">Сеть (SSID)</div>
                      <div className="font-mono text-zinc-200 truncate">
                        {diagnostics.wifi.ssid ?? '—'}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-zinc-500">Диапазон и канал</div>
                      <div className="font-mono tabular-nums text-zinc-200">
                        {diagnostics.wifi.band ?? '—'}
                        {diagnostics.wifi.channel ? ` · канал ${diagnostics.wifi.channel}` : ''}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-zinc-500">Сигнал / RSSI</div>
                      <div
                        className={`font-mono tabular-nums ${
                          (diagnostics.wifi.rssiDbm ?? -60) < -75
                            ? 'text-amber-400'
                            : 'text-emerald-400'
                        }`}
                      >
                        {diagnostics.wifi.signalPct !== null
                          ? `${diagnostics.wifi.signalPct}%`
                          : '—'}
                        {diagnostics.wifi.rssiDbm !== null
                          ? ` (${diagnostics.wifi.rssiDbm} dBm)`
                          : ''}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-zinc-500">Стандарт и скорость линка</div>
                      <div className="font-mono tabular-nums text-zinc-200 truncate">
                        {diagnostics.wifi.phyStandard ?? '—'}
                        {diagnostics.wifi.rxRateMbps
                          ? ` · ${diagnostics.wifi.rxRateMbps}/${diagnostics.wifi.txRateMbps ?? diagnostics.wifi.rxRateMbps} Мбит/с`
                          : ''}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-zinc-500">BSSID роутера (MAC)</div>
                      <div className="font-mono tabular-nums text-zinc-300">
                        {diagnostics.wifi.bssid ?? '—'}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-zinc-500">Сетей видно в эфире</div>
                      <div className="font-mono tabular-nums text-zinc-200">
                        {diagnostics.wifi.nearbyNetworks}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-zinc-500">Ваша сеть в эфире</div>
                      <div
                        className={`font-mono ${
                          diagnostics.wifi.targetSsidVisible === false
                            ? 'text-red-400'
                            : 'text-emerald-400'
                        }`}
                      >
                        {diagnostics.wifi.targetSsidVisible === null
                          ? '—'
                          : diagnostics.wifi.targetSsidVisible
                            ? 'Обнаружена'
                            : 'Пропала из эфира'}
                      </div>
                    </div>
                    {diagnostics.vpnActive && (
                      <div className="col-span-2 pt-1 border-t border-zinc-800/70">
                        <div className="text-[11px] text-zinc-500">Активный VPN / туннель</div>
                        <div className="font-mono text-sky-400 truncate">
                          {diagnostics.vpnName ?? 'Активен'}
                        </div>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
                    <div>
                      <div className="text-[11px] text-zinc-500">Тип подключения</div>
                      <div className="font-mono text-zinc-200">{diagnostics.connectionType}</div>
                    </div>
                    <div>
                      <div className="text-[11px] text-zinc-500">Роутер (шлюз по умолчанию)</div>
                      <div className="font-mono tabular-nums text-zinc-200">
                        {diagnostics.gatewayIp ?? 'Не назначен'}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-zinc-500">Скорость линии</div>
                      <div className="font-mono tabular-nums text-zinc-200">
                        {diagnostics.linkSpeedMbps !== null
                          ? diagnostics.linkSpeedMbps >= 1000 &&
                            diagnostics.linkSpeedMbps % 1000 === 0
                            ? `${diagnostics.linkSpeedMbps / 1000} Гбит/с (${diagnostics.linkSpeedMbps} Мбит/с)`
                            : `${diagnostics.linkSpeedMbps} Мбит/с`
                          : '—'}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-zinc-500">VPN / туннель</div>
                      <div
                        className={`font-mono truncate ${
                          diagnostics.vpnActive ? 'text-sky-400' : 'text-zinc-400'
                        }`}
                        title={diagnostics.vpnName ?? undefined}
                      >
                        {diagnostics.vpnActive ? (diagnostics.vpnName ?? 'Активен') : 'Не активен'}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>

            {/* Session Outages + Windows Event Log Table */}
            <div className="bg-[#111114] border border-zinc-800 rounded-md overflow-hidden">
              <div className="px-3.5 py-2.5 border-b border-zinc-800 flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs font-medium text-zinc-200">
                  История сбоев и журнал Windows (WLAN-AutoConfig, DHCP, NDIS, питание за 24 ч)
                </div>
                <span className="text-[11px] font-mono tabular-nums text-zinc-500">
                  Записей: {filteredIncidents.length}
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[680px] border-collapse text-left text-xs">
                  <thead className="bg-[#141418] border-b border-zinc-800 text-[11px] text-zinc-400">
                    <tr>
                      <th className="py-2 pl-3.5 pr-2 font-medium whitespace-nowrap">Время</th>
                      <th className="py-2 px-2 font-medium whitespace-nowrap">Источник</th>
                      <th className="py-2 px-2 font-medium whitespace-nowrap">Длительность</th>
                      <th className="py-2 pl-2 pr-3.5 font-medium">Событие и причина</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60">
                    {filteredIncidents.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="py-8 text-center text-xs text-zinc-500">
                          За последние 24 часа критических обрывов в журнале Windows не зафиксировано
                        </td>
                      </tr>
                    ) : (
                      filteredIncidents.map((inc) => (
                        <tr
                          key={inc.id}
                          className={
                            inc.severity === 'danger'
                              ? 'bg-red-950/15'
                              : inc.severity === 'warning'
                                ? 'bg-amber-950/10'
                                : 'hover:bg-[#18181b]/70'
                          }
                        >
                          <td className="py-2 pl-3.5 pr-2 font-mono tabular-nums text-zinc-400 whitespace-nowrap align-top">
                            {inc.timeLabel}
                          </td>
                          <td className="py-2 px-2 font-mono text-[11px] text-zinc-300 whitespace-nowrap align-top">
                            {inc.source}
                          </td>
                          <td className="py-2 px-2 font-mono tabular-nums text-zinc-400 whitespace-nowrap align-top">
                            {formatDurationSec(inc.durationSec)}
                          </td>
                          <td className="py-2 pl-2 pr-3.5 align-top">
                            <div
                              className={`font-medium ${
                                inc.severity === 'danger'
                                  ? 'text-red-300'
                                  : inc.severity === 'warning'
                                    ? 'text-amber-300'
                                    : 'text-zinc-200'
                              }`}
                            >
                              {inc.title}
                            </div>
                            <div className="mt-0.5 text-[11px] text-zinc-400 leading-relaxed">
                              {inc.detail}
                            </div>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
