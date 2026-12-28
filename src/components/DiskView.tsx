import { useMemo, useState } from 'react';
import {
  ArrowUp,
  ChevronRight,
  File,
  Folder,
  FolderOpen,
  HardDrive,
  Info,
  RefreshCw,
  Search,
} from 'lucide-react';
import {
  DiskScanResult,
  DiskSnapshot,
  ProcessInfo,
  SystemStats,
  TelemetryPoint,
} from '../types/system';
import { formatBytes, formatSpeed } from '../lib/format';
import { SvgLineChart } from './SvgLineChart';
import { ProcessIcon } from './ProcessIcon';
import { ThreatIcon } from './ThreatIcon';

interface DiskViewProps {
  stats: SystemStats;
  history: TelemetryPoint[];
  snapshot: DiskSnapshot | null;
  scanResult: DiskScanResult | null;
  iconMap: Record<string, string | null>;
  loading: boolean;
  scanning: boolean;
  onRefresh: () => void;
  onScanPath: (path: string) => void;
  onPickFolder: (currentPath: string) => Promise<string | null>;
  onOpenLocation: (path: string) => void;
  onInspectProcess: (pid: number) => void;
}

function getHealthClass(status: string): string {
  const s = status.toLowerCase();
  if (s === 'healthy' || s === 'ok') return 'text-emerald-400';
  if (s === 'warning') return 'text-amber-400';
  return 'text-red-400';
}

function getHealthLabel(status: string): string {
  const s = status.toLowerCase();
  if (s === 'healthy') return 'Исправен';
  if (s === 'warning') return 'Внимание';
  if (s === 'unhealthy') return 'Сбой';
  return status || '—';
}

export function DiskView({
  stats,
  history,
  snapshot,
  scanResult,
  iconMap,
  loading,
  scanning,
  onRefresh,
  onScanPath,
  onPickFolder,
  onOpenLocation,
  onInspectProcess,
}: DiskViewProps) {
  const [pathInput, setPathInput] = useState('C:\\');
  const [scanTab, setScanTab] = useState<'entries' | 'largest'>('entries');
  const [pickingFolder, setPickingFolder] = useState(false);

  const diskReadSeries = useMemo(() => history.map((p) => p.diskReadMbS), [history]);
  const diskWriteSeries = useMemo(() => history.map((p) => p.diskWriteMbS), [history]);

  const ioMax = useMemo(() => {
    const peak = Math.max(
      12,
      ...diskReadSeries,
      ...diskWriteSeries,
      stats.diskReadMbS,
      stats.diskWriteMbS
    );
    return Math.ceil(peak * 1.25);
  }, [diskReadSeries, diskWriteSeries, stats.diskReadMbS, stats.diskWriteMbS]);

  const topDiskProcs = useMemo<ProcessInfo[]>(() => {
    return [...stats.processes]
      .filter((p) => p.diskReadMbS + p.diskWriteMbS > 0.01)
      .sort((a, b) => b.diskReadMbS + b.diskWriteMbS - (a.diskReadMbS + a.diskWriteMbS))
      .slice(0, 7);
  }, [stats.processes]);

  const totals = useMemo(() => {
    if (!snapshot) return { totalGb: 0, usedGb: 0, freeGb: 0, pct: 0 };
    const totalGb = snapshot.partitions.reduce((s, p) => s + p.totalGb, 0);
    const usedGb = snapshot.partitions.reduce((s, p) => s + p.usedGb, 0);
    const freeGb = snapshot.partitions.reduce((s, p) => s + p.availableGb, 0);
    return {
      totalGb,
      usedGb,
      freeGb,
      pct: totalGb > 0 ? (usedGb / totalGb) * 100 : 0,
    };
  }, [snapshot]);

  const handleStartScan = (targetPath: string) => {
    const trimmed = targetPath.trim();
    if (!trimmed) return;
    setPathInput(trimmed);
    onScanPath(trimmed);
  };

  const handleChooseFolder = async () => {
    setPickingFolder(true);
    try {
      const picked = await onPickFolder(pathInput);
      if (picked) {
        handleStartScan(picked);
      }
    } finally {
      setPickingFolder(false);
    }
  };

  if (!snapshot) {
    return (
      <div className="h-full flex items-center justify-center p-6">
        <div className="bg-[#111114] border border-zinc-800 rounded-md px-5 py-4 text-center">
          <div className="text-sm font-medium text-zinc-200">Опрос накопителей...</div>
          <div className="mt-1 text-xs font-mono text-zinc-500">
            Чтение разделов и SMART-датчиков дисков
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="h-full overflow-auto p-3 @lg:p-4 space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-zinc-800/80">
        <div className="min-w-0 flex-1">
          <h1 className="text-base font-semibold text-zinc-100">Анализ дисков и памяти</h1>
          <p className="text-xs text-zinc-400 font-mono tabular-nums mt-0.5 break-words">
            Разделов: {snapshot.partitions.length} · Физических дисков:{' '}
            {snapshot.physicalDisks.length} · Занято {totals.pct.toFixed(1)}%
          </p>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium bg-[#18181b] border border-zinc-800 text-zinc-300 hover:bg-[#202024] hover:text-zinc-100 transition-colors cursor-pointer disabled:opacity-50 shrink-0"
        >
          <RefreshCw size={12} className={loading ? 'animate-spin' : ''} />
          <span>Обновить</span>
        </button>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 @2xl:grid-cols-4 gap-2.5">
        <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2.5 min-w-0 overflow-hidden">
          <div className="text-[11px] text-zinc-500 truncate">Общий объём</div>
          <div className="mt-1 font-mono tabular-nums text-lg @lg:text-xl font-semibold text-zinc-100 leading-none truncate">
            {totals.totalGb >= 1024
              ? `${(totals.totalGb / 1024).toFixed(2)} ТБ`
              : `${totals.totalGb.toFixed(0)} ГБ`}
          </div>
        </div>
        <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2.5 min-w-0 overflow-hidden">
          <div className="text-[11px] text-zinc-500 truncate">Занято</div>
          <div className="mt-1 font-mono tabular-nums text-lg @lg:text-xl font-semibold text-zinc-100 leading-none truncate">
            {totals.usedGb >= 1024
              ? `${(totals.usedGb / 1024).toFixed(2)} ТБ`
              : `${totals.usedGb.toFixed(0)} ГБ`}
          </div>
        </div>
        <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2.5 min-w-0 overflow-hidden">
          <div className="text-[11px] text-zinc-500 truncate">Свободно</div>
          <div className="mt-1 font-mono tabular-nums text-lg @lg:text-xl font-semibold text-emerald-400 leading-none truncate">
            {totals.freeGb >= 1024
              ? `${(totals.freeGb / 1024).toFixed(2)} ТБ`
              : `${totals.freeGb.toFixed(0)} ГБ`}
          </div>
        </div>
        <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2.5 min-w-0 overflow-hidden">
          <div className="text-[11px] text-zinc-500 truncate">Текущий I/O</div>
          <div className="mt-1 font-mono tabular-nums text-lg @lg:text-xl font-semibold text-sky-400 leading-none truncate">
            {formatSpeed(stats.diskReadMbS + stats.diskWriteMbS)}
          </div>
        </div>
      </div>

      {/* Partitions Grid */}
      <section className="space-y-2">
        <h2 className="text-xs font-medium text-zinc-300">Логические разделы</h2>
        <div className="grid grid-cols-1 @xl:grid-cols-2 @4xl:grid-cols-3 gap-2.5">
          {snapshot.partitions.map((p) => {
            const barColor =
              p.usedPercent >= 90
                ? 'bg-red-500'
                : p.usedPercent >= 75
                ? 'bg-amber-400'
                : 'bg-sky-500';
            const isActiveScan =
              scanResult?.rootPath.toLowerCase().startsWith(p.mountPoint.toLowerCase()) ?? false;
            return (
              <div
                key={p.mountPoint}
                className={`bg-[#111114] border rounded-md p-3 flex flex-col justify-between gap-2.5 ${
                  isActiveScan ? 'border-sky-500/50' : 'border-zinc-800'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <div className="w-8 h-8 rounded bg-[#18181b] border border-zinc-800 flex items-center justify-center shrink-0">
                      <HardDrive size={15} className="text-sky-400" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-zinc-100 truncate">
                        {p.name !== p.mountPoint ? `${p.name} (${p.mountPoint})` : p.mountPoint}
                      </div>
                      <div className="text-[10px] font-mono text-zinc-500">
                        {p.kind} · {p.fileSystem}
                        {p.isRemovable ? ' · Съёмный' : ''}
                        {p.isReadOnly ? ' · RO' : ''}
                      </div>
                    </div>
                  </div>
                  <span
                    className={`font-mono tabular-nums text-xs font-semibold shrink-0 ${
                      p.usedPercent >= 90
                        ? 'text-red-400'
                        : p.usedPercent >= 75
                        ? 'text-amber-300'
                        : 'text-zinc-200'
                    }`}
                  >
                    {p.usedPercent.toFixed(1)}%
                  </span>
                </div>

                <div>
                  <div className="h-1.5 bg-zinc-800 rounded overflow-hidden">
                    <div
                      className={`h-full rounded ${barColor}`}
                      style={{ width: `${Math.max(1, Math.min(100, p.usedPercent))}%` }}
                    />
                  </div>
                  <div className="mt-1.5 flex items-center justify-between text-[10px] font-mono tabular-nums text-zinc-400">
                    <span>Занято: {p.usedGb.toFixed(1)} ГБ</span>
                    <span>Свободно: {p.availableGb.toFixed(1)} ГБ</span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-zinc-800/70">
                  <span className="text-[10px] font-mono tabular-nums text-zinc-500 whitespace-nowrap">
                    Всего {p.totalGb.toFixed(1)} ГБ
                  </span>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => onOpenLocation(p.mountPoint)}
                      className="px-2 py-1 rounded text-[11px] text-zinc-400 hover:text-zinc-100 hover:bg-[#18181b] cursor-pointer transition-colors"
                      title="Открыть диск в системном файловом менеджере"
                    >
                      Открыть
                    </button>
                    <button
                      type="button"
                      onClick={() => handleStartScan(p.mountPoint)}
                      disabled={scanning}
                      className="px-2 py-1 rounded text-[11px] font-medium bg-[#18181b] border border-zinc-700/80 text-zinc-200 hover:bg-[#202024] cursor-pointer transition-colors disabled:opacity-50"
                    >
                      Анализировать
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Physical Disks / SMART */}
      <section className="bg-[#111114] border border-zinc-800 rounded-md overflow-hidden">
        <div className="px-4 py-2.5 border-b border-zinc-800 flex items-center justify-between gap-2">
          <h2 className="text-xs font-medium text-zinc-300">
            Физические накопители и здоровье (SMART / NVMe)
          </h2>
        </div>

        {snapshot.note && (
          <div className="px-4 py-2 border-b border-zinc-800/70 bg-[#141418] flex items-start gap-2 text-[11px] text-zinc-400">
            <Info size={13} className="text-sky-400 shrink-0 mt-0.5" />
            <span>{snapshot.note}</span>
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full min-w-[660px] border-collapse text-left text-xs">
            <thead className="bg-[#141418] border-b border-zinc-800 text-[11px] text-zinc-400">
              <tr>
                <th className="py-2 pl-4 pr-2 font-medium">Модель</th>
                <th className="py-2 px-2 font-medium">Тип / Шина</th>
                <th className="py-2 px-2 font-medium">Состояние</th>
                <th className="py-2 px-2 font-medium text-right">Объём</th>
                <th
                  className="py-2 px-2 font-medium text-right"
                  title="Из SMART / StorageReliabilityCounter (10–110 °C). Некоторые бюджетные SSD и USB/RAID-контроллеры отдают фиксированное значение прошивки."
                >
                  Темп.
                </th>
                <th className="py-2 px-2 font-medium text-right">Износ</th>
                <th className="py-2 px-2 font-medium text-right">Наработка</th>
                <th className="py-2 pl-2 pr-4 font-medium text-right">Ошибки R/W</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/60 font-mono tabular-nums">
              {snapshot.physicalDisks.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-6 text-center text-xs text-zinc-500 font-sans">
                    Данные о физических накопителях недоступны
                  </td>
                </tr>
              ) : (
                snapshot.physicalDisks.map((d, idx) => (
                  <tr key={`${d.friendlyName}-${idx}`} className="hover:bg-[#18181b]/80">
                    <td className="py-2 pl-4 pr-2 font-sans font-medium text-zinc-200">
                      {d.friendlyName}
                    </td>
                    <td className="py-2 px-2 text-zinc-400">
                      {d.mediaType} · {d.busType}
                    </td>
                    <td className={`py-2 px-2 font-sans font-medium ${getHealthClass(d.healthStatus)}`}>
                      {getHealthLabel(d.healthStatus)}
                    </td>
                    <td className="py-2 px-2 text-right text-zinc-200">{d.sizeGb.toFixed(0)} ГБ</td>
                    <td
                      title={
                        d.temperatureC !== null
                          ? 'Показание датчика SMART / StorageReliabilityCounter. Бюджетные SSD могут возвращать фиксированное значение прошивки.'
                          : 'Датчик температуры не поддерживается или недоступен для этой шины'
                      }
                      className={`py-2 px-2 text-right ${
                        d.temperatureC === null
                          ? 'text-zinc-600'
                          : d.temperatureC >= 60
                          ? 'text-red-400'
                          : d.temperatureC >= 50
                          ? 'text-amber-300'
                          : 'text-emerald-400'
                      }`}
                    >
                      {d.temperatureC !== null ? `${d.temperatureC.toFixed(0)} °C` : '—'}
                    </td>
                    <td className="py-2 px-2 text-right text-zinc-300">
                      {d.wearPct !== null ? `${d.wearPct.toFixed(0)}%` : '—'}
                    </td>
                    <td className="py-2 px-2 text-right text-zinc-400">
                      {d.powerOnHours !== null ? `${d.powerOnHours} ч` : '—'}
                    </td>
                    <td
                      className={`py-2 pl-2 pr-4 text-right ${
                        (d.readErrors ?? 0) > 0 || (d.writeErrors ?? 0) > 0
                          ? 'text-amber-400'
                          : 'text-zinc-500'
                      }`}
                    >
                      {d.readErrors === null && d.writeErrors === null
                        ? '—'
                        : `${d.readErrors ?? 0} / ${d.writeErrors ?? 0}`}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Live I/O Chart + Top Active Processes */}
      <div className="grid grid-cols-1 @4xl:grid-cols-2 gap-4">
        <section className="bg-[#111114] border border-zinc-800 rounded-md p-3 @lg:p-4 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div className="min-w-0">
              <div className="text-xs font-medium text-zinc-300">
                Активность диска (60 сек)
              </div>
              <div className="text-[11px] font-mono text-zinc-500 mt-0.5">
                Шкала до {ioMax} МБ/с
              </div>
            </div>
            <div className="flex items-center gap-3 text-[11px] font-mono tabular-nums shrink-0">
              <span className="text-sky-400">R: {formatSpeed(stats.diskReadMbS)}</span>
              <span className="text-amber-400">W: {formatSpeed(stats.diskWriteMbS)}</span>
            </div>
          </div>
          <div className="bg-[#09090b] border border-zinc-800/80 rounded p-1.5">
            <SvgLineChart
              series={[
                { data: diskReadSeries, stroke: '#38bdf8', fill: '#38bdf8', strokeWidth: 1.8 },
                {
                  data: diskWriteSeries,
                  stroke: '#fbbf24',
                  fill: '#f59e0b',
                  strokeWidth: 1.5,
                  dashed: true,
                },
              ]}
              max={ioMax}
              height={146}
            />
          </div>
        </section>

        <section className="bg-[#111114] border border-zinc-800 rounded-md overflow-hidden flex flex-col">
          <div className="px-4 py-2.5 border-b border-zinc-800">
            <h2 className="text-xs font-medium text-zinc-300">
              Самые активные процессы по диску (I/O)
            </h2>
          </div>
          <div className="flex-1 overflow-auto">
            <table className="w-full min-w-[320px] border-collapse text-left text-xs">
              <thead className="bg-[#141418] border-b border-zinc-800 text-[11px] text-zinc-400">
                <tr>
                  <th className="py-1.5 pl-4 pr-2 font-medium">Процесс</th>
                  <th className="py-1.5 px-2 font-medium text-right">Чтение</th>
                  <th className="py-1.5 pl-2 pr-4 font-medium text-right">Запись</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60">
                {topDiskProcs.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="py-8 text-center text-xs text-zinc-500">
                      Нет заметной дисковой активности
                    </td>
                  </tr>
                ) : (
                  topDiskProcs.map((p) => (
                    <tr
                      key={p.pid}
                      onClick={() => onInspectProcess(p.pid)}
                      className="hover:bg-[#18181b]/80 cursor-pointer"
                    >
                      <td className="py-1.5 pl-4 pr-2 max-w-[240px]">
                        <div className="flex items-center gap-2 min-w-0">
                          <ProcessIcon
                            name={p.name}
                            exePath={p.exePath}
                            iconUrl={p.exePath ? iconMap[p.exePath] : null}
                            threatLevel={p.threatLevel}
                            size={16}
                          />
                          <ThreatIcon level={p.threatLevel} size={13} />
                          <span className="truncate font-medium text-zinc-200">{p.name}</span>
                          <span className="font-mono tabular-nums text-[10px] text-zinc-500 shrink-0">
                            {p.pid}
                          </span>
                        </div>
                      </td>
                      <td className="py-1.5 px-2 text-right font-mono tabular-nums text-sky-300">
                        {formatSpeed(p.diskReadMbS)}
                      </td>
                      <td className="py-1.5 pl-2 pr-4 text-right font-mono tabular-nums text-amber-300">
                        {formatSpeed(p.diskWriteMbS)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      {/* Folder & Large File Space Analyzer */}
      <section className="bg-[#111114] border border-zinc-800 rounded-md overflow-hidden">
        <div className="px-4 py-3 border-b border-zinc-800 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-xs font-medium text-zinc-200">
                Анализатор занятого пространства
              </h2>
              <p className="text-[11px] text-zinc-500 mt-0.5">
                Сканирует подпапки и находит самые тяжёлые каталоги и файлы (без зависания интерфейса)
              </p>
            </div>
            <div className="flex items-center bg-[#18181b] border border-zinc-800 rounded-md p-0.5 max-w-full overflow-x-auto">
              <button
                type="button"
                onClick={() => setScanTab('entries')}
                className={`px-2.5 py-1 rounded text-[11px] font-medium cursor-pointer transition-colors whitespace-nowrap shrink-0 ${
                  scanTab === 'entries'
                    ? 'bg-[#202024] text-zinc-100 border border-zinc-700/70'
                    : 'text-zinc-400 border border-transparent hover:text-zinc-200'
                }`}
              >
                Папки и файлы
              </button>
              <button
                type="button"
                onClick={() => setScanTab('largest')}
                className={`px-2.5 py-1 rounded text-[11px] font-medium cursor-pointer transition-colors whitespace-nowrap shrink-0 ${
                  scanTab === 'largest'
                    ? 'bg-[#202024] text-zinc-100 border border-zinc-700/70'
                    : 'text-zinc-400 border border-transparent hover:text-zinc-200'
                }`}
              >
                Крупные файлы ({scanResult?.largestFiles.length ?? 0})
              </button>
            </div>
          </div>

          <form
            className="flex flex-wrap items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              handleStartScan(pathInput);
            }}
          >
            <button
              type="button"
              onClick={() => scanResult?.parentPath && handleStartScan(scanResult.parentPath)}
              disabled={!scanResult?.parentPath || scanning}
              className="px-2.5 py-1.5 rounded-md bg-[#18181b] border border-zinc-800 text-xs text-zinc-300 hover:bg-[#202024] disabled:opacity-40 cursor-pointer flex items-center gap-1 whitespace-nowrap shrink-0"
              title="На уровень выше"
            >
              <ArrowUp size={13} />
              <span>Вверх</span>
            </button>

            <div className="relative flex-1 min-w-[180px]">
              <Search
                size={13}
                className="absolute left-2.5 top-1/2 -translate-y-1/2 text-zinc-500 pointer-events-none"
              />
              <input
                type="text"
                value={pathInput}
                onChange={(e) => setPathInput(e.target.value)}
                placeholder="C:\ или C:\Users\User\Downloads"
                className="w-full pl-8 pr-3 py-1.5 bg-[#18181b] border border-zinc-800 rounded-md text-xs font-mono text-zinc-200 placeholder:text-zinc-500 focus:outline-none focus:border-sky-500/60"
              />
            </div>

            <button
              type="button"
              onClick={() => void handleChooseFolder()}
              disabled={scanning || pickingFolder}
              className="px-2.5 py-1.5 rounded-md bg-[#18181b] border border-zinc-800 text-xs text-zinc-300 hover:bg-[#202024] hover:text-zinc-100 disabled:opacity-40 cursor-pointer flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
              title="Выбрать папку через системный диалог"
            >
              <FolderOpen size={13} />
              <span>{pickingFolder ? 'Выбор...' : 'Выбрать папку...'}</span>
            </button>

            <button
              type="submit"
              disabled={scanning}
              className="px-3 py-1.5 rounded-md bg-sky-600/85 hover:bg-sky-600 text-white text-xs font-medium transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {scanning ? 'Сканирование...' : 'Сканировать'}
            </button>
          </form>

          {scanResult && (
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-zinc-500">
              <span className="break-words min-w-0">
                Путь: <span className="text-zinc-300 break-all">{scanResult.rootPath}</span> · Объём:{' '}
                <span className="text-zinc-200">{formatBytes(scanResult.totalBytes)}</span> · Файлов:{' '}
                {scanResult.scannedFiles.toLocaleString('ru-RU')} · Папок:{' '}
                {scanResult.scannedDirs.toLocaleString('ru-RU')} · {scanResult.durationMs} мс
              </span>
              {scanResult.truncated && (
                <span className="text-amber-400">
                  Достигнут лимит 120 000 объектов — просканируйте вложенную папку для точности
                </span>
              )}
            </div>
          )}
        </div>

        <div className="overflow-x-auto max-h-[380px] overflow-y-auto">
          {!scanResult && !scanning ? (
            <div className="py-10 px-4 text-center text-xs text-zinc-500">
              Выберите раздел выше или нажмите «Сканировать», чтобы увидеть распределение памяти по папкам и крупным файлам.
            </div>
          ) : scanning && !scanResult ? (
            <div className="py-10 px-4 text-center text-xs font-mono text-zinc-400">
              Сканирование {pathInput}...
            </div>
          ) : scanTab === 'entries' ? (
            <table className="w-full min-w-[560px] border-collapse text-left text-xs">
              <thead className="sticky top-0 z-10 bg-[#141418] border-b border-zinc-800 text-[11px] text-zinc-400">
                <tr>
                  <th className="py-2 pl-4 pr-2 font-medium">Имя</th>
                  <th className="py-2 px-2 font-medium text-right">Размер</th>
                  <th className="py-2 px-2 font-medium w-44">Доля</th>
                  <th className="py-2 px-2 font-medium text-right">Объектов</th>
                  <th className="py-2 pl-2 pr-4 font-medium text-right">Действия</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60">
                {scanResult?.entries.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-xs text-zinc-500">
                      Папка пуста или нет доступа к содержимому
                    </td>
                  </tr>
                ) : (
                  scanResult?.entries.map((entry) => (
                    <tr
                      key={entry.path}
                      className={`hover:bg-[#18181b]/80 transition-colors ${
                        entry.isDir ? 'cursor-pointer' : ''
                      }`}
                      onClick={() => entry.isDir && handleStartScan(entry.path)}
                    >
                      <td className="py-2 pl-4 pr-2 max-w-[340px]">
                        <div className="flex items-center gap-2 min-w-0">
                          {entry.isDir ? (
                            <Folder size={14} className="text-amber-300 shrink-0" />
                          ) : (
                            <File size={14} className="text-zinc-400 shrink-0" />
                          )}
                          <span className="truncate font-medium text-zinc-200">{entry.name}</span>
                          {entry.isDir && (
                            <ChevronRight size={12} className="text-zinc-600 shrink-0" />
                          )}
                        </div>
                      </td>
                      <td className="py-2 px-2 text-right font-mono tabular-nums text-zinc-100 whitespace-nowrap">
                        {formatBytes(entry.sizeBytes)}
                      </td>
                      <td className="py-2 px-2">
                        <div className="flex items-center gap-2">
                          <div className="flex-1 h-1.5 bg-zinc-800 rounded overflow-hidden">
                            <div
                              className={`h-full rounded ${
                                entry.isDir ? 'bg-sky-500' : 'bg-zinc-400'
                              }`}
                              style={{ width: `${Math.max(1, Math.min(100, entry.sharePct))}%` }}
                            />
                          </div>
                          <span className="w-11 text-right font-mono tabular-nums text-[10px] text-zinc-500">
                            {entry.sharePct.toFixed(1)}%
                          </span>
                        </div>
                      </td>
                      <td className="py-2 px-2 text-right font-mono tabular-nums text-zinc-400 whitespace-nowrap">
                        {entry.itemCount.toLocaleString('ru-RU')}
                      </td>
                      <td
                        className="py-2 pl-2 pr-4 text-right whitespace-nowrap"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          onClick={() => onOpenLocation(entry.path)}
                          className="p-1 rounded text-zinc-400 hover:text-sky-300 hover:bg-zinc-800/80 cursor-pointer"
                          title="Открыть в системном файловом менеджере"
                        >
                          <FolderOpen size={13} />
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          ) : (
            <table className="w-full min-w-[440px] border-collapse text-left text-xs">
              <thead className="sticky top-0 z-10 bg-[#141418] border-b border-zinc-800 text-[11px] text-zinc-400">
                <tr>
                  <th className="py-2 pl-4 pr-2 font-medium">Файл и путь</th>
                  <th className="py-2 px-2 font-medium text-right">Размер</th>
                  <th className="py-2 pl-2 pr-4 font-medium text-right">Действия</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60">
                {scanResult?.largestFiles.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="py-8 text-center text-xs text-zinc-500">
                      Крупные файлы не найдены
                    </td>
                  </tr>
                ) : (
                  scanResult?.largestFiles.map((f) => (
                    <tr key={f.path} className="hover:bg-[#18181b]/80">
                      <td className="py-2 pl-4 pr-2 max-w-[480px]">
                        <div className="flex items-center gap-2 min-w-0">
                          <File size={14} className="text-zinc-400 shrink-0" />
                          <div className="min-w-0">
                            <div className="font-medium text-zinc-200 truncate">{f.name}</div>
                            <div className="text-[10px] font-mono text-zinc-500 truncate">
                              {f.path}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td className="py-2 px-2 text-right font-mono tabular-nums text-zinc-100 whitespace-nowrap">
                        {formatBytes(f.sizeBytes)}
                      </td>
                      <td className="py-2 pl-2 pr-4 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => onOpenLocation(f.path)}
                          className="p-1 rounded text-zinc-400 hover:text-sky-300 hover:bg-zinc-800/80 cursor-pointer"
                          title="Показать в системном файловом менеджере"
                        >
                          <FolderOpen size={13} />
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}
        </div>
      </section>
    </div>
  );
}
