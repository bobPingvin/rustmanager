import { useMemo, useState } from 'react';
import {
  Download,
  FolderOpen,
  GitBranch,
  Info,
  Network,
  OctagonX,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
} from 'lucide-react';
import { ProcessInfo, SystemStats } from '../types/system';
import {
  formatMb,
  formatPercent,
  formatSpeed,
  getSignatureColor,
  getSignatureLabel,
} from '../lib/format';
import { ThreatIcon } from './ThreatIcon';
import { ProcessIcon } from './ProcessIcon';

interface SecurityViewProps {
  stats: SystemStats;
  iconMap: Record<string, string | null>;
  isTauri: boolean;
  canRestoreDemo: boolean;
  onKillProcess: (proc: ProcessInfo) => void;
  onKillProcessTree: (proc: ProcessInfo) => void;
  onOpenLocation: (proc: ProcessInfo) => void;
  onInspectProcess: (pid: number) => void;
  onRestoreDemo: () => void;
  onRescan: () => void;
  onExportReport: () => void;
}

function renderHighlightedCmd(cmdLine: string, flags: string[]) {
  if (!cmdLine) return <span className="text-zinc-500">Аргументы не переданы</span>;
  if (flags.length === 0) return cmdLine;

  const escaped = flags
    .filter(Boolean)
    .map((f) => f.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  if (escaped.length === 0) return cmdLine;

  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  const parts = cmdLine.split(regex);

  return parts.map((part, idx) => {
    const isHit = flags.some((f) => f.toLowerCase() === part.toLowerCase());
    if (isHit) {
      return (
        <mark
          key={idx}
          className="bg-red-900/60 text-red-200 px-1 rounded-sm font-semibold"
        >
          {part}
        </mark>
      );
    }
    return <span key={idx}>{part}</span>;
  });
}

export function SecurityView({
  stats,
  iconMap,
  isTauri,
  canRestoreDemo,
  onKillProcess,
  onKillProcessTree,
  onOpenLocation,
  onInspectProcess,
  onRestoreDemo,
  onRescan,
  onExportReport,
}: SecurityViewProps) {
  const [isScanning, setIsScanning] = useState(false);

  const flaggedProcesses = useMemo(() => {
    return stats.processes
      .filter((p) => p.threatLevel !== 'safe')
      .sort((a, b) => b.threatScore - a.threatScore);
  }, [stats.processes]);

  const safeCount = stats.processCount - flaggedProcesses.length;
  const hasDanger = stats.threatCount > 0;
  const hasWarning = !hasDanger && stats.warningCount > 0;

  const handleScanClick = () => {
    setIsScanning(true);
    onRescan();
    window.setTimeout(() => setIsScanning(false), 450);
  };

  return (
    <div className="h-full overflow-auto p-3 @lg:p-4 space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-zinc-800/80">
        <div className="min-w-0 flex-1">
          <h1 className="text-base font-semibold text-zinc-100">Щит и Угрозы</h1>
          <p className="text-xs text-zinc-400 mt-0.5">
            Эвристический анализ маскировки системных файлов, подписей Authenticode, портов пулов и аргументов майнеров
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap shrink-0">
          {!isTauri && canRestoreDemo && (
            <button
              type="button"
              onClick={onRestoreDemo}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-zinc-700 bg-[#18181b] text-xs font-medium text-zinc-300 hover:bg-[#202024] transition-colors cursor-pointer whitespace-nowrap"
            >
              <RotateCcw size={13} />
              <span>Вернуть демо</span>
            </button>
          )}
          <button
            type="button"
            onClick={onExportReport}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-zinc-700 bg-[#18181b] text-xs font-medium text-zinc-300 hover:bg-[#202024] transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download size={13} />
            <span>Экспорт JSON</span>
          </button>
          <button
            type="button"
            onClick={handleScanClick}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-zinc-700 bg-[#202024] text-xs font-medium text-zinc-100 hover:bg-zinc-700/70 transition-colors cursor-pointer whitespace-nowrap"
          >
            <RefreshCw size={13} className={isScanning ? 'animate-spin' : ''} />
            <span>Сканировать</span>
          </button>
        </div>
      </div>

      {/* Verdict Banner */}
      <div
        className={`rounded-md border p-4 flex flex-wrap items-center justify-between gap-4 ${
          hasDanger
            ? 'bg-red-950/25 border-red-900/70'
            : hasWarning
            ? 'bg-amber-950/20 border-amber-900/60'
            : 'bg-emerald-950/20 border-emerald-900/50'
        }`}
      >
        <div className="flex items-start gap-3 min-w-0 flex-1">
          {hasDanger ? (
            <ShieldAlert size={22} className="text-red-400 shrink-0 mt-0.5" />
          ) : hasWarning ? (
            <ShieldQuestion size={22} className="text-amber-400 shrink-0 mt-0.5" />
          ) : (
            <ShieldCheck size={22} className="text-emerald-400 shrink-0 mt-0.5" />
          )}
          <div className="min-w-0">
            <div
              className={`text-sm font-semibold ${
                hasDanger
                  ? 'text-red-200'
                  : hasWarning
                  ? 'text-amber-200'
                  : 'text-emerald-200'
              }`}
            >
              {hasDanger
                ? 'Обнаружена вредоносная активность'
                : hasWarning
                ? 'Требуется проверка подозрительных процессов'
                : 'Угрозы и майнеры не обнаружены'}
            </div>
            <p className="text-xs text-zinc-400 mt-0.5">
              {hasDanger
                ? 'Проверьте сетевые порты, подпись и аргументы командной строки. При наличии потомков используйте «Убить дерево».'
                : hasWarning
                ? 'Найдены неподписанные процессы вне доверенных каталогов системы.'
                : 'Все активные процессы прошли проверку путей, подписей, портов и флагов запуска.'}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 font-mono tabular-nums text-xs shrink-0">
          <div>
            <div className="text-zinc-500">Опасные</div>
            <div className={`text-base font-semibold ${stats.threatCount > 0 ? 'text-red-400' : 'text-zinc-300'}`}>
              {stats.threatCount}
            </div>
          </div>
          <div>
            <div className="text-zinc-500">Подозр.</div>
            <div className={`text-base font-semibold ${stats.warningCount > 0 ? 'text-amber-300' : 'text-zinc-300'}`}>
              {stats.warningCount}
            </div>
          </div>
          <div>
            <div className="text-zinc-500">Проверено ОК</div>
            <div className="text-base font-semibold text-emerald-400">{safeCount}</div>
          </div>
        </div>
      </div>

      {/* Threat Cards */}
      {flaggedProcesses.length === 0 ? (
        <div className="bg-[#111114] border border-zinc-800 rounded-md p-10 text-center">
          <ShieldCheck size={32} className="text-emerald-500 mx-auto mb-3" />
          <p className="text-sm font-medium text-zinc-200">Все подозрительные процессы устранены</p>
          <p className="text-xs text-zinc-500 mt-1 max-w-md mx-auto">
            Активный щит продолжает отслеживать новые запуски, пути в Temp/AppData, подписи и TCP-порты майнинг-пулов.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {flaggedProcesses.map((proc) => {
            const isDanger = proc.threatLevel === 'danger';
            return (
              <article
                key={proc.pid}
                className={`rounded-md border p-4 space-y-3 ${
                  isDanger
                    ? 'bg-[#141112] border-red-900/60'
                    : 'bg-[#141311] border-amber-900/50'
                }`}
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <ProcessIcon
                        name={proc.name}
                        exePath={proc.exePath}
                        iconUrl={proc.exePath ? iconMap[proc.exePath] : null}
                        threatLevel={proc.threatLevel}
                        size={20}
                      />
                      <ThreatIcon level={proc.threatLevel} size={15} />
                      <h2 className="text-sm font-semibold text-zinc-100">{proc.name}</h2>
                      <span className="font-mono tabular-nums text-xs text-zinc-400">
                        PID {proc.pid}
                      </span>
                      <span aria-hidden="true" className="text-zinc-600">·</span>
                      <span className={`text-xs font-medium ${getSignatureColor(proc.signatureStatus)}`}>
                        {getSignatureLabel(proc.signatureStatus)}
                      </span>
                      <span aria-hidden="true" className="text-zinc-600">·</span>
                      <span className="text-xs font-mono tabular-nums text-zinc-400">
                        Риск {proc.threatScore}/100
                      </span>
                    </div>
                    <p className="mt-1 text-xs font-mono text-zinc-400 break-all">
                      {proc.exePath}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono tabular-nums text-xs shrink-0">
                    <div className="text-right">
                      <div className="text-[10px] text-zinc-500">CPU</div>
                      <div className={isDanger ? 'text-red-300 font-semibold' : 'text-amber-200'}>
                        {formatPercent(proc.cpuUsage)}
                      </div>
                    </div>
                    <div className="text-right">
                      <div className="text-[10px] text-zinc-500">RAM</div>
                      <div className="text-zinc-200">{formatMb(proc.memoryMb)}</div>
                    </div>
                    <div className="text-right">
                      <div className="text-[10px] text-zinc-500">Диск</div>
                      <div className="text-zinc-300">
                        {formatSpeed(proc.diskReadMbS + proc.diskWriteMbS)}
                      </div>
                    </div>
                  </div>
                </div>

                {/* Reasons */}
                <div className="space-y-1">
                  <div className="text-[11px] font-medium text-zinc-400">Причины срабатывания:</div>
                  <ul className="space-y-1 text-xs text-zinc-200">
                    {proc.threatReasons.map((reason, i) => (
                      <li key={i} className="flex items-start gap-2">
                        <span
                          className={`mt-1.5 w-1.5 h-1.5 rounded-full shrink-0 ${
                            isDanger ? 'bg-red-400' : 'bg-amber-400'
                          }`}
                        />
                        <span>{reason}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                {/* TCP Connections if present */}
                {proc.tcpConnections.length > 0 && (
                  <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono tabular-nums text-zinc-400">
                    <span className="inline-flex items-center gap-1 text-zinc-500 font-sans">
                      <Network size={12} />
                      <span>TCP:</span>
                    </span>
                    {proc.tcpConnections.map((c, idx) => (
                      <span
                        key={idx}
                        className={c.isSuspiciousPort ? 'text-red-300 font-semibold' : 'text-zinc-300'}
                      >
                        {c.remoteIp}:{c.remotePort}
                        {c.isSuspiciousPort ? ' (порт пула)' : ''}
                      </span>
                    ))}
                  </div>
                )}

                {/* Command line */}
                <div className="bg-[#09090b] border border-zinc-800/80 rounded px-3 py-2">
                  <div className="text-[10px] font-medium text-zinc-500 mb-1">
                    Командная строка запуска (cmd):
                  </div>
                  <div className="font-mono text-[11px] text-zinc-300 break-all leading-relaxed">
                    {renderHighlightedCmd(proc.cmdLine, proc.matchedFlags)}
                  </div>
                </div>

                {/* Actions */}
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => onKillProcess(proc)}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                      isDanger
                        ? 'bg-red-600/90 hover:bg-red-600 text-white'
                        : 'bg-amber-600/80 hover:bg-amber-600 text-white'
                    }`}
                  >
                    <OctagonX size={13} />
                    <span>Убить процесс</span>
                  </button>

                  {proc.childCount > 0 && (
                    <button
                      type="button"
                      onClick={() => onKillProcessTree(proc)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-red-900/75 hover:bg-red-700 text-xs font-medium text-red-100 transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <GitBranch size={13} />
                      <span>Убить дерево ({proc.childCount + 1})</span>
                    </button>
                  )}

                  <button
                    type="button"
                    onClick={() => onOpenLocation(proc)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-zinc-700 bg-[#18181b] hover:bg-[#202024] text-xs font-medium text-zinc-200 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    <FolderOpen size={13} />
                    <span>Открыть в проводнике</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => onInspectProcess(proc.pid)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-zinc-800 hover:bg-[#202024] text-xs font-medium text-zinc-400 hover:text-zinc-100 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    <Info size={13} />
                    <span>Инспектор</span>
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
