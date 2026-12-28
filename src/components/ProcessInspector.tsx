import { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  FolderOpen,
  GitBranch,
  Network,
  OctagonX,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  X,
} from 'lucide-react';
import { ProcessInfo } from '../types/system';
import {
  formatMb,
  formatPercent,
  formatSpeed,
  formatUptime,
  getSignatureColor,
  getSignatureLabel,
} from '../lib/format';
import { SvgLineChart } from './SvgLineChart';
import { ProcessIcon } from './ProcessIcon';

interface ProcessInspectorProps {
  process: ProcessInfo | null;
  iconUrl?: string | null;
  cpuHistory: number[];
  onClose: () => void;
  onKillProcess: (proc: ProcessInfo) => void;
  onKillProcessTree: (proc: ProcessInfo) => void;
  onOpenLocation: (proc: ProcessInfo) => void;
  onCopyPath: (path: string) => void;
}

function highlightFlags(cmdLine: string, flags: string[]) {
  if (!cmdLine) return 'Аргументы запуска недоступны';
  if (flags.length === 0) return cmdLine;

  const escaped = flags
    .filter(Boolean)
    .map((f) => f.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  if (escaped.length === 0) return cmdLine;

  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  return cmdLine.split(regex).map((part, idx) => {
    const matched = flags.some((f) => f.toLowerCase() === part.toLowerCase());
    if (matched) {
      return (
        <mark key={idx} className="bg-red-900/60 text-red-200 px-0.5 rounded-sm font-semibold">
          {part}
        </mark>
      );
    }
    return <span key={idx}>{part}</span>;
  });
}

export function ProcessInspector({
  process,
  iconUrl,
  cpuHistory,
  onClose,
  onKillProcess,
  onKillProcessTree,
  onOpenLocation,
  onCopyPath,
}: ProcessInspectorProps) {
  const [copied, setCopied] = useState(false);
  const [confirmCritical, setConfirmCritical] = useState(false);

  useEffect(() => {
    setConfirmCritical(false);
    setCopied(false);
  }, [process?.pid]);

  if (!process) return null;

  const isDanger = process.threatLevel === 'danger';
  const isWarning = process.threatLevel === 'warning';

  const handleCopy = () => {
    if (!process.exePath) return;
    onCopyPath(process.exePath);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1600);
  };

  const handleKillClick = () => {
    if (process.isSystemCritical && !confirmCritical) {
      setConfirmCritical(true);
      return;
    }
    setConfirmCritical(false);
    onKillProcess(process);
  };

  const handleKillTreeClick = () => {
    if (process.isSystemCritical && !confirmCritical) {
      setConfirmCritical(true);
      return;
    }
    setConfirmCritical(false);
    onKillProcessTree(process);
  };

  return (
    <>
      <div
        onClick={onClose}
        className="fixed inset-x-0 top-9 bottom-0 z-20 bg-black/45 xl:hidden"
        aria-hidden="true"
      />
      <aside
        className="inspector-enter fixed top-9 bottom-0 right-0 xl:static w-[350px] 2xl:w-[390px] max-w-full sm:max-w-[92vw] shrink-0 bg-[#111114] border-l border-zinc-800 flex flex-col xl:h-full min-h-0 overflow-hidden z-30 shadow-2xl shadow-black/70 xl:shadow-none"
        aria-label="Инспектор процесса"
      >
      {/* Inspector Header */}
      <div className="px-4 h-14 border-b border-zinc-800 flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <ProcessIcon
            name={process.name}
            exePath={process.exePath}
            iconUrl={iconUrl}
            threatLevel={process.threatLevel}
            size={26}
          />
          <div className="min-w-0">
            <div className="flex items-center gap-1.5 min-w-0">
              <h2 className="text-sm font-semibold text-zinc-100 truncate leading-tight">
                {process.name}
              </h2>
              {isDanger ? (
                <ShieldAlert size={14} className="text-red-400 shrink-0" />
              ) : isWarning ? (
                <ShieldQuestion size={14} className="text-amber-400 shrink-0" />
              ) : (
                <ShieldCheck size={14} className="text-emerald-500 shrink-0" />
              )}
            </div>
            <div className="text-[11px] font-mono tabular-nums text-zinc-500">
              PID {process.pid} · PPID {process.parentPid ?? '—'}
              {process.childCount > 0 ? ` · ${process.childCount} доч.` : ''}
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="p-1.5 rounded-md text-zinc-400 hover:text-zinc-100 hover:bg-[#202024] transition-colors cursor-pointer shrink-0"
          aria-label="Закрыть инспектор"
        >
          <X size={16} />
        </button>
      </div>

      {/* Scrollable Body */}
      <div className="flex-1 min-h-0 overflow-y-auto overflow-x-hidden p-4 space-y-4">
        {/* Security Verdict Card */}
        <div
          className={`rounded-md border p-3 ${
            isDanger
              ? 'bg-red-950/30 border-red-900/70'
              : isWarning
              ? 'bg-amber-950/25 border-amber-900/60'
              : 'bg-emerald-950/20 border-emerald-900/50'
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <span
              className={`text-xs font-semibold ${
                isDanger ? 'text-red-300' : isWarning ? 'text-amber-300' : 'text-emerald-300'
              }`}
            >
              {isDanger
                ? 'Угроза / возможный майнер'
                : isWarning
                ? 'Подозрительный процесс'
                : 'Безопасный процесс'}
            </span>
            <span className="font-mono tabular-nums text-[11px] text-zinc-400">
              Риск: {process.threatScore}/100
            </span>
          </div>

          {process.threatReasons.length > 0 ? (
            <ul className="mt-2 space-y-1 text-[11px] text-zinc-200 leading-relaxed">
              {process.threatReasons.map((r, i) => (
                <li key={i} className="flex items-start gap-2">
                  <span
                    className={`mt-1.5 w-1 h-1 rounded-full shrink-0 ${
                      isDanger ? 'bg-red-400' : 'bg-amber-400'
                    }`}
                  />
                  <span>{r}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-1.5 text-[11px] text-zinc-400 leading-relaxed">
              Исполняемый файл расположен в доверенном каталоге, подозрительные порты и флаги запуска не обнаружены.
            </p>
          )}
        </div>

        {/* Live CPU Sparkline for Selected Process */}
        <div className="bg-[#18181b] border border-zinc-800 rounded-md p-3">
          <div className="flex items-center justify-between mb-1.5">
            <span className="text-[11px] text-zinc-400">Активность CPU процесса</span>
            <span
              className={`font-mono tabular-nums text-xs font-semibold ${
                process.cpuUsage >= 25
                  ? 'text-red-400'
                  : process.cpuUsage >= 10
                  ? 'text-amber-300'
                  : 'text-sky-400'
              }`}
            >
              {formatPercent(process.cpuUsage)}
            </span>
          </div>
          <div className="bg-[#09090b] border border-zinc-800/80 rounded overflow-hidden">
            <SvgLineChart
              series={[
                {
                  data: cpuHistory.length > 1 ? cpuHistory : [process.cpuUsage, process.cpuUsage],
                  stroke: isDanger ? '#f87171' : '#38bdf8',
                  fill: isDanger ? '#ef4444' : '#38bdf8',
                  strokeWidth: 1.6,
                },
              ]}
              max={Math.max(25, Math.ceil(Math.max(...cpuHistory, process.cpuUsage) * 1.25))}
              height={64}
              compact
            />
          </div>
        </div>

        {/* Telemetry Grid */}
        <div className="grid grid-cols-2 gap-2 font-mono tabular-nums">
          <div className="bg-[#18181b] border border-zinc-800 rounded-md px-3 py-2">
            <div className="text-[10px] font-sans text-zinc-500">Память RAM</div>
            <div className="text-xs font-medium text-zinc-100 mt-0.5">
              {formatMb(process.memoryMb)}
            </div>
          </div>
          <div className="bg-[#18181b] border border-zinc-800 rounded-md px-3 py-2">
            <div className="text-[10px] font-sans text-zinc-500">Потоки / Статус</div>
            <div className="text-xs font-medium text-zinc-100 mt-0.5">
              {process.threads} · {process.status}
            </div>
          </div>
          <div className="bg-[#18181b] border border-zinc-800 rounded-md px-3 py-2">
            <div className="text-[10px] font-sans text-zinc-500">Чтение диска</div>
            <div className="text-xs font-medium text-sky-300 mt-0.5">
              {formatSpeed(process.diskReadMbS)}
            </div>
          </div>
          <div className="bg-[#18181b] border border-zinc-800 rounded-md px-3 py-2">
            <div className="text-[10px] font-sans text-zinc-500">Запись диска</div>
            <div className="text-xs font-medium text-amber-300 mt-0.5">
              {formatSpeed(process.diskWriteMbS)}
            </div>
          </div>
          <div className="bg-[#18181b] border border-zinc-800 rounded-md px-3 py-2">
            <div className="text-[10px] font-sans text-zinc-500">Пользователь</div>
            <div className="text-xs text-zinc-200 mt-0.5 truncate">{process.user}</div>
          </div>
          <div className="bg-[#18181b] border border-zinc-800 rounded-md px-3 py-2">
            <div className="text-[10px] font-sans text-zinc-500">Время работы</div>
            <div className="text-xs text-zinc-200 mt-0.5">
              {formatUptime(process.uptimeSec)}
            </div>
          </div>
        </div>

        {/* Authenticode Signature & Publisher */}
        <div className="bg-[#18181b] border border-zinc-800 rounded-md px-3 py-2.5 flex items-center justify-between gap-2">
          <div className="min-w-0">
            <div className="text-[10px] text-zinc-500">Издатель и подпись (Authenticode)</div>
            <div className="text-xs text-zinc-200 truncate mt-0.5">{process.publisher}</div>
          </div>
          <span
            className={`text-[11px] font-medium shrink-0 ${getSignatureColor(
              process.signatureStatus
            )}`}
          >
            {getSignatureLabel(process.signatureStatus)}
          </span>
        </div>

        {/* Active TCP Connections */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px]">
            <span className="font-medium text-zinc-400 inline-flex items-center gap-1.5">
              <Network size={12} />
              <span>Сетевые соединения (TCP)</span>
            </span>
            <span className="font-mono tabular-nums text-zinc-500">
              {process.tcpConnections.length}
            </span>
          </div>

          {process.tcpConnections.length === 0 ? (
            <div className="bg-[#09090b] border border-zinc-800/80 rounded-md px-3 py-2 text-[11px] text-zinc-500">
              Нет активных внешних TCP-соединений
            </div>
          ) : (
            <div className="bg-[#09090b] border border-zinc-800 rounded-md divide-y divide-zinc-800/70">
              {process.tcpConnections.map((conn, idx) => (
                <div
                  key={`${conn.localPort}-${conn.remoteIp}-${conn.remotePort}-${idx}`}
                  className={`px-3 py-1.5 flex items-center justify-between gap-2 font-mono tabular-nums text-[11px] ${
                    conn.isSuspiciousPort ? 'bg-red-950/35 text-red-200' : 'text-zinc-300'
                  }`}
                >
                  <span className="truncate">
                    {conn.remoteIp}:{conn.remotePort}
                  </span>
                  <span className="shrink-0 text-[10px]">
                    {conn.isSuspiciousPort ? (
                      <span className="text-red-400 font-semibold">ПУЛ</span>
                    ) : (
                      <span className="text-zinc-500">{conn.state}</span>
                    )}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Full Executable Path */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between gap-2 min-w-0">
            <span className="text-[11px] font-medium text-zinc-400 truncate">Путь к файлу (.exe)</span>
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1 text-[11px] text-zinc-400 hover:text-zinc-100 transition-colors cursor-pointer shrink-0 whitespace-nowrap"
            >
              {copied ? <Check size={12} className="text-emerald-400 shrink-0" /> : <Copy size={12} className="shrink-0" />}
              <span>{copied ? 'Скопировано' : 'Копировать путь'}</span>
            </button>
          </div>
          <div className="bg-[#09090b] border border-zinc-800 rounded-md px-3 py-2 font-mono text-[11px] text-zinc-300 break-all leading-relaxed select-all">
            {process.exePath || 'Путь недоступен (нужны права администратора)'}
          </div>
        </div>

        {/* Full Command Line Arguments */}
        <div className="space-y-1.5">
          <div className="text-[11px] font-medium text-zinc-400">Аргументы запуска (cmd)</div>
          <div className="bg-[#09090b] border border-zinc-800 rounded-md px-3 py-2 font-mono text-[11px] text-zinc-300 break-all leading-relaxed select-all">
            {highlightFlags(process.cmdLine, process.matchedFlags)}
          </div>
        </div>
      </div>

      {/* Action Footer */}
      <div className="p-3.5 sm:p-4 border-t border-zinc-800 space-y-2 shrink-0 bg-[#111114]">
        {confirmCritical && (
          <div className="text-[11px] text-amber-300 bg-amber-950/35 border border-amber-900/60 rounded px-2.5 py-2">
            Это критический системный процесс. Завершение может вызвать сбой ОС. Нажмите ещё раз для подтверждения.
          </div>
        )}
        <div className={`grid gap-2 ${process.childCount > 0 ? 'grid-cols-2' : 'grid-cols-1'}`}>
          <button
            type="button"
            onClick={handleKillClick}
            className={`min-w-0 overflow-hidden flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-md text-xs font-medium transition-colors cursor-pointer ${
              confirmCritical || isDanger
                ? 'bg-red-600 hover:bg-red-500 text-white'
                : 'bg-red-950/45 hover:bg-red-900/65 text-red-200 border border-red-900/70'
            }`}
          >
            <OctagonX size={14} className="shrink-0" />
            <span className="truncate">{confirmCritical ? 'Подтвердить' : 'Завершить'}</span>
          </button>

          {process.childCount > 0 && (
            <button
              type="button"
              onClick={handleKillTreeClick}
              className="min-w-0 overflow-hidden flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-md bg-red-900/70 hover:bg-red-700 text-red-100 text-xs font-medium transition-colors cursor-pointer"
              title="Завершить процесс вместе со всеми дочерними процессами"
            >
              <GitBranch size={13} className="shrink-0" />
              <span className="truncate">Убить дерево</span>
            </button>
          )}
        </div>

        <div className="grid grid-cols-2 gap-2">
          <button
            type="button"
            onClick={() => onOpenLocation(process)}
            className="min-w-0 overflow-hidden flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-md border border-zinc-700 bg-[#18181b] hover:bg-[#202024] text-[12px] font-medium text-zinc-200 transition-colors cursor-pointer"
          >
            <FolderOpen size={13} className="shrink-0" />
            <span className="truncate">В проводнике</span>
          </button>
          <button
            type="button"
            onClick={handleCopy}
            className="min-w-0 overflow-hidden flex items-center justify-center gap-1.5 px-2.5 py-2 rounded-md border border-zinc-700 bg-[#18181b] hover:bg-[#202024] text-[12px] font-medium text-zinc-200 transition-colors cursor-pointer"
          >
            {copied ? (
              <Check size={13} className="text-emerald-400 shrink-0" />
            ) : (
              <Copy size={13} className="shrink-0" />
            )}
            <span className="truncate">{copied ? 'Готово' : 'Копировать'}</span>
          </button>
        </div>
      </div>
      </aside>
    </>
  );
}
