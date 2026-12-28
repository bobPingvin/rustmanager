import { useEffect } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  X,
} from 'lucide-react';
import { TaskManagerStatus, WindowStyle } from '../types/system';

interface SettingsModalProps {
  open: boolean;
  isTauri: boolean;
  isElevated: boolean;
  windowStyle: WindowStyle;
  refreshMs: number;
  status: TaskManagerStatus | null;
  loading: boolean;
  busy: boolean;
  onClose: () => void;
  onChangeWindowStyle: (style: WindowStyle) => void;
  onChangeRefreshMs: (ms: number) => void;
  onRefreshStatus: () => void;
  onSetDefault: () => void;
  onRestoreDefault: () => void;
}

export function SettingsModal({
  open,
  isTauri,
  isElevated,
  windowStyle,
  refreshMs,
  status,
  loading,
  busy,
  onClose,
  onChangeWindowStyle,
  onChangeRefreshMs,
  onRefreshStatus,
  onSetDefault,
  onRestoreDefault,
}: SettingsModalProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const isDefault = Boolean(status?.isDefault);
  const hasOtherDebugger = Boolean(status?.currentDebugger && !status.isDefault);
  const supported = status ? status.supported : true;
  const needsElevation = isTauri && !isElevated;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-3 sm:p-4"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-labelledby="rm-settings-title"
    >
      <div
        className="w-full max-w-lg max-h-[90vh] flex flex-col bg-[#111114] border border-zinc-800 rounded-lg overflow-hidden shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="shrink-0 px-4 py-3 border-b border-zinc-800 flex items-center justify-between gap-3">
          <div className="min-w-0">
            <h2
              id="rm-settings-title"
              className="text-[14px] font-semibold text-zinc-100 truncate"
            >
              Настройки
            </h2>
            <p className="text-[11px] text-zinc-500 truncate">
              Интеграция с Windows и параметры отображения
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Закрыть настройки"
            className="p-1.5 rounded-md text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/80 transition-colors cursor-pointer shrink-0"
          >
            <X size={16} />
          </button>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 min-h-0 overflow-y-auto p-4 space-y-4">
          {/* Section: Windows Task Manager Replacement (IFEO) */}
          <section className="rounded-md border border-zinc-800 bg-[#151519] p-3.5 space-y-3">
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <h3 className="text-[13px] font-medium text-zinc-100">
                    Диспетчер задач Windows по умолчанию
                  </h3>
                  {status && (
                    <span
                      className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-mono border leading-none ${
                        isDefault
                          ? 'bg-emerald-500/15 text-emerald-300 border-emerald-700/60'
                          : hasOtherDebugger
                            ? 'bg-amber-500/15 text-amber-300 border-amber-700/60'
                            : 'bg-zinc-800/80 text-zinc-400 border-zinc-700/70'
                      }`}
                    >
                      {isDefault
                        ? 'Rust Manager активен'
                        : hasOtherDebugger
                          ? 'Назначена другая программа'
                          : 'Стандартный Taskmgr.exe'}
                    </span>
                  )}
                </div>
                <p className="mt-1 text-[11px] leading-relaxed text-zinc-400">
                  При нажатии <span className="font-mono text-zinc-300">Ctrl+Shift+Esc</span> или
                  выборе «Диспетчер задач» в меню{' '}
                  <span className="font-mono text-zinc-300">Ctrl+Alt+Del</span> вместо стандартного
                  Taskmgr.exe будет открываться Rust Manager.
                </p>
              </div>
              <button
                type="button"
                onClick={onRefreshStatus}
                disabled={loading || busy}
                title="Обновить статус"
                aria-label="Обновить статус"
                className="p-1.5 rounded-md border border-zinc-800 bg-[#111114] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/70 transition-colors cursor-pointer disabled:opacity-50 shrink-0"
              >
                <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
              </button>
            </div>

            {!isTauri && (
              <div className="rounded border border-sky-800/50 bg-sky-950/25 px-2.5 py-2 text-[11px] text-sky-200/90">
                Режим предпросмотра в браузере: переключение симулируется локально. На Windows
                изменение записывается в системный реестр IFEO.
              </div>
            )}

            {status?.currentExePath && (
              <div className="space-y-1">
                <div className="text-[10px] uppercase tracking-wider text-zinc-500">
                  Текущий путь исполняемого файла
                </div>
                <div className="px-2.5 py-1.5 rounded bg-[#0d0d10] border border-zinc-800/90 font-mono text-[11px] text-zinc-300 break-all select-text">
                  {status.currentExePath}
                </div>
              </div>
            )}

            {hasOtherDebugger && status?.currentDebugger && (
              <div className="space-y-1">
                <div className="text-[10px] uppercase tracking-wider text-amber-400/90">
                  Сейчас в реестре указан другой обработчик
                </div>
                <div className="px-2.5 py-1.5 rounded bg-amber-950/20 border border-amber-800/50 font-mono text-[11px] text-amber-200/90 break-all select-text">
                  {status.currentDebugger}
                </div>
              </div>
            )}

            <div className="text-[10px] font-mono text-zinc-500 break-all select-text">
              HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution
              Options\taskmgr.exe → Debugger
            </div>

            {needsElevation && (
              <div className="flex items-start gap-2 rounded border border-amber-800/50 bg-amber-950/25 px-2.5 py-2 text-[11px] text-amber-200/90">
                <AlertTriangle size={14} className="shrink-0 mt-0.5 text-amber-400" />
                <span>
                  Для записи в HKLM нужны права администратора. Перезапустите Rust Manager от имени
                  администратора.
                </span>
              </div>
            )}

            <div className="flex items-start gap-2 rounded border border-zinc-800 bg-[#111114] px-2.5 py-2 text-[11px] text-zinc-400">
              <AlertTriangle size={14} className="shrink-0 mt-0.5 text-amber-400/90" />
              <span>
                Перед удалением или переносом <span className="font-mono text-zinc-300">rust-manager.exe</span>{' '}
                обязательно верните стандартный <span className="font-mono text-zinc-300">Taskmgr.exe</span>,
                иначе Windows не сможет открыть диспетчер задач по старому пути.
              </span>
            </div>

            {/* Action buttons */}
            <div className="flex flex-wrap items-center gap-2 pt-0.5">
              {!isDefault && (
                <button
                  type="button"
                  onClick={onSetDefault}
                  disabled={!supported || busy || needsElevation}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-sky-500/20 text-sky-100 border border-sky-400/40 hover:bg-sky-500/30 text-xs font-medium transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                >
                  <ShieldCheck size={14} />
                  {busy
                    ? 'Применение...'
                    : hasOtherDebugger
                      ? 'Заменить на Rust Manager'
                      : 'Сделать системным диспетчером'}
                </button>
              )}

              {(isDefault || hasOtherDebugger) && (
                <button
                  type="button"
                  onClick={onRestoreDefault}
                  disabled={!supported || busy || needsElevation}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-zinc-800/80 text-zinc-200 border border-zinc-700 hover:bg-zinc-700/80 text-xs font-medium transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                >
                  <RotateCcw size={14} />
                  Вернуть стандартный Taskmgr.exe
                </button>
              )}

              {isDefault && (
                <span className="inline-flex items-center gap-1 text-[11px] text-emerald-400">
                  <CheckCircle2 size={13} />
                  Замена активна
                </span>
              )}
            </div>
          </section>

          {/* Section: Appearance & Polling */}
          <section className="rounded-md border border-zinc-800 bg-[#151519] p-3.5 space-y-3">
            <h3 className="text-[13px] font-medium text-zinc-100">Внешний вид и обновление</h3>

            <div className="space-y-1.5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="text-[12px] text-zinc-400">Стиль окна</div>
                <div className="grid grid-cols-2 gap-1 p-0.5 bg-[#111114] border border-zinc-800 rounded-md w-full sm:w-auto">
                  <button
                    type="button"
                    onClick={() => onChangeWindowStyle('obsidian')}
                    className={`px-3 py-1 rounded text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
                      windowStyle === 'obsidian'
                        ? 'bg-zinc-700/80 text-zinc-100 border border-zinc-600/50'
                        : 'text-zinc-500 hover:text-zinc-300 border border-transparent'
                    }`}
                  >
                    Обычный
                  </button>
                  <button
                    type="button"
                    onClick={() => onChangeWindowStyle('liquid-glass')}
                    className={`px-3 py-1 rounded text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap ${
                      windowStyle === 'liquid-glass'
                        ? 'bg-sky-500/20 text-sky-200 border border-sky-400/30'
                        : 'text-zinc-500 hover:text-zinc-300 border border-transparent'
                    }`}
                  >
                    Liquid Glass
                  </button>
                </div>
              </div>
              <div className="text-[11px] text-zinc-500">
                {windowStyle === 'liquid-glass'
                  ? 'Живое стекло: размытый, но читаемый фон и оптическое преломление линзы по краям окна.'
                  : 'Классическая тёмная тема без прозрачности.'}
              </div>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="text-[12px] text-zinc-400">Интервал опроса телеметрии</div>
              <div className="grid grid-cols-3 gap-1 p-0.5 bg-[#111114] border border-zinc-800 rounded-md w-full sm:w-auto">
                {[
                  { ms: 1000, label: '1 сек' },
                  { ms: 2000, label: '2 сек' },
                  { ms: 5000, label: '5 сек' },
                ].map((opt) => (
                  <button
                    key={opt.ms}
                    type="button"
                    onClick={() => onChangeRefreshMs(opt.ms)}
                    className={`px-2.5 py-1 rounded text-[11px] font-mono tabular-nums transition-colors cursor-pointer whitespace-nowrap ${
                      refreshMs === opt.ms
                        ? 'bg-zinc-700/80 text-zinc-100'
                        : 'text-zinc-500 hover:text-zinc-300'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>
          </section>
        </div>

        {/* Footer */}
        <div className="shrink-0 px-4 py-2.5 border-t border-zinc-800 flex items-center justify-between gap-3 bg-[#111114]">
          <span className="text-[10px] font-mono text-zinc-500 truncate">
            Rust Manager v0.2.0 · by bob_pingvin
          </span>
          <button
            type="button"
            onClick={onClose}
            className="px-3 py-1.5 rounded-md bg-zinc-800 text-zinc-200 border border-zinc-700 hover:bg-zinc-700 text-xs font-medium transition-colors cursor-pointer"
          >
            Закрыть
          </button>
        </div>
      </div>
    </div>
  );
}
