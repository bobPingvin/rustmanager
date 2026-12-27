import { memo } from 'react';
import {
  Activity,
  Cpu,
  HardDrive,
  ListChecks,
  Monitor,
  Network,
  Pause,
  Play,
  Settings,
  ShieldAlert,
} from 'lucide-react';
import { ActiveTab, WindowStyle } from '../types/system';
import { formatPercent } from '../lib/format';

interface SidebarProps {
  activeTab: ActiveTab;
  onSelectTab: (tab: ActiveTab) => void;
  processCount: number;
  cpuTotal: number;
  networkConnCount: number;
  threatCount: number;
  warningCount: number;
  isPaused: boolean;
  onTogglePause: () => void;
  refreshMs: number;
  onChangeRefreshMs: (ms: number) => void;
  windowStyle: WindowStyle;
  onChangeWindowStyle: (style: WindowStyle) => void;
  onOpenSettings: () => void;
  isDefaultTaskManager?: boolean;
}

export const Sidebar = memo(function Sidebar({
  activeTab,
  onSelectTab,
  processCount,
  cpuTotal,
  networkConnCount,
  threatCount,
  warningCount,
  isPaused,
  onTogglePause,
  refreshMs,
  onChangeRefreshMs,
  windowStyle,
  onChangeWindowStyle,
  onOpenSettings,
  isDefaultTaskManager = false,
}: SidebarProps) {
  return (
    <aside className="w-[56px] md:w-[208px] xl:w-[232px] shrink-0 bg-[#111114] border-r border-zinc-800 flex flex-col justify-between h-full min-h-0 select-none transition-[width] duration-150">
      <div className="flex flex-col flex-1 min-h-0">
        {/* Brand Header */}
        <div className="px-2 md:px-4 h-14 border-b border-zinc-800 flex items-center justify-center md:justify-start gap-2.5 shrink-0">
          <div className="w-7 h-7 rounded-md bg-zinc-900 border border-zinc-700/80 flex items-center justify-center shrink-0">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <path
                d="M12 2.5L20 7V17L12 21.5L4 17V7L12 2.5Z"
                stroke="#e4e4e7"
                strokeWidth="1.75"
                strokeLinejoin="round"
              />
              <path
                d="M8.5 12.5H10.5L12 8.5L13.5 15L14.8 12.5H16"
                stroke="#38bdf8"
                strokeWidth="1.75"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </div>
          <span className="hidden md:inline font-semibold text-[15px] tracking-tight text-zinc-100 whitespace-nowrap truncate">
            Rust Manager
          </span>
        </div>

        {/* Navigation Tabs */}
        <nav
          className="flex-1 min-h-0 overflow-y-auto px-1.5 md:px-3 py-2.5 flex flex-col gap-1"
          aria-label="Разделы"
        >
          <button
            type="button"
            onClick={() => onSelectTab('processes')}
            title={`Процессы (${processCount})`}
            aria-label="Процессы"
            className={`w-full flex items-center justify-center md:justify-between gap-2 px-2 md:px-3 py-2 rounded-md text-[13px] font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
              activeTab === 'processes'
                ? 'bg-[#202024] text-zinc-100 border border-zinc-700/70'
                : 'text-zinc-400 border border-transparent hover:text-zinc-200 hover:bg-[#18181b]'
            }`}
          >
            <span className="flex items-center gap-2.5 min-w-0">
              <Cpu size={15} className="shrink-0" />
              <span className="hidden md:inline truncate">Процессы</span>
            </span>
            <span className="hidden md:inline font-mono tabular-nums text-[11px] text-zinc-500">
              {processCount}
            </span>
          </button>

          <button
            type="button"
            onClick={() => onSelectTab('performance')}
            title={`Производительность (CPU ${formatPercent(cpuTotal)})`}
            aria-label="Производительность"
            className={`w-full flex items-center justify-center md:justify-between gap-2 px-2 md:px-3 py-2 rounded-md text-[13px] font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
              activeTab === 'performance'
                ? 'bg-[#202024] text-zinc-100 border border-zinc-700/70'
                : 'text-zinc-400 border border-transparent hover:text-zinc-200 hover:bg-[#18181b]'
            }`}
          >
            <span className="flex items-center gap-2.5 min-w-0">
              <Activity size={15} className="shrink-0" />
              <span className="hidden md:inline truncate">Производительность</span>
            </span>
            <span className="hidden md:inline font-mono tabular-nums text-[11px] text-sky-400">
              {formatPercent(cpuTotal)}
            </span>
          </button>

          <button
            type="button"
            onClick={() => onSelectTab('disk')}
            title="Диск"
            aria-label="Диск"
            className={`w-full flex items-center justify-center md:justify-between gap-2 px-2 md:px-3 py-2 rounded-md text-[13px] font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
              activeTab === 'disk'
                ? 'bg-[#202024] text-zinc-100 border border-zinc-700/70'
                : 'text-zinc-400 border border-transparent hover:text-zinc-200 hover:bg-[#18181b]'
            }`}
          >
            <span className="flex items-center gap-2.5 min-w-0">
              <HardDrive size={15} className="shrink-0" />
              <span className="hidden md:inline truncate">Диск</span>
            </span>
          </button>

          <button
            type="button"
            onClick={() => onSelectTab('network')}
            title={`Сеть (${networkConnCount})`}
            aria-label="Сеть"
            className={`w-full flex items-center justify-center md:justify-between gap-2 px-2 md:px-3 py-2 rounded-md text-[13px] font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
              activeTab === 'network'
                ? 'bg-[#202024] text-zinc-100 border border-zinc-700/70'
                : 'text-zinc-400 border border-transparent hover:text-zinc-200 hover:bg-[#18181b]'
            }`}
          >
            <span className="flex items-center gap-2.5 min-w-0">
              <Network size={15} className="shrink-0" />
              <span className="hidden md:inline truncate">Сеть</span>
            </span>
            <span className="hidden md:inline font-mono tabular-nums text-[11px] text-zinc-500">
              {networkConnCount}
            </span>
          </button>

          <button
            type="button"
            onClick={() => onSelectTab('gpu')}
            title="Видеокарта"
            aria-label="Видеокарта"
            className={`w-full flex items-center justify-center md:justify-between gap-2 px-2 md:px-3 py-2 rounded-md text-[13px] font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
              activeTab === 'gpu'
                ? 'bg-[#202024] text-zinc-100 border border-zinc-700/70'
                : 'text-zinc-400 border border-transparent hover:text-zinc-200 hover:bg-[#18181b]'
            }`}
          >
            <span className="flex items-center gap-2.5 min-w-0">
              <Monitor size={15} className="shrink-0" />
              <span className="hidden md:inline truncate">Видеокарта</span>
            </span>
          </button>

          <button
            type="button"
            onClick={() => onSelectTab('security')}
            title={`Щит и Угрозы (${threatCount > 0 ? threatCount : warningCount})`}
            aria-label="Щит и Угрозы"
            className={`relative w-full flex items-center justify-center md:justify-between gap-2 px-2 md:px-3 py-2 rounded-md text-[13px] font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
              activeTab === 'security'
                ? 'bg-[#202024] text-zinc-100 border border-zinc-700/70'
                : 'text-zinc-400 border border-transparent hover:text-zinc-200 hover:bg-[#18181b]'
            }`}
          >
            <span className="flex items-center gap-2.5 min-w-0">
              <ShieldAlert size={15} className="shrink-0" />
              <span className="hidden md:inline truncate">Щит и Угрозы</span>
            </span>
            {threatCount > 0 ? (
              <>
                <span className="md:hidden absolute top-1 right-1 w-2 h-2 rounded-full bg-red-500" />
                <span className="hidden md:inline font-mono tabular-nums text-[11px] font-semibold px-1.5 py-0.5 rounded bg-red-600/20 text-red-400 border border-red-700/50 leading-none">
                  {threatCount}
                </span>
              </>
            ) : warningCount > 0 ? (
              <>
                <span className="md:hidden absolute top-1 right-1 w-2 h-2 rounded-full bg-amber-400" />
                <span className="hidden md:inline font-mono tabular-nums text-[11px] font-semibold px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-400 border border-amber-700/50 leading-none">
                  {warningCount}
                </span>
              </>
            ) : (
              <span className="hidden md:inline font-mono tabular-nums text-[11px] text-emerald-500">
                0
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => onSelectTab('startup')}
            title="Автозагрузка"
            aria-label="Автозагрузка"
            className={`w-full flex items-center justify-center md:justify-between gap-2 px-2 md:px-3 py-2 rounded-md text-[13px] font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
              activeTab === 'startup'
                ? 'bg-[#202024] text-zinc-100 border border-zinc-700/70'
                : 'text-zinc-400 border border-transparent hover:text-zinc-200 hover:bg-[#18181b]'
            }`}
          >
            <span className="flex items-center gap-2.5 min-w-0">
              <ListChecks size={15} className="shrink-0" />
              <span className="hidden md:inline truncate">Автозагрузка</span>
            </span>
          </button>
        </nav>
      </div>

      {/* Bottom Controls */}
      <div className="p-1.5 md:p-3 border-t border-zinc-800 shrink-0 space-y-2">
        <div
          className="hidden md:grid grid-cols-2 gap-1 p-0.5 bg-[#18181b] border border-zinc-800 rounded-md"
          role="group"
          aria-label="Стиль окна"
        >
          <button
            type="button"
            onClick={() => onChangeWindowStyle('obsidian')}
            className={`px-2 py-1 rounded text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap truncate ${
              windowStyle === 'obsidian'
                ? 'bg-zinc-700/80 text-zinc-100'
                : 'text-zinc-500 hover:text-zinc-300'
            }`}
          >
            Обычный
          </button>
          <button
            type="button"
            onClick={() => onChangeWindowStyle('liquid-glass')}
            className={`px-2 py-1 rounded text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap truncate ${
              windowStyle === 'liquid-glass'
                ? 'bg-sky-500/20 text-sky-200 border border-sky-400/25'
                : 'text-zinc-500 hover:text-zinc-300 border border-transparent'
            }`}
          >
            Liquid Glass
          </button>
        </div>

        {/* Compact style toggle for slim icon rail */}
        <button
          type="button"
          onClick={() =>
            onChangeWindowStyle(windowStyle === 'obsidian' ? 'liquid-glass' : 'obsidian')
          }
          title={
            windowStyle === 'liquid-glass'
              ? 'Стиль окна: Liquid Glass (нажмите для обычного)'
              : 'Стиль окна: Обычный (нажмите для Liquid Glass)'
          }
          aria-label="Переключить стиль окна"
          className={`md:hidden w-full py-1.5 rounded-md border text-[10px] font-mono font-medium cursor-pointer transition-colors ${
            windowStyle === 'liquid-glass'
              ? 'bg-sky-500/20 text-sky-200 border-sky-400/30'
              : 'bg-[#18181b] text-zinc-400 border-zinc-800 hover:text-zinc-200'
          }`}
        >
          {windowStyle === 'liquid-glass' ? 'LG' : 'OB'}
        </button>

        <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-1.5">
          <button
            type="button"
            onClick={onTogglePause}
            className={`md:flex-1 flex items-center justify-center gap-1.5 px-2 py-1.5 rounded-md text-xs font-medium border transition-colors cursor-pointer whitespace-nowrap ${
              isPaused
                ? 'bg-amber-950/35 text-amber-300 border-amber-800/70 hover:bg-amber-950/55'
                : 'bg-[#18181b] text-zinc-300 border-zinc-800 hover:bg-[#202024]'
            }`}
            title={isPaused ? 'Возобновить обновление' : 'Поставить на паузу'}
            aria-label={isPaused ? 'Возобновить обновление' : 'Поставить на паузу'}
          >
            {isPaused ? <Play size={12} /> : <Pause size={12} />}
            <span className="hidden md:inline">{isPaused ? 'Пуск' : 'Пауза'}</span>
          </button>

          <div className="hidden md:flex items-center bg-[#18181b] border border-zinc-800 rounded-md p-0.5">
            {[
              { ms: 1000, label: '1с' },
              { ms: 2000, label: '2с' },
              { ms: 5000, label: '5с' },
            ].map((opt) => (
              <button
                key={opt.ms}
                type="button"
                onClick={() => onChangeRefreshMs(opt.ms)}
                className={`px-1.5 py-1 rounded text-[11px] font-mono tabular-nums transition-colors cursor-pointer ${
                  refreshMs === opt.ms
                    ? 'bg-zinc-700/80 text-zinc-100'
                    : 'text-zinc-500 hover:text-zinc-300'
                }`}
                title="Интервал опроса системы"
              >
                {opt.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() =>
              onChangeRefreshMs(refreshMs === 1000 ? 2000 : refreshMs === 2000 ? 5000 : 1000)
            }
            className="md:hidden w-full py-1 rounded-md bg-[#18181b] border border-zinc-800 text-[10px] font-mono tabular-nums text-zinc-400 hover:text-zinc-200 cursor-pointer"
            title="Сменить интервал опроса"
          >
            {refreshMs / 1000}с
          </button>
        </div>

        <button
          type="button"
          onClick={onOpenSettings}
          title={
            isDefaultTaskManager
              ? 'Настройки (Rust Manager назначен системным диспетчером задач)'
              : 'Настройки и замена Taskmgr.exe'
          }
          aria-label="Настройки"
          className="relative w-full flex items-center justify-center md:justify-between gap-2 px-2 md:px-2.5 py-1.5 rounded-md text-xs font-medium bg-[#18181b] text-zinc-300 border border-zinc-800 hover:bg-[#202024] hover:text-zinc-100 transition-colors cursor-pointer whitespace-nowrap"
        >
          <span className="flex items-center gap-1.5 min-w-0">
            <Settings size={13} className="shrink-0" />
            <span className="hidden md:inline truncate">Настройки</span>
          </span>
          {isDefaultTaskManager && (
            <>
              <span
                className="md:hidden absolute top-1 right-1 w-1.5 h-1.5 rounded-full bg-emerald-400"
                aria-hidden="true"
              />
              <span className="hidden md:inline w-1.5 h-1.5 rounded-full bg-emerald-400 shrink-0" />
            </>
          )}
        </button>

        <div
          className="hidden md:block pt-0.5 text-center text-[10px] font-mono text-zinc-600 select-text truncate"
          title="Автор: bob_pingvin"
        >
          by bob_pingvin
        </div>
      </div>
    </aside>
  );
});
