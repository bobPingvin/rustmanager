import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Bell,
  BellOff,
  CheckCircle2,
  Monitor,
  Palette,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  MonitorOption,
  NotificationSettings,
  TaskManagerStatus,
  WindowStyle,
} from '../types/system';

type SettingsSection = 'appearance' | 'notifications' | 'system';

interface SettingsModalProps {
  open: boolean;
  isTauri: boolean;
  isElevated: boolean;
  windowStyle: WindowStyle;
  glassBlur: number;
  refreshMs: number;
  status: TaskManagerStatus | null;
  loading: boolean;
  busy: boolean;
  notificationSettings: NotificationSettings;
  monitors: MonitorOption[];
  monitorsLoading?: boolean;
  onClose: () => void;
  onChangeWindowStyle: (style: WindowStyle) => void;
  onChangeGlassBlur: (blur: number) => void;
  onChangeRefreshMs: (ms: number) => void;
  onRefreshStatus: () => void;
  onSetDefault: () => void;
  onRestoreDefault: () => void;
  onChangeNotificationSettings: (next: NotificationSettings) => void;
  onRefreshMonitors: () => void;
  onTestNotification: (kind: 'outage' | 'recovery' | 'info') => void;
}

export function SettingsModal({
  open,
  isTauri,
  isElevated,
  windowStyle,
  glassBlur,
  refreshMs,
  status,
  loading,
  busy,
  notificationSettings,
  monitors,
  monitorsLoading = false,
  onClose,
  onChangeWindowStyle,
  onChangeGlassBlur,
  onChangeRefreshMs,
  onRefreshStatus,
  onSetDefault,
  onRestoreDefault,
  onChangeNotificationSettings,
  onRefreshMonitors,
  onTestNotification,
}: SettingsModalProps) {
  const [section, setSection] = useState<SettingsSection>('appearance');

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

  const navItems: {
    id: SettingsSection;
    label: string;
    subtitle: string;
    icon: typeof Palette;
    dotClass?: string;
  }[] = [
    {
      id: 'appearance',
      label: 'Интерфейс',
      subtitle: 'Стиль и опрос',
      icon: Palette,
    },
    {
      id: 'notifications',
      label: 'Уведомления',
      subtitle: notificationSettings.enabled
        ? notificationSettings.quietMode
          ? 'Тихий режим'
          : 'Активны'
        : 'Выключены',
      icon: notificationSettings.enabled && !notificationSettings.quietMode ? Bell : BellOff,
      dotClass: notificationSettings.enabled
        ? notificationSettings.quietMode
          ? 'bg-amber-400'
          : 'bg-sky-400'
        : 'bg-zinc-600',
    },
    {
      id: 'system',
      label: 'Система',
      subtitle: isDefault ? 'Taskmgr заменён' : 'Интеграция Windows',
      icon: ShieldCheck,
      dotClass: isDefault ? 'bg-emerald-400' : undefined,
    },
  ];

  return (
    <div
      className="fixed inset-x-0 top-9 bottom-0 z-50 flex items-center justify-center bg-black/70 p-2.5 sm:p-4"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-labelledby="rm-settings-title"
    >
      <div
        className="w-full max-w-2xl max-h-full flex flex-col bg-[#111114] border border-zinc-800 rounded-lg overflow-hidden shadow-2xl"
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
              Оформление, уведомления поверх окон и системная интеграция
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

        {/* Main Split Layout: Section Nav + Content */}
        <div className="flex-1 min-h-0 flex flex-col sm:flex-row overflow-hidden">
          {/* Mobile Horizontal Section Tabs */}
          <nav
            className="sm:hidden shrink-0 grid grid-cols-3 gap-1 p-2 border-b border-zinc-800 bg-[#141418]"
            aria-label="Разделы настроек"
          >
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = section === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSection(item.id)}
                  className={`min-w-0 flex items-center justify-center gap-1.5 px-2 py-1.5 rounded-md text-[11.5px] font-medium border transition-colors cursor-pointer ${
                    active
                      ? 'bg-[#202024] text-zinc-100 border-zinc-700/80'
                      : 'text-zinc-400 border-transparent hover:text-zinc-200 hover:bg-[#18181b]'
                  }`}
                >
                  <Icon size={13} className="shrink-0" />
                  <span className="truncate">{item.label}</span>
                </button>
              );
            })}
          </nav>

          {/* Desktop Left Section Sidebar */}
          <nav
            className="hidden sm:flex flex-col gap-1 w-[196px] shrink-0 p-2.5 border-r border-zinc-800 bg-[#141418] overflow-y-auto"
            aria-label="Разделы настроек"
          >
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = section === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSection(item.id)}
                  className={`w-full text-left flex items-center justify-between gap-2 px-2.5 py-2 rounded-md border transition-colors cursor-pointer ${
                    active
                      ? 'bg-[#202024] text-zinc-100 border-zinc-700/80'
                      : 'text-zinc-400 border-transparent hover:text-zinc-200 hover:bg-[#18181b]'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Icon
                      size={15}
                      className={`shrink-0 ${active ? 'text-sky-400' : 'text-zinc-500'}`}
                    />
                    <div className="min-w-0">
                      <div className="text-[12.5px] font-medium truncate leading-tight">
                        {item.label}
                      </div>
                      <div className="text-[10.5px] text-zinc-500 truncate mt-0.5 leading-tight">
                        {item.subtitle}
                      </div>
                    </div>
                  </div>
                  {item.dotClass && (
                    <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${item.dotClass}`} />
                  )}
                </button>
              );
            })}
          </nav>

          {/* Section Content Area */}
          <div className="flex-1 min-w-0 min-h-0 overflow-y-auto overflow-x-hidden p-4 space-y-3.5">
            {section === 'appearance' && (
              <>
                <section className="rounded-md border border-zinc-800 bg-[#151519] p-3.5 space-y-3">
                  <div>
                    <h3 className="text-[13px] font-medium text-zinc-100">Стиль окна</h3>
                    <p className="text-[11px] text-zinc-400 mt-0.5">
                      Переключает оформление основного окна, верхней панели и всплывающих уведомлений.
                    </p>
                  </div>

                  <div className="grid grid-cols-2 gap-1.5 p-1 bg-[#111114] border border-zinc-800 rounded-md">
                    <button
                      type="button"
                      onClick={() => onChangeWindowStyle('obsidian')}
                      className={`min-w-0 px-3 py-2 rounded text-[12px] font-medium transition-colors cursor-pointer ${
                        windowStyle === 'obsidian'
                          ? 'bg-zinc-700/80 text-zinc-100 border border-zinc-600/50'
                          : 'text-zinc-400 hover:text-zinc-200 border border-transparent'
                      }`}
                    >
                      <span className="block truncate">Обычный</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => onChangeWindowStyle('liquid-glass')}
                      className={`min-w-0 px-3 py-2 rounded text-[12px] font-medium transition-colors cursor-pointer ${
                        windowStyle === 'liquid-glass'
                          ? 'bg-sky-500/20 text-sky-200 border border-sky-400/30'
                          : 'text-zinc-400 hover:text-zinc-200 border border-transparent'
                      }`}
                    >
                      <span className="block truncate">Liquid Glass</span>
                    </button>
                  </div>

                  <div className="rounded border border-zinc-800/80 bg-[#111114] px-3 py-2 text-[11px] text-zinc-400 leading-relaxed">
                    {windowStyle === 'liquid-glass'
                      ? 'Живое стекло: полупрозрачная поверхность с размытием фона Windows и оптической линзой по краям.'
                      : 'Классическая тёмная тема без прозрачности — максимальная контрастность и минимальная нагрузка на DWM.'}
                  </div>

                  {/* Liquid Glass Blur Slider */}
                  <div
                    className={`rounded-md border border-zinc-800/90 bg-[#111114] p-3 space-y-2.5 transition-opacity ${
                      windowStyle === 'liquid-glass' ? 'opacity-100' : 'opacity-55'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="min-w-0">
                        <label
                          htmlFor="rm-glass-blur-range"
                          className="text-[12px] font-medium text-zinc-200 block truncate"
                        >
                          Сила размытия Liquid Glass
                        </label>
                        <p className="text-[10.5px] text-zinc-500 mt-0.5 leading-snug">
                          {windowStyle === 'liquid-glass'
                            ? isTauri
                              ? 'Регулирует силу размытия и плотность матовой вуали поверх шейдера rf-glass.'
                              : 'Управляет глубиной размытия и матовостью всех стеклянных поверхностей.'
                            : 'Включите стиль Liquid Glass выше, чтобы настроить уровень размытия.'}
                        </p>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {glassBlur !== 14 && (
                          <button
                            type="button"
                            disabled={windowStyle !== 'liquid-glass'}
                            onClick={() => onChangeGlassBlur(14)}
                            title="Сбросить к стандартному значению (14 px)"
                            className="p-1 rounded text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/80 transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-40"
                          >
                            <RotateCcw size={12} />
                          </button>
                        )}
                        <span className="min-w-[46px] text-center px-1.5 py-0.5 rounded bg-zinc-800/90 border border-zinc-700/70 text-[11px] font-mono tabular-nums text-sky-200">
                          {glassBlur} px
                        </span>
                      </div>
                    </div>

                    <div className="relative h-11 rounded-md overflow-hidden border border-white/10 rm-glass-preview-backdrop flex items-center justify-center px-3">
                      <div className="rm-glass-preview-pane px-3 py-1 rounded border border-white/20 text-[11px] font-medium text-zinc-100/95 tracking-tight select-none">
                        Предпросмотр стекла · {glassBlur === 0 ? 'прозрачное' : glassBlur <= 10 ? 'лёгкое' : glassBlur <= 20 ? 'среднее' : 'глубокое'}
                      </div>
                    </div>

                    <div className="space-y-1">
                      <input
                        id="rm-glass-blur-range"
                        type="range"
                        min={0}
                        max={32}
                        step={1}
                        value={glassBlur}
                        disabled={windowStyle !== 'liquid-glass'}
                        onChange={(e) => onChangeGlassBlur(Number(e.target.value))}
                        className="rm-blur-slider w-full cursor-pointer disabled:cursor-not-allowed"
                        aria-label="Уровень размытия стиля Liquid Glass"
                      />
                      <div className="flex items-center justify-between text-[10px] font-mono text-zinc-500 tabular-nums">
                        <span>0 px · Чистое</span>
                        <span>14 px · Стандарт</span>
                        <span>32 px · Матовое</span>
                      </div>
                    </div>
                  </div>
                </section>

                <section className="rounded-md border border-zinc-800 bg-[#151519] p-3.5 space-y-3">
                  <div>
                    <h3 className="text-[13px] font-medium text-zinc-100">
                      Частота обновления телеметрии
                    </h3>
                    <p className="text-[11px] text-zinc-400 mt-0.5">
                      Управляет скоростью обновления графиков, процессов, сети и видеокарты.
                    </p>
                  </div>

                  <div className="grid grid-cols-3 gap-1.5 p-1 bg-[#111114] border border-zinc-800 rounded-md">
                    {[
                      { ms: 1000, label: '1 сек' },
                      { ms: 2000, label: '2 сек' },
                      { ms: 5000, label: '5 сек' },
                    ].map((opt) => (
                      <button
                        key={opt.ms}
                        type="button"
                        onClick={() => onChangeRefreshMs(opt.ms)}
                        className={`min-w-0 px-2.5 py-1.5 rounded text-[12px] font-mono tabular-nums transition-colors cursor-pointer ${
                          refreshMs === opt.ms
                            ? 'bg-zinc-700/80 text-zinc-100'
                            : 'text-zinc-400 hover:text-zinc-200'
                        }`}
                      >
                        <span className="block truncate">{opt.label}</span>
                      </button>
                    ))}
                  </div>

                  <div className="text-[11px] text-zinc-500">
                    При сворачивании окна в системный трей опрос интерфейса приостанавливается
                    автоматически, а фоновый монитор сети и угроз продолжает работать с минимальным CPU.
                  </div>
                </section>
              </>
            )}

            {section === 'notifications' && (
              <section className="rounded-md border border-zinc-800 bg-[#151519] p-3.5 space-y-3.5">
                <div className="flex flex-wrap items-start justify-between gap-2.5">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      {notificationSettings.enabled && !notificationSettings.quietMode ? (
                        <Bell size={14} className="text-sky-400 shrink-0" />
                      ) : (
                        <BellOff size={14} className="text-zinc-500 shrink-0" />
                      )}
                      <h3 className="text-[13px] font-medium text-zinc-100 truncate">
                        Уведомления поверх окон
                      </h3>
                    </div>
                    <p className="mt-1 text-[11px] leading-relaxed text-zinc-400">
                      Всплывают в углу выбранного экрана поверх игр и окон без перехвата фокуса,
                      повторяя стиль оформления ({windowStyle === 'liquid-glass' ? 'Liquid Glass' : 'Обычный'}).
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={() =>
                      onChangeNotificationSettings({
                        ...notificationSettings,
                        enabled: !notificationSettings.enabled,
                      })
                    }
                    className={`px-3 py-1.5 rounded-md text-[11.5px] font-medium border transition-colors cursor-pointer shrink-0 whitespace-nowrap ${
                      notificationSettings.enabled
                        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40 hover:bg-emerald-500/25'
                        : 'bg-zinc-800/80 text-zinc-400 border-zinc-700 hover:text-zinc-200'
                    }`}
                  >
                    {notificationSettings.enabled ? 'Включены' : 'Выключены'}
                  </button>
                </div>

                {/* Quiet mode */}
                <label className="flex items-center justify-between gap-3 rounded border border-zinc-800/90 bg-[#111114] px-3 py-2 cursor-pointer">
                  <div className="min-w-0">
                    <div className="text-[12px] text-zinc-200 font-medium">
                      Тихий режим (не беспокоить)
                    </div>
                    <div className="text-[10.5px] text-zinc-500">
                      Временно скрывает все уведомления во время игр или звонков
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={notificationSettings.quietMode}
                    disabled={!notificationSettings.enabled}
                    onChange={(e) =>
                      onChangeNotificationSettings({
                        ...notificationSettings,
                        quietMode: e.target.checked,
                      })
                    }
                    className="h-4 w-4 accent-sky-500 cursor-pointer shrink-0 disabled:opacity-40"
                  />
                </label>

                {/* Category checkboxes */}
                <div
                  className={`space-y-1.5 transition-opacity ${
                    !notificationSettings.enabled || notificationSettings.quietMode
                      ? 'opacity-50'
                      : 'opacity-100'
                  }`}
                >
                  <div className="text-[10.5px] uppercase tracking-wider text-zinc-500">
                    События для показа
                  </div>

                  {[
                    {
                      key: 'networkOutage' as const,
                      title: 'Пропал интернет или отвалился роутер',
                      desc: 'Срабатывает после подтверждения сбоя и сразу указывает причину.',
                    },
                    {
                      key: 'networkRecovery' as const,
                      title: 'Интернет восстановлен',
                      desc: 'Сообщает о возврате сети и времени простоя.',
                    },
                    {
                      key: 'securityThreat' as const,
                      title: 'Подозрительный процесс (Щит)',
                      desc: 'Не более 1 раза на каждый новый процесс уровня «Угроза».',
                    },
                    {
                      key: 'resourceSpike' as const,
                      title: 'Длительная перегрузка CPU или ОЗУ',
                      desc: 'Если ≥95% CPU или ≥92% ОЗУ держится дольше 15 сек.',
                    },
                  ].map((item) => (
                    <label
                      key={item.key}
                      className="flex items-start justify-between gap-3 rounded border border-zinc-800/70 bg-[#111114]/70 px-3 py-2 cursor-pointer hover:border-zinc-700/80 transition-colors"
                    >
                      <div className="min-w-0">
                        <div className="text-[12px] text-zinc-200">{item.title}</div>
                        <div className="text-[10.5px] text-zinc-500 leading-snug">{item.desc}</div>
                      </div>
                      <input
                        type="checkbox"
                        checked={notificationSettings[item.key]}
                        disabled={!notificationSettings.enabled}
                        onChange={(e) =>
                          onChangeNotificationSettings({
                            ...notificationSettings,
                            [item.key]: e.target.checked,
                          })
                        }
                        className="mt-0.5 h-4 w-4 accent-sky-500 cursor-pointer shrink-0 disabled:opacity-40"
                      />
                    </label>
                  ))}
                </div>

                {/* Monitor & Duration */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div className="space-y-1 min-w-0">
                    <div className="flex items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 text-[11px] text-zinc-400 truncate">
                        <Monitor size={12} className="text-zinc-500 shrink-0" />
                        <span className="truncate">Экран</span>
                      </span>
                      <button
                        type="button"
                        onClick={onRefreshMonitors}
                        disabled={monitorsLoading}
                        title="Обновить список мониторов"
                        className="text-[10.5px] text-zinc-400 hover:text-zinc-200 inline-flex items-center gap-1 cursor-pointer disabled:opacity-50 shrink-0 whitespace-nowrap"
                      >
                        <RefreshCw size={11} className={monitorsLoading ? 'animate-spin' : ''} />
                        <span>Обновить</span>
                      </button>
                    </div>
                    <select
                      value={notificationSettings.monitorName ?? ''}
                      disabled={!notificationSettings.enabled}
                      onChange={(e) =>
                        onChangeNotificationSettings({
                          ...notificationSettings,
                          monitorName: e.target.value ? e.target.value : null,
                        })
                      }
                      className="w-full h-8 px-2.5 rounded-md bg-[#111114] border border-zinc-800 text-[11.5px] text-zinc-200 focus:outline-none focus:border-sky-500/60 disabled:opacity-50"
                    >
                      <option value="">Основной экран (авто)</option>
                      {monitors.map((mon) => (
                        <option key={mon.name} value={mon.name}>
                          {mon.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="space-y-1 min-w-0">
                    <div className="text-[11px] text-zinc-400">Длительность показа</div>
                    <div className="grid grid-cols-3 gap-1 p-0.5 bg-[#111114] border border-zinc-800 rounded-md h-8">
                      {(
                        [
                          { sec: 5, label: '5 сек' },
                          { sec: 7, label: '7 сек' },
                          { sec: 10, label: '10 сек' },
                        ] as const
                      ).map((opt) => (
                        <button
                          key={opt.sec}
                          type="button"
                          disabled={!notificationSettings.enabled}
                          onClick={() =>
                            onChangeNotificationSettings({
                              ...notificationSettings,
                              durationSec: opt.sec,
                            })
                          }
                          className={`min-w-0 rounded text-[11px] font-mono tabular-nums transition-colors cursor-pointer disabled:opacity-50 ${
                            notificationSettings.durationSec === opt.sec
                              ? 'bg-zinc-700/80 text-zinc-100'
                              : 'text-zinc-500 hover:text-zinc-300'
                          }`}
                        >
                          <span className="block truncate">{opt.label}</span>
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              </section>
            )}

            {section === 'system' && (
              <section className="rounded-md border border-zinc-800 bg-[#151519] p-3.5 space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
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
                      <span className="font-mono text-zinc-300">Ctrl+Alt+Del</span> вместо
                      стандартного Taskmgr.exe будет открываться Rust Manager.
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
                      Для записи в HKLM нужны права администратора. Перезапустите Rust Manager от
                      имени администратора.
                    </span>
                  </div>
                )}

                <div className="flex items-start gap-2 rounded border border-zinc-800 bg-[#111114] px-2.5 py-2 text-[11px] text-zinc-400">
                  <AlertTriangle size={14} className="shrink-0 mt-0.5 text-amber-400/90" />
                  <span>
                    Перед удалением или переносом{' '}
                    <span className="font-mono text-zinc-300">rust-manager.exe</span> обязательно
                    верните стандартный{' '}
                    <span className="font-mono text-zinc-300">Taskmgr.exe</span>, иначе Windows не
                    сможет открыть диспетчер задач по старому пути.
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-2 pt-0.5">
                  {!isDefault && (
                    <button
                      type="button"
                      onClick={onSetDefault}
                      disabled={!supported || busy || needsElevation}
                      className="max-w-full inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-sky-500/20 text-sky-100 border border-sky-400/40 hover:bg-sky-500/30 text-xs font-medium transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                    >
                      <ShieldCheck size={14} className="shrink-0" />
                      <span className="truncate">
                        {busy
                          ? 'Применение...'
                          : hasOtherDebugger
                            ? 'Заменить на Rust Manager'
                            : 'Сделать системным диспетчером'}
                      </span>
                    </button>
                  )}

                  {(isDefault || hasOtherDebugger) && (
                    <button
                      type="button"
                      onClick={onRestoreDefault}
                      disabled={!supported || busy || needsElevation}
                      className="max-w-full inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-zinc-800/80 text-zinc-200 border border-zinc-700 hover:bg-zinc-700/80 text-xs font-medium transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                    >
                      <RotateCcw size={14} className="shrink-0" />
                      <span className="truncate">Вернуть стандартный Taskmgr.exe</span>
                    </button>
                  )}

                  {isDefault && (
                    <span className="inline-flex items-center gap-1 text-[11px] text-emerald-400">
                      <CheckCircle2 size={13} className="shrink-0" />
                      Замена активна
                    </span>
                  )}
                </div>
              </section>
            )}
          </div>
        </div>

        {/* Footer */}
        <div className="shrink-0 px-4 py-2.5 border-t border-zinc-800 flex items-center justify-between gap-3 bg-[#111114]">
          <span className="text-[10px] font-mono text-zinc-500 truncate">
            Rust Manager v0.2.0 · by bob_pingvin
          </span>
          <button
            type="button"
            onClick={onClose}
            className="px-3 py-1.5 rounded-md bg-zinc-800 text-zinc-200 border border-zinc-700 hover:bg-zinc-700 text-xs font-medium transition-colors cursor-pointer shrink-0"
          >
            Закрыть
          </button>
        </div>
      </div>
    </div>
  );
}
