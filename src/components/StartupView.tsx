import { useMemo, useState } from 'react';
import {
  Copy,
  FolderOpen,
  Info,
  Plus,
  RefreshCw,
  Search,
  SlidersHorizontal,
  Trash2,
  X,
} from 'lucide-react';
import { PersistenceEntry, StartupTaskInput } from '../types/system';
import { getSignatureColor, getSignatureLabel } from '../lib/format';
import { ThreatIcon } from './ThreatIcon';
import { ProcessIcon } from './ProcessIcon';

interface StartupViewProps {
  entries: PersistenceEntry[];
  iconMap: Record<string, string | null>;
  loading: boolean;
  onRefresh: () => void;
  onToggleEnabled: (entry: PersistenceEntry, nextEnabled: boolean) => Promise<void>;
  onAddTask: (input: StartupTaskInput) => Promise<{ ok: boolean; message: string }>;
  onPickExecutable: (currentPath: string) => Promise<string | null>;
  onDelete: (entry: PersistenceEntry) => void;
  onOpenLocation: (path: string) => void;
  onOpenProperties: (path: string) => void;
  onCopyText: (label: string, value: string) => void;
}

type StartupFilter = 'all' | 'enabled' | 'disabled' | 'flagged';

export function StartupView({
  entries,
  iconMap,
  loading,
  onRefresh,
  onToggleEnabled,
  onAddTask,
  onPickExecutable,
  onDelete,
  onOpenLocation,
  onOpenProperties,
  onCopyText,
}: StartupViewProps) {
  const [filter, setFilter] = useState<StartupFilter>('all');
  const [search, setSearch] = useState('');
  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [selectedEntry, setSelectedEntry] = useState<PersistenceEntry | null>(null);

  const [showAddModal, setShowAddModal] = useState(false);
  const [taskName, setTaskName] = useState('');
  const [taskExe, setTaskExe] = useState('');
  const [taskArgs, setTaskArgs] = useState('');
  const [taskScope, setTaskScope] = useState<'HKCU' | 'HKLM'>('HKCU');
  const [taskRunOnce, setTaskRunOnce] = useState(false);
  const [taskError, setTaskError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [browsing, setBrowsing] = useState(false);

  const stats = useMemo(() => {
    let enabled = 0;
    let disabled = 0;
    let flagged = 0;
    for (const e of entries) {
      if (e.enabled) enabled++;
      else disabled++;
      if (e.threatLevel !== 'safe') flagged++;
    }
    return { total: entries.length, enabled, disabled, flagged };
  }, [entries]);

  const visible = useMemo(() => {
    const q = search.trim().toLowerCase();
    return entries.filter((e) => {
      if (filter === 'enabled' && !e.enabled) return false;
      if (filter === 'disabled' && e.enabled) return false;
      if (filter === 'flagged' && e.threatLevel === 'safe') return false;
      if (!q) return true;
      return (
        e.name.toLowerCase().includes(q) ||
        e.command.toLowerCase().includes(q) ||
        e.source.toLowerCase().includes(q) ||
        e.hive.toLowerCase().includes(q)
      );
    });
  }, [entries, filter, search]);

  const activeDetails = useMemo(() => {
    if (!selectedEntry) return null;
    return entries.find((e) => e.id === selectedEntry.id) ?? null;
  }, [entries, selectedEntry]);

  const handleToggle = async (entry: PersistenceEntry) => {
    if (entry.source === 'RunOnce') return;
    setTogglingId(entry.id);
    try {
      await onToggleEnabled(entry, !entry.enabled);
    } finally {
      setTogglingId(null);
    }
  };

  const resetAddForm = () => {
    setTaskName('');
    setTaskExe('');
    setTaskArgs('');
    setTaskScope('HKCU');
    setTaskRunOnce(false);
    setTaskError(null);
  };

  const handleOpenAdd = () => {
    resetAddForm();
    setShowAddModal(true);
  };

  const handleBrowseExe = async () => {
    setBrowsing(true);
    try {
      const picked = await onPickExecutable(taskExe);
      if (picked) {
        setTaskExe(picked);
        setTaskError(null);
        if (!taskName.trim()) {
          const base = picked.split(/[/\\]/).pop() ?? '';
          setTaskName(base.replace(/\.(exe|bat|cmd|lnk|ps1|vbs)$/i, ''));
        }
      }
    } finally {
      setBrowsing(false);
    }
  };

  const handleSubmitTask = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanName = taskName.trim();
    const cleanExe = taskExe.trim();
    if (!cleanName) {
      setTaskError('Укажите название задачи');
      return;
    }
    if (/[:\\/]/.test(cleanName)) {
      setTaskError('Название не должно содержать символы : \\ /');
      return;
    }
    if (!cleanExe) {
      setTaskError('Укажите путь к программе или скрипту');
      return;
    }

    setSubmitting(true);
    setTaskError(null);
    try {
      const res = await onAddTask({
        name: cleanName,
        exePath: cleanExe,
        args: taskArgs.trim(),
        scope: taskScope,
        runOnce: taskRunOnce,
      });
      if (res.ok) {
        setShowAddModal(false);
        resetAddForm();
      } else {
        setTaskError(res.message);
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="h-full overflow-auto rm-scroll-contain p-3 @lg:p-4 space-y-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-zinc-800/80">
        <div className="min-w-0 flex-1">
          <h1 className="text-base font-semibold text-zinc-100">Автозагрузка приложений</h1>
          <p className="text-xs text-zinc-400 mt-0.5">
            Реестр Windows (Run / RunOnce / WOW64) и папки Startup — совместимо с системным статусом StartupApproved
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleOpenAdd}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-sky-600/85 hover:bg-sky-600 text-white text-xs font-medium transition-colors cursor-pointer whitespace-nowrap"
          >
            <Plus size={13} />
            <span>Добавить задачу</span>
          </button>

          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-zinc-700 bg-[#202024] text-xs font-medium text-zinc-100 hover:bg-zinc-700/70 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-60"
          >
            <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
            <span>Обновить</span>
          </button>
        </div>
      </div>

      {/* Summary Strip */}
      <div className="grid grid-cols-2 @2xl:grid-cols-4 gap-2.5">
        <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2.5">
          <div className="text-[11px] text-zinc-500">Всего записей</div>
          <div className="mt-1 font-mono tabular-nums text-xl font-semibold text-zinc-100 leading-none">
            {stats.total}
          </div>
        </div>
        <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2.5">
          <div className="text-[11px] text-zinc-500">Включено</div>
          <div className="mt-1 font-mono tabular-nums text-xl font-semibold text-emerald-400 leading-none">
            {stats.enabled}
          </div>
        </div>
        <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2.5">
          <div className="text-[11px] text-zinc-500">Отключено</div>
          <div className="mt-1 font-mono tabular-nums text-xl font-semibold text-zinc-400 leading-none">
            {stats.disabled}
          </div>
        </div>
        <div className="bg-[#111114] border border-zinc-800 rounded-md px-3 py-2.5">
          <div className="text-[11px] text-zinc-500">Подозрительных</div>
          <div
            className={`mt-1 font-mono tabular-nums text-xl font-semibold leading-none ${
              stats.flagged > 0 ? 'text-red-400' : 'text-emerald-400'
            }`}
          >
            {stats.flagged}
          </div>
        </div>
      </div>

      {/* Search & Filters */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="relative flex-1 min-w-[200px] max-w-md">
          <Search
            size={13}
            className="absolute left-2.5 top-1/2 -translate-y-1/2 text-zinc-500 pointer-events-none"
          />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Поиск по имени, команде или ветке..."
            className="w-full h-8 pl-8 pr-8 bg-[#111114] border border-zinc-800 rounded-md text-xs font-mono text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-zinc-600"
          />
          {search && (
            <button
              type="button"
              onClick={() => setSearch('')}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-200 cursor-pointer"
              aria-label="Очистить поиск"
            >
              <X size={13} />
            </button>
          )}
        </div>

        <div className="flex items-center gap-1 p-0.5 bg-[#111114] border border-zinc-800 rounded-md max-w-full overflow-x-auto">
          {(
            [
              { id: 'all', label: `Все (${stats.total})` },
              { id: 'enabled', label: `Вкл (${stats.enabled})` },
              { id: 'disabled', label: `Выкл (${stats.disabled})` },
              { id: 'flagged', label: `Угрозы (${stats.flagged})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilter(tab.id)}
              className={`px-2.5 py-1 rounded text-xs font-medium cursor-pointer whitespace-nowrap ${
                filter === tab.id
                  ? tab.id === 'flagged' && stats.flagged > 0
                    ? 'bg-red-950/70 text-red-200 border border-red-800/60'
                    : 'bg-[#202024] text-zinc-100'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Startup Entries List */}
      {visible.length === 0 ? (
        <div className="bg-[#111114] border border-zinc-800 rounded-md p-10 text-center">
          <p className="text-sm font-medium text-zinc-300">
            {filter === 'flagged'
              ? 'Подозрительные записи автозагрузки не обнаружены'
              : 'По текущему фильтру записи автозагрузки не найдены'}
          </p>
        </div>
      ) : (
        <div className="space-y-2">
          {visible.map((entry) => {
            const isDanger = entry.threatLevel === 'danger';
            const isWarning = entry.threatLevel === 'warning';
            const isRunOnce = entry.source === 'RunOnce';
            const isToggling = togglingId === entry.id;

            return (
              <article
                key={entry.id}
                className={`rounded-md border p-3.5 space-y-2 ${
                  !entry.enabled
                    ? 'bg-[#0e0e11] border-zinc-800/70 opacity-80'
                    : isDanger
                    ? 'bg-[#141112] border-red-900/60'
                    : isWarning
                    ? 'bg-[#141311] border-amber-900/50'
                    : 'bg-[#111114] border-zinc-800'
                }`}
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex items-start gap-2.5 min-w-[200px] flex-1">
                    <ProcessIcon
                      name={entry.name}
                      exePath={entry.exePath}
                      iconUrl={entry.exePath ? iconMap[entry.exePath] : null}
                      threatLevel={entry.threatLevel}
                      size={26}
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <ThreatIcon level={entry.threatLevel} size={14} />
                        <span
                          className={`text-sm font-semibold ${
                            entry.enabled ? 'text-zinc-100' : 'text-zinc-400'
                          }`}
                        >
                          {entry.name}
                        </span>
                        <span className="font-mono text-[11px] text-zinc-500">
                          {entry.hive} · {entry.source}
                        </span>
                        <span aria-hidden="true" className="text-zinc-700">·</span>
                        <span
                          className={`text-[11px] font-medium ${getSignatureColor(
                            entry.signatureStatus
                          )}`}
                        >
                          {getSignatureLabel(entry.signatureStatus)}
                        </span>
                        <span aria-hidden="true" className="text-zinc-700">·</span>
                        <span
                          className={`text-[11px] font-medium ${
                            entry.enabled ? 'text-emerald-400' : 'text-zinc-500'
                          }`}
                        >
                          {entry.enabled ? 'Включено' : 'Отключено'}
                        </span>
                      </div>
                      <p className="mt-1 font-mono text-[11px] text-zinc-400 break-all">
                        {entry.command}
                      </p>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    {/* Native StartupApproved Enable/Disable Toggle */}
                    <button
                      type="button"
                      role="switch"
                      aria-checked={entry.enabled}
                      disabled={isRunOnce || isToggling}
                      onClick={() => void handleToggle(entry)}
                      title={
                        isRunOnce
                          ? 'Для RunOnce переключение недоступно — задачу можно удалить'
                          : entry.enabled
                          ? 'Отключить автозапуск приложения'
                          : 'Включить автозапуск приложения'
                      }
                      className={`inline-flex items-center gap-1.5 px-2 py-1.5 rounded-md border text-[11px] font-medium cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap ${
                        entry.enabled
                          ? 'bg-emerald-950/35 border-emerald-800/60 text-emerald-300 hover:bg-emerald-950/55'
                          : 'bg-[#18181b] border-zinc-700 text-zinc-400 hover:text-zinc-200 hover:bg-[#202024]'
                      }`}
                    >
                      <span
                        className={`w-6 h-3.5 rounded-full relative inline-flex items-center transition-colors ${
                          entry.enabled ? 'bg-emerald-500/80' : 'bg-zinc-600'
                        }`}
                      >
                        <span
                          className={`w-2.5 h-2.5 rounded-full bg-white transition-transform ${
                            entry.enabled ? 'translate-x-3' : 'translate-x-0.5'
                          }`}
                        />
                      </span>
                      <span>{isToggling ? '...' : entry.enabled ? 'Вкл' : 'Выкл'}</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => setSelectedEntry(entry)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-zinc-700 bg-[#18181b] hover:bg-[#202024] text-xs text-zinc-200 cursor-pointer whitespace-nowrap"
                      title="Открыть свойства записи"
                    >
                      <SlidersHorizontal size={12} />
                      <span>Свойства</span>
                    </button>

                    {entry.exePath && (
                      <button
                        type="button"
                        onClick={() => onOpenLocation(entry.exePath)}
                        className="p-1.5 rounded-md border border-zinc-700 bg-[#18181b] hover:bg-[#202024] text-zinc-300 cursor-pointer"
                        title="Открыть расположение файла в системном файловом менеджере"
                      >
                        <FolderOpen size={13} />
                      </button>
                    )}

                    {entry.removable && (
                      <button
                        type="button"
                        onClick={() => onDelete(entry)}
                        className={`p-1.5 rounded-md cursor-pointer transition-colors ${
                          isDanger
                            ? 'bg-red-600/90 hover:bg-red-600 text-white'
                            : 'border border-zinc-700 bg-[#18181b] hover:bg-red-950/60 hover:border-red-800/70 hover:text-red-200 text-zinc-300'
                        }`}
                        title="Удалить из автозагрузки"
                      >
                        <Trash2 size={13} />
                      </button>
                    )}
                  </div>
                </div>

                {entry.threatReasons.length > 0 && (
                  <ul className="space-y-0.5 text-[11px] text-zinc-300 pt-1.5 border-t border-zinc-800/60">
                    {entry.threatReasons.map((r, i) => (
                      <li key={i} className="flex items-start gap-2">
                        <span
                          className={`mt-1.5 w-1.5 h-1.5 rounded-full shrink-0 ${
                            isDanger ? 'bg-red-400' : 'bg-amber-400'
                          }`}
                        />
                        <span>{r}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </article>
            );
          })}
        </div>
      )}

      {/* Properties Modal */}
      {activeDetails && (
        <div
          className="fixed inset-x-0 top-9 bottom-0 z-50 bg-black/65 flex items-center justify-center p-3 sm:p-4"
          onClick={() => setSelectedEntry(null)}
        >
          <div
            className="w-full max-w-lg max-h-full flex flex-col bg-[#111114] border border-zinc-700/80 rounded-md shadow-2xl overflow-hidden inspector-enter"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-4 py-3 border-b border-zinc-800 flex items-center justify-between gap-2 bg-[#141418] shrink-0">
              <div className="flex items-center gap-2.5 min-w-0">
                <ProcessIcon
                  name={activeDetails.name}
                  exePath={activeDetails.exePath}
                  iconUrl={activeDetails.exePath ? iconMap[activeDetails.exePath] : null}
                  threatLevel={activeDetails.threatLevel}
                  size={22}
                />
                <div className="min-w-0">
                  <div className="text-sm font-semibold text-zinc-100 truncate">
                    Свойства: {activeDetails.name}
                  </div>
                  <div className="text-[11px] font-mono text-zinc-500">
                    {activeDetails.hive} · {activeDetails.source}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedEntry(null)}
                className="p-1 rounded text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 cursor-pointer shrink-0"
                aria-label="Закрыть"
              >
                <X size={15} />
              </button>
            </div>

            <div className="p-4 space-y-3 text-xs overflow-y-auto flex-1 min-h-0">
              <div className="grid grid-cols-2 gap-2.5">
                <div className="bg-[#18181b] border border-zinc-800 rounded p-2.5">
                  <div className="text-[10px] text-zinc-500">Статус</div>
                  <div
                    className={`mt-0.5 font-medium ${
                      activeDetails.enabled ? 'text-emerald-400' : 'text-zinc-400'
                    }`}
                  >
                    {activeDetails.enabled ? 'Включено' : 'Отключено'}
                  </div>
                </div>
                <div className="bg-[#18181b] border border-zinc-800 rounded p-2.5">
                  <div className="text-[10px] text-zinc-500">Цифровая подпись</div>
                  <div className={`mt-0.5 font-medium ${getSignatureColor(activeDetails.signatureStatus)}`}>
                    {getSignatureLabel(activeDetails.signatureStatus)}
                  </div>
                </div>
              </div>

              {activeDetails.registryKey && (
                <div>
                  <div className="text-[10px] text-zinc-500 mb-1">Расположение записи</div>
                  <div className="bg-[#09090b] border border-zinc-800 rounded px-2.5 py-2 font-mono text-[11px] text-zinc-300 break-all">
                    {activeDetails.registryKey}
                  </div>
                </div>
              )}

              <div>
                <div className="flex items-center justify-between mb-1">
                  <span className="text-[10px] text-zinc-500">Команда запуска</span>
                  <button
                    type="button"
                    onClick={() => onCopyText('Команда', activeDetails.command)}
                    className="inline-flex items-center gap-1 text-[10px] text-sky-400 hover:text-sky-300 cursor-pointer"
                  >
                    <Copy size={11} />
                    <span>Копировать</span>
                  </button>
                </div>
                <div className="bg-[#09090b] border border-zinc-800 rounded px-2.5 py-2 font-mono text-[11px] text-zinc-200 break-all">
                  {activeDetails.command}
                </div>
              </div>

              {activeDetails.exePath && (
                <div>
                  <div className="text-[10px] text-zinc-500 mb-1">Исполняемый файл</div>
                  <div className="bg-[#09090b] border border-zinc-800 rounded px-2.5 py-2 font-mono text-[11px] text-zinc-300 break-all">
                    {activeDetails.exePath}
                  </div>
                </div>
              )}

              {activeDetails.threatReasons.length > 0 && (
                <div className="bg-[#141112] border border-red-900/50 rounded p-2.5 space-y-1">
                  <div className="text-[11px] font-medium text-red-300 flex items-center gap-1.5">
                    <Info size={12} />
                    <span>Замечания анализатора</span>
                  </div>
                  {activeDetails.threatReasons.map((r, i) => (
                    <div key={i} className="text-[11px] text-zinc-300">
                      • {r}
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="px-4 py-3 border-t border-zinc-800 bg-[#141418] flex flex-wrap items-center justify-between gap-2 shrink-0">
              <div className="flex flex-wrap items-center gap-2">
                {activeDetails.exePath && (
                  <>
                    <button
                      type="button"
                      onClick={() => onOpenProperties(activeDetails.exePath)}
                      className="px-2.5 py-1.5 rounded-md bg-sky-600/85 hover:bg-sky-600 text-white text-xs font-medium cursor-pointer"
                    >
                      Свойства файла Windows
                    </button>
                    <button
                      type="button"
                      onClick={() => onOpenLocation(activeDetails.exePath)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-zinc-700 bg-[#18181b] hover:bg-[#202024] text-xs text-zinc-200 cursor-pointer"
                    >
                      <FolderOpen size={12} />
                      <span>Папка</span>
                    </button>
                  </>
                )}
              </div>

              <button
                type="button"
                onClick={() => setSelectedEntry(null)}
                className="px-3 py-1.5 rounded-md border border-zinc-700 bg-[#18181b] hover:bg-[#202024] text-xs text-zinc-300 cursor-pointer"
              >
                Закрыть
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Add Startup Task Modal */}
      {showAddModal && (
        <div
          className="fixed inset-x-0 top-9 bottom-0 z-50 bg-black/65 flex items-center justify-center p-3 sm:p-4"
          onClick={() => setShowAddModal(false)}
        >
          <form
            onSubmit={(e) => void handleSubmitTask(e)}
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md max-h-full flex flex-col bg-[#111114] border border-zinc-700/80 rounded-md shadow-2xl overflow-hidden inspector-enter"
          >
            <div className="px-4 py-3 border-b border-zinc-800 flex items-center justify-between bg-[#141418] shrink-0">
              <h2 className="text-sm font-semibold text-zinc-100">
                Новая задача в автозагрузке
              </h2>
              <button
                type="button"
                onClick={() => setShowAddModal(false)}
                className="p-1 rounded text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 cursor-pointer shrink-0"
                aria-label="Закрыть"
              >
                <X size={15} />
              </button>
            </div>

            <div className="p-4 space-y-3 text-xs overflow-y-auto flex-1 min-h-0">
              <div>
                <label className="block text-[11px] text-zinc-400 mb-1">Название</label>
                <input
                  type="text"
                  value={taskName}
                  onChange={(e) => setTaskName(e.target.value)}
                  placeholder="Например: MyHelper"
                  className="w-full h-8 px-2.5 bg-[#18181b] border border-zinc-800 rounded-md text-xs text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-sky-500/60"
                />
              </div>

              <div>
                <label className="block text-[11px] text-zinc-400 mb-1">
                  Путь к программе или скрипту
                </label>
                <div className="flex items-center gap-1.5">
                  <input
                    type="text"
                    value={taskExe}
                    onChange={(e) => setTaskExe(e.target.value)}
                    placeholder="C:\Program Files\App\app.exe"
                    className="flex-1 min-w-0 h-8 px-2.5 bg-[#18181b] border border-zinc-800 rounded-md text-xs font-mono text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-sky-500/60"
                  />
                  <button
                    type="button"
                    onClick={() => void handleBrowseExe()}
                    disabled={browsing}
                    className="h-8 px-2.5 rounded-md border border-zinc-700 bg-[#202024] hover:bg-zinc-700/70 text-xs text-zinc-200 cursor-pointer whitespace-nowrap disabled:opacity-50"
                  >
                    {browsing ? '...' : 'Обзор...'}
                  </button>
                </div>
              </div>

              <div>
                <label className="block text-[11px] text-zinc-400 mb-1">
                  Аргументы запуска (необязательно)
                </label>
                <input
                  type="text"
                  value={taskArgs}
                  onChange={(e) => setTaskArgs(e.target.value)}
                  placeholder="--minimized --silent"
                  className="w-full h-8 px-2.5 bg-[#18181b] border border-zinc-800 rounded-md text-xs font-mono text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-sky-500/60"
                />
              </div>

              <div>
                <div className="text-[11px] text-zinc-400 mb-1">Область запуска</div>
                <div className="grid grid-cols-2 gap-1.5">
                  <button
                    type="button"
                    onClick={() => setTaskScope('HKCU')}
                    className={`py-1.5 px-2 rounded-md border text-[11px] font-medium cursor-pointer ${
                      taskScope === 'HKCU'
                        ? 'bg-[#202024] border-sky-500/50 text-sky-200'
                        : 'bg-[#18181b] border-zinc-800 text-zinc-400 hover:text-zinc-200'
                    }`}
                  >
                    Текущий (HKCU)
                  </button>
                  <button
                    type="button"
                    onClick={() => setTaskScope('HKLM')}
                    className={`py-1.5 px-2 rounded-md border text-[11px] font-medium cursor-pointer ${
                      taskScope === 'HKLM'
                        ? 'bg-[#202024] border-sky-500/50 text-sky-200'
                        : 'bg-[#18181b] border-zinc-800 text-zinc-400 hover:text-zinc-200'
                    }`}
                  >
                    Все пользователи (HKLM)
                  </button>
                </div>
              </div>

              <label className="flex items-center gap-2 text-[11px] text-zinc-300 cursor-pointer select-none pt-1">
                <input
                  type="checkbox"
                  checked={taskRunOnce}
                  onChange={(e) => setTaskRunOnce(e.target.checked)}
                  className="accent-sky-500"
                />
                <span>Запустить только один раз при следующем входе (RunOnce)</span>
              </label>

              {taskError && (
                <div className="rounded bg-red-950/50 border border-red-800/70 px-2.5 py-2 text-[11px] text-red-200">
                  {taskError}
                </div>
              )}
            </div>

            <div className="px-4 py-3 border-t border-zinc-800 bg-[#141418] flex items-center justify-end gap-2 shrink-0">
              <button
                type="button"
                onClick={() => setShowAddModal(false)}
                className="px-3 py-1.5 rounded-md border border-zinc-700 bg-[#18181b] hover:bg-[#202024] text-xs text-zinc-300 cursor-pointer"
              >
                Отмена
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="px-3 py-1.5 rounded-md bg-sky-600/85 hover:bg-sky-600 text-white text-xs font-medium cursor-pointer disabled:opacity-50"
              >
                {submitting ? 'Сохранение...' : 'Добавить'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
