import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import {
  Copy,
  FolderOpen,
  GitBranch,
  Hash,
  Info,
  OctagonX,
  Terminal,
} from 'lucide-react';
import { ProcessInfo } from '../types/system';

interface ProcessContextMenuProps {
  process: ProcessInfo | null;
  position: { x: number; y: number } | null;
  onClose: () => void;
  onInspect: (pid: number) => void;
  onOpenLocation: (proc: ProcessInfo) => void;
  onCopyText: (label: string, value: string) => void;
  onKillProcess: (proc: ProcessInfo) => void;
  onKillProcessTree: (proc: ProcessInfo) => void;
}

export function ProcessContextMenu({
  process,
  position,
  onClose,
  onInspect,
  onOpenLocation,
  onCopyText,
  onKillProcess,
  onKillProcessTree,
}: ProcessContextMenuProps) {
  const menuRef = useRef<HTMLDivElement>(null);
  const [coords, setCoords] = useState<{ left: number; top: number }>({ left: 0, top: 0 });
  const [confirmCritical, setConfirmCritical] = useState(false);

  useEffect(() => {
    setConfirmCritical(false);
  }, [process?.pid, position]);

  useLayoutEffect(() => {
    if (!position || !menuRef.current) return;
    const rect = menuRef.current.getBoundingClientRect();
    const pad = 8;
    const maxX = window.innerWidth - rect.width - pad;
    const maxY = window.innerHeight - rect.height - pad;
    setCoords({
      left: Math.max(pad, Math.min(position.x, maxX)),
      top: Math.max(pad, Math.min(position.y, maxY)),
    });
  }, [position, process?.pid]);

  useEffect(() => {
    if (!position) return;
    const onPointerDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        onClose();
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    const onScrollOrResize = () => onClose();

    window.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('resize', onScrollOrResize);
    window.addEventListener('scroll', onScrollOrResize, true);
    window.addEventListener('blur', onScrollOrResize);
    return () => {
      window.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('resize', onScrollOrResize);
      window.removeEventListener('scroll', onScrollOrResize, true);
      window.removeEventListener('blur', onScrollOrResize);
    };
  }, [position, onClose]);

  if (!process || !position) return null;

  const isDanger = process.threatLevel === 'danger';

  const handleKill = () => {
    if (process.isSystemCritical && !confirmCritical) {
      setConfirmCritical(true);
      return;
    }
    onKillProcess(process);
    onClose();
  };

  const handleKillTree = () => {
    if (process.isSystemCritical && !confirmCritical) {
      setConfirmCritical(true);
      return;
    }
    onKillProcessTree(process);
    onClose();
  };

  return (
    <div
      ref={menuRef}
      role="menu"
      aria-label={`Действия для ${process.name}`}
      style={{ left: coords.left, top: coords.top }}
      className="fixed z-50 w-60 bg-[#141418] border border-zinc-700/80 rounded-md py-1 shadow-2xl shadow-black/80 select-none text-[12px]"
      onContextMenu={(e) => e.preventDefault()}
    >
      {/* Header */}
      <div className="px-3 py-1.5 border-b border-zinc-800/90 flex items-center justify-between gap-2">
        <span className="font-semibold text-zinc-100 truncate">{process.name}</span>
        <span className="font-mono tabular-nums text-[10px] text-zinc-500 shrink-0">
          PID {process.pid}
        </span>
      </div>

      <div className="py-1">
        <button
          type="button"
          role="menuitem"
          onClick={() => {
            onInspect(process.pid);
            onClose();
          }}
          className="w-full px-3 py-1.5 flex items-center gap-2.5 text-zinc-200 hover:bg-[#222227] transition-colors cursor-pointer text-left"
        >
          <Info size={13} className="text-zinc-400 shrink-0" />
          <span>Инспектор процесса</span>
        </button>

        <button
          type="button"
          role="menuitem"
          disabled={!process.exePath}
          onClick={() => {
            onOpenLocation(process);
            onClose();
          }}
          className="w-full px-3 py-1.5 flex items-center gap-2.5 text-zinc-200 hover:bg-[#222227] disabled:opacity-40 disabled:cursor-not-allowed transition-colors cursor-pointer text-left"
        >
          <FolderOpen size={13} className="text-zinc-400 shrink-0" />
          <span>Открыть расположение</span>
        </button>
      </div>

      <div className="border-t border-zinc-800/90 py-1">
        <button
          type="button"
          role="menuitem"
          disabled={!process.exePath}
          onClick={() => {
            onCopyText('Путь к файлу', process.exePath);
            onClose();
          }}
          className="w-full px-3 py-1.5 flex items-center gap-2.5 text-zinc-300 hover:bg-[#222227] disabled:opacity-40 disabled:cursor-not-allowed transition-colors cursor-pointer text-left"
        >
          <Copy size={13} className="text-zinc-500 shrink-0" />
          <span>Копировать путь</span>
        </button>

        <button
          type="button"
          role="menuitem"
          onClick={() => {
            onCopyText('PID процесса', String(process.pid));
            onClose();
          }}
          className="w-full px-3 py-1.5 flex items-center gap-2.5 text-zinc-300 hover:bg-[#222227] transition-colors cursor-pointer text-left"
        >
          <Hash size={13} className="text-zinc-500 shrink-0" />
          <span>Копировать PID</span>
        </button>

        <button
          type="button"
          role="menuitem"
          disabled={!process.cmdLine}
          onClick={() => {
            onCopyText('Командная строка', process.cmdLine);
            onClose();
          }}
          className="w-full px-3 py-1.5 flex items-center gap-2.5 text-zinc-300 hover:bg-[#222227] disabled:opacity-40 disabled:cursor-not-allowed transition-colors cursor-pointer text-left"
        >
          <Terminal size={13} className="text-zinc-500 shrink-0" />
          <span>Копировать аргументы</span>
        </button>
      </div>

      <div className="border-t border-zinc-800/90 py-1">
        {confirmCritical && (
          <div className="px-3 py-1 text-[10px] text-amber-300 leading-snug">
            Системный процесс. Нажмите ещё раз для подтверждения.
          </div>
        )}
        <button
          type="button"
          role="menuitem"
          onClick={handleKill}
          className={`w-full px-3 py-1.5 flex items-center gap-2.5 transition-colors cursor-pointer text-left ${
            confirmCritical || isDanger
              ? 'text-red-300 hover:bg-red-950/60 font-medium'
              : 'text-red-400 hover:bg-red-950/40'
          }`}
        >
          <OctagonX size={13} className="shrink-0" />
          <span>{confirmCritical ? 'Подтвердить завершение' : 'Завершить процесс'}</span>
        </button>

        {process.childCount > 0 && (
          <button
            type="button"
            role="menuitem"
            onClick={handleKillTree}
            className="w-full px-3 py-1.5 flex items-center gap-2.5 text-red-300 hover:bg-red-950/55 transition-colors cursor-pointer text-left"
          >
            <GitBranch size={13} className="shrink-0" />
            <span>Завершить дерево ({process.childCount + 1})</span>
          </button>
        )}
      </div>
    </div>
  );
}
