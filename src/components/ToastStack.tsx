import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react';
import { ToastMessage } from '../types/system';

interface ToastStackProps {
  toasts: ToastMessage[];
  onDismiss: (id: number) => void;
}

export function ToastStack({ toasts, onDismiss }: ToastStackProps) {
  if (toasts.length === 0) return null;

  return (
    <div className="fixed bottom-4 left-4 right-4 sm:left-auto sm:w-full sm:max-w-sm z-50 flex flex-col gap-2 pointer-events-none">
      {toasts.map((t) => {
        const icon =
          t.kind === 'success' ? (
            <CheckCircle2 size={15} className="text-emerald-400 shrink-0 mt-0.5" />
          ) : t.kind === 'error' ? (
            <XCircle size={15} className="text-red-400 shrink-0 mt-0.5" />
          ) : t.kind === 'warning' ? (
            <AlertTriangle size={15} className="text-amber-400 shrink-0 mt-0.5" />
          ) : (
            <Info size={15} className="text-sky-400 shrink-0 mt-0.5" />
          );

        const borderClass =
          t.kind === 'success'
            ? 'border-emerald-900/70'
            : t.kind === 'error'
            ? 'border-red-900/70'
            : t.kind === 'warning'
            ? 'border-amber-900/70'
            : 'border-zinc-700';

        return (
          <div
            key={t.id}
            className={`pointer-events-auto bg-[#18181b] border ${borderClass} rounded-md px-3.5 py-2.5 flex items-start gap-2.5 shadow-lg shadow-black/50`}
          >
            {icon}
            <div className="min-w-0 flex-1">
              <div className="text-[12px] font-medium text-zinc-100 leading-snug">{t.title}</div>
              {t.detail && (
                <div className="mt-0.5 text-[11px] font-mono text-zinc-400 break-all leading-snug">
                  {t.detail}
                </div>
              )}
            </div>
            <button
              type="button"
              onClick={() => onDismiss(t.id)}
              className="text-zinc-500 hover:text-zinc-200 p-0.5 cursor-pointer shrink-0"
              aria-label="Закрыть уведомление"
            >
              <X size={13} />
            </button>
          </div>
        );
      })}
    </div>
  );
}
