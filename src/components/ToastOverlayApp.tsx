import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Bell,
  ShieldAlert,
  Wifi,
  WifiOff,
  X,
} from 'lucide-react';
import {
  ActiveTab,
  NativeNotificationItem,
  ToastOverlaySnapshot,
  WindowStyle,
} from '../types/system';
import {
  applyGlassBlurVars,
  DEFAULT_GLASS_BLUR,
  dismissToastNotification,
  getToastOverlay,
  isTauriRuntime,
  openMainFromToast,
} from '../lib/systemBridge';

interface ToastCardListProps {
  items: NativeNotificationItem[];
  windowStyle: WindowStyle;
  isWebPreview?: boolean;
  onDismiss: (id: number) => void;
  onOpenTab: (tab: ActiveTab | null, id: number) => void;
}

function getProgressClass(durationMs: number): string {
  if (durationMs <= 5500) return 'rm-toast-progress-5';
  if (durationMs >= 9500) return 'rm-toast-progress-10';
  return 'rm-toast-progress-7';
}

function getKindMeta(kind: NativeNotificationItem['kind'], category: string) {
  if (kind === 'danger') {
    const isSecurity = category.toLowerCase().includes('безопас');
    return {
      Icon: isSecurity ? ShieldAlert : WifiOff,
      iconWrap: 'bg-rose-500/18 text-rose-300 border-rose-400/30',
      badge: 'bg-rose-500/15 text-rose-200 border-rose-400/25',
      bar: 'bg-rose-400/80',
      accentLine: 'via-rose-400/45',
    };
  }
  if (kind === 'success') {
    return {
      Icon: Wifi,
      iconWrap: 'bg-emerald-500/18 text-emerald-300 border-emerald-400/30',
      badge: 'bg-emerald-500/15 text-emerald-200 border-emerald-400/25',
      bar: 'bg-emerald-400/80',
      accentLine: 'via-emerald-400/45',
    };
  }
  if (kind === 'warning') {
    return {
      Icon: AlertTriangle,
      iconWrap: 'bg-amber-500/18 text-amber-300 border-amber-400/30',
      badge: 'bg-amber-500/15 text-amber-200 border-amber-400/25',
      bar: 'bg-amber-400/80',
      accentLine: 'via-amber-400/45',
    };
  }
  return {
    Icon: Bell,
    iconWrap: 'bg-sky-500/18 text-sky-300 border-sky-400/30',
    badge: 'bg-sky-500/15 text-sky-200 border-sky-400/25',
    bar: 'bg-sky-400/80',
    accentLine: 'via-sky-400/45',
  };
}

function getTabLabel(tab: ActiveTab | null): string {
  switch (tab) {
    case 'network':
      return 'Открыть «Сеть»';
    case 'security':
      return 'Открыть «Щит»';
    case 'performance':
      return 'Открыть нагрузку';
    default:
      return 'Открыть Rust Manager';
  }
}

export function ToastCardList({
  items,
  windowStyle,
  isWebPreview = false,
  onDismiss,
  onOpenTab,
}: ToastCardListProps) {
  if (items.length === 0) return null;

  const isLiquidGlass = windowStyle === 'liquid-glass';

  return (
    <div
      className={`w-full h-full flex flex-col rounded-xl overflow-hidden select-none transition-colors ${
        isLiquidGlass
          ? `rm-toast-glass border ${isWebPreview ? 'rm-toast-glass-web shadow-2xl' : ''}`
          : 'bg-[#111114] border border-zinc-700/80 shadow-2xl'
      }`}
    >
      {items.map((item, idx) => {
        const meta = getKindMeta(item.kind, item.category);
        const Icon = meta.Icon;
        const hasDivider = idx < items.length - 1;

        return (
          <div
            key={item.id}
            onClick={() => onOpenTab(item.targetTab, item.id)}
            className={`rm-toast-enter relative flex-1 flex flex-col justify-between px-3.5 py-2.5 cursor-pointer transition-colors min-h-[112px] ${
              isLiquidGlass
                ? 'hover:bg-white/[0.05]'
                : 'hover:bg-[#17171c]'
            } ${
              hasDivider
                ? isLiquidGlass
                  ? 'border-b border-white/12'
                  : 'border-b border-zinc-800'
                : ''
            }`}
          >
            {/* Subtle top specular accent */}
            <div
              className={`pointer-events-none absolute inset-x-4 top-0 h-px bg-gradient-to-r from-transparent ${meta.accentLine} to-transparent`}
            />

            <div className="flex items-start gap-3 min-w-0">
              <div
                className={`w-9 h-9 rounded-lg border flex items-center justify-center shrink-0 mt-0.5 ${meta.iconWrap}`}
              >
                <Icon size={17} />
              </div>

              <div className="flex-1 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span
                      className={`inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-medium border leading-none ${meta.badge}`}
                    >
                      {item.category}
                    </span>
                    <span className="text-[10px] font-mono text-zinc-400/90 truncate">
                      Rust Manager
                    </span>
                  </div>
                  <button
                    type="button"
                    aria-label="Закрыть уведомление"
                    onClick={(e) => {
                      e.stopPropagation();
                      onDismiss(item.id);
                    }}
                    className="p-1 -mr-1 -mt-0.5 rounded text-zinc-400 hover:text-zinc-100 hover:bg-white/10 transition-colors cursor-pointer shrink-0"
                  >
                    <X size={13} />
                  </button>
                </div>

                <div className="mt-1 text-[13px] font-semibold text-zinc-100 leading-snug line-clamp-1">
                  {item.title}
                </div>
                <div className="mt-0.5 text-[11.5px] text-zinc-300/90 leading-snug line-clamp-2">
                  {item.detail}
                </div>
              </div>
            </div>

            <div className="mt-1.5 flex items-center justify-between gap-2 pl-12">
              <span className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-300/95">
                {getTabLabel(item.targetTab)}
                <ArrowUpRight size={12} />
              </span>
            </div>

            {/* Auto-dismiss countdown bar */}
            <div className="pointer-events-none absolute inset-x-0 bottom-0 h-[2px] bg-white/5 overflow-hidden">
              <div
                key={`${item.id}-${item.durationMs}`}
                className={`h-full w-full ${meta.bar} ${getProgressClass(item.durationMs)}`}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function ToastOverlayApp() {
  const [snapshot, setSnapshot] = useState<ToastOverlaySnapshot>({
    windowStyle: 'obsidian',
    glassBlur: DEFAULT_GLASS_BLUR,
    items: [],
  });

  useEffect(() => {
    const root = document.documentElement;
    root.dataset.toastWindow = 'true';
    root.dataset.runtime = isTauriRuntime() ? 'tauri' : 'web';
    root.dataset.windowStyle = snapshot.windowStyle;
    applyGlassBlurVars(snapshot.glassBlur ?? DEFAULT_GLASS_BLUR);
  }, [snapshot.windowStyle, snapshot.glassBlur]);

  useEffect(() => {
    let mounted = true;
    void getToastOverlay().then((data) => {
      if (mounted) {
        setSnapshot(data);
      }
    });

    const onSync = (ev: Event) => {
      const detail = (ev as CustomEvent<ToastOverlaySnapshot>).detail;
      if (detail && Array.isArray(detail.items)) {
        setSnapshot(detail);
      }
    };

    window.addEventListener('rm-toast-sync', onSync);
    return () => {
      mounted = false;
      window.removeEventListener('rm-toast-sync', onSync);
    };
  }, []);

  useEffect(() => {
    if (snapshot.items.length === 0) return;
    const now = Date.now();
    const timers = snapshot.items.map((item) => {
      const remaining = Math.max(250, item.createdAtMs + item.durationMs - now + 80);
      return window.setTimeout(() => {
        void dismissToastNotification(item.id);
      }, remaining);
    });
    return () => {
      for (const t of timers) {
        window.clearTimeout(t);
      }
    };
  }, [snapshot.items]);

  const handleDismiss = useCallback((id: number) => {
    setSnapshot((prev) => ({
      ...prev,
      items: prev.items.filter((item) => item.id !== id),
    }));
    void dismissToastNotification(id);
  }, []);

  const handleOpenTab = useCallback((tab: ActiveTab | null, id: number) => {
    setSnapshot((prev) => ({
      ...prev,
      items: prev.items.filter((item) => item.id !== id),
    }));
    void openMainFromToast(tab, id);
  }, []);

  return (
    <div className="w-screen h-screen bg-transparent overflow-hidden">
      <ToastCardList
        items={snapshot.items}
        windowStyle={snapshot.windowStyle}
        isWebPreview={!isTauriRuntime()}
        onDismiss={handleDismiss}
        onOpenTab={handleOpenTab}
      />
    </div>
  );
}
