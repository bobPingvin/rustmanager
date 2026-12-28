import { memo, MouseEvent } from 'react';
import { Minus, X } from 'lucide-react';
import { WindowStyle } from '../types/system';

interface TitleBarProps {
  windowStyle: WindowStyle;
  isMaximized: boolean;
  onStartDrag: () => void;
  onMinimize: () => void;
  onToggleMaximize: () => void;
  onClose: () => void;
}

export const TitleBar = memo(function TitleBar({
  windowStyle,
  isMaximized,
  onStartDrag,
  onMinimize,
  onToggleMaximize,
  onClose,
}: TitleBarProps) {
  const isGlass = windowStyle === 'liquid-glass';

  const handleMouseDown = (e: MouseEvent<HTMLElement>) => {
    if (e.button !== 0 || e.detail !== 1) return;
    if ((e.target as HTMLElement).closest('button, a, input, select')) return;
    onStartDrag();
  };

  const handleDoubleClick = (e: MouseEvent<HTMLElement>) => {
    if ((e.target as HTMLElement).closest('button, a, input, select')) return;
    onToggleMaximize();
  };

  return (
    <header
      onMouseDown={handleMouseDown}
      onDoubleClick={handleDoubleClick}
      className={`rm-titlebar h-9 shrink-0 flex items-center justify-between select-none border-b transition-colors ${
        isGlass
          ? 'border-white/12 text-zinc-100'
          : 'bg-[#111114] border-zinc-800 text-zinc-200'
      }`}
    >
      {/* Left: App Icon + Title */}
      <div className="flex items-center gap-2 pl-3 pr-2 min-w-0">
        <div
          className={`w-5 h-5 rounded flex items-center justify-center shrink-0 border ${
            isGlass
              ? 'bg-white/[0.08] border-white/18'
              : 'bg-zinc-900 border-zinc-700/80'
          }`}
        >
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path
              d="M12 2.5L20 7V17L12 21.5L4 17V7L12 2.5Z"
              stroke="#e4e4e7"
              strokeWidth="1.9"
              strokeLinejoin="round"
            />
            <path
              d="M8.5 12.5H10.5L12 8.5L13.5 15L14.8 12.5H16"
              stroke="#38bdf8"
              strokeWidth="1.9"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
        </div>

        <span className="text-[12.5px] font-semibold tracking-tight text-zinc-100 whitespace-nowrap truncate">
          Rust Manager
        </span>
      </div>

      {/* Right: Native-feel Windows Caption Controls */}
      <div
        className="flex items-stretch h-full shrink-0"
        onMouseDown={(e) => e.stopPropagation()}
        onDoubleClick={(e) => e.stopPropagation()}
      >
        <button
          type="button"
          onClick={onMinimize}
          title="Свернуть"
          aria-label="Свернуть окно"
          className={`w-11 h-full flex items-center justify-center transition-colors cursor-pointer ${
            isGlass
              ? 'text-zinc-300 hover:bg-white/[0.11] hover:text-white active:bg-white/[0.16]'
              : 'text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100 active:bg-zinc-700'
          }`}
        >
          <Minus size={14} strokeWidth={1.75} />
        </button>

        <button
          type="button"
          onClick={onToggleMaximize}
          title={isMaximized ? 'Восстановить' : 'Развернуть на весь экран'}
          aria-label={isMaximized ? 'Восстановить размер окна' : 'Развернуть окно'}
          className={`w-11 h-full flex items-center justify-center transition-colors cursor-pointer ${
            isGlass
              ? 'text-zinc-300 hover:bg-white/[0.11] hover:text-white active:bg-white/[0.16]'
              : 'text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100 active:bg-zinc-700'
          }`}
        >
          {isMaximized ? (
            <svg width="11" height="11" viewBox="0 0 12 12" fill="none" aria-hidden="true">
              <path
                d="M3.5 3.5V2.2C3.5 1.81 3.81 1.5 4.2 1.5H9.8C10.19 1.5 10.5 1.81 10.5 2.2V7.8C10.5 8.19 10.19 8.5 9.8 8.5H8.5"
                stroke="currentColor"
                strokeWidth="1.2"
                strokeLinecap="round"
              />
              <rect
                x="1.5"
                y="3.5"
                width="7"
                height="7"
                rx="0.9"
                stroke="currentColor"
                strokeWidth="1.2"
              />
            </svg>
          ) : (
            <svg width="10" height="10" viewBox="0 0 12 12" fill="none" aria-hidden="true">
              <rect
                x="1.5"
                y="1.5"
                width="9"
                height="9"
                rx="1"
                stroke="currentColor"
                strokeWidth="1.25"
              />
            </svg>
          )}
        </button>

        <button
          type="button"
          onClick={onClose}
          title="Свернуть в трей"
          aria-label="Свернуть окно в трей"
          className={`w-11 h-full flex items-center justify-center transition-colors cursor-pointer ${
            isGlass
              ? 'text-zinc-300 hover:bg-[#e81123]/90 hover:text-white active:bg-[#c50f1f]'
              : 'text-zinc-400 hover:bg-[#e81123] hover:text-white active:bg-[#c50f1f]'
          }`}
        >
          <X size={14} strokeWidth={1.75} />
        </button>
      </div>
    </header>
  );
});
