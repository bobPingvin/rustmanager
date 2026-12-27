import { ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react';
import { ThreatLevel } from '../types/system';

interface ThreatIconProps {
  level: ThreatLevel;
  size?: number;
  withLabel?: boolean;
  className?: string;
}

export function ThreatIcon({ level, size = 15, withLabel = false, className = '' }: ThreatIconProps) {
  if (level === 'danger') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 text-red-400 ${className}`}
        title="Обнаружена угроза или майнер"
        aria-label="Угроза"
      >
        <ShieldAlert size={size} className="shrink-0" />
        {withLabel && <span className="text-xs font-medium whitespace-nowrap">Угроза</span>}
      </span>
    );
  }

  if (level === 'warning') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 text-amber-400 ${className}`}
        title="Подозрительный процесс"
        aria-label="Подозрительный"
      >
        <ShieldQuestion size={size} className="shrink-0" />
        {withLabel && <span className="text-xs font-medium whitespace-nowrap">Внимание</span>}
      </span>
    );
  }

  return (
    <span
      className={`inline-flex items-center gap-1.5 text-emerald-500 ${className}`}
      title="Безопасный процесс"
      aria-label="Безопасен"
    >
      <ShieldCheck size={size} className="shrink-0" />
      {withLabel && <span className="text-xs font-medium whitespace-nowrap">Норма</span>}
    </span>
  );
}
