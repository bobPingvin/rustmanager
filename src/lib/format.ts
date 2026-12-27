import { SignatureStatus } from '../types/system';

export function formatMb(mb: number): string {
  if (mb >= 1024) {
    return `${(mb / 1024).toFixed(2)} ГБ`;
  }
  return `${mb.toFixed(mb < 10 ? 1 : 0)} МБ`;
}

export function formatSpeed(mbS: number): string {
  if (mbS < 0.05) {
    return '0.0 МБ/с';
  }
  if (mbS < 10) {
    return `${mbS.toFixed(2)} МБ/с`;
  }
  return `${mbS.toFixed(1)} МБ/с`;
}

export function formatNetSpeedKbS(kbS: number): string {
  if (kbS < 0.1) return '0.0 КБ/с';
  if (kbS < 1024) return `${kbS.toFixed(kbS < 10 ? 1 : 0)} КБ/с`;
  const mbS = kbS / 1024;
  return `${mbS.toFixed(mbS < 10 ? 2 : 1)} МБ/с`;
}

export function formatTrafficMb(mb: number): string {
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} ГБ`;
  if (mb >= 10) return `${mb.toFixed(0)} МБ`;
  return `${mb.toFixed(1)} МБ`;
}

export function formatBytes(bytes: number): string {
  if (bytes <= 0) return '0 Б';
  const units = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  if (idx === 0) return `${Math.round(val)} Б`;
  return `${val.toFixed(val >= 100 ? 0 : val >= 10 ? 1 : 2)} ${units[idx]}`;
}

export function formatUptime(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const days = Math.floor(s / 86400);
  const hours = Math.floor((s % 86400) / 3600);
  const minutes = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  const pad = (n: number) => String(n).padStart(2, '0');
  if (days > 0) {
    return `${days}д ${pad(hours)}:${pad(minutes)}:${pad(secs)}`;
  }
  return `${pad(hours)}:${pad(minutes)}:${pad(secs)}`;
}

export function formatPercent(val: number): string {
  return `${Math.max(0, Math.min(100, val)).toFixed(1)}%`;
}

export function formatFreqGhz(mhz: number): string {
  return `${(mhz / 1000).toFixed(2)} ГГц`;
}

export function getSignatureLabel(status: SignatureStatus): string {
  switch (status) {
    case 'valid':
      return 'Подпись ОК';
    case 'invalid':
      return 'Подпись недейств.';
    case 'unsigned':
      return 'Не подписан';
    default:
      return 'Проверка...';
  }
}

export function getSignatureColor(status: SignatureStatus): string {
  switch (status) {
    case 'valid':
      return 'text-emerald-400';
    case 'invalid':
      return 'text-red-400';
    case 'unsigned':
      return 'text-amber-300';
    default:
      return 'text-zinc-500';
  }
}
