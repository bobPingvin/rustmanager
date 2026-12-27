import { memo } from 'react';
import {
  AppWindow,
  Code2,
  Cpu,
  Folder,
  Gamepad2,
  Globe,
  MessageSquare,
  Search,
  Settings,
  Shield,
  Terminal,
} from 'lucide-react';
import { ThreatLevel } from '../types/system';

interface ProcessIconProps {
  name: string;
  exePath?: string;
  iconUrl?: string | null;
  threatLevel?: ThreatLevel;
  size?: number;
}

function getFallbackMeta(name: string, exePath?: string, threatLevel?: ThreatLevel) {
  const n = name.toLowerCase();
  const p = (exePath ?? '').toLowerCase();

  if (n.includes('rust-manager')) {
    return { Icon: Shield, color: 'text-sky-300', bg: 'bg-sky-950/50 border-sky-800/50' };
  }
  if (threatLevel === 'danger') {
    return { Icon: Terminal, color: 'text-red-300', bg: 'bg-red-950/55 border-red-800/60' };
  }
  if (
    n.includes('chrome') ||
    n.includes('firefox') ||
    n.includes('msedge') ||
    n.includes('edge') ||
    n.includes('opera') ||
    n.includes('brave') ||
    n.includes('yandex')
  ) {
    return { Icon: Globe, color: 'text-sky-400', bg: 'bg-[#18181b] border-zinc-700/60' };
  }
  if (
    n.includes('code') ||
    n.includes('rust-analyzer') ||
    n.includes('node') ||
    n.includes('cargo') ||
    n.includes('python') ||
    n.includes('idea') ||
    n.includes('clion') ||
    n.includes('rider')
  ) {
    return { Icon: Code2, color: 'text-indigo-300', bg: 'bg-[#18181b] border-zinc-700/60' };
  }
  if (
    n.includes('discord') ||
    n.includes('telegram') ||
    n.includes('slack') ||
    n.includes('teams') ||
    n.includes('skype')
  ) {
    return { Icon: MessageSquare, color: 'text-violet-300', bg: 'bg-[#18181b] border-zinc-700/60' };
  }
  if (
    n.includes('steam') ||
    n.includes('epic') ||
    n.includes('battle.net') ||
    n.includes('riot') ||
    n.includes('game')
  ) {
    return { Icon: Gamepad2, color: 'text-emerald-300', bg: 'bg-[#18181b] border-zinc-700/60' };
  }
  if (
    n.includes('powershell') ||
    n.includes('cmd.exe') ||
    n.includes('conhost') ||
    n.includes('wt.exe') ||
    n.includes('bash') ||
    n.includes('windowsterminal')
  ) {
    return { Icon: Terminal, color: 'text-zinc-200', bg: 'bg-[#18181b] border-zinc-700/60' };
  }
  if (n.includes('explorer')) {
    return { Icon: Folder, color: 'text-amber-300', bg: 'bg-[#18181b] border-zinc-700/60' };
  }
  if (n.includes('search')) {
    return { Icon: Search, color: 'text-zinc-300', bg: 'bg-[#18181b] border-zinc-700/60' };
  }
  if (n.includes('msmpeng') || n.includes('defender') || n.includes('security')) {
    return { Icon: Shield, color: 'text-emerald-400', bg: 'bg-[#18181b] border-zinc-700/60' };
  }
  if (
    n === 'system' ||
    n.includes('smss') ||
    n.includes('csrss') ||
    n.includes('wininit') ||
    n.includes('services') ||
    n.includes('lsass') ||
    n.includes('ntoskrnl')
  ) {
    return { Icon: Cpu, color: 'text-zinc-400', bg: 'bg-[#18181b] border-zinc-800' };
  }
  if (p.startsWith('c:\\windows\\') || n.includes('svchost') || n.includes('dwm') || n.includes('runtimebroker')) {
    return { Icon: Settings, color: 'text-zinc-400', bg: 'bg-[#18181b] border-zinc-800' };
  }
  return {
    Icon: AppWindow,
    color: threatLevel === 'warning' ? 'text-amber-300' : 'text-zinc-300',
    bg: 'bg-[#18181b] border-zinc-700/60',
  };
}

export const ProcessIcon = memo(function ProcessIcon({
  name,
  exePath,
  iconUrl,
  threatLevel,
  size = 18,
}: ProcessIconProps) {
  if (iconUrl) {
    return (
      <img
        src={iconUrl}
        alt=""
        width={size}
        height={size}
        draggable={false}
        className="shrink-0 rounded-[3px] object-contain select-none"
        style={{ width: size, height: size }}
      />
    );
  }

  const { Icon, color, bg } = getFallbackMeta(name, exePath, threatLevel);
  const iconSize = Math.max(10, Math.round(size * 0.62));

  return (
    <span
      className={`inline-flex items-center justify-center shrink-0 rounded-[4px] border ${bg}`}
      style={{ width: size, height: size }}
      aria-hidden="true"
    >
      <Icon size={iconSize} className={color} strokeWidth={1.9} />
    </span>
  );
});
