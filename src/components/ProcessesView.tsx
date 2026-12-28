import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AppWindow,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronDown,
  ChevronRight,
  Cpu,
  GitBranch,
  List,
  Network,
  OctagonX,
  Pin,
  PinOff,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import {
  ProcessFilter,
  ProcessInfo,
  SortDirection,
  SortField,
  SystemStats,
  TelemetryPoint,
  ThreatLevel,
} from '../types/system';
import { formatMb, formatPercent, formatSpeed } from '../lib/format';
import { ThreatIcon } from './ThreatIcon';
import { ProcessIcon } from './ProcessIcon';
import { SvgLineChart } from './SvgLineChart';

interface ProcessesViewProps {
  stats: SystemStats;
  history: TelemetryPoint[];
  iconMap: Record<string, string | null>;
  selectedPid: number | null;
  onSelectProcess: (pid: number) => void;
  onContextMenuProcess: (pid: number, x: number, y: number) => void;
  onKillProcess: (proc: ProcessInfo) => void;
  onJumpToSecurity: () => void;
}

type ViewMode = 'grouped' | 'flat';

interface ProcessTreeNode {
  proc: ProcessInfo;
  children: ProcessTreeNode[];
  descendantCount: number;
  totalCpu: number;
  totalRamMb: number;
  totalDiskMbS: number;
  totalTcpCount: number;
  worstThreatLevel: ThreatLevel;
  maxThreatScore: number;
  suspiciousPortRemote: number | null;
  branchHasWindow: boolean;
}

interface FlattenedTreeRow {
  node: ProcessTreeNode;
  depth: number;
  isExpanded: boolean;
  hasChildren: boolean;
  isLastChild: boolean;
}

const NO_SWALLOW_PARENTS = new Set([
  'system',
  'smss.exe',
  'csrss.exe',
  'wininit.exe',
  'services.exe',
  'lsass.exe',
  'winlogon.exe',
  'explorer.exe',
  'sihost.exe',
  'userinit.exe',
  'runtimebroker.exe',
  'taskhostw.exe',
  'applicationframehost.exe',
]);

const BACKGROUND_SYSTEM_HOSTS = new Set([
  'system',
  'smss.exe',
  'csrss.exe',
  'wininit.exe',
  'services.exe',
  'lsass.exe',
  'winlogon.exe',
  'svchost.exe',
  'dwm.exe',
  'conhost.exe',
  'runtimebroker.exe',
  'fontdrvhost.exe',
  'sihost.exe',
  'taskhostw.exe',
  'dllhost.exe',
  'wmiprvse.exe',
  'searchindexer.exe',
  'searchhost.exe',
  'startmenuexperiencehost.exe',
  'shellexperiencehost.exe',
  'ctfmon.exe',
  'audiodg.exe',
  'spoolsv.exe',
]);

function threatRank(level: ThreatLevel): number {
  if (level === 'danger') return 2;
  if (level === 'warning') return 1;
  return 0;
}

function maxThreatLevel(a: ThreatLevel, b: ThreatLevel): ThreatLevel {
  return threatRank(a) >= threatRank(b) ? a : b;
}

function getCpuHeatClass(cpu: number): string {
  if (cpu >= 25) return 'bg-red-950/55 text-red-200';
  if (cpu >= 10) return 'bg-amber-950/40 text-amber-200';
  if (cpu >= 4) return 'bg-sky-950/30 text-zinc-100';
  return 'text-zinc-300';
}

function getRamHeatClass(ramMb: number): string {
  if (ramMb >= 2000) return 'bg-red-950/45 text-red-200';
  if (ramMb >= 1000) return 'bg-amber-950/35 text-amber-200';
  if (ramMb >= 400) return 'bg-zinc-800/45 text-zinc-100';
  return 'text-zinc-300';
}

function compareByField(
  aProc: ProcessInfo,
  aCpu: number,
  aRam: number,
  aDisk: number,
  aThreat: number,
  aTcp: number,
  bProc: ProcessInfo,
  bCpu: number,
  bRam: number,
  bDisk: number,
  bThreat: number,
  bTcp: number,
  sortField: SortField,
  sortDir: SortDirection
): number {
  let cmp = 0;
  switch (sortField) {
    case 'name':
      cmp = aProc.name.localeCompare(bProc.name);
      break;
    case 'pid':
      cmp = aProc.pid - bProc.pid;
      break;
    case 'cpuUsage':
      cmp = aCpu - bCpu;
      break;
    case 'memoryMb':
      cmp = aRam - bRam;
      break;
    case 'diskTotal':
      cmp = aDisk - bDisk;
      break;
    case 'threatScore':
      cmp = aThreat - bThreat;
      break;
    case 'tcpCount':
      cmp = aTcp - bTcp;
      break;
  }
  if (cmp === 0) cmp = aProc.pid - bProc.pid;
  return sortDir === 'asc' ? cmp : -cmp;
}

function aggregateNodeMetrics(node: ProcessTreeNode, visited: Set<number>): void {
  visited.add(node.proc.pid);

  let descendantCount = 0;
  let totalCpu = node.proc.cpuUsage;
  let totalRamMb = node.proc.memoryMb;
  let totalDiskMbS = node.proc.diskReadMbS + node.proc.diskWriteMbS;
  let totalTcpCount = node.proc.tcpConnections.length;
  let worstThreatLevel: ThreatLevel = node.proc.threatLevel;
  let maxThreatScore = node.proc.threatScore;
  let suspiciousPortRemote =
    node.proc.tcpConnections.find((c) => c.isSuspiciousPort)?.remotePort ?? null;
  let branchHasWindow =
    Boolean(node.proc.hasVisibleWindow) &&
    !BACKGROUND_SYSTEM_HOSTS.has(node.proc.name.toLowerCase()) &&
    !node.proc.isSystemCritical;

  const safeChildren: ProcessTreeNode[] = [];
  for (const child of node.children) {
    if (visited.has(child.proc.pid)) continue;
    safeChildren.push(child);
    aggregateNodeMetrics(child, visited);
    descendantCount += 1 + child.descendantCount;
    totalCpu += child.totalCpu;
    totalRamMb += child.totalRamMb;
    totalDiskMbS += child.totalDiskMbS;
    totalTcpCount += child.totalTcpCount;
    worstThreatLevel = maxThreatLevel(worstThreatLevel, child.worstThreatLevel);
    if (child.maxThreatScore > maxThreatScore) {
      maxThreatScore = child.maxThreatScore;
    }
    if (suspiciousPortRemote === null && child.suspiciousPortRemote !== null) {
      suspiciousPortRemote = child.suspiciousPortRemote;
    }
    if (child.branchHasWindow) {
      branchHasWindow = true;
    }
  }
  node.children = safeChildren;
  node.descendantCount = descendantCount;
  node.totalCpu = Math.min(100, totalCpu);
  node.totalRamMb = totalRamMb;
  node.totalDiskMbS = totalDiskMbS;
  node.totalTcpCount = totalTcpCount;
  node.worstThreatLevel = worstThreatLevel;
  node.maxThreatScore = maxThreatScore;
  node.suspiciousPortRemote = suspiciousPortRemote;
  node.branchHasWindow = branchHasWindow;
}

function makeEmptyNode(proc: ProcessInfo): ProcessTreeNode {
  return {
    proc,
    children: [],
    descendantCount: 0,
    totalCpu: proc.cpuUsage,
    totalRamMb: proc.memoryMb,
    totalDiskMbS: proc.diskReadMbS + proc.diskWriteMbS,
    totalTcpCount: proc.tcpConnections.length,
    worstThreatLevel: proc.threatLevel,
    maxThreatScore: proc.threatScore,
    suspiciousPortRemote:
      proc.tcpConnections.find((c) => c.isSuspiciousPort)?.remotePort ?? null,
    branchHasWindow:
      Boolean(proc.hasVisibleWindow) &&
      !BACKGROUND_SYSTEM_HOSTS.has(proc.name.toLowerCase()) &&
      !proc.isSystemCritical,
  };
}

function buildProcessForest(processes: ProcessInfo[]): {
  apps: ProcessTreeNode[];
  background: ProcessTreeNode[];
} {
  const byPid = new Map<number, ProcessInfo>();
  const nodeByPid = new Map<number, ProcessTreeNode>();

  for (const p of processes) {
    byPid.set(p.pid, p);
    nodeByPid.set(p.pid, makeEmptyNode(p));
  }

  const rawRoots: ProcessTreeNode[] = [];

  for (const p of processes) {
    const node = nodeByPid.get(p.pid)!;
    const ppid = p.parentPid;
    if (ppid !== null && ppid !== p.pid) {
      const parentProc = byPid.get(ppid);
      if (parentProc) {
        const parentLower = parentProc.name.toLowerCase();
        const childLower = p.name.toLowerCase();
        const blockedByShell =
          NO_SWALLOW_PARENTS.has(parentLower) && childLower !== parentLower;

        if (!blockedByShell) {
          nodeByPid.get(ppid)!.children.push(node);
          continue;
        }
      }
    }
    rawRoots.push(node);
  }

  // Первичная агрегация до слияния сиротских копий одного и того же приложения
  const visitedInitial = new Set<number>();
  for (const root of rawRoots) {
    if (!visitedInitial.has(root.proc.pid)) {
      aggregateNodeMetrics(root, visitedInitial);
    }
  }

  // Сливаем многопроцессные корни одного приложения (Chrome/Edge/Discord/Code и т.п.),
  // если у них одинаковый exePath и это не общие системные хосты (svchost/conhost/dllhost).
  const byExeGroup = new Map<string, ProcessTreeNode[]>();
  const finalRoots: ProcessTreeNode[] = [];

  for (const root of rawRoots) {
    const lowerName = root.proc.name.toLowerCase();
    const exeKey = root.proc.exePath.trim().toLowerCase();
    const canGroupByExe =
      exeKey.length > 0 &&
      !BACKGROUND_SYSTEM_HOSTS.has(lowerName) &&
      !root.proc.isSystemCritical;

    if (!canGroupByExe) {
      finalRoots.push(root);
      continue;
    }

    const bucket = byExeGroup.get(exeKey);
    if (bucket) {
      bucket.push(root);
    } else {
      byExeGroup.set(exeKey, [root]);
    }
  }

  for (const group of byExeGroup.values()) {
    if (group.length === 1) {
      finalRoots.push(group[0]);
      continue;
    }
    // Выбираем главный процесс ветки: сначала с окном, потом с большим числом потомков / старейший / меньший PID
    group.sort((a, b) => {
      if (a.branchHasWindow !== b.branchHasWindow) {
        return a.branchHasWindow ? -1 : 1;
      }
      if (a.descendantCount !== b.descendantCount) {
        return b.descendantCount - a.descendantCount;
      }
      if (a.proc.uptimeSec !== b.proc.uptimeSec) {
        return b.proc.uptimeSec - a.proc.uptimeSec;
      }
      return a.proc.pid - b.proc.pid;
    });

    const primary = group[0];
    for (let i = 1; i < group.length; i++) {
      primary.children.push(group[i]);
    }
    aggregateNodeMetrics(primary, new Set<number>());
    finalRoots.push(primary);
  }

  const apps: ProcessTreeNode[] = [];
  const background: ProcessTreeNode[] = [];

  for (const root of finalRoots) {
    if (root.branchHasWindow) {
      apps.push(root);
    } else {
      background.push(root);
    }
  }

  return { apps, background };
}

function matchesSearchQuery(proc: ProcessInfo, q: string): boolean {
  if (!q) return true;
  if (proc.name.toLowerCase().includes(q)) return true;
  if (String(proc.pid).includes(q)) return true;
  if (proc.exePath.toLowerCase().includes(q)) return true;
  if (proc.cmdLine.toLowerCase().includes(q)) return true;
  if (proc.user.toLowerCase().includes(q)) return true;
  return proc.tcpConnections.some((c) => `${c.remoteIp}:${c.remotePort}`.includes(q));
}

function matchesFilterSelf(node: ProcessTreeNode, filter: ProcessFilter): boolean {
  const p = node.proc;
  switch (filter) {
    case 'all':
      return true;
    case 'threats':
      return p.threatLevel !== 'safe';
    case 'network':
      return p.tcpConnections.length > 0;
    case 'high-cpu':
      return p.cpuUsage >= 3.0 || node.totalCpu >= 3.0;
    case 'high-ram':
      return p.memoryMb >= 350 || node.totalRamMb >= 350;
  }
}

function filterTreeNodes(
  nodes: ProcessTreeNode[],
  q: string,
  filter: ProcessFilter
): ProcessTreeNode[] {
  if (!q && filter === 'all') return nodes;

  const out: ProcessTreeNode[] = [];
  for (const node of nodes) {
    const filteredChildren = filterTreeNodes(node.children, q, filter);
    const selfOk = matchesFilterSelf(node, filter) && matchesSearchQuery(node.proc, q);

    if (selfOk || filteredChildren.length > 0) {
      let filteredDescendantCount = 0;
      for (const fc of filteredChildren) {
        filteredDescendantCount += 1 + fc.descendantCount;
      }
      out.push({
        ...node,
        children: filteredChildren,
        descendantCount: filteredDescendantCount,
      });
    }
  }
  return out;
}

function sortTreeNodes(
  nodes: ProcessTreeNode[],
  sortField: SortField,
  sortDir: SortDirection,
  lockOrder: boolean,
  pinnedOrder: Map<number, number>
): ProcessTreeNode[] {
  const sorted = nodes.map((node) =>
    node.children.length > 0
      ? {
          ...node,
          children: sortTreeNodes(node.children, sortField, sortDir, lockOrder, pinnedOrder),
        }
      : node
  );

  sorted.sort((a, b) => {
    if (lockOrder) {
      const rankA = pinnedOrder.get(a.proc.pid);
      const rankB = pinnedOrder.get(b.proc.pid);
      if (rankA !== undefined && rankB !== undefined) {
        return rankA - rankB;
      }
      if (rankA !== undefined) return -1;
      if (rankB !== undefined) return 1;
    }

    return compareByField(
      a.proc,
      a.totalCpu,
      a.totalRamMb,
      a.totalDiskMbS,
      a.maxThreatScore,
      a.totalTcpCount,
      b.proc,
      b.totalCpu,
      b.totalRamMb,
      b.totalDiskMbS,
      b.maxThreatScore,
      b.totalTcpCount,
      sortField,
      sortDir
    );
  });

  return sorted;
}

function flattenForest(
  nodes: ProcessTreeNode[],
  expandedSet: Set<number>,
  forceExpandChildren: boolean,
  depth = 0,
  out: FlattenedTreeRow[] = []
): FlattenedTreeRow[] {
  for (let i = 0; i < nodes.length; i++) {
    const node = nodes[i];
    const hasChildren = node.children.length > 0;
    const isExpanded = hasChildren && (forceExpandChildren || expandedSet.has(node.proc.pid));
    out.push({
      node,
      depth,
      isExpanded,
      hasChildren,
      isLastChild: i === nodes.length - 1,
    });
    if (isExpanded) {
      flattenForest(node.children, expandedSet, forceExpandChildren, depth + 1, out);
    }
  }
  return out;
}

function collectPinnedIds(nodes: ProcessTreeNode[], target: Map<number, number>): void {
  for (const node of nodes) {
    if (!target.has(node.proc.pid)) {
      target.set(node.proc.pid, target.size);
    }
    if (node.children.length > 0) {
      collectPinnedIds(node.children, target);
    }
  }
}

interface ProcessRowProps {
  proc: ProcessInfo;
  iconUrl: string | null | undefined;
  isSelected: boolean;
  depth: number;
  hasChildren: boolean;
  isExpanded: boolean;
  descendantCount: number;
  displayCpu: number;
  displayRamMb: number;
  displayDiskMbS: number;
  displayTcpCount: number;
  displayThreatLevel: ThreatLevel;
  suspiciousPortRemote: number | null;
  branchCpu: number;
  branchRamMb: number;
  isAggregated: boolean;
  onToggleExpand: (pid: number) => void;
  onSelect: (pid: number) => void;
  onContextMenu: (pid: number, x: number, y: number) => void;
  onKill: (proc: ProcessInfo) => void;
}

const ProcessRow = memo(function ProcessRow({
  proc,
  iconUrl,
  isSelected,
  depth,
  hasChildren,
  isExpanded,
  descendantCount,
  displayCpu,
  displayRamMb,
  displayDiskMbS,
  displayTcpCount,
  displayThreatLevel,
  suspiciousPortRemote,
  branchCpu,
  branchRamMb,
  isAggregated,
  onToggleExpand,
  onSelect,
  onContextMenu,
  onKill,
}: ProcessRowProps) {
  const rowTint = isSelected
    ? 'bg-[#202024]'
    : displayThreatLevel === 'danger'
    ? 'bg-red-950/20 hover:bg-red-950/35'
    : displayThreatLevel === 'warning'
    ? 'bg-amber-950/12 hover:bg-amber-950/25'
    : depth > 0
    ? 'bg-[#0e0e12]/60 hover:bg-[#1a1a1f]'
    : 'hover:bg-[#1a1a1f]';

  const hasThreatInBranch = isAggregated && displayThreatLevel !== proc.threatLevel;
  const indentPx = depth * 18;

  return (
    <tr
      onClick={() => onSelect(proc.pid)}
      onContextMenu={(e) => {
        e.preventDefault();
        onContextMenu(proc.pid, e.clientX, e.clientY);
      }}
      className={`h-[38px] cursor-pointer group ${rowTint}`}
    >
      <td className="px-2.5 py-1.5 text-center">
        <ThreatIcon level={displayThreatLevel} size={14} />
      </td>

      <td className="px-2.5 py-1.5 min-w-0">
        <div
          className="flex items-center gap-1.5 min-w-0 relative"
          style={indentPx > 0 ? { paddingLeft: `${indentPx}px` } : undefined}
        >
          {depth > 0 && (
            <span
              className="absolute top-0 bottom-0 border-l border-zinc-700/70 pointer-events-none"
              style={{ left: `${indentPx - 10}px` }}
              aria-hidden="true"
            />
          )}

          {hasChildren ? (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onToggleExpand(proc.pid);
              }}
              className="w-4 h-4 -ml-0.5 rounded flex items-center justify-center text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/80 shrink-0 cursor-pointer"
              title={isExpanded ? 'Свернуть ветку' : `Раскрыть ветку (+${descendantCount})`}
              aria-label={isExpanded ? 'Свернуть ветку' : 'Раскрыть ветку'}
            >
              {isExpanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
            </button>
          ) : (
            <span className="w-4 shrink-0" aria-hidden="true" />
          )}

          <ProcessIcon
            name={proc.name}
            exePath={proc.exePath}
            iconUrl={iconUrl}
            threatLevel={displayThreatLevel}
            size={depth > 0 ? 17 : 20}
          />

          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5 min-w-0">
              <span
                className={`font-medium truncate ${
                  displayThreatLevel === 'danger'
                    ? 'text-red-200'
                    : displayThreatLevel === 'warning'
                    ? 'text-amber-200'
                    : depth > 0
                    ? 'text-zinc-200'
                    : 'text-zinc-100'
                }`}
              >
                {proc.name}
              </span>

              {descendantCount > 0 && (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    onToggleExpand(proc.pid);
                  }}
                  className={`text-[10px] font-mono tabular-nums px-1.5 py-0.25 rounded shrink-0 border cursor-pointer transition-colors ${
                    displayThreatLevel === 'danger' && !isExpanded
                      ? 'bg-red-950/60 border-red-800/70 text-red-300'
                      : isExpanded
                      ? 'bg-sky-950/40 border-sky-800/60 text-sky-300'
                      : 'bg-zinc-800/80 border-zinc-700/70 text-zinc-400 hover:text-zinc-200'
                  }`}
                  title={`Процессов в ветке: ${descendantCount + 1} (нажмите, чтобы ${
                    isExpanded ? 'свернуть' : 'раскрыть'
                  })`}
                >
                  {descendantCount + 1}
                </button>
              )}

              {displayThreatLevel === 'danger' && (
                <span className="text-[10px] font-medium text-red-400 shrink-0 whitespace-nowrap">
                  {hasThreatInBranch ? '· Угроза в ветке' : '· Угроза'}
                </span>
              )}
              {displayThreatLevel === 'warning' && (
                <span className="text-[10px] font-medium text-amber-400 shrink-0 whitespace-nowrap">
                  {hasThreatInBranch ? '· Риск в ветке' : '· Риск'}
                </span>
              )}

              {hasChildren && isExpanded && (
                <span
                  className="hidden @3xl:inline text-[10px] font-mono tabular-nums text-zinc-500 shrink-0 whitespace-nowrap"
                  title="Суммарное потребление всей раскрытой ветки"
                >
                  Σ {formatPercent(branchCpu)} · {formatMb(branchRamMb)}
                </span>
              )}
            </div>

            <div className="text-[10px] font-mono text-zinc-500 truncate leading-tight">
              {depth > 0 && proc.cmdLine
                ? proc.cmdLine
                : proc.exePath || 'Нет пути'}
            </div>
          </div>
        </div>
      </td>

      <td className="px-2.5 py-1.5 text-right font-mono tabular-nums text-zinc-400">
        {proc.pid}
      </td>

      <td
        className={`px-2.5 py-1.5 text-right font-mono tabular-nums relative ${getCpuHeatClass(
          displayCpu
        )}`}
        title={
          isAggregated
            ? `Сумма ветки: ${formatPercent(displayCpu)} (сам процесс: ${formatPercent(
                proc.cpuUsage
              )})`
            : undefined
        }
      >
        <span>{formatPercent(displayCpu)}</span>
        {displayCpu >= 0.5 && (
          <span
            className={`absolute bottom-0 left-0 h-[2px] ${
              displayCpu >= 25
                ? 'bg-red-500/80'
                : displayCpu >= 10
                ? 'bg-amber-400/70'
                : 'bg-sky-400/60'
            }`}
            style={{ width: `${Math.min(100, displayCpu * 1.4)}%` }}
          />
        )}
      </td>

      <td
        className={`px-2.5 py-1.5 text-right font-mono tabular-nums ${getRamHeatClass(
          displayRamMb
        )}`}
        title={
          isAggregated
            ? `Сумма ветки: ${formatMb(displayRamMb)} (сам процесс: ${formatMb(
                proc.memoryMb
              )})`
            : undefined
        }
      >
        {formatMb(displayRamMb)}
      </td>

      <td className="px-2.5 py-1.5 text-right font-mono tabular-nums text-zinc-400">
        {formatSpeed(displayDiskMbS)}
      </td>

      <td className="px-2.5 py-1.5 text-right font-mono tabular-nums">
        {displayTcpCount === 0 ? (
          <span className="text-zinc-600">—</span>
        ) : suspiciousPortRemote !== null ? (
          <span
            className="text-red-400 font-semibold"
            title="Обнаружен подозрительный порт майнинг-пула"
          >
            :{suspiciousPortRemote}
          </span>
        ) : (
          <span className="text-sky-400">{displayTcpCount} TCP</span>
        )}
      </td>

      <td
        className="px-2.5 py-1.5 text-right"
        onClick={(e) => e.stopPropagation()}
      >
        <button
          type="button"
          onClick={() => onKill(proc)}
          className={`inline-flex items-center justify-center w-6 h-6 rounded cursor-pointer ${
            displayThreatLevel === 'danger'
              ? 'text-red-400 hover:bg-red-600/25 hover:text-red-200'
              : 'text-zinc-500 hover:bg-zinc-800 hover:text-red-300'
          }`}
          title={`Завершить ${proc.name} (PID ${proc.pid})`}
          aria-label={`Завершить процесс ${proc.name}`}
        >
          <OctagonX size={14} />
        </button>
      </td>
    </tr>
  );
});

export function ProcessesView({
  stats,
  history,
  iconMap,
  selectedPid,
  onSelectProcess,
  onContextMenuProcess,
  onKillProcess,
  onJumpToSecurity,
}: ProcessesViewProps) {
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<ProcessFilter>('all');
  const [sortField, setSortField] = useState<SortField>('cpuUsage');
  const [sortDir, setSortDir] = useState<SortDirection>('desc');
  const [viewMode, setViewMode] = useState<ViewMode>('grouped');
  const [lockOrder, setLockOrder] = useState(false);
  const [expandedPids, setExpandedPids] = useState<Set<number>>(() => new Set());
  const [appsCollapsed, setAppsCollapsed] = useState(false);
  const [backgroundCollapsed, setBackgroundCollapsed] = useState(false);

  const pinnedOrderRef = useRef<Map<number, number>>(new Map());

  const threatAndWarningCount = stats.threatCount + stats.warningCount;
  const totalDiskSpeed = stats.diskReadMbS + stats.diskWriteMbS;
  const q = search.trim().toLowerCase();
  const forceExpandBranches = q.length > 0 || filter === 'threats';

  const baseForest = useMemo(() => {
    if (viewMode === 'flat') {
      return { apps: [] as ProcessTreeNode[], background: [] as ProcessTreeNode[] };
    }
    return buildProcessForest(stats.processes);
  }, [stats.processes, viewMode]);

  const filteredGrouped = useMemo(() => {
    if (viewMode === 'flat') {
      return {
        apps: [] as ProcessTreeNode[],
        background: [] as ProcessTreeNode[],
        appsProcessCount: 0,
        backgroundProcessCount: 0,
        appsCpu: 0,
        appsRam: 0,
        bgCpu: 0,
        bgRam: 0,
      };
    }

    const appsFiltered = filterTreeNodes(baseForest.apps, q, filter);
    const bgFiltered = filterTreeNodes(baseForest.background, q, filter);

    const appsSorted = sortTreeNodes(
      appsFiltered,
      sortField,
      sortDir,
      lockOrder,
      pinnedOrderRef.current
    );
    const bgSorted = sortTreeNodes(
      bgFiltered,
      sortField,
      sortDir,
      lockOrder,
      pinnedOrderRef.current
    );

    let appsProcessCount = 0;
    let appsCpu = 0;
    let appsRam = 0;
    for (const n of appsSorted) {
      appsProcessCount += 1 + n.descendantCount;
      appsCpu += n.totalCpu;
      appsRam += n.totalRamMb;
    }

    let backgroundProcessCount = 0;
    let bgCpu = 0;
    let bgRam = 0;
    for (const n of bgSorted) {
      backgroundProcessCount += 1 + n.descendantCount;
      bgCpu += n.totalCpu;
      bgRam += n.totalRamMb;
    }

    return {
      apps: appsSorted,
      background: bgSorted,
      appsProcessCount,
      backgroundProcessCount,
      appsCpu: Math.min(100, appsCpu),
      appsRam,
      bgCpu: Math.min(100, bgCpu),
      bgRam,
    };
  }, [baseForest, viewMode, q, filter, sortField, sortDir, lockOrder]);

  const flatRows = useMemo(() => {
    if (viewMode !== 'flat') return [] as ProcessInfo[];

    const filtered = stats.processes.filter((p) => {
      if (filter === 'threats' && p.threatLevel === 'safe') return false;
      if (filter === 'network' && p.tcpConnections.length === 0) return false;
      if (filter === 'high-cpu' && p.cpuUsage < 3.0) return false;
      if (filter === 'high-ram' && p.memoryMb < 350) return false;
      return matchesSearchQuery(p, q);
    });

    filtered.sort((a, b) => {
      if (lockOrder) {
        const rankA = pinnedOrderRef.current.get(a.pid);
        const rankB = pinnedOrderRef.current.get(b.pid);
        if (rankA !== undefined && rankB !== undefined) return rankA - rankB;
        if (rankA !== undefined) return -1;
        if (rankB !== undefined) return 1;
      }
      return compareByField(
        a,
        a.cpuUsage,
        a.memoryMb,
        a.diskReadMbS + a.diskWriteMbS,
        a.threatScore,
        a.tcpConnections.length,
        b,
        b.cpuUsage,
        b.memoryMb,
        b.diskReadMbS + b.diskWriteMbS,
        b.threatScore,
        b.tcpConnections.length,
        sortField,
        sortDir
      );
    });

    return filtered;
  }, [stats.processes, viewMode, q, filter, sortField, sortDir, lockOrder]);

  // Переснимаем эталонный порядок PID при ручной смене сортировки / режима / закреплении
  const snapshotCurrentOrder = useCallback(
    (
      apps: ProcessTreeNode[],
      bg: ProcessTreeNode[],
      flat: ProcessInfo[],
      mode: ViewMode
    ) => {
      const next = new Map<number, number>();
      if (mode === 'grouped') {
        collectPinnedIds(apps, next);
        collectPinnedIds(bg, next);
      } else {
        for (let i = 0; i < flat.length; i++) {
          next.set(flat[i].pid, i);
        }
      }
      pinnedOrderRef.current = next;
    },
    []
  );

  const handleToggleLockOrder = () => {
    setLockOrder((prev) => {
      const nextState = !prev;
      if (nextState) {
        snapshotCurrentOrder(
          filteredGrouped.apps,
          filteredGrouped.background,
          flatRows,
          viewMode
        );
      } else {
        pinnedOrderRef.current.clear();
      }
      return nextState;
    });
  };

  // Если пользователь меняет сортировку при включённом «Зафиксировать порядок», переснимаем новый порядок после пересчёта
  const pendingResnapshotRef = useRef(false);
  useEffect(() => {
    if (lockOrder && pendingResnapshotRef.current) {
      pendingResnapshotRef.current = false;
      snapshotCurrentOrder(
        filteredGrouped.apps,
        filteredGrouped.background,
        flatRows,
        viewMode
      );
    }
  }, [lockOrder, filteredGrouped, flatRows, viewMode, snapshotCurrentOrder]);

  const handleSort = (field: SortField) => {
    if (lockOrder) {
      pinnedOrderRef.current.clear();
      pendingResnapshotRef.current = true;
    }
    if (sortField === field) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDir(field === 'name' ? 'asc' : 'desc');
    }
  };

  const handleToggleViewMode = (nextMode: ViewMode) => {
    if (nextMode === viewMode) return;
    if (lockOrder) {
      pinnedOrderRef.current.clear();
      pendingResnapshotRef.current = true;
    }
    setViewMode(nextMode);
  };

  const handleToggleExpand = useCallback((pid: number) => {
    setExpandedPids((prev) => {
      const next = new Set(prev);
      if (next.has(pid)) {
        next.delete(pid);
      } else {
        next.add(pid);
      }
      return next;
    });
  }, []);

  const appRows = useMemo(
    () =>
      viewMode === 'grouped' && !appsCollapsed
        ? flattenForest(filteredGrouped.apps, expandedPids, forceExpandBranches)
        : [],
    [viewMode, appsCollapsed, filteredGrouped.apps, expandedPids, forceExpandBranches]
  );

  const backgroundRows = useMemo(
    () =>
      viewMode === 'grouped' && !backgroundCollapsed
        ? flattenForest(filteredGrouped.background, expandedPids, forceExpandBranches)
        : [],
    [
      viewMode,
      backgroundCollapsed,
      filteredGrouped.background,
      expandedPids,
      forceExpandBranches,
    ]
  );

  const visibleCount =
    viewMode === 'grouped'
      ? filteredGrouped.appsProcessCount + filteredGrouped.backgroundProcessCount
      : flatRows.length;

  const hasAnyResults =
    viewMode === 'grouped'
      ? filteredGrouped.apps.length > 0 || filteredGrouped.background.length > 0
      : flatRows.length > 0;

  const cpuSparkData = useMemo(() => history.slice(-30).map((p) => p.cpuTotal), [history]);
  const ramSparkData = useMemo(() => history.slice(-30).map((p) => p.ramPercent), [history]);

  const renderSortIcon = (field: SortField) => {
    if (sortField !== field) {
      return <ArrowUpDown size={12} className="text-zinc-600 shrink-0" />;
    }
    return sortDir === 'asc' ? (
      <ArrowUp size={12} className="text-sky-400 shrink-0" />
    ) : (
      <ArrowDown size={12} className="text-sky-400 shrink-0" />
    );
  };

  const renderTreeRow = (item: FlattenedTreeRow) => {
    const { node, depth, isExpanded, hasChildren } = item;
    const isCollapsedBranch = hasChildren && !isExpanded;
    const displayCpu = isCollapsedBranch ? node.totalCpu : node.proc.cpuUsage;
    const displayRam = isCollapsedBranch ? node.totalRamMb : node.proc.memoryMb;
    const displayDisk = isCollapsedBranch
      ? node.totalDiskMbS
      : node.proc.diskReadMbS + node.proc.diskWriteMbS;
    const displayTcp = isCollapsedBranch
      ? node.totalTcpCount
      : node.proc.tcpConnections.length;
    const displayThreat = isCollapsedBranch
      ? node.worstThreatLevel
      : node.proc.threatLevel;
    const suspiciousRemote = isCollapsedBranch
      ? node.suspiciousPortRemote
      : node.proc.tcpConnections.find((c) => c.isSuspiciousPort)?.remotePort ?? null;

    return (
      <ProcessRow
        key={node.proc.pid}
        proc={node.proc}
        iconUrl={node.proc.exePath ? iconMap[node.proc.exePath] : null}
        isSelected={selectedPid === node.proc.pid}
        depth={depth}
        hasChildren={hasChildren}
        isExpanded={isExpanded}
        descendantCount={node.descendantCount}
        displayCpu={displayCpu}
        displayRamMb={displayRam}
        displayDiskMbS={displayDisk}
        displayTcpCount={displayTcp}
        displayThreatLevel={displayThreat}
        suspiciousPortRemote={suspiciousRemote}
        branchCpu={node.totalCpu}
        branchRamMb={node.totalRamMb}
        isAggregated={isCollapsedBranch}
        onToggleExpand={handleToggleExpand}
        onSelect={onSelectProcess}
        onContextMenu={onContextMenuProcess}
        onKill={onKillProcess}
      />
    );
  };

  return (
    <div className="flex flex-col h-full min-h-0 overflow-y-auto">
      {/* Top KPI Strip */}
      <div className="px-3 @lg:px-4 pt-3 @lg:pt-4 pb-2.5 grid grid-cols-2 @2xl:grid-cols-3 @4xl:grid-cols-5 gap-2.5 shrink-0">
        <div className="bg-[#18181b] border border-zinc-800 rounded-md px-3 py-2 flex flex-col justify-between min-w-0 overflow-hidden">
          <div className="flex items-center justify-between gap-2 min-w-0">
            <span className="text-[11px] font-medium text-zinc-400 whitespace-nowrap">CPU</span>
            <span className="font-mono tabular-nums text-[11px] text-zinc-500 whitespace-nowrap truncate">
              {(stats.cpuFreqMhz / 1000).toFixed(2)} ГГц
            </span>
          </div>
          <div className="mt-1 flex items-end justify-between gap-2 min-w-0">
            <span
              className={`font-mono tabular-nums text-base @lg:text-lg font-semibold leading-none whitespace-nowrap ${
                stats.cpuTotal >= 75
                  ? 'text-red-400'
                  : stats.cpuTotal >= 45
                  ? 'text-amber-300'
                  : 'text-zinc-100'
              }`}
            >
              {formatPercent(stats.cpuTotal)}
            </span>
            <div className="hidden @xl:block w-14 h-6 shrink-0">
              <SvgLineChart
                series={[{ data: cpuSparkData, stroke: '#38bdf8', fill: '#38bdf8', strokeWidth: 1.5 }]}
                max={100}
                height={24}
                showGrid={false}
                compact
              />
            </div>
          </div>
        </div>

        <div className="bg-[#18181b] border border-zinc-800 rounded-md px-3 py-2 flex flex-col justify-between min-w-0 overflow-hidden">
          <div className="flex items-center justify-between gap-2 min-w-0">
            <span className="text-[11px] font-medium text-zinc-400 whitespace-nowrap">RAM</span>
            <span className="font-mono tabular-nums text-[11px] text-zinc-500 whitespace-nowrap">
              {formatPercent(stats.ramPercent)}
            </span>
          </div>
          <div className="mt-1 flex items-end justify-between gap-2 min-w-0">
            <span className="font-mono tabular-nums text-base @lg:text-lg font-semibold leading-none text-zinc-100 whitespace-nowrap truncate">
              {stats.ramUsedGb.toFixed(1)}
              <span className="text-xs font-normal text-zinc-500">
                {' '}
                / {stats.ramTotalGb.toFixed(0)} ГБ
              </span>
            </span>
            <div className="hidden @5xl:block w-12 h-6 shrink-0">
              <SvgLineChart
                series={[{ data: ramSparkData, stroke: '#e4e4e7', fill: '#a1a1aa', strokeWidth: 1.5 }]}
                max={100}
                height={24}
                showGrid={false}
                compact
              />
            </div>
          </div>
        </div>

        <div className="bg-[#18181b] border border-zinc-800 rounded-md px-3 py-2 flex flex-col justify-between min-w-0 overflow-hidden">
          <div className="flex items-center justify-between gap-2 min-w-0">
            <span className="text-[11px] font-medium text-zinc-400 whitespace-nowrap">Диск</span>
            <span className="font-mono tabular-nums text-[10px] text-zinc-500 whitespace-nowrap truncate">
              {stats.diskReadMbS.toFixed(1)} / {stats.diskWriteMbS.toFixed(1)}
            </span>
          </div>
          <div className="mt-1 flex items-baseline justify-between gap-2 min-w-0">
            <span className="font-mono tabular-nums text-base @lg:text-lg font-semibold leading-none text-zinc-100 whitespace-nowrap truncate">
              {totalDiskSpeed.toFixed(1)}
              <span className="text-xs font-normal text-zinc-500"> МБ/с</span>
            </span>
          </div>
        </div>

        <div className="bg-[#18181b] border border-zinc-800 rounded-md px-3 py-2 flex flex-col justify-between min-w-0 overflow-hidden">
          <div className="flex items-center justify-between gap-2 min-w-0">
            <span className="text-[11px] font-medium text-zinc-400 whitespace-nowrap truncate">
              Процессы и TCP
            </span>
          </div>
          <div className="mt-1 flex items-baseline justify-between gap-2 min-w-0">
            <span className="font-mono tabular-nums text-base @lg:text-lg font-semibold leading-none text-zinc-100 shrink-0">
              {stats.processCount}
            </span>
            <span className="font-mono tabular-nums text-[10px] text-zinc-500 whitespace-nowrap truncate">
              {stats.networkConnCount} TCP · {stats.threadCount} пот.
            </span>
          </div>
        </div>

        <button
          type="button"
          onClick={onJumpToSecurity}
          className={`text-left border rounded-md px-3 py-2 flex flex-col justify-between min-w-0 overflow-hidden transition-colors cursor-pointer col-span-2 @2xl:col-span-2 @4xl:col-span-1 ${
            stats.threatCount > 0
              ? 'bg-red-950/35 border-red-900/80 hover:bg-red-950/55'
              : stats.warningCount > 0
              ? 'bg-amber-950/25 border-amber-900/70 hover:bg-amber-950/40'
              : 'bg-[#18181b] border-zinc-800 hover:bg-[#202024]'
          }`}
        >
          <span className="text-[11px] font-medium text-zinc-400 whitespace-nowrap flex items-center justify-between gap-1 min-w-0">
            <span className="truncate">Счётчик угроз</span>
            {stats.threatCount > 0 && <ShieldAlert size={13} className="text-red-400 shrink-0" />}
          </span>
          <div className="mt-1 flex items-baseline justify-between gap-2 min-w-0">
            <span
              className={`font-mono tabular-nums text-base @lg:text-lg font-semibold leading-none shrink-0 ${
                stats.threatCount > 0
                  ? 'text-red-400'
                  : stats.warningCount > 0
                  ? 'text-amber-300'
                  : 'text-emerald-400'
              }`}
            >
              {stats.threatCount}
            </span>
            <span className="font-mono tabular-nums text-[11px] text-zinc-400 whitespace-nowrap truncate">
              {stats.warningCount > 0 ? `+${stats.warningCount} подозр.` : 'проверка ОК'}
            </span>
          </div>
        </button>
      </div>

      {/* Search, Filter, Tree View & Order Stabilization Toolbar */}
      <div className="px-3 @lg:px-4 pb-2.5 flex flex-wrap items-center justify-between gap-2 shrink-0">
        <div className="relative flex-1 min-w-[180px] @3xl:max-w-sm">
          <Search
            size={14}
            className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-500 pointer-events-none"
          />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Поиск по имени, PID, пути, cmd или IP:порт..."
            className="w-full h-8 pl-8 pr-8 bg-[#111114] border border-zinc-800 rounded-md text-[12px] text-zinc-100 placeholder:text-zinc-500 focus:outline-none focus:border-zinc-600 font-mono transition-colors"
          />
          {search && (
            <button
              type="button"
              onClick={() => setSearch('')}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-200 p-0.5 cursor-pointer"
              aria-label="Очистить поиск"
            >
              <X size={13} />
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 max-w-full min-w-0">
          {/* Category Filters */}
          <div className="flex items-center gap-1 p-0.5 bg-[#111114] border border-zinc-800 rounded-md max-w-full overflow-x-auto">
            <button
              type="button"
              onClick={() => setFilter('all')}
              className={`px-2.5 py-1 rounded text-[12px] font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                filter === 'all' ? 'bg-[#202024] text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Все
            </button>

            <button
              type="button"
              onClick={() => setFilter('threats')}
              className={`px-2.5 py-1 rounded text-[12px] font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer flex items-center gap-1.5 ${
                filter === 'threats'
                  ? 'bg-red-950/70 text-red-200 border border-red-800/60'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <span>Угрозы и майнеры</span>
              {threatAndWarningCount > 0 && (
                <span className="font-mono tabular-nums text-[10px] font-semibold px-1.5 py-0.25 rounded bg-red-600/30 text-red-300 leading-tight">
                  {threatAndWarningCount}
                </span>
              )}
            </button>

            <button
              type="button"
              onClick={() => setFilter('network')}
              className={`px-2.5 py-1 rounded text-[12px] font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer flex items-center gap-1 ${
                filter === 'network' ? 'bg-[#202024] text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <Network size={12} />
              <span>С сетью</span>
            </button>

            <button
              type="button"
              onClick={() => setFilter('high-cpu')}
              className={`px-2.5 py-1 rounded text-[12px] font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                filter === 'high-cpu' ? 'bg-[#202024] text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Высокий CPU
            </button>

            <button
              type="button"
              onClick={() => setFilter('high-ram')}
              className={`px-2.5 py-1 rounded text-[12px] font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                filter === 'high-ram' ? 'bg-[#202024] text-zinc-100' : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Высокая RAM
            </button>
          </div>

          {/* View Mode & Anti-Jump Order Lock */}
          <div className="flex items-center gap-1.5">
            <div className="flex items-center gap-0.5 p-0.5 bg-[#111114] border border-zinc-800 rounded-md">
              <button
                type="button"
                onClick={() => handleToggleViewMode('grouped')}
                className={`px-2 py-1 rounded text-[12px] font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer flex items-center gap-1.5 ${
                  viewMode === 'grouped'
                    ? 'bg-[#202024] text-zinc-100'
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
                title="Разделить на «Приложения» и «Фоновые процессы» с раскрываемыми ветками"
              >
                <GitBranch size={12} />
                <span className="hidden @2xl:inline">Ветки и группы</span>
              </button>
              <button
                type="button"
                onClick={() => handleToggleViewMode('flat')}
                className={`px-2 py-1 rounded text-[12px] font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer flex items-center gap-1.5 ${
                  viewMode === 'flat'
                    ? 'bg-[#202024] text-zinc-100'
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
                title="Классический плоский список всех процессов"
              >
                <List size={12} />
                <span className="hidden @2xl:inline">Список</span>
              </button>
            </div>

            <button
              type="button"
              onClick={handleToggleLockOrder}
              className={`h-8 px-2.5 rounded-md border text-[12px] font-medium whitespace-nowrap shrink-0 transition-colors cursor-pointer flex items-center gap-1.5 ${
                lockOrder
                  ? 'bg-sky-950/60 border-sky-700/70 text-sky-200'
                  : 'bg-[#111114] border-zinc-800 text-zinc-400 hover:text-zinc-100 hover:bg-[#18181b]'
              }`}
              title={
                lockOrder
                  ? 'Порядок строк зафиксирован (показатели продолжают обновляться в реальном времени)'
                  : 'Зафиксировать порядок строк, чтобы процессы не прыгали без паузы анализа'
              }
            >
              {lockOrder ? <PinOff size={13} className="text-sky-300" /> : <Pin size={13} />}
              <span className="hidden @xl:inline">
                {lockOrder ? 'Порядок зафиксирован' : 'Зафиксировать порядок'}
              </span>
            </button>
          </div>
        </div>
      </div>

      {/* Dense Sortable Process Table */}
      <div className="flex-1 min-h-[240px] px-3 @lg:px-4 pb-3 @lg:pb-4 flex flex-col">
        <div className="flex-1 min-h-0 bg-[#111114] border border-zinc-800 rounded-md overflow-hidden flex flex-col">
          <div className="flex-1 overflow-auto rm-scroll-contain">
            <table className="w-full border-collapse text-left table-fixed min-w-[620px]">
              <thead className="sticky top-0 z-10 bg-[#18181b] border-b border-zinc-800 text-[11px] font-medium text-zinc-400 select-none">
                <tr>
                  <th className="w-10 px-2.5 py-2 text-center">
                    <button
                      type="button"
                      onClick={() => handleSort('threatScore')}
                      className="inline-flex items-center justify-center hover:text-zinc-100 cursor-pointer"
                      title="Сортировать по уровню угрозы"
                    >
                      Щит
                    </button>
                  </th>
                  <th className="px-2.5 py-2 w-[34%]">
                    <button
                      type="button"
                      onClick={() => handleSort('name')}
                      className="inline-flex items-center gap-1.5 hover:text-zinc-100 cursor-pointer"
                    >
                      <span>Процесс</span>
                      {renderSortIcon('name')}
                    </button>
                  </th>
                  <th className="px-2.5 py-2 w-[74px] text-right">
                    <button
                      type="button"
                      onClick={() => handleSort('pid')}
                      className="inline-flex items-center justify-end gap-1 hover:text-zinc-100 cursor-pointer ml-auto"
                    >
                      <span>PID</span>
                      {renderSortIcon('pid')}
                    </button>
                  </th>
                  <th className="px-2.5 py-2 w-[96px] text-right">
                    <button
                      type="button"
                      onClick={() => handleSort('cpuUsage')}
                      className="inline-flex items-center justify-end gap-1 hover:text-zinc-100 cursor-pointer ml-auto"
                    >
                      <span>CPU</span>
                      {renderSortIcon('cpuUsage')}
                    </button>
                  </th>
                  <th className="px-2.5 py-2 w-[104px] text-right">
                    <button
                      type="button"
                      onClick={() => handleSort('memoryMb')}
                      className="inline-flex items-center justify-end gap-1 hover:text-zinc-100 cursor-pointer ml-auto"
                    >
                      <span>RAM</span>
                      {renderSortIcon('memoryMb')}
                    </button>
                  </th>
                  <th className="px-2.5 py-2 w-[98px] text-right">
                    <button
                      type="button"
                      onClick={() => handleSort('diskTotal')}
                      className="inline-flex items-center justify-end gap-1 hover:text-zinc-100 cursor-pointer ml-auto"
                    >
                      <span>Диск</span>
                      {renderSortIcon('diskTotal')}
                    </button>
                  </th>
                  <th className="px-2.5 py-2 w-[82px] text-right">
                    <button
                      type="button"
                      onClick={() => handleSort('tcpCount')}
                      className="inline-flex items-center justify-end gap-1 hover:text-zinc-100 cursor-pointer ml-auto"
                    >
                      <span>Сеть</span>
                      {renderSortIcon('tcpCount')}
                    </button>
                  </th>
                  <th className="px-2.5 py-2 w-[54px] text-right">Стоп</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70 text-[12px]">
                {!hasAnyResults ? (
                  <tr>
                    <td colSpan={8} className="py-12 px-4 text-center text-zinc-500">
                      <p className="text-sm text-zinc-400">
                        {filter === 'threats'
                          ? 'Подозрительные процессы и майнеры не обнаружены'
                          : 'По текущему фильтру процессы не найдены'}
                      </p>
                      <button
                        type="button"
                        onClick={() => {
                          setSearch('');
                          setFilter('all');
                        }}
                        className="mt-3 px-3 py-1.5 rounded-md border border-zinc-700 text-xs text-zinc-300 hover:bg-[#202024] cursor-pointer"
                      >
                        Сбросить фильтры
                      </button>
                    </td>
                  </tr>
                ) : viewMode === 'grouped' ? (
                  <>
                    {filteredGrouped.apps.length > 0 && (
                      <>
                        <tr
                          onClick={() => setAppsCollapsed((prev) => !prev)}
                          className="bg-[#141418] hover:bg-[#1a1a20] cursor-pointer select-none border-b border-zinc-800/80"
                        >
                          <td colSpan={8} className="px-3 py-1.5">
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-center gap-2 min-w-0">
                                {appsCollapsed ? (
                                  <ChevronRight size={14} className="text-zinc-400 shrink-0" />
                                ) : (
                                  <ChevronDown size={14} className="text-zinc-400 shrink-0" />
                                )}
                                <AppWindow size={13} className="text-sky-400 shrink-0" />
                                <span className="text-[11px] font-semibold tracking-wide uppercase text-zinc-200">
                                  Приложения
                                </span>
                                <span className="text-[11px] font-mono tabular-nums text-zinc-400">
                                  ({filteredGrouped.apps.length}
                                  {filteredGrouped.appsProcessCount > filteredGrouped.apps.length
                                    ? ` · ${filteredGrouped.appsProcessCount} проц.`
                                    : ''}
                                  )
                                </span>
                              </div>
                              <div className="flex items-center gap-3 font-mono tabular-nums text-[11px] text-zinc-400 shrink-0">
                                <span>CPU {formatPercent(filteredGrouped.appsCpu)}</span>
                                <span>RAM {formatMb(filteredGrouped.appsRam)}</span>
                              </div>
                            </div>
                          </td>
                        </tr>
                        {appRows.map(renderTreeRow)}
                      </>
                    )}

                    {filteredGrouped.background.length > 0 && (
                      <>
                        <tr
                          onClick={() => setBackgroundCollapsed((prev) => !prev)}
                          className="bg-[#141418] hover:bg-[#1a1a20] cursor-pointer select-none border-b border-zinc-800/80"
                        >
                          <td colSpan={8} className="px-3 py-1.5">
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-center gap-2 min-w-0">
                                {backgroundCollapsed ? (
                                  <ChevronRight size={14} className="text-zinc-400 shrink-0" />
                                ) : (
                                  <ChevronDown size={14} className="text-zinc-400 shrink-0" />
                                )}
                                <Cpu size={13} className="text-zinc-400 shrink-0" />
                                <span className="text-[11px] font-semibold tracking-wide uppercase text-zinc-300">
                                  Фоновые процессы
                                </span>
                                <span className="text-[11px] font-mono tabular-nums text-zinc-400">
                                  ({filteredGrouped.background.length}
                                  {filteredGrouped.backgroundProcessCount >
                                  filteredGrouped.background.length
                                    ? ` · ${filteredGrouped.backgroundProcessCount} проц.`
                                    : ''}
                                  )
                                </span>
                              </div>
                              <div className="flex items-center gap-3 font-mono tabular-nums text-[11px] text-zinc-400 shrink-0">
                                <span>CPU {formatPercent(filteredGrouped.bgCpu)}</span>
                                <span>RAM {formatMb(filteredGrouped.bgRam)}</span>
                              </div>
                            </div>
                          </td>
                        </tr>
                        {backgroundRows.map(renderTreeRow)}
                      </>
                    )}
                  </>
                ) : (
                  flatRows.map((proc) => (
                    <ProcessRow
                      key={proc.pid}
                      proc={proc}
                      iconUrl={proc.exePath ? iconMap[proc.exePath] : null}
                      isSelected={selectedPid === proc.pid}
                      depth={0}
                      hasChildren={false}
                      isExpanded={false}
                      descendantCount={0}
                      displayCpu={proc.cpuUsage}
                      displayRamMb={proc.memoryMb}
                      displayDiskMbS={proc.diskReadMbS + proc.diskWriteMbS}
                      displayTcpCount={proc.tcpConnections.length}
                      displayThreatLevel={proc.threatLevel}
                      suspiciousPortRemote={
                        proc.tcpConnections.find((c) => c.isSuspiciousPort)?.remotePort ?? null
                      }
                      branchCpu={proc.cpuUsage}
                      branchRamMb={proc.memoryMb}
                      isAggregated={false}
                      onToggleExpand={handleToggleExpand}
                      onSelect={onSelectProcess}
                      onContextMenu={onContextMenuProcess}
                      onKill={onKillProcess}
                    />
                  ))
                )}
              </tbody>
            </table>
          </div>
          <div className="px-3 py-1.5 bg-[#141418] border-t border-zinc-800 flex flex-wrap items-center justify-between gap-2 text-[11px] text-zinc-500 font-mono tabular-nums shrink-0">
            <span className="truncate">
              Показано {visibleCount} из {stats.processCount} процессов
              {lockOrder ? ' · порядок зафиксирован' : ''}
            </span>
            <span className="hidden @xl:inline whitespace-nowrap">
              Стрелка / число — ветка процессов · ЛКМ — инспектор · ПКМ — действия
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
