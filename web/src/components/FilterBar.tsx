import { RotateCcw, Search, X } from "lucide-react";
import type { HostItem, Severity } from "../types";
import { SEVERITIES, SEV_META } from "./severity";

interface FilterBarProps {
  hosts: HostItem[];
  searchQuery: string;
  onSearchChange: (q: string) => void;
  selectedHost: string;
  onSelectHost: (ip: string) => void;
  selectedSeverity: Severity | "";
  onSelectSeverity: (sev: Severity | "") => void;
  findingCountsByHost: Record<string, number>;
  findingCountsBySev: Record<Severity, number>;
  totalFindings: number;
  matchedFindings: number;
  matchedHosts: number;
  onReset: () => void;
}

export function FilterBar({
  hosts,
  searchQuery,
  onSearchChange,
  selectedHost,
  onSelectHost,
  selectedSeverity,
  onSelectSeverity,
  findingCountsByHost,
  findingCountsBySev,
  totalFindings,
  matchedFindings,
  matchedHosts,
  onReset,
}: FilterBarProps) {
  const hasFilter = Boolean(searchQuery.trim() || selectedHost || selectedSeverity);

  return (
    <section
      aria-label="即時搜尋與篩選條件"
      className="glass-panel rounded-2xl p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-violet-200/10 pb-4">
        <div className="relative min-w-[260px] flex-1 max-w-md">
          <Search className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-violet-300/60" />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="即時搜尋 Finding、主機 IP、服務、證據或時間線…"
            aria-label="即時搜尋看板內容"
            className="glass-input w-full rounded-xl py-2 pr-9 pl-10 text-sm text-violet-50 placeholder:text-violet-200/50 transition-all focus:outline-none"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => onSearchChange("")}
              aria-label="清除搜尋文字"
              className="absolute top-1/2 right-2.5 -translate-y-1/2 rounded-md p-1 text-violet-200/75 hover:bg-white/15 hover:text-white cursor-pointer"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs text-violet-100/80">
          <span>
            符合 Findings{" "}
            <strong className="font-mono tabular-nums text-white">
              {matchedFindings}/{totalFindings}
            </strong>
          </span>
          <span className="text-violet-200/35" aria-hidden="true">
            ·
          </span>
          <span>
            主機{" "}
            <strong className="font-mono tabular-nums text-white">
              {matchedHosts}/{hosts.length}
            </strong>
          </span>
          {hasFilter && (
            <button
              type="button"
              onClick={onReset}
              className="glass-chip-btn-active inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-1.5 text-xs font-semibold text-white transition-all cursor-pointer"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>清除篩選</span>
            </button>
          )}
        </div>
      </div>

      <div className="mt-4 flex flex-col gap-3">
        {hosts.length > 0 && (
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="w-14 shrink-0 text-xs font-semibold text-violet-200/80">
              主機
            </span>
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => onSelectHost("")}
                className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-1.5 text-xs font-medium transition-all cursor-pointer ${
                  selectedHost === ""
                    ? "glass-chip-btn-active text-white"
                    : "glass-chip-btn text-violet-100/85 hover:text-white"
                }`}
              >
                <span>全部主機</span>
                <span className="font-mono tabular-nums text-[11px] opacity-80">
                  {hosts.length}
                </span>
              </button>

              {hosts.map((h) => {
                const active = selectedHost === h.ip;
                const shortName = h.hostnames[0]?.split(".")[0];
                const cnt = findingCountsByHost[h.ip] ?? 0;
                return (
                  <button
                    key={h.ip}
                    type="button"
                    onClick={() => onSelectHost(active ? "" : h.ip)}
                    className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-1.5 text-xs font-medium transition-all cursor-pointer ${
                      active
                        ? "glass-chip-btn-active text-white"
                        : "glass-chip-btn text-violet-100/85 hover:text-white"
                    }`}
                  >
                    <span className="font-mono tabular-nums">{h.ip}</span>
                    {shortName && (
                      <span className="text-violet-200/70">{shortName}</span>
                    )}
                    <span className="font-mono tabular-nums text-[11px] opacity-80">
                      {cnt}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2.5">
          <span className="w-14 shrink-0 text-xs font-semibold text-violet-200/80">
            嚴重度
          </span>
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => onSelectSeverity("")}
              className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-1.5 text-xs font-medium transition-all cursor-pointer ${
                selectedSeverity === ""
                  ? "glass-chip-btn-active text-white"
                  : "glass-chip-btn text-violet-100/85 hover:text-white"
              }`}
            >
              <span>全部嚴重度</span>
              <span className="font-mono tabular-nums text-[11px] opacity-80">
                {totalFindings}
              </span>
            </button>

            {SEVERITIES.map((sev) => {
              const active = selectedSeverity === sev;
              const meta = SEV_META[sev];
              const count = findingCountsBySev[sev] ?? 0;
              return (
                <button
                  key={sev}
                  type="button"
                  onClick={() => onSelectSeverity(active ? "" : sev)}
                  className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-1.5 text-xs font-medium transition-all cursor-pointer ${
                    active
                      ? "glass-chip-btn-active text-white"
                      : "glass-chip-btn text-violet-100/85 hover:text-white"
                  }`}
                >
                  <span className={`h-2 w-2 rounded-[2px] ${meta.dotClass}`} />
                  <span>{meta.zh}</span>
                  <span className="font-mono tabular-nums text-[11px] opacity-80">
                    {count}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
}
