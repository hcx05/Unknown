import { useCallback, useEffect, useMemo, useState } from "react";
import { AccessView } from "./components/AccessView";
import { FilterBar } from "./components/FilterBar";
import { FindingDrawer } from "./components/FindingDrawer";
import { FindingsView } from "./components/FindingsView";
import { HostsView } from "./components/HostsView";
import { OverviewView } from "./components/OverviewView";
import { SEVERITIES } from "./components/severity";
import { TimelineView } from "./components/TimelineView";
import { TopNav } from "./components/TopNav";
import type { BoardPayload, FindingItem, Severity, ViewId } from "./types";

export function App() {
  const [data, setData] = useState<BoardPayload | null>(null);
  const [error, setError] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);

  const [activeView, setActiveView] = useState<ViewId>("overview");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [selectedHost, setSelectedHost] = useState<string>("");
  const [selectedSeverity, setSelectedSeverity] = useState<Severity | "">("");
  const [expandedHosts, setExpandedHosts] = useState<Set<string>>(new Set());
  const [activeFindingId, setActiveFindingId] = useState<number | null>(null);

  const fetchBoard = useCallback(async (initial = false) => {
    if (initial) {
      setLoading(true);
    } else {
      setRefreshing(true);
    }
    try {
      const res = await fetch("/api/board", { cache: "no-store" });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const json: BoardPayload = await res.json();
      setData(json);
      setError("");
      document.title = `${json.engagement.name} — Foothold`;
      if (initial && json.hosts.length > 0) {
        setExpandedHosts(new Set([json.hosts[0].ip]));
      }
    } catch (err) {
      setError(
        err instanceof Error ? `無法載入本機看板資料（${err.message}）` : "無法載入本機看板資料",
      );
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void fetchBoard(true);
  }, [fetchBoard]);

  // Silent background refresh when server configured refreshSeconds > 0
  const refreshSeconds = data?.engagement.refreshSeconds ?? 0;
  useEffect(() => {
    if (refreshSeconds <= 0) return;
    const id = window.setInterval(() => {
      void fetchBoard(false);
    }, refreshSeconds * 1000);
    return () => window.clearInterval(id);
  }, [refreshSeconds, fetchBoard]);

  // Close FindingDrawer with Escape key
  useEffect(() => {
    if (activeFindingId === null) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setActiveFindingId(null);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [activeFindingId]);

  const queryNorm = searchQuery.trim().toLowerCase();
  const hasFilter = Boolean(queryNorm || selectedHost || selectedSeverity);

  const filteredFindings = useMemo(() => {
    if (!data) return [];
    return data.findings.filter((f) => {
      if (selectedHost && f.host !== selectedHost) return false;
      if (selectedSeverity && f.severity !== selectedSeverity) return false;
      if (queryNorm) {
        const hay = `${f.title} ${f.detail} ${f.evidence} ${f.host} ${f.severity}`.toLowerCase();
        if (!hay.includes(queryNorm)) return false;
      }
      return true;
    });
  }, [data, selectedHost, selectedSeverity, queryNorm]);

  const filteredHosts = useMemo(() => {
    if (!data) return [];
    return data.hosts.filter((h) => {
      if (selectedHost && h.ip !== selectedHost) return false;
      if (queryNorm) {
        const svcText = h.services.map((s) => `${s.key} ${s.name} ${s.version}`).join(" ");
        const pathText = h.paths.map((p) => p.path).join(" ");
        const shareText = h.shares.map((s) => `${s.name} ${s.perm}`).join(" ");
        const localText = h.local.map((l) => l.text).join(" ");
        const hay = `${h.ip} ${h.hostnames.join(" ")} ${h.os} ${svcText} ${pathText} ${shareText} ${localText}`.toLowerCase();
        if (!hay.includes(queryNorm)) return false;
      }
      return true;
    });
  }, [data, selectedHost, queryNorm]);

  const filteredSuggestions = useMemo(() => {
    if (!data) return [];
    return data.nextSteps.suggestions.filter((s) => {
      if (selectedHost && s.host !== selectedHost) return false;
      if (queryNorm) {
        const hay = `${s.host} ${s.service} ${s.text} ${s.note}`.toLowerCase();
        if (!hay.includes(queryNorm)) return false;
      }
      return true;
    });
  }, [data, selectedHost, queryNorm]);

  const filteredTimeline = useMemo(() => {
    if (!data) return [];
    return data.timeline.filter((ev) => {
      if (selectedHost && ev.host && ev.host !== selectedHost) return false;
      if (queryNorm) {
        const hay = `${ev.kind} ${ev.host} ${ev.text} ${ev.timeLabel}`.toLowerCase();
        if (!hay.includes(queryNorm)) return false;
      }
      return true;
    });
  }, [data, selectedHost, queryNorm]);

  const findingCountsByHost = useMemo(() => {
    const out: Record<string, number> = {};
    if (!data) return out;
    for (const f of data.findings) {
      if (selectedSeverity && f.severity !== selectedSeverity) continue;
      if (queryNorm) {
        const hay = `${f.title} ${f.detail} ${f.evidence} ${f.host} ${f.severity}`.toLowerCase();
        if (!hay.includes(queryNorm)) continue;
      }
      if (f.host) out[f.host] = (out[f.host] ?? 0) + 1;
    }
    return out;
  }, [data, selectedSeverity, queryNorm]);

  const findingCountsBySev = useMemo(() => {
    const out: Record<Severity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    if (!data) return out;
    for (const f of data.findings) {
      if (selectedHost && f.host !== selectedHost) continue;
      if (queryNorm) {
        const hay = `${f.title} ${f.detail} ${f.evidence} ${f.host} ${f.severity}`.toLowerCase();
        if (!hay.includes(queryNorm)) continue;
      }
      if (SEVERITIES.includes(f.severity)) {
        out[f.severity] += 1;
      }
    }
    return out;
  }, [data, selectedHost, queryNorm]);

  const activeFinding: FindingItem | null = useMemo(() => {
    if (!data || activeFindingId === null) return null;
    return data.findings.find((f) => f.id === activeFindingId) ?? null;
  }, [data, activeFindingId]);

  const drawerHost = useMemo(() => {
    if (!data || !activeFinding?.host) return null;
    return data.hosts.find((h) => h.ip === activeFinding.host) ?? null;
  }, [data, activeFinding]);

  const drawerCreds = useMemo(() => {
    if (!data || !activeFinding?.host) return [];
    return data.access.creds.filter((c) =>
      c.validOn.some((v) => v.startsWith(`${activeFinding.host}:`)),
    );
  }, [data, activeFinding]);

  const handleResetFilters = () => {
    setSearchQuery("");
    setSelectedHost("");
    setSelectedSeverity("");
  };

  const handleToggleHost = (ip: string) => {
    setExpandedHosts((prev) => {
      const next = new Set(prev);
      if (next.has(ip)) {
        next.delete(ip);
      } else {
        next.add(ip);
      }
      return next;
    });
  };

  const handleInspectHost = (ip: string) => {
    setActiveFindingId(null);
    setSelectedHost(ip);
    setExpandedHosts((prev) => new Set(prev).add(ip));
    setActiveView("hosts");
  };

  const handleQuickFilterSeverity = (sev: Severity) => {
    setSelectedSeverity(sev);
    setActiveView("findings");
  };

  return (
    <div className="relative min-h-screen flex flex-col">
      <div className="ambient-backdrop" aria-hidden="true">
        <div className="ambient-orb ambient-orb-1" />
        <div className="ambient-orb ambient-orb-2" />
        <div className="ambient-orb ambient-orb-3" />
        <div className="ambient-orb ambient-orb-4" />
        <div className="ambient-grid" />
      </div>

      <div className="relative z-10 flex min-h-screen flex-col">
        <TopNav
          activeView={activeView}
          onSelectView={setActiveView}
          onRefresh={() => void fetchBoard(false)}
          refreshing={refreshing}
        />

        <main className="mx-auto w-full max-w-[1280px] flex-1 px-6 py-7 space-y-6">
        {loading && !data ? (
          <div className="space-y-6" aria-label="載入看板資料中">
            <div className="h-24 animate-pulse rounded-2xl bg-violet-950/50 border border-violet-300/10" />
            <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
              <div className="h-56 animate-pulse rounded-2xl bg-violet-950/50 border border-violet-300/10" />
              <div className="h-56 animate-pulse rounded-2xl bg-violet-950/50 border border-violet-300/10" />
              <div className="h-56 animate-pulse rounded-2xl bg-violet-950/50 border border-violet-300/10" />
            </div>
          </div>
        ) : error && !data ? (
          <div className="glass-panel rounded-2xl p-10 text-center">
            <p className="text-sm text-rose-300">{error}</p>
            <button
              type="button"
              onClick={() => void fetchBoard(true)}
              className="mt-4 rounded-lg border border-violet-400/35 bg-violet-500/25 px-4 py-2 text-xs font-semibold text-violet-50 hover:bg-violet-500/35 cursor-pointer"
            >
              重新嘗試載入
            </button>
          </div>
        ) : data ? (
          <>
            {/* Engagement Hero Orientation */}
            <header className="space-y-2.5">
              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-violet-300/75">
                {data.engagement.platform && <span>{data.engagement.platform}</span>}
                {data.engagement.domain && (
                  <>
                    <span className="text-violet-400/35" aria-hidden="true">·</span>
                    <span>
                      網域{" "}
                      <code className="font-mono text-violet-100">
                        {data.engagement.domain}
                      </code>
                    </span>
                  </>
                )}
                <span className="text-violet-400/35" aria-hidden="true">·</span>
                <span>本機唯讀離線運作</span>
                <span className="text-violet-400/35" aria-hidden="true">·</span>
                <span>密碼與 Flag 已遮蔽</span>
                {data.engagement.timer && (
                  <>
                    <span className="text-violet-400/35" aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums text-amber-300">
                      {data.engagement.timer}
                    </span>
                  </>
                )}
              </div>

              <div className="flex flex-wrap items-end justify-between gap-4">
                <div>
                  <h1 className="text-balance text-2xl font-bold tracking-tight text-violet-50 sm:text-3xl">
                    {data.engagement.name}
                  </h1>
                  <p className="mt-1.5 max-w-3xl text-sm leading-relaxed text-violet-200/80">
                    <strong
                      className={
                        data.engagement.domainOwned
                          ? "text-rose-300 font-semibold"
                          : "text-violet-50 font-semibold"
                      }
                    >
                      {data.engagement.headline}
                    </strong>{" "}
                    — 可透過上方導覽切換視圖，或於下方篩選列即時鎖定主機與嚴重度。
                  </p>
                </div>

                {data.engagement.userTagLine && (
                  <div className="text-xs text-violet-300/75">
                    帳號{" "}
                    <span className="font-mono tabular-nums text-violet-100">
                      {data.engagement.userCount}
                    </span>{" "}
                    · {data.engagement.userTagLine}
                  </div>
                )}
              </div>

              {error && (
                <div className="text-xs text-amber-300">{error}（目前顯示前一次同步資料）</div>
              )}
            </header>

            {/* Shared Instant Search & Host/Severity Filter Bar */}
            <FilterBar
              hosts={data.hosts}
              searchQuery={searchQuery}
              onSearchChange={setSearchQuery}
              selectedHost={selectedHost}
              onSelectHost={(ip) => {
                setSelectedHost(ip);
                if (ip) setExpandedHosts((prev) => new Set(prev).add(ip));
              }}
              selectedSeverity={selectedSeverity}
              onSelectSeverity={setSelectedSeverity}
              findingCountsByHost={findingCountsByHost}
              findingCountsBySev={findingCountsBySev}
              totalFindings={data.findings.length}
              matchedFindings={filteredFindings.length}
              matchedHosts={filteredHosts.length}
              onReset={handleResetFilters}
            />

            {/* Active View Content */}
            {activeView === "overview" && (
              <OverviewView
                data={data}
                filteredFindings={filteredFindings}
                onOpenFinding={(f) => setActiveFindingId(f.id)}
                onSelectView={setActiveView}
                onQuickFilterSeverity={handleQuickFilterSeverity}
                onQuickInspectHost={handleInspectHost}
              />
            )}

            {activeView === "findings" && (
              <FindingsView
                findings={filteredFindings}
                totalFindings={data.findings.length}
                hasFilter={hasFilter}
                onOpenFinding={(f) => setActiveFindingId(f.id)}
                onResetFilters={handleResetFilters}
              />
            )}

            {activeView === "hosts" && (
              <HostsView
                hosts={filteredHosts}
                totalHosts={data.hosts.length}
                findings={data.findings}
                expandedHosts={expandedHosts}
                onToggleHost={handleToggleHost}
                onExpandAll={() =>
                  setExpandedHosts(new Set(filteredHosts.map((h) => h.ip)))
                }
                onCollapseAll={() => setExpandedHosts(new Set())}
                onOpenFinding={(f) => setActiveFindingId(f.id)}
                hasFilter={hasFilter}
                onResetFilters={handleResetFilters}
              />
            )}

            {activeView === "access" && (
              <AccessView data={data} selectedHost={selectedHost} />
            )}

            {activeView === "timeline" && (
              <TimelineView
                gaps={data.nextSteps.gaps}
                suggestions={filteredSuggestions}
                timeline={filteredTimeline}
              />
            )}
          </>
        ) : null}
      </main>

      <footer className="mx-auto mt-8 flex w-full max-w-[1280px] flex-wrap items-center justify-between gap-4 border-t border-violet-200/15 px-6 py-5 text-xs text-violet-200/65">
        <span>Foothold 本機唯讀網頁看板 · 完全離線執行、無任何外部資源請求</span>
        <span>敏感資料由後端強制遮蔽</span>
      </footer>
      </div>

      <FindingDrawer
        finding={activeFinding}
        host={drawerHost}
        relatedCreds={drawerCreds}
        onClose={() => setActiveFindingId(null)}
        onInspectHost={handleInspectHost}
      />
    </div>
  );
}
