import { ArrowRight, ChevronRight } from "lucide-react";
import type { BoardPayload, FindingItem, Severity, ViewId } from "../types";
import { SEVERITIES, SEV_META } from "./severity";

interface OverviewViewProps {
  data: BoardPayload;
  filteredFindings: FindingItem[];
  onOpenFinding: (finding: FindingItem) => void;
  onSelectView: (view: ViewId) => void;
  onQuickFilterSeverity: (sev: Severity) => void;
  onQuickInspectHost: (ip: string) => void;
}

export function OverviewView({
  data,
  filteredFindings,
  onOpenFinding,
  onSelectView,
  onQuickFilterSeverity,
  onQuickInspectHost,
}: OverviewViewProps) {
  const { engagement, progress, summary, nextSteps } = data;
  const totalFindings = progress.findingCount;
  const displayTop = filteredFindings.slice(0, 4);

  return (
    <div className="space-y-6">
      {/* Three-column first-time reader orientation */}
      <section
        aria-label="測試範圍、主要發現與進度總覽"
        className="grid grid-cols-1 gap-5 lg:grid-cols-3"
      >
        {/* Card 1: Scope & Surface */}
        <article className="glass-panel flex flex-col justify-between gap-5 rounded-2xl p-6">
          <div>
            <div className="flex items-baseline justify-between gap-3">
              <h2 className="text-sm font-bold tracking-tight text-violet-50">
                測試範圍與資產
              </h2>
              <span className="text-xs text-violet-300/65">Scope</span>
            </div>

            <div className="mt-3 flex flex-wrap gap-x-2.5 gap-y-1.5 font-mono text-xs text-violet-200">
              {engagement.scope.length > 0 ? (
                engagement.scope.map((cidr) => (
                  <code
                    key={cidr}
                    className="rounded-md border border-white/15 bg-white/[0.08] px-2 py-0.5 text-violet-50"
                  >
                    {cidr}
                  </code>
                ))
              ) : (
                <span className="text-violet-300/60">(尚未設定授權 Scope)</span>
              )}
            </div>

            {engagement.domain && (
              <p className="mt-3 text-xs text-violet-300/75">
                目標網域{" "}
                <code className="font-mono text-violet-100">{engagement.domain}</code>
              </p>
            )}
          </div>

          <div className="grid grid-cols-2 gap-4 border-t border-violet-200/10 pt-4">
            <div>
              <div className="font-mono text-2xl font-bold tabular-nums text-violet-50">
                {progress.totalHosts}
              </div>
              <div className="mt-0.5 text-xs text-violet-300/70">已發現主機</div>
            </div>
            <div>
              <div className="font-mono text-2xl font-bold tabular-nums text-violet-50">
                {progress.totalServices}
              </div>
              <div className="mt-0.5 text-xs text-violet-300/70">開放服務</div>
            </div>
            <div>
              <div className="font-mono text-2xl font-bold tabular-nums text-violet-50">
                {progress.credCount}
              </div>
              <div className="mt-0.5 text-xs text-violet-300/70">已收錄憑證</div>
            </div>
            <div>
              <div className="font-mono text-2xl font-bold tabular-nums text-violet-50">
                {progress.segmentCount}
              </div>
              <div className="mt-0.5 text-xs text-violet-300/70">涵蓋網段</div>
            </div>
          </div>
        </article>

        {/* Card 2: Key Findings */}
        <article className="glass-panel flex flex-col justify-between gap-4 rounded-2xl p-6">
          <div>
            <div className="flex items-baseline justify-between gap-3">
              <h2 className="text-sm font-bold tracking-tight text-violet-50">
                主要發現
              </h2>
              <span className="font-mono text-xs tabular-nums text-violet-300/65">
                {totalFindings} 筆 Findings
              </span>
            </div>

            {totalFindings > 0 ? (
              <>
                <div
                  className="mt-4 flex h-2 overflow-hidden rounded-full bg-white/[0.11] gap-0.5"
                  aria-label="嚴重度分佈比例"
                >
                  {SEVERITIES.map((sev) => {
                    const count = summary.counts[sev] ?? 0;
                    if (!count) return null;
                    return (
                      <div
                        key={sev}
                        style={{ flexGrow: count }}
                        className={`h-full ${SEV_META[sev].barClass}`}
                        title={`${SEV_META[sev].zh} ${count}`}
                      />
                    );
                  })}
                </div>

                <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1.5 text-xs">
                  {SEVERITIES.map((sev) => {
                    const count = summary.counts[sev] ?? 0;
                    if (!count) return null;
                    const meta = SEV_META[sev];
                    return (
                      <button
                        key={sev}
                        type="button"
                        onClick={() => onQuickFilterSeverity(sev)}
                        className="inline-flex items-center gap-1.5 text-violet-200/85 transition-colors hover:text-violet-50 cursor-pointer"
                      >
                        <span className={`h-2 w-2 rounded-[2px] ${meta.dotClass}`} />
                        <span className={meta.textClass}>{meta.zh}</span>
                        <span className="font-mono font-semibold tabular-nums text-violet-50">
                          {count}
                        </span>
                      </button>
                    );
                  })}
                </div>

                <ul className="mt-4 space-y-2 border-t border-violet-200/10 pt-3">
                  {summary.top.map((f) => {
                    const meta = SEV_META[f.severity];
                    return (
                      <li key={f.id}>
                        <button
                          type="button"
                          onClick={() => onOpenFinding(f)}
                          className="group flex w-full items-center justify-between gap-2 rounded-lg px-2 py-1.5 text-left text-xs transition-colors hover:bg-white/[0.08] cursor-pointer"
                        >
                          <span className="flex min-w-0 items-center gap-2">
                            <span
                              className={`shrink-0 font-semibold ${meta.textClass}`}
                            >
                              {meta.zh}
                            </span>
                            <span className="truncate text-violet-100 group-hover:text-white">
                              {f.title}
                            </span>
                          </span>
                          <ChevronRight className="h-3.5 w-3.5 shrink-0 text-violet-300/50 transition-transform group-hover:translate-x-0.5 group-hover:text-violet-200" />
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </>
            ) : (
              <p className="mt-4 text-sm text-violet-300/70">
                目前尚未登錄 Findings，可透過 CLI 的{" "}
                <code className="text-violet-100">foothold observe</code> 新增。
              </p>
            )}
          </div>

          <div className="flex justify-end border-t border-violet-200/10 pt-3">
            <button
              type="button"
              onClick={() => onSelectView("findings")}
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-violet-300 transition-colors hover:text-violet-100 cursor-pointer"
            >
              <span>查看全部發現</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </article>

        {/* Card 3: Testing Progress */}
        <article className="glass-panel flex flex-col justify-between gap-5 rounded-2xl p-6">
          <div>
            <div className="flex items-baseline justify-between gap-3">
              <h2 className="text-sm font-bold tracking-tight text-violet-50">
                測試進度
              </h2>
              <span className="font-mono text-xs tabular-nums text-violet-300/65">
                {progress.checksPct}% 枚舉完成
              </span>
            </div>

            <div className="mt-4 space-y-4">
              <div>
                <div className="mb-1.5 flex items-baseline justify-between text-xs">
                  <span className="text-violet-200/80">服務與提權檢查項</span>
                  <span className="font-mono tabular-nums text-violet-100">
                    {progress.checksDone}/{progress.checksTotal} ({progress.checksPct}%)
                  </span>
                </div>
                <div className="h-2 overflow-hidden rounded-full bg-white/[0.11]">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-violet-400 to-fuchsia-400"
                    style={{ width: `${progress.checksPct}%` }}
                  />
                </div>
              </div>

              <div>
                <div className="mb-1.5 flex items-baseline justify-between text-xs">
                  <span className="text-violet-200/80">已取得存取主機</span>
                  <span className="font-mono tabular-nums text-violet-100">
                    {progress.ownedHosts}/{progress.totalHosts} ({progress.ownedPct}%)
                  </span>
                </div>
                <div className="h-2 overflow-hidden rounded-full bg-white/[0.11]">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-teal-400 to-emerald-300"
                    style={{ width: `${progress.ownedPct}%` }}
                  />
                </div>
              </div>

              <div>
                <div className="mb-1.5 flex items-baseline justify-between text-xs">
                  <span className="text-violet-200/80">
                    {progress.questionsTotal > 0 ? "題目與 Flags" : "已取得 Flags"}
                  </span>
                  <span className="font-mono tabular-nums text-violet-100">
                    {progress.questionsTotal > 0
                      ? `${progress.questionsDone}/${progress.questionsTotal} (${progress.questionsPct}%)`
                      : progress.flagCount}
                  </span>
                </div>
                <div className="h-2 overflow-hidden rounded-full bg-white/[0.11]">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-indigo-400 to-violet-300"
                    style={{ width: `${progress.questionsPct}%` }}
                  />
                </div>
              </div>
            </div>
          </div>

          <div className="flex justify-end border-t border-violet-200/10 pt-3">
            <button
              type="button"
              onClick={() => onSelectView("hosts")}
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-violet-300 transition-colors hover:text-violet-100 cursor-pointer"
            >
              <span>展開各主機服務進度</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </article>
      </section>

      {/* Filtered findings quick preview + Attack path & Next Steps */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Left: Matched Findings Preview */}
        <section className="glass-panel rounded-2xl p-6 lg:col-span-7">
          <div className="flex items-baseline justify-between gap-4 border-b border-violet-200/10 pb-3">
            <h2 className="text-base font-bold tracking-tight text-violet-50">
              重點發現摘要
            </h2>
            <button
              type="button"
              onClick={() => onSelectView("findings")}
              className="text-xs font-medium text-violet-300 hover:text-violet-100 cursor-pointer"
            >
              全部 {filteredFindings.length} 筆 →
            </button>
          </div>

          {displayTop.length > 0 ? (
            <div className="mt-3 divide-y divide-violet-200/10">
              {displayTop.map((f) => {
                const meta = SEV_META[f.severity];
                return (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => onOpenFinding(f)}
                    className="group flex w-full items-start justify-between gap-4 py-3.5 text-left transition-colors hover:bg-white/[0.08] rounded-lg px-2 -mx-2 cursor-pointer"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className={`inline-flex items-center gap-1.5 font-semibold ${meta.textClass}`}>
                          <span className={`h-2 w-2 rounded-[2px] ${meta.dotClass}`} />
                          {meta.label}
                        </span>
                        {f.host && (
                          <>
                            <span className="text-violet-400/35" aria-hidden="true">·</span>
                            <span className="font-mono text-violet-200/85">{f.host}</span>
                          </>
                        )}
                      </div>
                      <div className="text-sm font-semibold text-violet-50 group-hover:text-white">
                        {f.title}
                      </div>
                      {f.detail && (
                        <p className="line-clamp-2 text-xs leading-relaxed text-violet-200/70">
                          {f.detail}
                        </p>
                      )}
                    </div>
                    <ChevronRight className="mt-1 h-4 w-4 shrink-0 text-violet-300/45 transition-transform group-hover:translate-x-0.5 group-hover:text-violet-100" />
                  </button>
                );
              })}
            </div>
          ) : (
            <p className="py-10 text-center text-sm text-violet-300/65">
              目前的篩選條件下沒有符合的 Finding。
            </p>
          )}
        </section>

        {/* Right: Attack Path & Compromised Hosts & Next Steps */}
        <section className="glass-panel flex flex-col gap-5 rounded-2xl p-6 lg:col-span-5">
          <div>
            <div className="flex items-baseline justify-between gap-3 border-b border-violet-200/10 pb-3">
              <h2 className="text-base font-bold tracking-tight text-violet-50">
                摘要與攻擊脈絡
              </h2>
              <span className="text-xs text-violet-300/65">Executive Brief</span>
            </div>

            {summary.owned.length > 0 && (
              <div className="mt-4">
                <div className="text-xs font-semibold text-violet-300/75">
                  已取得存取主機
                </div>
                <div className="mt-2 flex flex-wrap gap-2">
                  {summary.owned.map((ip) => (
                    <button
                      key={ip}
                      type="button"
                      onClick={() => onQuickInspectHost(ip)}
                      className="rounded-lg border border-teal-400/25 bg-teal-500/12 px-2.5 py-1 font-mono text-xs text-teal-200 transition-colors hover:border-teal-300/50 hover:bg-teal-500/20 cursor-pointer"
                    >
                      {ip}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {summary.path.length > 0 && (
              <div className="mt-4">
                <div className="text-xs font-semibold text-violet-300/75">
                  關鍵推進路徑
                </div>
                <ol className="mt-2 space-y-1.5 text-xs leading-relaxed text-violet-100/85">
                  {summary.path.slice(0, 6).map((step, idx) => (
                    <li key={`${idx}-${step}`} className="flex gap-2">
                      <span className="font-mono text-violet-400/75 tabular-nums">
                        {String(idx + 1).padStart(2, "0")}.
                      </span>
                      <span>{step}</span>
                    </li>
                  ))}
                </ol>
              </div>
            )}
          </div>

          {(nextSteps.gaps.length > 0 || nextSteps.suggestions.length > 0) && (
            <div className="border-t border-violet-200/10 pt-4">
              <div className="flex items-baseline justify-between gap-2">
                <span className="text-xs font-semibold text-violet-300/75">
                  優先下一步建議
                </span>
                <button
                  type="button"
                  onClick={() => onSelectView("timeline")}
                  className="text-xs text-violet-300 hover:text-violet-100 cursor-pointer"
                >
                  看全部 →
                </button>
              </div>
              <ul className="mt-2 space-y-2 text-xs text-violet-200/80">
                {nextSteps.gaps.slice(0, 2).map((gap, idx) => (
                  <li key={`gap-${idx}`} className="text-amber-300/90">
                    注意：{gap}
                  </li>
                ))}
                {nextSteps.suggestions.slice(0, 3).map((s, idx) => (
                  <li key={`sug-${idx}`} className="leading-relaxed">
                    <code className="font-mono text-violet-100">{s.host}</code>{" "}
                    <span className="font-semibold text-violet-50">{s.service}</span>：
                    {s.text}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
