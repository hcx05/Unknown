import { Check, ChevronDown, ChevronRight, RotateCcw } from "lucide-react";
import type { FindingItem, HostItem } from "../types";
import { SEV_META } from "./severity";

interface HostsViewProps {
  hosts: HostItem[];
  totalHosts: number;
  findings: FindingItem[];
  expandedHosts: Set<string>;
  onToggleHost: (ip: string) => void;
  onExpandAll: () => void;
  onCollapseAll: () => void;
  onOpenFinding: (finding: FindingItem) => void;
  hasFilter: boolean;
  onResetFilters: () => void;
}

export function HostsView({
  hosts,
  totalHosts,
  findings,
  expandedHosts,
  onToggleHost,
  onExpandAll,
  onCollapseAll,
  onOpenFinding,
  hasFilter,
  onResetFilters,
}: HostsViewProps) {
  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 px-1">
        <div>
          <h2 className="text-base font-bold tracking-tight text-violet-50">
            主機與服務枚舉
          </h2>
          <p className="mt-0.5 text-xs text-violet-300/65">
            點擊主機列展開服務檢查進度、Web 路徑探索、SMB 共用權限與本機提權線索。
          </p>
        </div>

        <div className="flex items-center gap-3 text-xs">
          <span className="font-mono tabular-nums text-violet-300/75">
            {hosts.length} / {totalHosts} 台主機
          </span>
          {hosts.length > 0 && (
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={onExpandAll}
                className="glass-chip-btn rounded-lg px-2.5 py-1 text-xs text-violet-100 transition-all hover:text-white cursor-pointer"
              >
                全部展開
              </button>
              <button
                type="button"
                onClick={onCollapseAll}
                className="glass-chip-btn rounded-lg px-2.5 py-1 text-xs text-violet-100 transition-all hover:text-white cursor-pointer"
              >
                全部收合
              </button>
            </div>
          )}
        </div>
      </div>

      {hosts.length > 0 ? (
        <div className="space-y-3.5">
          {hosts.map((h) => {
            const expanded = expandedHosts.has(h.ip);
            const hostFindings = findings.filter((f) => f.host === h.ip);
            return (
              <article
                key={h.ip}
                className="glass-panel overflow-hidden rounded-2xl transition-colors"
              >
                <button
                  type="button"
                  onClick={() => onToggleHost(h.ip)}
                  aria-expanded={expanded}
                  className="flex w-full flex-wrap items-center justify-between gap-4 px-6 py-4 text-left transition-colors hover:bg-white/[0.06] cursor-pointer"
                >
                  <div className="flex min-w-0 items-center gap-3">
                    {expanded ? (
                      <ChevronDown className="h-4 w-4 shrink-0 text-violet-300" />
                    ) : (
                      <ChevronRight className="h-4 w-4 shrink-0 text-violet-300/65" />
                    )}
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-baseline gap-2.5">
                        <span className="font-mono text-base font-bold tabular-nums text-violet-50">
                          {h.ip}
                        </span>
                        {h.hostnames.length > 0 && (
                          <span className="text-xs font-medium text-violet-200/85">
                            {h.hostnames.join(", ")}
                          </span>
                        )}
                        {h.os && (
                          <span className="text-xs text-violet-300/60">
                            — {h.os}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-4 text-xs">
                    <span
                      className={
                        h.owned
                          ? "font-semibold text-teal-300"
                          : "text-violet-300/60"
                      }
                    >
                      {h.owned ? "◆ 已有可用憑證" : "◇ 尚未取得存取"}
                    </span>
                    <span className="font-mono tabular-nums text-violet-200/80">
                      服務 {h.services.length}
                    </span>
                    <span className="font-mono tabular-nums text-violet-200/80">
                      Findings {h.findingCount}
                    </span>
                    <div className="flex items-center gap-2">
                      <div className="h-1.5 w-20 overflow-hidden rounded-full bg-white/[0.12]">
                        <div
                          className="h-full rounded-full bg-gradient-to-r from-violet-400 to-fuchsia-400"
                          style={{ width: `${h.checksPct}%` }}
                        />
                      </div>
                      <span className="font-mono tabular-nums text-violet-100">
                        {h.checksDone}/{h.checksTotal}
                      </span>
                    </div>
                  </div>
                </button>

                {expanded && (
                  <div className="border-t border-violet-200/12 px-6 py-5 space-y-5">
                    {h.services.length > 0 && (
                      <div className="overflow-x-auto">
                        <table className="w-full border-collapse text-left text-xs">
                          <thead>
                            <tr className="border-b border-violet-200/10 text-violet-300/70">
                              <th className="py-2 pr-4 font-semibold">Port</th>
                              <th className="py-2 pr-4 font-semibold">服務</th>
                              <th className="py-2 pr-4 font-semibold">版本與資訊</th>
                              <th className="w-44 py-2 text-right font-semibold">
                                枚舉進度
                              </th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-violet-200/8">
                            {h.services.map((s) => (
                              <tr key={s.key}>
                                <td className="py-2.5 pr-4 font-mono text-violet-100 whitespace-nowrap">
                                  {s.key}
                                </td>
                                <td className="py-2.5 pr-4 font-medium text-violet-50 whitespace-nowrap">
                                  {s.name}
                                </td>
                                <td className="py-2.5 pr-4 text-violet-200/80">
                                  {s.version || "—"}
                                </td>
                                <td className="py-2.5 text-right whitespace-nowrap">
                                  {s.total > 0 ? (
                                    <span className="inline-flex items-center gap-2">
                                      <span className="inline-block h-1.5 w-16 overflow-hidden rounded-full bg-white/[0.12]">
                                        <span
                                          className="block h-full rounded-full bg-violet-300"
                                          style={{ width: `${s.pct}%` }}
                                        />
                                      </span>
                                      <span className="font-mono tabular-nums text-violet-100">
                                        {s.done}/{s.total}
                                      </span>
                                    </span>
                                  ) : (
                                    <span className="text-violet-300/50">—</span>
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}

                    <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
                      {h.paths.length > 0 && (
                        <div className="border-t border-violet-200/10 pt-4">
                          <h3 className="text-xs font-semibold text-violet-300/80">
                            Web 路徑探索
                          </h3>
                          <ul className="mt-2 space-y-1.5 font-mono text-xs text-violet-100/90">
                            {h.paths.slice(0, 10).map((p, idx) => (
                              <li
                                key={`${p.service}-${p.path}-${idx}`}
                                className="flex items-center gap-2"
                              >
                                <span className="text-violet-300/65">{p.service}</span>
                                <span className="tabular-nums text-teal-300">
                                  {p.status}
                                </span>
                                <span className="truncate">{p.path}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {h.tech.length > 0 && (
                        <div className="border-t border-violet-200/10 pt-4">
                          <h3 className="text-xs font-semibold text-violet-300/80">
                            網站指紋
                          </h3>
                          <ul className="mt-2 space-y-1.5 text-xs text-violet-100/85">
                            {h.tech.map((t, idx) => (
                              <li key={`${t.service}-${idx}`}>
                                <code className="font-mono text-violet-300">
                                  {t.service}
                                </code>{" "}
                                {t.label}
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {h.shares.length > 0 && (
                        <div className="border-t border-violet-200/10 pt-4">
                          <h3 className="text-xs font-semibold text-violet-300/80">
                            SMB 共用資料夾
                          </h3>
                          <table className="mt-2 w-full border-collapse text-left text-xs">
                            <thead>
                              <tr className="border-b border-violet-200/10 text-violet-300/65">
                                <th className="py-1.5 pr-3">Share</th>
                                <th className="py-1.5 pr-3">權限</th>
                                <th className="py-1.5">帳號</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-violet-200/8">
                              {h.shares.map((sh, idx) => (
                                <tr key={`${sh.name}-${idx}`}>
                                  <td className="py-1.5 pr-3 font-mono text-violet-100">
                                    {sh.name}
                                  </td>
                                  <td className="py-1.5 pr-3 text-violet-200/85">
                                    {sh.perm || "—"}
                                  </td>
                                  <td className="py-1.5 text-violet-300/75">
                                    {sh.user || "—"}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}

                      {h.local.length > 0 && (
                        <div className="border-t border-violet-200/10 pt-4">
                          <h3 className="text-xs font-semibold text-violet-300/80">
                            本機提權線索
                          </h3>
                          <ul className="mt-2 space-y-1.5 text-xs">
                            {h.local.map((cl) => (
                              <li
                                key={cl.key}
                                className="flex items-start gap-2 text-violet-100/90"
                              >
                                <span className="mt-0.5 shrink-0">
                                  {cl.done ? (
                                    <Check className="h-3.5 w-3.5 text-teal-300" />
                                  ) : (
                                    <span className="inline-block h-3.5 w-3.5 text-center text-violet-400">
                                      ·
                                    </span>
                                  )}
                                </span>
                                <span>{cl.text}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>

                    {hostFindings.length > 0 && (
                      <div className="border-t border-violet-200/10 pt-4">
                        <h3 className="text-xs font-semibold text-violet-300/80">
                          此主機關聯 Findings（點擊檢視詳情）
                        </h3>
                        <ul className="mt-2 divide-y divide-violet-200/8">
                          {hostFindings.map((f) => {
                            const meta = SEV_META[f.severity];
                            return (
                              <li key={f.id}>
                                <button
                                  type="button"
                                  onClick={() => onOpenFinding(f)}
                                  className="flex w-full items-center justify-between gap-3 py-2 text-left text-xs transition-colors hover:text-white cursor-pointer"
                                >
                                  <span className="flex min-w-0 items-center gap-2">
                                    <span
                                      className={`shrink-0 font-semibold ${meta.textClass}`}
                                    >
                                      {meta.zh}
                                    </span>
                                    <span className="truncate text-violet-100">
                                      {f.title}
                                    </span>
                                  </span>
                                  <ChevronRight className="h-3.5 w-3.5 shrink-0 text-violet-300/50" />
                                </button>
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      ) : (
        <div className="glass-panel rounded-2xl px-6 py-14 text-center">
          <p className="text-sm text-violet-200/75">
            {hasFilter
              ? "目前的篩選條件下沒有符合的主機。"
              : "目前尚未匯入主機掃描資料。"}
          </p>
          {hasFilter && (
            <button
              type="button"
              onClick={onResetFilters}
              className="glass-chip-btn-active mt-4 inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold text-white transition-all cursor-pointer"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>顯示全部主機</span>
            </button>
          )}
        </div>
      )}
    </section>
  );
}
