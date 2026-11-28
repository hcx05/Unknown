import { ArrowUpRight, ShieldAlert, X } from "lucide-react";
import type { CredItem, FindingItem, HostItem } from "../types";
import { SEV_META } from "./severity";

interface FindingDrawerProps {
  finding: FindingItem | null;
  host: HostItem | null;
  relatedCreds: CredItem[];
  onClose: () => void;
  onInspectHost: (ip: string) => void;
}

export function FindingDrawer({
  finding,
  host,
  relatedCreds,
  onClose,
  onInspectHost,
}: FindingDrawerProps) {
  if (!finding) return null;
  const sev = SEV_META[finding.severity];

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-labelledby="drawer-finding-title"
    >
      <div
        className="fixed inset-0 bg-[#0d061f]/50 backdrop-blur-sm transition-opacity"
        onClick={onClose}
        aria-hidden="true"
      />

      <aside className="glass-drawer relative z-10 flex h-full w-full max-w-xl flex-col overflow-hidden">
        <div className="flex items-start justify-between gap-4 border-b border-violet-200/12 px-6 py-5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs text-violet-300/75">
              <span className={`inline-flex items-center gap-1.5 font-semibold ${sev.textClass}`}>
                <span className={`h-2 w-2 rounded-[2px] ${sev.dotClass}`} />
                {sev.label}
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">Finding #{finding.id}</span>
              {finding.added && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">{finding.added}</span>
                </>
              )}
            </div>
            <h2
              id="drawer-finding-title"
              className="mt-2 text-lg font-bold leading-snug text-violet-50"
            >
              {finding.title}
            </h2>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="關閉詳情抽屜"
            className="glass-chip-btn shrink-0 rounded-lg p-2 text-violet-100 transition-all hover:text-white cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-6 overflow-y-auto px-6 py-6">
          <section>
            <h3 className="text-xs font-semibold text-violet-300/75">說明與風險脈絡</h3>
            <p className="mt-2 text-sm leading-relaxed text-violet-100/90">
              {finding.detail || "此發現尚未補充詳細文字說明。"}
            </p>
          </section>

          <section>
            <h3 className="text-xs font-semibold text-violet-300/75">
              佐證與記錄（敏感資料已遮蔽）
            </h3>
            {finding.evidence ? (
              <pre className="mt-2 overflow-x-auto rounded-xl border border-white/15 bg-black/25 p-4 font-mono text-xs leading-relaxed text-violet-50 whitespace-pre-wrap break-words backdrop-blur-md">
                {finding.evidence}
              </pre>
            ) : (
              <p className="mt-2 text-sm text-violet-300/60">未附加證據摘要。</p>
            )}
          </section>

          {finding.host && (
            <section className="rounded-xl border border-white/18 bg-white/[0.07] p-4 backdrop-blur-md">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-xs text-violet-300/70">影響主機</div>
                  <div className="mt-1 flex flex-wrap items-baseline gap-2">
                    <span className="font-mono text-base font-bold text-violet-50">
                      {finding.host}
                    </span>
                    {host?.hostnames[0] && (
                      <span className="text-xs text-violet-200/75">
                        {host.hostnames.join(", ")}
                      </span>
                    )}
                  </div>
                </div>

                {host && (
                  <button
                    type="button"
                    onClick={() => onInspectHost(host.ip)}
                    className="glass-chip-btn-active inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-1.5 text-xs font-semibold text-white transition-all cursor-pointer"
                  >
                    <span>檢視主機詳情</span>
                    <ArrowUpRight className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>

              {host && (
                <div className="mt-4 space-y-3 border-t border-violet-300/10 pt-3 text-xs text-violet-200/80">
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                    <span>作業系統：{host.os || "未知"}</span>
                    <span>
                      狀態：
                      <strong className={host.owned ? "text-teal-300" : "text-violet-300/75"}>
                        {host.owned ? "已取得可用憑證" : "尚未取得存取"}
                      </strong>
                    </span>
                    <span className="font-mono tabular-nums">
                      枚舉進度 {host.checksDone}/{host.checksTotal} ({host.checksPct}%)
                    </span>
                  </div>

                  {host.services.length > 0 && (
                    <div>
                      <div className="mb-1.5 text-violet-300/70">開放服務</div>
                      <div className="flex flex-wrap gap-2">
                        {host.services.map((s) => (
                          <span
                            key={s.key}
                            className="font-mono text-violet-100/90"
                          >
                            {s.key} {s.name}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {relatedCreds.length > 0 && (
                    <div>
                      <div className="mb-1.5 text-violet-300/70">
                        此主機可用憑證（已遮蔽）
                      </div>
                      <ul className="space-y-1 font-mono text-xs text-violet-100/90">
                        {relatedCreds.map((c) => (
                          <li key={c.id}>
                            #{c.id} {c.who} ({c.kind}) — {c.secret}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}
            </section>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-violet-200/12 px-6 py-3.5 text-xs text-violet-300/65">
          <span className="inline-flex items-center gap-1.5">
            <ShieldAlert className="h-3.5 w-3.5 text-violet-300/70" />
            唯讀詳情 · 按 Esc 可關閉
          </span>
          <button
            type="button"
            onClick={onClose}
            className="glass-chip-btn rounded-lg px-3 py-1.5 text-xs font-medium text-violet-50 cursor-pointer"
          >
            關閉
          </button>
        </div>
      </aside>
    </div>
  );
}
