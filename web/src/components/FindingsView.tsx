import { ChevronRight, RotateCcw } from "lucide-react";
import type { FindingItem } from "../types";
import { SEV_META } from "./severity";

interface FindingsViewProps {
  findings: FindingItem[];
  totalFindings: number;
  hasFilter: boolean;
  onOpenFinding: (finding: FindingItem) => void;
  onResetFilters: () => void;
}

export function FindingsView({
  findings,
  totalFindings,
  hasFilter,
  onOpenFinding,
  onResetFilters,
}: FindingsViewProps) {
  return (
    <section className="glass-panel overflow-hidden rounded-2xl">
      <div className="flex flex-wrap items-baseline justify-between gap-3 border-b border-violet-200/12 px-6 py-4">
        <div>
          <h2 className="text-base font-bold tracking-tight text-violet-50">
            安全發現清單（Findings）
          </h2>
          <p className="mt-0.5 text-xs text-violet-300/65">
            點擊任一列可開啟右側詳情抽屜，檢視完整說明、已遮蔽證據與主機關聯脈絡。
          </p>
        </div>
        <span className="font-mono text-xs tabular-nums text-violet-200/80">
          顯示 {findings.length} / {totalFindings} 筆
        </span>
      </div>

      {findings.length > 0 ? (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-white/12 bg-white/[0.06] text-xs font-semibold text-violet-200/85">
                <th className="w-36 px-6 py-3 whitespace-nowrap">嚴重度</th>
                <th className="px-4 py-3">標題與摘要</th>
                <th className="w-40 px-4 py-3 whitespace-nowrap">主機</th>
                <th className="w-12 px-4 py-3 text-right" aria-label="詳情" />
              </tr>
            </thead>
            <tbody className="divide-y divide-violet-200/8">
              {findings.map((f) => {
                const meta = SEV_META[f.severity];
                return (
                  <tr
                    key={f.id}
                    onClick={() => onOpenFinding(f)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        onOpenFinding(f);
                      }
                    }}
                    tabIndex={0}
                    className="group cursor-pointer transition-colors hover:bg-white/[0.08] focus-visible:bg-white/[0.12] focus-visible:outline-none"
                  >
                    <td className="px-6 py-4 align-top whitespace-nowrap">
                      <span
                        className={`inline-flex items-center gap-2 text-xs font-semibold ${meta.textClass}`}
                      >
                        <span className={`h-2 w-2 rounded-[2px] ${meta.dotClass}`} />
                        {meta.label}
                      </span>
                    </td>
                    <td className="px-4 py-4 align-top">
                      <div className="font-semibold text-violet-50 group-hover:text-white">
                        {f.title}
                      </div>
                      {f.detail && (
                        <p className="mt-1 line-clamp-2 text-xs leading-relaxed text-violet-200/70">
                          {f.detail}
                        </p>
                      )}
                    </td>
                    <td className="px-4 py-4 align-top whitespace-nowrap">
                      <code className="rounded border border-white/15 bg-white/[0.08] px-2 py-0.5 font-mono text-xs text-violet-50">
                        {f.host || "-"}
                      </code>
                    </td>
                    <td className="px-4 py-4 align-top text-right">
                      <ChevronRight className="inline h-4 w-4 text-violet-300/45 transition-transform group-hover:translate-x-0.5 group-hover:text-violet-100" />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="px-6 py-14 text-center">
          <p className="text-sm text-violet-200/75">
            {hasFilter
              ? "目前的搜尋、主機或嚴重度篩選條件下沒有符合的 Finding。"
              : "此案件尚未記錄任何 Finding。"}
          </p>
          {hasFilter && (
            <button
              type="button"
              onClick={onResetFilters}
              className="glass-chip-btn-active mt-4 inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold text-white transition-all cursor-pointer"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>重設全部篩選</span>
            </button>
          )}
        </div>
      )}
    </section>
  );
}
