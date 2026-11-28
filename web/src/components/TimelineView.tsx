import type { SuggestionItem, TimelineEvent } from "../types";

interface TimelineViewProps {
  gaps: string[];
  suggestions: SuggestionItem[];
  timeline: TimelineEvent[];
}

export function TimelineView({ gaps, suggestions, timeline }: TimelineViewProps) {
  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
      {/* Left: Next Steps & Gaps */}
      <section className="glass-panel rounded-2xl p-6">
        <div className="flex items-baseline justify-between gap-3 border-b border-violet-200/10 pb-3">
          <h2 className="text-base font-bold tracking-tight text-violet-50">
            下一步建議與檢核缺口
          </h2>
          <span className="font-mono text-xs tabular-nums text-violet-300/70">
            {suggestions.length} 條建議
          </span>
        </div>

        {gaps.length > 0 || suggestions.length > 0 ? (
          <ul className="mt-4 space-y-3 text-xs leading-relaxed">
            {gaps.map((g, idx) => (
              <li
                key={`gap-${idx}`}
                className="rounded-xl border border-amber-400/20 bg-amber-500/8 px-3.5 py-2.5 text-amber-200"
              >
                檢核提醒：{g}
              </li>
            ))}
            {suggestions.map((s, idx) => (
              <li
                key={`${s.host}-${s.service}-${s.topicId}-${idx}`}
                className="border-b border-violet-200/8 pb-3 last:border-b-0 last:pb-0 text-violet-100/90"
              >
                <div className="flex flex-wrap items-baseline gap-2">
                  <code className="font-mono text-violet-200">{s.host}</code>
                  <span className="font-semibold text-violet-50">{s.service}</span>
                </div>
                <p className="mt-1 text-violet-200/80">{s.text}</p>
                {s.note && (
                  <div className="mt-1 font-mono text-[11px] text-violet-300/70">
                    筆記參考：{s.note}
                  </div>
                )}
              </li>
            ))}
          </ul>
        ) : (
          <p className="py-10 text-center text-sm text-violet-300/65">
            目前篩選條件下沒有待辦建議。
          </p>
        )}
      </section>

      {/* Right: Activity Timeline */}
      <section className="glass-panel rounded-2xl p-6">
        <div className="flex items-baseline justify-between gap-3 border-b border-violet-200/10 pb-3">
          <h2 className="text-base font-bold tracking-tight text-violet-50">
            活動時間線
          </h2>
          <span className="font-mono text-xs tabular-nums text-violet-300/70">
            最近 {timeline.length} 筆
          </span>
        </div>

        {timeline.length > 0 ? (
          <ol className="mt-4 space-y-3 text-xs">
            {timeline.map((ev, idx) => (
              <li
                key={`${ev.at}-${idx}`}
                className="border-b border-violet-200/8 pb-3 last:border-b-0 last:pb-0"
              >
                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-violet-300/65 tabular-nums">
                  <span>{ev.timeLabel}</span>
                  <span aria-hidden="true">·</span>
                  <span>{ev.kind}</span>
                  {ev.host && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="text-violet-200">{ev.host}</span>
                    </>
                  )}
                </div>
                <p className="mt-1 leading-relaxed text-violet-100/90">{ev.text}</p>
              </li>
            ))}
          </ol>
        ) : (
          <p className="py-10 text-center text-sm text-violet-300/65">
            目前篩選條件下尚無時間線事件。
          </p>
        )}
      </section>
    </div>
  );
}
