import { RefreshCw } from "lucide-react";
import type { ViewId } from "../types";

interface TopNavProps {
  activeView: ViewId;
  onSelectView: (view: ViewId) => void;
  onRefresh: () => void;
  refreshing: boolean;
}

const NAV_ITEMS: { id: ViewId; label: string }[] = [
  { id: "overview", label: "總覽" },
  { id: "findings", label: "安全發現" },
  { id: "hosts", label: "主機與服務" },
  { id: "access", label: "憑證與橫向" },
  { id: "timeline", label: "進度與時間線" },
];

export function TopNav({ activeView, onSelectView, onRefresh, refreshing }: TopNavProps) {
  return (
    <header className="glass-nav sticky top-0 z-30">
      <div className="mx-auto flex max-w-[1280px] items-center justify-between gap-8 px-6 py-3.5">
        <button
          type="button"
          onClick={() => onSelectView("overview")}
          className="shrink-0 whitespace-nowrap text-lg font-bold tracking-tight text-violet-50 transition-colors hover:text-violet-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-violet-400 cursor-pointer"
        >
          Foothold
        </button>

        <nav
          className="flex items-center gap-6 overflow-x-auto"
          aria-label="看板視圖導覽"
        >
          {NAV_ITEMS.map((item) => {
            const isActive = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectView(item.id)}
                className={`shrink-0 whitespace-nowrap border-b-2 py-1 text-sm font-medium transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-violet-400 ${
                  isActive
                    ? "border-violet-400 text-violet-50"
                    : "border-transparent text-violet-200/70 hover:border-violet-400/40 hover:text-violet-100"
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="shrink-0">
          <button
            type="button"
            onClick={onRefresh}
            disabled={refreshing}
            className="glass-chip-btn inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-lg px-3.5 py-1.5 text-xs font-semibold text-violet-50 transition-all disabled:opacity-60 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-violet-300"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
            <span>更新資料</span>
          </button>
        </div>
      </div>
    </header>
  );
}
