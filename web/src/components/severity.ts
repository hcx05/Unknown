import type { Severity } from "../types";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEV_META: Record<
  Severity,
  {
    zh: string;
    en: string;
    label: string;
    textClass: string;
    barClass: string;
    dotClass: string;
    surfaceClass: string;
  }
> = {
  critical: {
    zh: "嚴重",
    en: "Critical",
    label: "嚴重 Critical",
    textClass: "text-fuchsia-300",
    barClass: "bg-fuchsia-400",
    dotClass: "bg-fuchsia-400",
    surfaceClass: "bg-fuchsia-500/12 border-fuchsia-400/25",
  },
  high: {
    zh: "高",
    en: "High",
    label: "高 High",
    textClass: "text-rose-300",
    barClass: "bg-rose-400",
    dotClass: "bg-rose-400",
    surfaceClass: "bg-rose-500/12 border-rose-400/25",
  },
  medium: {
    zh: "中",
    en: "Medium",
    label: "中 Medium",
    textClass: "text-amber-300",
    barClass: "bg-amber-400",
    dotClass: "bg-amber-400",
    surfaceClass: "bg-amber-500/12 border-amber-400/25",
  },
  low: {
    zh: "低",
    en: "Low",
    label: "低 Low",
    textClass: "text-sky-300",
    barClass: "bg-sky-400",
    dotClass: "bg-sky-400",
    surfaceClass: "bg-sky-500/12 border-sky-400/25",
  },
  info: {
    zh: "資訊",
    en: "Info",
    label: "資訊 Info",
    textClass: "text-slate-300",
    barClass: "bg-slate-400",
    dotClass: "bg-slate-400",
    surfaceClass: "bg-slate-400/10 border-slate-400/20",
  },
};
