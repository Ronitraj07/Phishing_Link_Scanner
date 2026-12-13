import { CheckCircle2, AlertTriangle, ShieldAlert, Info } from "lucide-react";
import { cn } from "@/lib/utils";
import { VERDICT_LABEL, type CheckStatus, type Verdict } from "@/lib/types";

const VERDICT_STYLE: Record<Verdict, string> = {
  safe: "border-ok/40 bg-ok/12 text-ok",
  suspicious: "border-warn/40 bg-warn/12 text-warn",
  malicious: "border-danger/40 bg-danger/12 text-danger",
};
const VERDICT_ICON = { safe: CheckCircle2, suspicious: AlertTriangle, malicious: ShieldAlert };

/** Icon plus text, so meaning never depends on colour alone. `label` overrides the generic wording; `inconclusive` shows a neutral badge. */
export function VerdictBadge({ verdict, label, inconclusive, className }: { verdict: Verdict; label?: string; inconclusive?: boolean; className?: string }) {
  const Icon = inconclusive ? Info : VERDICT_ICON[verdict];
  const style = inconclusive ? "border-muted/40 bg-muted/10 text-muted" : VERDICT_STYLE[verdict];
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-sm font-semibold", style, className)}>
      <Icon className="h-4 w-4" aria-hidden /> {label ?? VERDICT_LABEL[verdict]}
    </span>
  );
}

const STATUS_STYLE: Record<CheckStatus, string> = {
  pass: "text-ok",
  warn: "text-warn",
  fail: "text-danger",
  info: "text-muted",
};
const STATUS_ICON = { pass: CheckCircle2, warn: AlertTriangle, fail: ShieldAlert, info: Info };
const STATUS_LABEL: Record<CheckStatus, string> = { pass: "Passed", warn: "Warning", fail: "Failed", info: "Info" };

export function StatusIcon({ status }: { status: CheckStatus }) {
  const Icon = STATUS_ICON[status];
  return (
    <span className={cn("inline-flex items-center gap-1.5 text-sm font-medium", STATUS_STYLE[status])}>
      <Icon className="h-4 w-4" aria-hidden /> {STATUS_LABEL[status]}
    </span>
  );
}
