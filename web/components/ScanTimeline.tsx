import { Check, Loader2, Circle } from "lucide-react";
import { cn } from "@/lib/utils";

export type StepState = "done" | "active" | "pending";
export interface Step { label: string; state: StepState }

/** Progress timeline shown while a scan runs. */
export function ScanTimeline({ steps }: { steps: Step[] }) {
  return (
    <ol aria-label="Scan progress" className="space-y-3">
      {steps.map((s) => (
        <li key={s.label} className="flex items-center gap-3 text-sm" aria-current={s.state === "active" ? "step" : undefined}>
          <span className={cn("grid h-6 w-6 place-items-center rounded-full border", s.state === "done" && "border-ok bg-ok/15 text-ok", s.state === "active" && "border-cyan text-cyan", s.state === "pending" && "border-line text-muted")}>
            {s.state === "done" ? <Check className="h-3.5 w-3.5" aria-hidden /> : s.state === "active" ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> : <Circle className="h-2.5 w-2.5" aria-hidden />}
          </span>
          <span className={cn(s.state === "pending" ? "text-muted" : "text-fg")}>{s.label}</span>
        </li>
      ))}
    </ol>
  );
}
