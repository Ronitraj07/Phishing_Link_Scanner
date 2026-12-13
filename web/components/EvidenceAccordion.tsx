"use client";

import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { ChevronDown } from "lucide-react";
import { useId, useState } from "react";
import type { Evidence } from "@/lib/types";
import { cn } from "@/lib/utils";
import { StatusIcon } from "./SeverityBadge";

export function EvidenceAccordion({ items }: { items: Evidence[] }) {
  const [open, setOpen] = useState<string | null>(null);
  const base = useId();
  const reduce = useReducedMotion();

  if (!items.length) {
    return <p className="rounded-xl border border-dashed border-line p-6 text-center text-sm text-muted">No evidence yet. Run a scan to see why each check passed or failed.</p>;
  }

  return (
    <ul className="divide-y divide-line/60 overflow-hidden rounded-xl border border-line/70">
      {items.map((e) => {
        const isOpen = open === e.id;
        const panelId = `${base}-${e.id}`;
        return (
          <li key={e.id} className="bg-surface/60">
            <h3>
              <button type="button" aria-expanded={isOpen} aria-controls={panelId} onClick={() => setOpen(isOpen ? null : e.id)}
                className="flex w-full items-center gap-4 px-4 py-3.5 text-left transition-colors hover:bg-elevated/70">
                <span className="min-w-0 flex-1 text-sm font-medium">{e.label}</span>
                <StatusIcon status={e.status} />
                {e.weight > 0 && <span className="font-mono text-xs text-muted">+{e.weight}</span>}
                <ChevronDown className={cn("h-4 w-4 text-muted transition-transform", isOpen && "rotate-180")} aria-hidden />
              </button>
            </h3>
            <AnimatePresence initial={false}>
              {isOpen && (
                <motion.div id={panelId} role="region" aria-label={e.label}
                  initial={reduce ? false : { height: 0, opacity: 0 }} animate={{ height: "auto", opacity: 1 }} exit={reduce ? { opacity: 0 } : { height: 0, opacity: 0 }}
                  transition={{ duration: reduce ? 0 : 0.22 }} className="overflow-hidden">
                  <p className="px-4 pb-4 font-mono text-[13px] leading-relaxed text-muted">{e.detail}</p>
                </motion.div>
              )}
            </AnimatePresence>
          </li>
        );
      })}
    </ul>
  );
}
