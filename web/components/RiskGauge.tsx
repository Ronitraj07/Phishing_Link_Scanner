"use client";

import { motion, useReducedMotion } from "framer-motion";
import { VERDICT_LABEL, verdictFor } from "@/lib/types";

const COLOR = { safe: "rgb(var(--ok))", suspicious: "rgb(var(--warn))", malicious: "rgb(var(--danger))" } as const;

/** Animated radial gauge, score 0-100 where higher means riskier. */
export function RiskGauge({ score, size = 168, label }: { score: number; size?: number; label?: string }) {
  const reduce = useReducedMotion();
  const value = Math.max(0, Math.min(100, Math.round(score)));
  const verdict = verdictFor(value);
  const stroke = 12;
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const offset = c * (1 - value / 100);

  return (
    <div role="img" aria-label={`Risk score ${value} out of 100, verdict ${label ?? VERDICT_LABEL[verdict]}`} className="relative grid place-items-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90" aria-hidden>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="rgb(var(--line) / .6)" strokeWidth={stroke} />
        <motion.circle
          cx={size / 2} cy={size / 2} r={r} fill="none" stroke={COLOR[verdict]} strokeWidth={stroke} strokeLinecap="round"
          strokeDasharray={c}
          initial={{ strokeDashoffset: reduce ? offset : c }}
          animate={{ strokeDashoffset: offset }}
          transition={reduce ? { duration: 0 } : { duration: 1.1, ease: [0.2, 0.8, 0.2, 1] }}
          style={{ filter: `drop-shadow(0 0 8px ${COLOR[verdict]})` }}
        />
      </svg>
      <div className="absolute text-center">
        <div className="font-mono text-4xl font-bold tabular-nums">{value}</div>
        <div className="label-mono">risk / 100</div>
      </div>
    </div>
  );
}
