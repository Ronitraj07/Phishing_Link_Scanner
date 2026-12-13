"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { ShieldHalf } from "lucide-react";
import type { ReactNode } from "react";
import { TOOLS } from "@/lib/tools";
import { cn } from "@/lib/utils";
import { ThemeToggle } from "./ThemeToggle";

export function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();

  return (
    <div className="relative min-h-screen">
      <div className="bg-grid pointer-events-none absolute inset-x-0 top-0 h-[520px]" aria-hidden />
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-3 focus:top-3 focus:z-50 focus:rounded-lg focus:bg-cyan focus:px-3 focus:py-2 focus:text-on-accent">
        Skip to content
      </a>

      <header className="sticky top-0 z-30 border-b border-line/60 bg-bg/80 backdrop-blur-md md:hidden">
        <div className="flex items-center justify-between px-4 py-3">
          <Link href="/" className="flex items-center gap-2 font-bold">
            <ShieldHalf className="h-5 w-5 text-cyan" aria-hidden /> SecScan
          </Link>
          <ThemeToggle />
        </div>
        <nav aria-label="Tools" className="flex gap-1 overflow-x-auto px-3 pb-2">
          {TOOLS.map((t) => (
            <Link key={t.slug} href={`/${t.slug}`} aria-current={pathname === `/${t.slug}` ? "page" : undefined}
              className={cn("whitespace-nowrap rounded-lg px-3 py-1.5 text-sm", pathname === `/${t.slug}` ? "bg-cyan/15 text-cyan" : "text-muted hover:text-fg")}>
              {t.name.split(" ")[0]}
            </Link>
          ))}
        </nav>
      </header>

      <div className="mx-auto flex max-w-7xl">
        <aside className="sticky top-0 hidden h-screen w-64 shrink-0 flex-col border-r border-line/60 p-5 md:flex">
          <Link href="/" className="mb-8 flex items-center gap-2.5 text-lg font-bold">
            <span className="grid h-9 w-9 place-items-center rounded-xl bg-gradient-to-br from-cyan to-violet text-on-accent"><ShieldHalf className="h-5 w-5" aria-hidden /></span>
            SecScan
          </Link>
          <nav aria-label="Tools" className="flex flex-1 flex-col gap-1">
            <span className="label-mono mb-2">Tools</span>
            {TOOLS.map((t) => {
              const active = pathname === `/${t.slug}`;
              return (
                <Link key={t.slug} href={`/${t.slug}`} aria-current={active ? "page" : undefined}
                  className={cn("flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm transition-colors", active ? "bg-cyan/12 text-cyan" : "text-muted hover:bg-elevated hover:text-fg")}>
                  <t.icon className="h-4 w-4" aria-hidden />
                  <span className="flex-1">{t.name}</span>
                  {t.status === "planned" && <span className="rounded-md border border-line px-1.5 py-0.5 font-mono text-[10px] text-muted">soon</span>}
                </Link>
              );
            })}
          </nav>
          <div className="flex items-center justify-between">
            <p className="text-xs text-muted">Educational use only</p>
            <ThemeToggle />
          </div>
        </aside>

        <main id="main" className="relative min-w-0 flex-1 px-4 py-8 md:px-10 md:py-12">{children}</main>
      </div>
    </div>
  );
}
