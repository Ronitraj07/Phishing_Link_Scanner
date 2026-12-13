import Link from "next/link";
import { ArrowRight } from "lucide-react";
import { TOOLS } from "@/lib/tools";

export default function Home() {
  return (
    <div className="mx-auto max-w-4xl">
      <p className="label-mono mb-4 text-cyan">Passive scanning suite</p>
      <h1 className="text-4xl font-extrabold tracking-tight md:text-6xl">
        Check it before <span className="bg-gradient-to-r from-cyan to-violet bg-clip-text text-transparent">you trust it.</span>
      </h1>
      <p className="mt-5 max-w-2xl text-lg text-muted">Five small security tools with one explainable risk score. Everything is passive and for educational use only.</p>

      <ul className="mt-10 grid gap-4 sm:grid-cols-2">
        {TOOLS.map((t) => (
          <li key={t.slug}>
            <Link href={`/${t.slug}`} className="card gradient-border group block h-full p-5 transition-transform hover:-translate-y-1">
              <t.icon className="mb-3 h-6 w-6 text-cyan" aria-hidden />
              <h2 className="font-semibold">{t.name}</h2>
              <p className="mt-1 text-sm text-muted">{t.blurb}</p>
              <span className="mt-4 inline-flex items-center gap-1 text-sm text-cyan">
                {t.status === "preview" ? "Open preview" : "Planned"} <ArrowRight className="h-4 w-4 transition-transform group-hover:translate-x-1" aria-hidden />
              </span>
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}
