import type { Config } from "tailwindcss";

const v = (name: string) => `rgb(var(--${name}) / <alpha-value>)`;

const config: Config = {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}", "./lib/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        bg: v("bg"),
        surface: v("surface"),
        elevated: v("elevated"),
        line: v("line"),
        fg: v("fg"),
        muted: v("muted"),
        cyan: v("cyan"),
        violet: v("violet"),
        ok: v("ok"),
        warn: v("warn"),
        danger: v("danger"),
        "on-accent": v("on-accent"),
      },
      fontFamily: {
        sans: ["var(--font-inter)", "system-ui", "sans-serif"],
        mono: ["var(--font-mono)", "ui-monospace", "monospace"],
      },
      borderRadius: { xl: "14px", "2xl": "20px" },
      boxShadow: {
        glow: "0 0 0 1px rgb(var(--cyan) / .25), 0 10px 40px -12px rgb(var(--cyan) / .35)",
      },
    },
  },
  plugins: [],
};

export default config;
