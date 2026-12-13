const embedOrigins = (process.env.EMBED_ALLOWED_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);

/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  async headers() {
    const common = [
      { key: "X-Content-Type-Options", value: "nosniff" },
      { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
    ];
    return [
      // Normal pages cannot be framed by other sites.
      { source: "/((?!embed).*)", headers: [...common, { key: "Content-Security-Policy", value: "frame-ancestors 'self'" }] },
      // /embed can be framed only by origins listed in EMBED_ALLOWED_ORIGINS.
      { source: "/embed/:path*", headers: [...common, { key: "Content-Security-Policy", value: `frame-ancestors 'self' ${embedOrigins.join(" ")}`.trim() }] },
    ];
  },
};

export default nextConfig;
