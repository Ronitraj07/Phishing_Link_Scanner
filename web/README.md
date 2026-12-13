# SecScan web

Next.js app. Tools: phishing, headers, dns.

## Run locally

```bash
cd web
npm install
cp .env.example .env.local
npm run dev
```

## Deploy (Vercel)

- Root Directory: `web`
- Framework: Next.js
- Environment variables: `ENGINE_URL` (the engine's public address), `ENGINE_SHARED_SECRET` (same value as the engine), optional `NEXT_PUBLIC_TURNSTILE_SITE_KEY`.
