import { Fish, Mail, FileSearch, ShieldCheck, KeyRound, Server, Globe, type LucideIcon } from "lucide-react";

export interface Tool {
  slug: string;
  name: string;
  blurb: string;
  icon: LucideIcon;
  status: "preview" | "planned";
}

export const TOOLS: Tool[] = [
  { slug: "phishing", name: "Phishing URL scanner", blurb: "Lexical, redirect, domain age, TLS and reputation checks with an explainable score.", icon: Fish, status: "preview" },
  { slug: "headers", name: "Security headers audit", blurb: "Grades HSTS, CSP, clickjacking protection, nosniff, Referrer-Policy and Permissions-Policy.", icon: Server, status: "preview" },
  { slug: "dns", name: "DNS and email authentication", blurb: "Address and nameserver records, SPF, DMARC, DKIM, CAA and DNSSEC, graded A to F.", icon: Globe, status: "preview" },
  { slug: "email", name: "Email header analyzer", blurb: "SPF, DKIM and DMARC alignment, hop path, reply-to mismatches.", icon: Mail, status: "planned" },
  { slug: "file", name: "File hash scanner", blurb: "SHA-256 in your browser, then a reputation lookup. Files never leave your device.", icon: FileSearch, status: "planned" },
  { slug: "audit", name: "Website security audit", blurb: "TLS, cookies, exposed files and tech fingerprinting. Headers are covered by the headers audit.", icon: ShieldCheck, status: "planned" },
  { slug: "extras", name: "Extras", blurb: "Password breach check, WHOIS/IP lookup and QR phishing decoder.", icon: KeyRound, status: "planned" },
];
