import { Fish, Mail, FileSearch, ShieldCheck, KeyRound, type LucideIcon } from "lucide-react";

export interface Tool {
  slug: string;
  name: string;
  blurb: string;
  icon: LucideIcon;
  status: "preview" | "planned";
}

export const TOOLS: Tool[] = [
  { slug: "phishing", name: "Phishing URL scanner", blurb: "Lexical, redirect, domain age, TLS and reputation checks with an explainable score.", icon: Fish, status: "preview" },
  { slug: "email", name: "Email header analyzer", blurb: "SPF, DKIM and DMARC alignment, hop path, reply-to mismatches.", icon: Mail, status: "planned" },
  { slug: "file", name: "File hash scanner", blurb: "SHA-256 in your browser, then a reputation lookup. Files never leave your device.", icon: FileSearch, status: "planned" },
  { slug: "audit", name: "Website security audit", blurb: "Security headers, TLS, cookies, exposed files and tech fingerprinting.", icon: ShieldCheck, status: "planned" },
  { slug: "extras", name: "Extras", blurb: "Password breach check, DNS/WHOIS/IP lookup and QR phishing decoder.", icon: KeyRound, status: "planned" },
];
