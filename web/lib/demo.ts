import type { Evidence } from "./types";

/** Sample data for the design preview only. */
export const DEMO_TARGET = "http://paypa1-secure-login.example.test/verify";

export const DEMO_EVIDENCE: Evidence[] = [
  { id: "https", label: "Uses HTTPS", status: "fail", weight: 15, detail: "The URL uses http://. Credentials sent to it would travel unencrypted." },
  { id: "typosquat", label: "Brand look-alike", status: "fail", weight: 30, detail: "'paypa1' is one character away from 'paypal' (digit 1 in place of letter l)." },
  { id: "keywords", label: "Credential keywords in host", status: "warn", weight: 12, detail: "Host contains 'secure' and 'login', common in phishing hostnames." },
  { id: "tld", label: "Top-level domain", status: "pass", weight: 0, detail: "'.test' is not on the suspicious TLD list." },
  { id: "length", label: "URL length", status: "pass", weight: 0, detail: "46 characters, within the normal range." },
  { id: "age", label: "Domain age", status: "info", weight: 0, detail: "Not checked in the preview. RDAP lookup arrives in phase 2." },
];
