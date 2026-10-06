const keys = ["utm_source", "utm_medium", "utm_campaign", "ref"] as const;
const safeTag = (v: string) => v.replace(/[^a-zA-Z0-9 _.-]/g, "").slice(0, 80);
export function campaignContext(): Record<string, string> {
  const current: Record<string, string> = {};
  const query = new URLSearchParams(window.location.search);
  for (const key of keys) {
    const value = safeTag(query.get(key) || "");
    if (value) current[key] = value;
  }
  try {
    if (Object.keys(current).length)
      sessionStorage.setItem("wc-source", JSON.stringify(current));
    const saved = JSON.parse(sessionStorage.getItem("wc-source") || "{}");
    const result: Record<string, string> = {};
    for (const key of keys)
      if (typeof saved?.[key] === "string") result[key] = safeTag(saved[key]);
    return result;
  } catch {
    return current;
  }
}
// PII-free local event hook; no external analytics service is installed.
export function trackIntent(action: string, service?: string) {
  window.dispatchEvent(
    new CustomEvent("wc:engagement", {
      detail: { action, service, path: window.location.pathname },
    })
  );
}
