export type Provider = "surfshark" | "nordvpn" | "nordvpn_wg";
export type ProxyStatus = "queued" | "pending" | "ready" | "failed";

export type Source = {
  id: string;
  provider: Provider;
  name: string;
  fingerprint: string;
  created_at: string;
  proxies: number;
};

export type ProxyItem = {
  id: string;
  source_id: string;
  source_name: string;
  provider: Provider;
  name: string;
  server: string;
  endpoint: string;
  country: string;
  city: string;
  host: string;
  port: number;
  username: string;
  password: string;
  status: ProxyStatus;
  exit_ip: string | null;
  latency_ms: number | null;
  error: string | null;
  checked_at: string | null;
  activate_at: string | null;
  created_at: string;
};

export type Country = { name: string; servers: number; available: number; virtual: boolean };
export type Countries = {
  provider: Provider;
  catalog_date: string | null;
  catalog_source: "surfshark" | "gluetun" | "nordvpn" | "builtin" | null;
  countries: Country[];
};

export type Status = {
  mihomo_ready: boolean;
  mihomo_error: string | null;
  proxy_host: string;
  port_range: [number, number];
  surfshark_catalog: boolean;
};

export type EventKind = "moved" | "down" | "recovered" | "ip_changed" | "outage" | "outage_over";
export type ProxyEvent = {
  id: string;
  created_at: string;
  kind: EventKind;
  proxy_id: string | null;
  proxy_name: string;
  data: Record<string, string | number | null>;
  read: boolean;
};
export type Events = { events: ProxyEvent[]; unread: number };

export class ApiError extends Error {
  constructor(
    message: string,
    public status: number,
  ) {
    super(message);
  }
}

export async function api<T>(path: string, init?: { method?: string; body?: unknown }): Promise<T> {
  const response = await fetch(`/api/backend/${path}`, {
    method: init?.method ?? "GET",
    headers: init?.body !== undefined ? { "Content-Type": "application/json" } : undefined,
    body: init?.body !== undefined ? JSON.stringify(init.body) : undefined,
    cache: "no-store",
  });
  if (response.status === 401) {
    window.location.href = "/login";
    throw new ApiError("Сесія завершилась", 401);
  }
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    const detail =
      typeof data.detail === "string"
        ? data.detail
        : Array.isArray(data.detail)
          ? data.detail.map((d: { msg?: string }) => d.msg).join("; ")
          : `HTTP ${response.status}`;
    throw new ApiError(detail, response.status);
  }
  if (response.status === 204) return undefined as T;
  const type = response.headers.get("content-type") ?? "";
  return (type.includes("application/json") ? response.json() : response.text()) as Promise<T>;
}

export const PROVIDER_LABEL: Record<Provider, string> = {
  surfshark: "Surfshark",
  nordvpn: "NordVPN",
  nordvpn_wg: "NordVPN WG",
};

export function proxyUrl(p: ProxyItem, scheme: "socks5" | "http"): string {
  return `${scheme}://${p.username}:${p.password}@${p.host}:${p.port}`;
}
