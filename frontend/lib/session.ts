export const SESSION_COOKIE = "vpn_session";

export function backendUrl(): string {
  return (process.env.API_URL ?? "http://api:8000").replace(/\/$/, "");
}

export function secureCookies(): boolean {
  return process.env.COOKIE_SECURE !== "false";
}
