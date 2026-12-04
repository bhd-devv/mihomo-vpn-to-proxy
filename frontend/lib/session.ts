export const SESSION_COOKIE = "vpn_session";

/** Fail an API call instead of hanging the page when the API cannot be reached. */
export const API_TIMEOUT_MS = 30_000;

export function backendUrl(): string {
  return (process.env.API_URL ?? "http://vpn-manager-api:8000").replace(/\/$/, "");
}

export function secureCookies(): boolean {
  return process.env.COOKIE_SECURE !== "false";
}
