import { NextResponse } from "next/server";
import { SESSION_COOKIE, API_TIMEOUT_MS, backendUrl, secureCookies } from "@/lib/session";

export async function POST(request: Request) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ detail: "Invalid request" }, { status: 400 });
  }
  let response: Response;
  try {
    response = await fetch(`${backendUrl()}/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      cache: "no-store",
      signal: AbortSignal.timeout(API_TIMEOUT_MS),
    });
  } catch (error) {
    const timedOut = error instanceof DOMException && error.name === "TimeoutError";
    return NextResponse.json(
      { detail: timedOut ? "API did not respond in time" : "API is unavailable" },
      { status: timedOut ? 504 : 502 },
    );
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    return NextResponse.json(
      { detail: data.detail ?? "Login failed" },
      { status: response.status },
    );
  }
  const result = NextResponse.json({ ok: true });
  result.cookies.set(SESSION_COOKIE, data.token, {
    httpOnly: true,
    secure: secureCookies(),
    sameSite: "strict",
    path: "/",
    maxAge: data.expires_in,
  });
  return result;
}
