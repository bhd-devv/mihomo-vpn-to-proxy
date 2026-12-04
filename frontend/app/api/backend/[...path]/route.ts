import { cookies } from "next/headers";
import { NextResponse, type NextRequest } from "next/server";
import { API_TIMEOUT_MS, SESSION_COOKIE, backendUrl } from "@/lib/session";

export const dynamic = "force-dynamic";

async function forward(
  request: NextRequest,
  { params }: { params: Promise<{ path: string[] }> },
) {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  if (!token) {
    return NextResponse.json({ detail: "Not authenticated" }, { status: 401 });
  }
  const { path } = await params;
  const url = `${backendUrl()}/api/${path.map(encodeURIComponent).join("/")}${request.nextUrl.search}`;
  const headers: Record<string, string> = { Authorization: `Bearer ${token}` };
  const contentType = request.headers.get("content-type");
  if (contentType) headers["Content-Type"] = contentType;
  let response: Response;
  try {
    response = await fetch(url, {
      method: request.method,
      headers,
      body: ["GET", "HEAD"].includes(request.method) ? undefined : await request.text(),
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
  const result = new NextResponse(response.status === 204 ? null : await response.arrayBuffer(), {
    status: response.status,
    headers: {
      "Content-Type": response.headers.get("content-type") ?? "application/json",
      "Cache-Control": "no-store",
    },
  });
  if (response.status === 401) result.cookies.delete(SESSION_COOKIE);
  return result;
}

export { forward as GET, forward as POST, forward as PATCH, forward as DELETE };
