import type { NextRequest } from "next/server";

// Runtime proxy: the browser talks to /api/* on the dashboard origin and this handler
// forwards to the FastAPI service. BACKEND_URL is read at request time, so the same
// image works in Docker (http://backend:8000) and locally (http://localhost:8000).
export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const HOP_BY_HOP = ["host", "connection", "content-length", "transfer-encoding", "keep-alive", "upgrade"];

async function proxy(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  const { path } = await ctx.params;
  const backend = (process.env.BACKEND_URL || "http://localhost:8000").replace(/\/$/, "");
  const search = new URL(req.url).search;
  const target = `${backend}/api/${path.map(encodeURIComponent).join("/")}${search}`;

  const headers = new Headers(req.headers);
  HOP_BY_HOP.forEach((h) => headers.delete(h));

  const init: RequestInit = { method: req.method, headers, redirect: "manual", cache: "no-store" };
  if (req.method !== "GET" && req.method !== "HEAD") {
    init.body = await req.arrayBuffer();
  }

  let res: Response;
  try {
    res = await fetch(target, init);
  } catch {
    return Response.json({ detail: "backend is not reachable yet - is the API container running?" }, { status: 502 });
  }
  const out = new Headers(res.headers);
  ["content-encoding", "content-length", "transfer-encoding", "connection"].forEach((h) => out.delete(h));
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: out });
}

export const GET = proxy;
export const POST = proxy;
export const DELETE = proxy;
export const PUT = proxy;
export const PATCH = proxy;
