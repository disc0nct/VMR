import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

const PUBLIC_PATHS = ["/login", "/_next", "/favicon.ico"];

// Next.js 16 "proxy" convention (replaces deprecated middleware.ts).
// Same login gate as before: vmr_token cookie required everywhere except PUBLIC_PATHS.
export function proxy(req: NextRequest) {
  const { pathname } = req.nextUrl;
  if (PUBLIC_PATHS.some(p => pathname === p || pathname.startsWith(p + "/") || pathname.startsWith("/_next/"))) {
    return NextResponse.next();
  }
  // Allow static assets
  if (pathname.match(/\.(svg|png|jpg|jpeg|gif|webp|ico|css|js|woff2?)$/)) {
    return NextResponse.next();
  }
  // Presence-only check BY DESIGN: this gate only routes anonymous traffic
  // to /login. Real JWT verification stays backend-side (every API route
  // verifies the vmr_token signature/se expiry itself) — trusting token
  // CONTENT here would duplicate that logic and drift from it.
  const token = req.cookies.get("vmr_token")?.value;
  if (!token) {
    const url = req.nextUrl.clone();
    // Preserve the FULL original target (pathname + query string) so deep
    // links like /devices?os=Linux survive login. Clear the cloned search
    // first — otherwise the original ?os=&q= params leak onto /login itself
    // alongside ?next=.
    const next = `${pathname}${req.nextUrl.search}`;
    url.pathname = "/login";
    url.search = "";
    url.searchParams.set("next", next);
    return NextResponse.redirect(url);
  }
  return NextResponse.next();
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
