import { NextRequest, NextResponse } from "next/server";

export async function GET(req: NextRequest) {
  const q = req.nextUrl.searchParams.get("q") || "";
  const redirect = req.nextUrl.searchParams.get("redirect");

  if (redirect && /^https?:\/\//i.test(redirect)) {
    return new NextResponse(null, {
      status: 302,
      headers: {
        Location: redirect,
      },
    });
  }

  // Intentionally reflect query without escaping for ZAP reflected XSS scanner testing
  const html = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><title>Search Results</title></head>
<body>
  <h1>Catalog Search</h1>
  <p>Showing results for: ${q}</p>
  <form method="GET" action="/api/demo-target/search">
    <input type="text" name="q" value="${q.replace(/"/g, "&quot;")}" />
    <button type="submit">Search</button>
  </form>
  <a href="/api/demo-target/products?category=books">Browse Books</a>
</body>
</html>`;

  return new NextResponse(html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "X-Powered-By": "Next.js/15.3 DemoTarget",
    },
  });
}
