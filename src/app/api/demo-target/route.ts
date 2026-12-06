import { NextResponse } from "next/server";

export async function GET() {
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Demo Storefront - Security Test Target</title>
</head>
<body>
  <!-- TODO: Remove debug endpoint /api/demo-target/file?name=readme.txt before production -->
  <h1>Demo Storefront</h1>
  <nav>
    <a href="/api/demo-target/products?category=electronics">Products</a>
    <a href="/api/demo-target/search?q=laptop">Search</a>
    <a href="/api/demo-target/login">Login</a>
    <a href="/api/demo-target/profile">Profile</a>
    <a href="/api/demo-target/file?name=catalog.txt">Catalog Download</a>
  </nav>
  <form method="POST" action="/api/demo-target/login">
    <input type="text" name="username" value="demo" />
    <input type="password" name="password" value="demo123" />
    <button type="submit">Sign In</button>
  </form>
</body>
</html>`;

  return new NextResponse(html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "X-Powered-By": "Next.js/15.3 DemoTarget",
      "Set-Cookie": "zap_session=sess_8492a1f0; Path=/",
    },
  });
}
