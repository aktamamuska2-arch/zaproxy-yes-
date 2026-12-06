import { NextRequest, NextResponse } from "next/server";

export async function GET() {
  const html = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><title>Demo Login</title></head>
<body>
  <h2>Member Sign In</h2>
  <form method="POST" action="/api/demo-target/login">
    <label>Username <input type="text" name="username" /></label>
    <label>Password <input type="password" name="password" /></label>
    <button type="submit">Login</button>
  </form>
  <a href="/api/demo-target">Back to Home</a>
</body>
</html>`;

  return new NextResponse(html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "X-Powered-By": "Express/4.19-sim",
    },
  });
}

export async function POST(req: NextRequest) {
  const contentType = req.headers.get("content-type") || "";
  let username = "";
  let password = "";

  if (contentType.includes("application/json")) {
    try {
      const body = await req.json();
      username = String(body.username || "");
      password = String(body.password || "");
    } catch {
      // ignore
    }
  } else {
    const raw = await req.text();
    const params = new URLSearchParams(raw);
    username = params.get("username") || "";
    password = params.get("password") || "";
  }

  if (username.includes("'") || password.includes("'")) {
    return NextResponse.json(
      {
        error: "SQLITE_ERROR: near \"'\": syntax error in SELECT * FROM users WHERE username = '" + username + "'",
      },
      {
        status: 500,
        headers: { "X-Powered-By": "Express/4.19-sim" },
      }
    );
  }

  return NextResponse.json(
    {
      authenticated: username === "admin" || username === "demo",
      user: username || "guest",
      role: username === "admin" ? "administrator" : "customer",
    },
    {
      status: 200,
      headers: {
        "Set-Cookie": "JSESSIONID=9918273645abcdef; Path=/",
        "X-Powered-By": "Express/4.19-sim",
      },
    }
  );
}
