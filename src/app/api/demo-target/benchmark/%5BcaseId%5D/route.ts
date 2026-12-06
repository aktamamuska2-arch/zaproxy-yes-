import { NextRequest, NextResponse } from "next/server";

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ caseId: string }> }
) {
  const { caseId } = await context.params;
  const sp = req.nextUrl.searchParams;

  switch (caseId) {
    case "sqli-error-tp": {
      const id = sp.get("id") || "1";
      if (id.includes("'")) {
        return NextResponse.json(
          {
            error:
              "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near ''' at line 1",
          },
          { status: 500 }
        );
      }
      return NextResponse.json({ id, title: "Catalog Item #1" });
    }

    case "sqli-error-tn": {
      const id = sp.get("id") || "1";
      const safeNum = /^\d+$/.test(id) ? Number(id) : null;
      return NextResponse.json({
        mode: "parameterized",
        valid: safeNum !== null,
        item: safeNum === 1 ? { id: 1, name: "Safe Item" } : null,
      });
    }

    case "sqli-boolean-tp": {
      const item = sp.get("item") || "1";
      if (item.includes("'1'='2") || item.includes("'7'='8")) {
        return NextResponse.json({
          rows: [],
          message: "No matching records found for query predicate.",
        });
      }
      return NextResponse.json({
        rows: [
          { id: 1, sku: "SKU-101", title: "Enterprise Firewall Appliance", price: 1299 },
          { id: 2, sku: "SKU-102", title: "TLS Inspection Sensor", price: 899 },
          { id: 3, sku: "SKU-103", title: "Hardware Key Token", price: 49 },
        ],
      });
    }

    case "sqli-boolean-tn": {
      return NextResponse.json({
        rows: [
          { id: 1, sku: "SKU-101", title: "Static Catalog Item", price: 99 },
        ],
      });
    }

    case "xss-body-tp": {
      const q = sp.get("q") || "";
      return new NextResponse(
        `<!DOCTYPE html><html><body><h1>Search Results</h1><div class="result">${q}</div></body></html>`,
        { status: 200, headers: { "Content-Type": "text/html; charset=utf-8" } }
      );
    }

    case "xss-attr-tp": {
      const name = sp.get("name") || "guest";
      return new NextResponse(
        `<!DOCTYPE html><html><body><input type="text" value="${name}" /></body></html>`,
        { status: 200, headers: { "Content-Type": "text/html; charset=utf-8" } }
      );
    }

    case "xss-escaped-tn": {
      const q = sp.get("q") || "";
      return new NextResponse(
        `<!DOCTYPE html><html><body><h1>Search Results</h1><div class="result">${escapeHtml(q)}</div></body></html>`,
        {
          status: 200,
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
          },
        }
      );
    }

    case "traversal-tp": {
      const file = sp.get("file") || "readme.txt";
      if (file.includes("etc/passwd")) {
        return new NextResponse(
          "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
          { status: 200, headers: { "Content-Type": "text/plain" } }
        );
      }
      return new NextResponse("Benchmark sample file contents.", {
        status: 200,
        headers: { "Content-Type": "text/plain" },
      });
    }

    case "traversal-safe-tn": {
      const file = sp.get("file") || "readme.txt";
      const allowlist = new Set(["readme.txt", "changelog.md"]);
      if (!allowlist.has(file)) {
        return NextResponse.json({ error: "Invalid file identifier" }, { status: 400 });
      }
      return new NextResponse("Benchmark allowlisted file.", {
        status: 200,
        headers: { "Content-Type": "text/plain" },
      });
    }

    case "ssti-tp": {
      const tpl = sp.get("tpl") || "welcome";
      const evaluated = tpl
        .replace(/\{\{7\*7\}\}/g, "49")
        .replace(/\{\{9\*9\}\}/g, "81");
      return new NextResponse(
        `<!DOCTYPE html><html><body><p>Greeting: ${evaluated}</p></body></html>`,
        { status: 200, headers: { "Content-Type": "text/html; charset=utf-8" } }
      );
    }

    case "ssti-safe-tn": {
      const tpl = sp.get("tpl") || "welcome";
      return new NextResponse(
        `<!DOCTYPE html><html><body><p>Greeting: ${escapeHtml(tpl)}</p></body></html>`,
        { status: 200, headers: { "Content-Type": "text/html; charset=utf-8" } }
      );
    }

    case "redirect-tp": {
      const nextUrl = sp.get("next") || "/home";
      return new NextResponse(null, {
        status: 302,
        headers: { Location: nextUrl },
      });
    }

    case "redirect-safe-tn": {
      const nextUrl = sp.get("next") || "/home";
      const safePath = nextUrl.startsWith("/") && !nextUrl.startsWith("//") ? nextUrl : "/home";
      return new NextResponse(null, {
        status: 302,
        headers: { Location: safePath },
      });
    }

    case "headers-weak-tp": {
      return new NextResponse(
        `<!DOCTYPE html><html><body><h1>Legacy Page</h1></body></html>`,
        { status: 200, headers: { "Content-Type": "text/html; charset=utf-8" } }
      );
    }

    case "headers-hardened-tn": {
      return new NextResponse(
        `<!DOCTYPE html><html><body><h1>Hardened Page</h1></body></html>`,
        {
          status: 200,
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
          },
        }
      );
    }

    default:
      return NextResponse.json({ error: "Unknown benchmark case" }, { status: 404 });
  }
}
