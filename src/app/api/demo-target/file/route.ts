import { NextRequest, NextResponse } from "next/server";

export async function GET(req: NextRequest) {
  const file = req.nextUrl.searchParams.get("name") || "catalog.txt";

  if (file.includes("..") || file.includes("etc/passwd")) {
    return new NextResponse(
      "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
      {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
        },
      }
    );
  }

  if (/(\{\{.*7\*7.*\}\}|\$\{.*7\*7.*\})/.test(file)) {
    return new NextResponse("Template evaluated: 49", {
      status: 200,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  return new NextResponse(`Catalog item summary for: ${file}\nStatus: Available`, {
    status: 200,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
    },
  });
}
