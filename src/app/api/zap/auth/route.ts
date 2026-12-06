import crypto from "node:crypto";
import { NextRequest, NextResponse } from "next/server";

export async function GET() {
  const configured = Boolean((process.env.WORKBENCH_ACCESS_KEY || "").trim());
  return NextResponse.json({ requiresAccessKey: configured });
}

export async function POST(req: NextRequest) {
  const configured = (process.env.WORKBENCH_ACCESS_KEY || "").trim();
  if (!configured) {
    return NextResponse.json({ valid: true, requiresAccessKey: false });
  }

  try {
    const body = await req.json();
    const candidate = String(body.accessKey || "").trim();
    const a = Buffer.from(candidate, "utf8");
    const b = Buffer.from(configured, "utf8");
    const valid = a.length === b.length && crypto.timingSafeEqual(a, b);
    if (!valid) {
      return NextResponse.json({ valid: false, error: "Invalid access key." }, { status: 401 });
    }
    return NextResponse.json({ valid: true, requiresAccessKey: true });
  } catch {
    return NextResponse.json({ valid: false, error: "Invalid request." }, { status: 400 });
  }
}
