import { NextRequest, NextResponse } from "next/server";

export async function GET(req: NextRequest) {
  const cookie = req.headers.get("cookie") || "";
  return NextResponse.json(
    {
      profile: "demo-user",
      email: "security-tester@example.local",
      sessionPresent: Boolean(cookie),
      preferences: {
        notifications: true,
        theme: "dark",
      },
    },
    {
      status: 200,
      headers: {
        "Cache-Control": "no-store",
      },
    }
  );
}
