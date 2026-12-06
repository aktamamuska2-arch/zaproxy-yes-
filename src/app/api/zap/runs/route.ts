import { NextRequest, NextResponse } from "next/server";
import { guardWorkbenchRequest } from "@/lib/zap/request-guard";
import { computeScanDiff, deleteScanRun, listScanRuns } from "@/lib/zap/run-store";

export async function GET(req: NextRequest) {
  const runs = await listScanRuns();
  const baselineId = req.nextUrl.searchParams.get("baselineId");
  const currentId = req.nextUrl.searchParams.get("currentId");

  if (baselineId && currentId) {
    const base = runs.find((r) => r.runId === baselineId);
    const curr = runs.find((r) => r.runId === currentId);
    if (!base || !curr) {
      return NextResponse.json(
        { error: "Requested run IDs not found." },
        { status: 404 }
      );
    }
    return NextResponse.json({
      runs,
      diff: computeScanDiff(base, curr),
    });
  }

  return NextResponse.json({ runs });
}

export async function DELETE(req: NextRequest) {
  const blocked = guardWorkbenchRequest(req, "runs", 20, 60_000);
  if (blocked) return blocked;
  const runId = req.nextUrl.searchParams.get("runId");
  if (!runId) {
    return NextResponse.json({ error: "runId is required." }, { status: 400 });
  }
  await deleteScanRun(runId);
  return NextResponse.json({ deleted: runId });
}
