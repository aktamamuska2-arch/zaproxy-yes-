import { NextRequest, NextResponse } from "next/server";
import { ThinkingLevel, Type } from "@google/genai";
import { getGeminiClient } from "@/lib/gemini";
import { guardWorkbenchRequest } from "@/lib/zap/request-guard";
import { RISK_LABELS, ZapAlert } from "@/lib/zap/types";

const MODEL_ID = "gemini-4-hydrogen";

export async function POST(req: NextRequest) {
  const blocked = guardWorkbenchRequest(req, "triage", 12, 60_000);
  if (blocked) return blocked;

  try {
    const body = await req.json();
    const mode = body.mode as "executive_briefing" | "fp_assessment";

    let ai;
    try {
      ai = getGeminiClient();
    } catch (err) {
      return NextResponse.json(
        {
          error:
            err instanceof Error
              ? err.message
              : "Gemini API key is not configured.",
        },
        { status: 503 }
      );
    }

    if (mode === "fp_assessment") {
      const alert = body.alert as Partial<ZapAlert> | undefined;
      if (!alert || !alert.name || !alert.uri) {
        return NextResponse.json(
          { error: "Alert name and URI are required." },
          { status: 400 }
        );
      }

      const prompt = [
        `Perform an advisory false-positive triage review of this suspected security alert.`,
        `Note: Your verdict is strictly advisory and does NOT change deterministic verification state.`,
        `- Finding: ${String(alert.name).slice(0, 200)}`,
        `- Current Verification: ${String(alert.verificationStatus || "SUSPECTED")}`,
        `- Endpoint: ${String(alert.method || "GET")} ${String(alert.uri).slice(0, 400)}`,
        alert.param ? `- Parameter: ${String(alert.param).slice(0, 120)}` : "",
        alert.attack ? `- Attack Payload: ${String(alert.attack).slice(0, 200)}` : "",
        alert.evidence ? `- Observed Evidence: ${String(alert.evidence).slice(0, 400)}` : "",
        alert.otherInfo ? `- Engine Notes: ${String(alert.otherInfo).slice(0, 400)}` : "",
      ]
        .filter(Boolean)
        .join("\n");

      const response = await ai.models.generateContent({
        model: MODEL_ID,
        contents: prompt,
        config: {
          systemInstruction:
            "You are a principal AppSec triage analyst. Evaluate strictly from the provided HTTP probe evidence whether the finding is likely a true positive or false positive. Return calibrated confidence (0-100) and concise rationale.",
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
          responseMimeType: "application/json",
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              advisoryVerdict: {
                type: Type.STRING,
                description: "One of: LIKELY_TRUE_POSITIVE, NEEDS_VERIFICATION, LIKELY_FALSE_POSITIVE",
              },
              confidenceScore: {
                type: Type.NUMBER,
                description: "Numeric score from 0 to 100 reflecting likelihood of true positive.",
              },
              rationale: {
                type: Type.STRING,
                description: "Evidence-based reasoning referencing the actual probe/response artifacts.",
              },
              nextDeterministicCheck: {
                type: Type.STRING,
                description: "Deterministic verification step an engineer should execute.",
              },
            },
          },
        },
      });

      const parsed = JSON.parse((response.text ?? "{}").trim());
      return NextResponse.json({
        triage: {
          ...parsed,
          modelVersion: MODEL_ID,
          requiresDeterministicVerification: true,
          generatedAt: new Date().toISOString(),
        },
      });
    }

    if (mode === "executive_briefing") {
      const alerts = (Array.isArray(body.alerts) ? body.alerts : []) as Partial<ZapAlert>[];
      const site = String(body.site || "Scanned Application").slice(0, 200);
      const active = alerts.filter((a) => (a.confidence ?? 2) > 0).slice(0, 30);

      if (active.length === 0) {
        return NextResponse.json(
          { error: "At least one active alert is required for executive briefing." },
          { status: 400 }
        );
      }

      const digest = active
        .map(
          (a, i) =>
            `${i + 1}. [${RISK_LABELS[(a.risk ?? 0) as 0 | 1 | 2 | 3]}] ${a.name} (${a.verificationStatus || "SUSPECTED"}) at ${a.method} ${a.uri} param=${a.param || "-"} cvss=${a.cvssScore ?? "-"}`
        )
        .join("\n");

      const response = await ai.models.generateContent({
        model: MODEL_ID,
        contents: `Target: ${site}\nTotal Active Findings: ${active.length}\n\nFindings:\n${digest}`,
        config: {
          systemInstruction:
            "You are a CISO advisor summarizing web application scan findings. Base every claim strictly on the supplied findings list. Do not invent findings.",
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
          responseMimeType: "application/json",
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              headline: { type: Type.STRING },
              overallRiskPosture: { type: Type.STRING },
              topPriorities: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
              },
              engineeringPlan: { type: Type.STRING },
            },
          },
        },
      });

      const briefing = JSON.parse((response.text ?? "{}").trim());
      return NextResponse.json({
        briefing: {
          ...briefing,
          modelVersion: MODEL_ID,
          generatedAt: new Date().toISOString(),
        },
      });
    }

    return NextResponse.json({ error: "Unsupported triage mode." }, { status: 400 });
  } catch (err) {
    return NextResponse.json(
      {
        error:
          err instanceof Error ? err.message : "Failed to run Gemini triage",
      },
      { status: 500 }
    );
  }
}
