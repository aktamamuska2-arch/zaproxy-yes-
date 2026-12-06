import { NextRequest, NextResponse } from "next/server";
import { ThinkingLevel, Type } from "@google/genai";
import { getGeminiClient } from "@/lib/gemini";
import { guardWorkbenchRequest } from "@/lib/zap/request-guard";
import { CONFIDENCE_LABELS, RISK_LABELS, ZapAlert } from "@/lib/zap/types";

export async function POST(req: NextRequest) {
  const blocked = guardWorkbenchRequest(req, "explain", 15, 60_000);
  if (blocked) return blocked;

  try {
    const body = await req.json();
    const alert = body.alert as Partial<ZapAlert> | undefined;

    if (!alert || !alert.name || !alert.uri) {
      return NextResponse.json(
        { error: "Alert name and URI are required." },
        { status: 400 }
      );
    }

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

    const riskText =
      typeof alert.risk === "number" && alert.risk in RISK_LABELS
        ? RISK_LABELS[alert.risk]
        : "Unknown";
    const confidenceText =
      typeof alert.confidence === "number" &&
      alert.confidence in CONFIDENCE_LABELS
        ? CONFIDENCE_LABELS[alert.confidence]
        : "Medium";

    const prompt = [
      `Analyze this web security finding and provide clear, practical remediation guidance for a developer:`,
      `- Alert: ${String(alert.name).slice(0, 200)}`,
      `- Risk: ${riskText} (Confidence: ${confidenceText})`,
      `- HTTP Request: ${String(alert.method || "GET").slice(0, 16)} ${String(alert.uri).slice(0, 500)}`,
      alert.param ? `- Parameter: ${String(alert.param).slice(0, 120)}` : "",
      alert.attack ? `- Probe Payload: ${String(alert.attack).slice(0, 200)}` : "",
      alert.evidence ? `- Observed Evidence: ${String(alert.evidence).slice(0, 300)}` : "",
      alert.description
        ? `- Scanner Description: ${String(alert.description).slice(0, 600)}`
        : "",
    ]
      .filter(Boolean)
      .join("\n");

    const response = await ai.models.generateContent({
      model: "gemini-4-hydrogen",
      contents: prompt,
      config: {
        systemInstruction:
          "You are a senior application security engineer. Provide concise, accurate, framework-agnostic remediation guidance grounded strictly in the provided finding details. Never fabricate exploit claims.",
        thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        responseMimeType: "application/json",
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            summary: {
              type: Type.STRING,
              description: "Plain-language explanation of the finding and why it occurs.",
            },
            impact: {
              type: Type.STRING,
              description: "Concrete risk and business impact if left unaddressed.",
            },
            remediationSteps: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: "3 to 5 prioritized, actionable remediation steps.",
            },
            codeExample: {
              type: Type.STRING,
              description: "Short secure implementation example showing the fix.",
            },
            verificationCheck: {
              type: Type.STRING,
              description: "How to verify the fix after deploying.",
            },
          },
        },
      },
    });

    const jsonStr = (response.text ?? "{}").trim();
    const analysis = JSON.parse(jsonStr);
    return NextResponse.json({ analysis });
  } catch (err) {
    const message =
      err instanceof Error ? err.message : "Failed to analyze alert with Gemini";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
