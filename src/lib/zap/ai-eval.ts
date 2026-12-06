export interface LabeledTriageSample {
  id: string;
  humanLabel: "TRUE_POSITIVE" | "FALSE_POSITIVE";
  aiVerdict: "LIKELY_TRUE_POSITIVE" | "NEEDS_VERIFICATION" | "LIKELY_FALSE_POSITIVE";
}

export interface AiTriageEvaluationResult {
  total: number;
  agreed: number;
  agreementRate: number;
  uncertainCount: number;
}

export function evaluateAiTriageAgreement(
  samples: LabeledTriageSample[]
): AiTriageEvaluationResult {
  if (samples.length === 0) {
    return { total: 0, agreed: 0, agreementRate: 1, uncertainCount: 0 };
  }

  let agreed = 0;
  let uncertainCount = 0;

  for (const s of samples) {
    if (s.aiVerdict === "NEEDS_VERIFICATION") {
      uncertainCount += 1;
      continue;
    }
    const aiPositive = s.aiVerdict === "LIKELY_TRUE_POSITIVE";
    const humanPositive = s.humanLabel === "TRUE_POSITIVE";
    if (aiPositive === humanPositive) {
      agreed += 1;
    }
  }

  const decided = samples.length - uncertainCount;
  return {
    total: samples.length,
    agreed,
    agreementRate: decided === 0 ? 0 : Number((agreed / decided).toFixed(4)),
    uncertainCount,
  };
}
