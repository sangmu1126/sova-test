import { ApiError } from "./api";

export interface ReadinessRequirement {
  id: string;
  objective: string;
  due_gate: number;
  verifier?: string;
  result?: "pass" | "fail" | "unknown" | "not_applicable";
  evidence_id?: string | null;
  reason?: string;
  proof?: {
    artifact_digest: string;
    verifier: string;
    observed_at: string;
    valid_until: string;
    client_completion?: {
      requests: number;
      maximum_completion_ms: number;
      completion_budget_ms: number;
      write_admission_pause_ms: number;
      write_pause_budget_ms: number;
    };
  };
}
export interface ReadinessArea {
  id: string;
  title: string;
  requirements: ReadinessRequirement[];
  fully_verified?: boolean;
}
const runLedgerReasons = [
  "cutover_unverified",
  "postcheck_unverified",
  "active_security_hold",
  "hold_state_unverified",
] as const;

export type RunVerification = {
  run_id: string;
} & (
  | {
      status: "verified";
      reason: null;
      phase_receipts: { cutover: string; postcheck: string };
    }
  | {
      status: "incomplete";
      reason:
        | "evidence_missing"
        | "client_completion_missing"
        | (typeof runLedgerReasons)[number];
      phase_receipts: null;
    }
);

export interface Readiness {
  status: "connected" | "unavailable";
  catalog: ReadinessArea[];
  report: null | {
    program_digest: string;
    status: "assessment-only";
    execution_authorized: false;
    all_areas_verified: boolean;
    gate_accepted: boolean;
    gate: number;
    carry_forward: string[];
    areas: ReadinessArea[];
    run_verification?: RunVerification;
  };
  observed_at?: string;
  expires_at?: string;
  evidence_boundary?: string;
}

const areaIds = [
  "migration",
  "governance",
  "destination",
  "ai_residency",
  "sandbox",
  "cost_observability",
];
const object = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === "object" && !Array.isArray(v);
function areas(value: unknown): value is ReadinessArea[] {
  if (!Array.isArray(value) || value.length !== 6) return false;
  const ids = new Set<string>();
  let obligationCount = 0;
  for (const area of value) {
    if (
      !object(area) ||
      typeof area.id !== "string" ||
      !areaIds.includes(area.id) ||
      ids.has(area.id) ||
      typeof area.title !== "string" ||
      !Array.isArray(area.requirements) ||
      !area.requirements.length ||
      obligationCount + area.requirements.length > 256
    )
      return false;
    ids.add(area.id);
    obligationCount += area.requirements.length;
    const obligations = new Set<string>();
    for (const req of area.requirements) {
      if (
        !object(req) ||
        typeof req.id !== "string" ||
        !req.id.startsWith(area.id + ":") ||
        obligations.has(req.id) ||
        typeof req.objective !== "string" ||
        !Number.isInteger(req.due_gate) ||
        Number(req.due_gate) < 0 ||
        Number(req.due_gate) > 8 ||
        (req.result !== undefined &&
          !["pass", "fail", "unknown", "not_applicable"].includes(
            String(req.result),
          ))
      )
        return false;
      obligations.add(req.id);
    }
  }
  return true;
}

const clientCompletionVerifier = "resource-client-completion-budget-v1";

function clientCompletion(proof: unknown) {
  if (!object(proof) || Object.keys(proof).length !== 5) return false;
  const {
    requests,
    maximum_completion_ms,
    completion_budget_ms,
    write_admission_pause_ms,
    write_pause_budget_ms,
  } = proof;
  return (
    [
      requests,
      maximum_completion_ms,
      completion_budget_ms,
      write_admission_pause_ms,
      write_pause_budget_ms,
    ].every(
      (value) =>
        typeof value === "number" && Number.isSafeInteger(value) && value >= 0,
    ) &&
    Number(requests) >= 1 &&
    Number(requests) <= 1_000_000 &&
    Number(maximum_completion_ms) <= Number(completion_budget_ms) &&
    Number(write_admission_pause_ms) <= Number(write_pause_budget_ms)
  );
}

function currentProof(
  req: ReadinessRequirement,
  catalog: ReadinessRequirement | undefined,
  observed: number,
  expires: number,
) {
  const p = req.proof;
  return (
    object(p) &&
    typeof req.evidence_id === "string" &&
    !!req.evidence_id &&
    typeof p.artifact_digest === "string" &&
    /^[a-f0-9]{64}$/.test(p.artifact_digest) &&
    typeof p.verifier === "string" &&
    !!p.verifier &&
    p.verifier === catalog?.verifier &&
    typeof p.observed_at === "string" &&
    Date.parse(p.observed_at) <= observed &&
    typeof p.valid_until === "string" &&
    Date.parse(p.valid_until) >= expires &&
    Date.parse(p.valid_until) > observed &&
    (p.verifier === clientCompletionVerifier && req.result === "pass"
      ? clientCompletion(p.client_completion)
      : p.client_completion === undefined)
  );
}

function validRunVerification(
  value: unknown,
  actual: ReadinessRequirement[],
  allPassed: boolean,
) {
  if (
    !object(value) ||
    Object.keys(value).length !== 4 ||
    typeof value.run_id !== "string" ||
    value.run_id !== value.run_id.trim() ||
    !value.run_id ||
    /[\x00-\x1f\x7f]/.test(value.run_id) ||
    value.run_id.length > 128
  )
    return false;
  const hasClientProof = actual.some(
    (req) =>
      req.id.startsWith("migration:") &&
      req.due_gate === 8 &&
      req.proof?.client_completion,
  );
  if (value.status === "verified") {
    return (
      allPassed &&
      hasClientProof &&
      value.reason === null &&
      object(value.phase_receipts) &&
      Object.keys(value.phase_receipts).length === 2 &&
      [value.phase_receipts.cutover, value.phase_receipts.postcheck].every(
        (receipt) =>
          typeof receipt === "string" && /^[a-f0-9]{64}$/.test(receipt),
      ) &&
      value.phase_receipts.cutover !== value.phase_receipts.postcheck
    );
  }
  if (value.status !== "incomplete" || value.phase_receipts !== null)
    return false;
  if (!allPassed) return value.reason === "evidence_missing";
  if (!hasClientProof) return value.reason === "client_completion_missing";
  return (runLedgerReasons as readonly unknown[]).includes(value.reason);
}

export function readiness(value: unknown, now = Date.now()): Readiness {
  if (
    !object(value) ||
    !["connected", "unavailable"].includes(String(value.status)) ||
    !areas(value.catalog)
  )
    throw new ApiError("여섯 영역의 검증 목록을 확인하지 못했습니다.");
  if (value.status === "unavailable" && value.report === null)
    return value as unknown as Readiness;
  const r = value.report;
  if (
    value.status !== "connected" ||
    !object(r) ||
    r.status !== "assessment-only" ||
    r.execution_authorized !== false ||
    !/^[a-f0-9]{64}$/.test(String(r.program_digest)) ||
    typeof r.gate !== "number" ||
    !Number.isInteger(r.gate) ||
    r.gate < 0 ||
    r.gate > 8 ||
    typeof r.gate_accepted !== "boolean" ||
    typeof r.all_areas_verified !== "boolean" ||
    !Array.isArray(r.carry_forward) ||
    new Set(r.carry_forward).size !== r.carry_forward.length ||
    !areas(r.areas) ||
    typeof value.observed_at !== "string" ||
    typeof value.expires_at !== "string" ||
    !Number.isFinite(Date.parse(value.observed_at)) ||
    Date.parse(value.observed_at) > now + 1000 ||
    now - Date.parse(value.observed_at) > 12000 ||
    !Number.isFinite(Date.parse(value.expires_at)) ||
    Date.parse(value.expires_at) <= Date.parse(value.observed_at) ||
    now >= Date.parse(value.expires_at)
  )
    throw new ApiError("현재 이전 계획의 근거를 확인하지 못했습니다.");
  const expected = new Map(
    value.catalog.flatMap((a) => a.requirements.map((r) => [r.id, r] as const)),
  );
  const actual = r.areas.flatMap((a) => a.requirements);
  const observed = Date.parse(value.observed_at);
  const expires = Date.parse(value.expires_at);
  const native =
    value.evidence_boundary === "registered_program_signed_observations";
  const gate = r.gate;
  const future = new Set(
    actual.filter((req) => req.due_gate > gate).map((req) => req.id),
  );
  const duePassed = actual.every(
    (req) =>
      req.due_gate > gate ||
      req.result === "pass" ||
      (!native && req.result === "not_applicable"),
  );
  if (
    actual.length !== expected.size ||
    actual.some(
      (req) =>
        expected.get(req.id)?.due_gate !== req.due_gate ||
        expected.get(req.id)?.objective !== req.objective ||
        (native && req.result === "not_applicable") ||
        !["pass", "fail", "unknown", "not_applicable"].includes(
          String(req.result),
        ) ||
        ((req.result === "pass" || req.result === "not_applicable") &&
          (typeof req.evidence_id !== "string" || !req.evidence_id)) ||
        ((req.proof !== undefined ||
          (native && (req.result === "pass" || req.result === "fail"))) &&
          !currentProof(req, expected.get(req.id), observed, expires)),
    ) ||
    r.gate_accepted !== duePassed ||
    r.carry_forward.length !== future.size ||
    r.carry_forward.some((id) => typeof id !== "string" || !future.has(id)) ||
    r.areas.some(
      (area) =>
        area.fully_verified !==
        area.requirements.every(
          (req) => req.result === "pass" || req.result === "not_applicable",
        ),
    ) ||
    r.all_areas_verified !==
      r.areas.every((area) => area.fully_verified === true) ||
    (r.run_verification !== undefined &&
      (!native ||
        gate !== 8 ||
        !validRunVerification(
          r.run_verification,
          actual,
          r.all_areas_verified,
        )))
  )
    throw new ApiError("계획 요구사항과 검증 결과의 연결이 다릅니다.");
  return value as unknown as Readiness;
}
