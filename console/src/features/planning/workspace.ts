import { validIntake } from "./intake";
import { validCapacity } from "./capacity";
import type { TransitionCapacity } from "./capacity";
import { validImage, validReplication } from "./technicalReviews";
import type { ImageReview, ReplicationReview } from "./technicalReviews";
import type { Intake } from "./intake";

export const MAX_WORKSPACE_BYTES = 4 * 1024 * 1024;

export const scenarios = {
  success: "정상 전환",
  "activation-unknown": "목적지 활성화 응답 유실",
  "post-activation-breach": "전환 후 업무 검증 실패",
} as const;

export type Scenario = keyof typeof scenarios;
export const returnScenarios = {
  "orders-preserved": "신규 주문 보존",
  "new-order-missing": "신규 주문 누락",
} as const;
export type ReturnScenario = keyof typeof returnScenarios;
type Status = "ASSUMPTIONS_MET" | "NEEDS_EVIDENCE" | "INCOMPATIBLE";
export type CostRange = [number, number] | null;
type Fact = { subject: string; code: string };
type Resource = {
  id: string;
  kind: string;
  offer_id: string;
  backend: string;
  environment: string;
  source_environment: string;
  source_offer_id: string;
};
type Dependency = {
  id: string;
  from: string;
  to: string;
  support: string;
  cross_environment: boolean;
  path_binding: string;
  kind?: string;
  required?: boolean;
};
export type Candidate = {
  id: string;
  status: Status;
  cost: { total_minor: CostRange };
  resources: Resource[];
  dependencies: Dependency[];
  incompatible: Fact[];
  unknown: Fact[];
  areas: Record<string, string>;
};
type Step = { id: string; kind: string; requires: string[] };
type TraceStep = {
  operation_id: string;
  kind: string;
  before: string;
  after: string;
  epoch: number;
};
type ScenarioResult = {
  simulated_state: string;
  recorded_owner_environment: string;
  activation_possible: boolean;
  recovery_candidates: string[];
  trace: TraceStep[];
};
type ReturnRun = ScenarioResult & {
  order_comparison: {
    counts: { logical_requests: number; confirmed_requests: number };
    requests: { request_id: string; violations: string[] }[];
  };
};
type Draft = {
  scope: { environments: { source: string; target: string } };
  draft_digest: string;
  steps: Step[];
};
export type ReturnDraft = Draft & {
  scenarios: Record<ReturnScenario, ReturnRun>;
};
type RehearsalSelection =
  | { candidate_id: string; status: "BLOCKED"; reasons: string[] }
  | (Draft & {
      candidate_id: string;
      status: "AVAILABLE";
      scenarios: Record<Scenario, ScenarioResult>;
      return_rehearsal?: ReturnDraft | null;
    });
type Review = {
  candidate_id: string;
  status: string;
  issues: {
    subject: string;
    field: string;
    status: string;
    required: boolean;
  }[];
};
type Capture = {
  candidate_id: string;
  readback_digest: string;
  reviewed_at: string;
  max_age_seconds: number;
  missing_environments: string[];
  captures: {
    environment: string;
    observed_at: string;
    digest: string;
    resource_count: number;
    path_count: number;
  }[];
};
type ObservationSample = {
  scope: { environment_id: string; resource_id: string };
  observed_requests: number;
  observed_failures: number;
  observed_p95_ms: number | null;
};
export type ObservationComparison = {
  candidate_id: string;
  observation_digest: string;
  resource: string;
  status: string;
  routes: {
    route: string;
    status: string;
    source: ObservationSample;
    target: ObservationSample;
  }[];
};
export type PricedCandidate = {
  id: string;
  status: Status;
  cost: { total_minor: CostRange; components_minor: Record<string, CostRange> };
  missing: { environment: string | null; category: string }[];
  sources: {
    line: string;
    category: string;
    reference: string;
    digest: string;
    valid_until: string;
  }[];
};
export type PricingComparison = {
  currency: string;
  horizon_months: number;
  candidates: PricedCandidate[];
  unquoted_candidates: string[];
  withheld_candidates: string[];
  cost_comparison: {
    status: string;
    lowest: string | null;
    eligible: string[];
  };
};
export type Workspace = {
  forecast: {
    application: string;
    scenario_digest: string;
    currency: string;
    horizon_months: number;
    cost_basis: string;
    candidates: Candidate[];
    verification_requirements: { id: string; title: string }[];
  };
  review: Review | null;
  capture?: Capture;
  observability?: ObservationComparison | null;
  pricing?: PricingComparison | null;
  intake?: Intake | null;
  capacity?: TransitionCapacity | null;
  replication?: ReplicationReview | null;
  image?: ImageReview | null;
  rehearsals: RehearsalSelection[];
};

type Item = Record<string, unknown>;
const record = (value: unknown): value is Item =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const text = (value: unknown): value is string =>
  typeof value === "string" && value.length > 0 && value.length <= 1024;
const hex = (value: unknown) =>
  typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const count = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const texts = (value: unknown) => Array.isArray(value) && value.every(text);
const fields = (value: unknown, keys: string[]): value is Item =>
  record(value) && keys.every((key) => text(value[key]));
const localOnly = (value: Item) =>
  value.live_verified === false && value.authorizes_execution === false;
const costRange = (value: unknown): value is CostRange =>
  value === null ||
  (Array.isArray(value) &&
    value.length === 2 &&
    value.every(count) &&
    value[0] <= value[1]);

function validCandidate(value: unknown) {
  if (
    !fields(value, ["id", "status"]) ||
    !["ASSUMPTIONS_MET", "INCOMPATIBLE", "NEEDS_EVIDENCE"].includes(
      String(value.status),
    ) ||
    !record(value.cost) ||
    !record(value.areas) ||
    !Object.values(value.areas).every(text) ||
    !Array.isArray(value.resources) ||
    !value.resources.every((row) =>
      fields(row, [
        "id",
        "kind",
        "offer_id",
        "backend",
        "environment",
        "source_environment",
        "source_offer_id",
      ]),
    ) ||
    !Array.isArray(value.dependencies) ||
    !value.dependencies.every(
      (row) =>
        fields(row, ["id", "from", "to", "support", "path_binding"]) &&
        typeof row.cross_environment === "boolean" &&
        (row.kind === undefined || text(row.kind)) &&
        (row.required === undefined || typeof row.required === "boolean") &&
        ["supported", "unsupported", "unknown"].includes(String(row.support)) &&
        ["matched", "stale", "missing"].includes(String(row.path_binding)),
    ) ||
    ![value.unknown, value.incompatible].every(
      (rows) =>
        Array.isArray(rows) &&
        rows.every((row) => fields(row, ["subject", "code"])),
    )
  )
    return false;
  const resources = new Set(value.resources.map((row) => row.id));
  const paths = new Set(value.dependencies.map((row) => row.id));
  if (
    resources.size !== value.resources.length ||
    paths.size !== value.dependencies.length ||
    !value.dependencies.every(
      (row) => resources.has(row.from) && resources.has(row.to),
    )
  )
    return false;
  return costRange(value.cost.total_minor);
}

function validReview(
  value: unknown,
  scenarioDigest: string,
  candidates: Candidate[],
) {
  return (
    value === null ||
    (fields(value, ["candidate_id", "status"]) &&
      localOnly(value) &&
      hex(value.readback_digest) &&
      value.scenario_digest === scenarioDigest &&
      candidates.some((candidate) => candidate.id === value.candidate_id) &&
      Array.isArray(value.issues) &&
      value.issues.every(
        (row) =>
          fields(row, ["subject", "field", "status"]) &&
          typeof row.required === "boolean",
      ))
  );
}

function validCapture(
  value: unknown,
  review: Item | null,
  candidates: Candidate[],
) {
  if (value === undefined) return true;
  if (
    !review ||
    !fields(value, ["candidate_id", "reviewed_at"]) ||
    value.candidate_id !== review.candidate_id ||
    value.readback_digest !== review.readback_digest ||
    !count(value.max_age_seconds) ||
    value.max_age_seconds < 1 ||
    value.max_age_seconds > 3600 ||
    !Array.isArray(value.missing_environments) ||
    !value.missing_environments.every(text) ||
    !Array.isArray(value.captures) ||
    value.captures.length < 1
  )
    return false;
  const reviewed = Date.parse(String(value.reviewed_at));
  if (!Number.isFinite(reviewed)) return false;
  const expected = candidates.find((row) => row.id === value.candidate_id);
  if (!expected) return false;
  const pending = new Set(expected.resources.map((row) => row.environment));
  const limit = value.max_age_seconds * 1000;
  for (const row of value.captures) {
    if (
      !fields(row, ["environment", "observed_at"]) ||
      !pending.delete(String(row.environment)) ||
      !hex(row.digest) ||
      !count(row.resource_count) ||
      !count(row.path_count)
    )
      return false;
    const age = reviewed - Date.parse(String(row.observed_at));
    if (
      !Number.isFinite(age) ||
      age < 0 ||
      age > limit ||
      row.resource_count + row.path_count === 0
    )
      return false;
  }
  return (
    value.missing_environments.length === pending.size &&
    value.missing_environments.every((environment) =>
      pending.delete(environment),
    )
  );
}

const observationStatuses = new Set([
  "NO_OBSERVED_REGRESSION",
  "OBSERVED_REGRESSION",
  "OBSERVATION_INCOMPLETE",
]);

function validSample(value: unknown, environment: string, resource: string) {
  if (
    !record(value) ||
    !record(value.scope) ||
    value.scope.environment_id !== environment ||
    value.scope.resource_id !== resource ||
    !count(value.observed_requests) ||
    !count(value.observed_failures) ||
    value.observed_failures > value.observed_requests
  )
    return false;
  return value.observed_requests === 0
    ? value.observed_p95_ms === null
    : typeof value.observed_p95_ms === "number" &&
        Number.isFinite(value.observed_p95_ms) &&
        value.observed_p95_ms >= 0;
}

function validObservation(
  value: unknown,
  scenarioDigest: string,
  candidates: Candidate[],
) {
  if (value === undefined || value === null) return true;
  if (
    !fields(value, ["candidate_id", "resource", "status"]) ||
    !localOnly(value) ||
    !observationStatuses.has(String(value.status)) ||
    value.scenario_digest !== scenarioDigest ||
    !hex(value.observation_digest) ||
    !Array.isArray(value.routes) ||
    !value.routes.length ||
    value.routes.length > 64
  )
    return false;
  const candidate = candidates.find((row) => row.id === value.candidate_id);
  const resource = candidate?.resources.find(
    (row) => row.id === value.resource,
  );
  if (!resource || resource.environment === resource.source_environment)
    return false;
  const statuses = new Set<string>();
  const paths = new Set<string>();
  for (const route of value.routes) {
    if (
      !fields(route, ["route", "status"]) ||
      !observationStatuses.has(String(route.status)) ||
      !validSample(route.source, resource.source_environment, resource.id) ||
      !validSample(route.target, resource.environment, resource.id)
    )
      return false;
    statuses.add(String(route.status));
    paths.add(String(route.route));
  }
  const expected = statuses.has("OBSERVED_REGRESSION")
    ? "OBSERVED_REGRESSION"
    : statuses.has("OBSERVATION_INCOMPLETE")
      ? "OBSERVATION_INCOMPLETE"
      : "NO_OBSERVED_REGRESSION";
  return paths.size === value.routes.length && value.status === expected;
}

function validPricing(
  value: unknown,
  forecast: Item,
  candidates: Candidate[],
  observation: Item | null,
  review: Item | null,
  capacity: TransitionCapacity | null,
) {
  if (value === undefined || value === null) return true;
  if (
    !record(value) ||
    !localOnly(value) ||
    value.scenario_digest !== forecast.scenario_digest ||
    value.currency !== forecast.currency ||
    value.horizon_months !== forecast.horizon_months ||
    !hex(value.workload_digest) ||
    !hex(value.quotation_digest) ||
    (observation && value.workload_digest !== observation.workload_digest) ||
    !Array.isArray(value.candidates) ||
    !value.candidates.length ||
    !Array.isArray(value.unquoted_candidates) ||
    !value.unquoted_candidates.every(text) ||
    !Array.isArray(value.withheld_candidates) ||
    !value.withheld_candidates.every(text) ||
    !fields(value.cost_comparison, ["status"]) ||
    value.cost_comparison.scope !== "QUOTED_ELIGIBLE_CANDIDATES_ONLY" ||
    !Array.isArray(value.cost_comparison.eligible) ||
    !value.cost_comparison.eligible.every(text)
  )
    return false;
  const remaining = new Map(
    candidates.map((candidate) => [candidate.id, candidate.status]),
  );
  const eligible = new Set<string>();
  const withheld = new Set<string>();
  for (const row of value.candidates) {
    if (
      !fields(row, ["id", "status"]) ||
      remaining.get(String(row.id)) !== row.status ||
      !remaining.delete(String(row.id)) ||
      !record(row.cost) ||
      !record(row.cost.components_minor) ||
      !Object.values(row.cost.components_minor).every(costRange) ||
      !costRange(row.cost.total_minor) ||
      !Array.isArray(row.missing) ||
      !row.missing.every(
        (missing) =>
          fields(missing, ["category"]) &&
          (missing.environment === null || text(missing.environment)),
      ) ||
      !Array.isArray(row.sources) ||
      !row.sources.every(
        (source) =>
          fields(source, ["line", "category", "reference", "valid_until"]) &&
          hex(source.digest),
      )
    )
      return false;
    if (row.status === "ASSUMPTIONS_MET") {
      const failedObservation =
        observation?.candidate_id === row.id &&
        observation?.status !== "NO_OBSERVED_REGRESSION";
      const failedReviewedCapture =
        review?.candidate_id === row.id &&
        review?.status !== "MATCH_WITHIN_INPUT";
      const failedCapacity =
        capacity &&
        capacity.candidate_id === row.id &&
        capacity.status !== "WITHIN_ESTIMATED_BUDGET";
      (failedObservation || failedReviewedCapture || failedCapacity
        ? withheld
        : eligible
      ).add(String(row.id));
    }
  }
  const ranking = value.cost_comparison;
  const eligibleIds = ranking.eligible;
  return (
    (ranking.lowest === null ||
      (ranking.status === "LOWEST_ACROSS_RANGES" &&
        eligible.has(String(ranking.lowest)))) &&
    Array.isArray(eligibleIds) &&
    eligibleIds.length === eligible.size &&
    eligibleIds.every((id) => eligible.delete(id)) &&
    value.withheld_candidates.length === withheld.size &&
    value.withheld_candidates.every((id) => withheld.delete(id)) &&
    value.unquoted_candidates.length === remaining.size &&
    value.unquoted_candidates.every((id) => remaining.delete(id))
  );
}

function validSteps(steps: unknown): steps is Step[] {
  return (
    Array.isArray(steps) &&
    steps.length > 0 &&
    steps.every((step) => fields(step, ["id", "kind"]) && texts(step.requires))
  );
}

function validRun(
  run: unknown,
  scenario: string,
  draft: unknown,
  steps: Step[],
): run is ScenarioResult & Item {
  if (!fields(run, ["simulated_state", "recorded_owner_environment"]))
    return false;
  const trace = run.trace;
  return (
    run.scenario === scenario &&
    localOnly(run) &&
    run.draft_digest === draft &&
    typeof run.activation_possible === "boolean" &&
    texts(run.recovery_candidates) &&
    Array.isArray(trace) &&
    trace.length > 0 &&
    trace.length <= steps.length &&
    trace.every(
      (row, index) =>
        fields(row, ["operation_id", "kind", "before", "after"]) &&
        row.operation_id === steps[index].id &&
        row.kind === steps[index].kind &&
        count(row.epoch) &&
        row.before === (index === 0 ? "SOURCE_ACTIVE" : trace[index - 1].after),
    ) &&
    trace.at(-1)?.after === run.simulated_state
  );
}

function validReturn(
  value: unknown,
  candidate: Candidate,
  source: Item,
  forwardDigest: unknown,
  forward: unknown,
) {
  if (value === null || value === undefined) return true;
  if (
    !record(value) ||
    !record(value.scope) ||
    !record(value.scope.predecessor) ||
    !record(value.scope.placement) ||
    !record(value.scenarios) ||
    !validSteps(value.steps) ||
    !hex(value.draft_digest) ||
    value.draft_digest === forwardDigest ||
    !fields(value.scope.environments, ["source", "target"]) ||
    !record(forward) ||
    forward.simulated_state !== "FAILBACK_REQUIRED" ||
    !Array.isArray(forward.trace)
  )
    return false;
  const { scope, steps, scenarios: runs } = value;
  const { environments, placement, predecessor } = scope as {
    environments: Item;
    placement: Item;
    predecessor: Item;
  };
  const forwardEpoch = forward.trace.at(-1)?.epoch;
  if (
    !count(forwardEpoch) ||
    scope.candidate_id !== candidate.id ||
    scope.scenario_digest !== source.scenario_digest ||
    scope.readback_digest !== source.readback_digest ||
    scope.observation_digest !== source.observation_digest ||
    predecessor.forward_epoch !== forwardEpoch ||
    predecessor.forward_compiled_digest !== forwardDigest ||
    environments.source !== forward.recorded_owner_environment ||
    Object.keys(placement).length !== candidate.resources.length ||
    !candidate.resources.every(
      (row) =>
        placement[row.id] === row.source_offer_id &&
        environments.source === row.environment &&
        environments.target === row.source_environment,
    )
  )
    return false;
  return Object.keys(returnScenarios).every((scenario) => {
    const run = runs[scenario];
    if (
      !validRun(run, scenario, value.draft_digest, steps) ||
      run.trace[0].epoch <= forwardEpoch ||
      !record(run.order_comparison) ||
      !record(run.order_comparison.counts) ||
      !Array.isArray(run.order_comparison.requests)
    )
      return false;
    const { counts, requests } = run.order_comparison;
    if (
      counts.logical_requests !== 1 ||
      requests.length !== 1 ||
      !fields(requests[0], ["request_id"]) ||
      !texts(requests[0].violations)
    )
      return false;
    if (scenario === "orders-preserved")
      return (
        run.simulated_state === "HANDOFF_COMPLETE" &&
        run.recorded_owner_environment === environments.target &&
        counts.confirmed_requests === 1 &&
        Array.isArray(requests[0].violations) &&
        requests[0].violations.length === 0
      );
    return (
      run.simulated_state === "SAFE_HOLD" &&
      run.activation_possible === false &&
      run.trace.at(-1)?.kind === "verify_final_state" &&
      run.recorded_owner_environment === environments.source &&
      counts.confirmed_requests === 0 &&
      Array.isArray(requests[0].violations) &&
      requests[0].violations.includes("ACKNOWLEDGED_RESULT_MISSING")
    );
  });
}

function validRehearsal(
  value: unknown,
  candidate: Candidate,
  scenarioDigest: string,
  review: Item | null,
  observability: Item | null,
  capacity: TransitionCapacity | null,
) {
  if (!record(value) || value.candidate_id !== candidate.id) return false;
  const matchingCapacity =
    capacity?.candidate_id === candidate.id ? capacity : null;
  if (matchingCapacity && matchingCapacity.status !== "WITHIN_ESTIMATED_BUDGET")
    return (
      value.status === "BLOCKED" &&
      Array.isArray(value.reasons) &&
      texts(value.reasons) &&
      value.reasons.includes("TRANSITION_CAPACITY_" + matchingCapacity.status)
    );
  if (value.status === "BLOCKED")
    return (
      texts(value.reasons) &&
      Array.isArray(value.reasons) &&
      value.reasons.length > 0
    );
  if (
    value.status !== "AVAILABLE" ||
    candidate.status !== "ASSUMPTIONS_MET" ||
    (review &&
      review.candidate_id === candidate.id &&
      review.status !== "MATCH_WITHIN_INPUT") ||
    (observability &&
      observability.candidate_id === candidate.id &&
      observability.status !== "NO_OBSERVED_REGRESSION") ||
    !hex(value.draft_digest) ||
    !record(value.scope) ||
    value.scope.candidate_id !== candidate.id ||
    value.scope.scenario_digest !== scenarioDigest ||
    !fields(value.scope.environments, ["source", "target"]) ||
    !record(value.scope.placement) ||
    !validSteps(value.steps) ||
    !record(value.scenarios)
  )
    return false;

  const { scope, draft_digest: draft, steps, scenarios: runs } = value;
  const { placement, environments } = scope as {
    placement: Item;
    environments: Item;
  };
  if (
    Object.keys(placement).length !== candidate.resources.length ||
    environments.source === environments.target ||
    !candidate.resources.every(
      (row) =>
        placement[row.id] === row.offer_id &&
        row.environment === environments.target &&
        row.source_environment === environments.source,
    )
  )
    return false;
  const expectedReadback =
    review?.candidate_id === candidate.id ? review.readback_digest : null;
  if (scope.readback_digest !== expectedReadback) return false;
  const expectedObservation =
    observability?.candidate_id === candidate.id
      ? observability.observation_digest
      : undefined;
  if (scope.observation_digest !== expectedObservation) return false;
  if (
    scope.capacity_assumptions_digest !== matchingCapacity?.assumptions_digest
  )
    return false;

  return (
    Object.keys(scenarios).every((scenario) =>
      validRun(runs[scenario], scenario, draft, steps),
    ) &&
    validReturn(
      value.return_rehearsal,
      candidate,
      scope,
      draft,
      runs["post-activation-breach"],
    )
  );
}

export function parseWorkspace(value: unknown): Workspace {
  const invalid = () =>
    new Error("로컬 배치 검토 파일의 범위 또는 형식이 맞지 않습니다.");
  if (
    !record(value) ||
    value.schema_version !== 1 ||
    value.mode !== "offline_placement_workspace" ||
    !localOnly(value) ||
    !fields(value.forecast, [
      "application",
      "currency",
      "cost_basis",
      "scenario_digest",
    ]) ||
    !localOnly(value.forecast) ||
    !hex(value.forecast.scenario_digest) ||
    !count(value.forecast.horizon_months) ||
    !Array.isArray(value.forecast.candidates) ||
    value.forecast.candidates.length === 0 ||
    value.forecast.candidates.length > 16 ||
    !value.forecast.candidates.every(validCandidate) ||
    !Array.isArray(value.forecast.verification_requirements) ||
    !value.forecast.verification_requirements.every((row) =>
      fields(row, ["id", "title"]),
    ) ||
    !Array.isArray(value.rehearsals) ||
    value.rehearsals.length !== value.forecast.candidates.length
  )
    throw invalid();
  const candidates = value.forecast.candidates as Candidate[];
  const scenarioDigest = String(value.forecast.scenario_digest);
  if (
    new Set(candidates.map(({ id }) => id)).size !== candidates.length ||
    !validReview(value.review, scenarioDigest, candidates)
  )
    throw invalid();
  const review = value.review as Item | null;
  if (!validCapture(value.capture, review, candidates)) throw invalid();
  if (!validObservation(value.observability, scenarioDigest, candidates))
    throw invalid();
  const observability = (value.observability ?? null) as Item | null;
  if (!validIntake(value.intake, value.forecast, candidates)) throw invalid();
  if (!validCapacity(value.capacity, scenarioDigest, candidates))
    throw invalid();
  if (
    !validReplication(
      value.replication,
      scenarioDigest,
      value.forecast.application as string,
      candidates,
    ) ||
    !validImage(value.image, scenarioDigest, candidates)
  )
    throw invalid();
  const capacity = (value.capacity ?? null) as TransitionCapacity | null;
  if (
    !validPricing(
      value.pricing,
      value.forecast,
      candidates,
      observability,
      review,
      capacity,
    )
  )
    throw invalid();
  if (
    !candidates.every((candidate) => {
      const matching = (value.rehearsals as unknown[]).filter(
        (row) => record(row) && row.candidate_id === candidate.id,
      );
      return (
        matching.length === 1 &&
        validRehearsal(
          matching[0],
          candidate,
          scenarioDigest,
          review,
          observability,
          capacity,
        )
      );
    })
  )
    throw invalid();
  return value as unknown as Workspace;
}
