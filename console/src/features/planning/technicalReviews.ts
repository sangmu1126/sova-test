import type { Candidate } from "./workspace";

const replicationStatuses = [
  "CDC_CANNOT_KEEP_UP",
  "ABOVE_BUDGET",
  "OUTSIDE_MODEL_RANGE",
  "NEEDS_ESTIMATE",
  "WITHIN_ESTIMATES",
] as const;

const imageStatuses = [
  "DESCRIPTOR_PRESENT",
  "AMBIGUOUS_PLATFORM",
  "DESCRIPTORS_UNRESOLVED",
  "PLATFORM_MISSING",
  "PLATFORM_REQUIREMENTS_UNRESOLVED",
] as const;

const metrics = [
  "prepare_ms",
  "write_pause_ms",
  "retained_change_bytes",
] as const;
type Metric = (typeof metrics)[number];
type ReplicationStatus = (typeof replicationStatuses)[number];
type Check = {
  metric: Metric;
  estimate: number;
  budget: number;
  status: "ABOVE_BUDGET" | "WITHIN_BUDGET";
};
type Direction = {
  status: ReplicationStatus;
  checks: Check[];
  missing: string[];
};

export type ReplicationReview = {
  candidate_id: string;
  database_id: string;
  basis: string;
  status: ReplicationStatus;
  directions: { forward: Direction; recovery: Direction };
  service_contract: { max_write_admission_pause_ms: number } | null;
};

export type ImageReview = {
  candidate_id: string;
  component: string;
  target_environment: string;
  index_digest: string;
  unresolved_descriptors: number;
  platforms: {
    platform: string;
    status: (typeof imageStatuses)[number];
    manifest_digest: string | null;
  }[];
};

const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const text = (value: unknown): value is string =>
  typeof value === "string" && value.length > 0 && value.length <= 512;
const count = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const hash = (value: unknown) =>
  typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const digest = (value: unknown): value is string =>
  typeof value === "string" && /^sha256:[a-f0-9]{64}$/.test(value);
const platformName =
  /^[a-z0-9][a-z0-9_.-]{0,31}(\/[a-z0-9][a-z0-9_.-]{0,31}){1,2}$/;

function bound(value: Record<string, unknown>, scenarioDigest: string) {
  return (
    value.schema_version === 1 &&
    value.scenario_digest === scenarioDigest &&
    value.live_verified === false &&
    value.authorizes_execution === false
  );
}

function validDirection(value: unknown): value is Direction {
  if (
    !record(value) ||
    !replicationStatuses.some((status) => status === value.status) ||
    !Array.isArray(value.checks) ||
    !Array.isArray(value.missing) ||
    value.missing.length > 10 ||
    !value.missing.every(text) ||
    value.checks.length > metrics.length ||
    !value.checks.every(
      (check) =>
        record(check) &&
        metrics.some((metric) => metric === check.metric) &&
        count(check.estimate) &&
        count(check.budget) &&
        check.status ===
          (check.estimate > check.budget ? "ABOVE_BUDGET" : "WITHIN_BUDGET"),
    ) ||
    new Set(value.checks.map(({ metric }) => metric)).size !==
      value.checks.length
  )
    return false;
  if (value.status === "NEEDS_ESTIMATE")
    return value.missing.length > 0 && value.checks.length === 0;
  if (value.missing.length) return false;
  if (value.status === "CDC_CANNOT_KEEP_UP")
    return (
      value.checks.length === 2 &&
      count(value.copy_ms) &&
      typeof value.net_apply_bytes_per_second_min === "number" &&
      Number.isSafeInteger(value.net_apply_bytes_per_second_min) &&
      value.net_apply_bytes_per_second_min <= 0 &&
      value.catchup_ms === null &&
      !value.checks.some(({ metric }) => metric === "prepare_ms")
    );
  if (value.status === "OUTSIDE_MODEL_RANGE") return value.checks.length <= 2;
  return (
    value.checks.length === metrics.length &&
    value.status ===
      (value.checks.some(({ status }) => status === "ABOVE_BUDGET")
        ? "ABOVE_BUDGET"
        : "WITHIN_ESTIMATES")
  );
}

export function validReplication(
  value: unknown,
  scenarioDigest: string,
  application: string,
  candidates: Candidate[],
) {
  if (value == null) return true;
  if (
    !record(value) ||
    !bound(value, scenarioDigest) ||
    value.mode !== "estimated_replication_and_write_pause_budget" ||
    value.rpo_verified !== false ||
    !hash(value.assumptions_digest) ||
    !text(value.basis) ||
    !record(value.source) ||
    !record(value.target) ||
    !record(value.directions) ||
    !validDirection(value.directions.forward) ||
    !validDirection(value.directions.recovery)
  )
    return false;
  const candidate = candidates.find(({ id }) => id === value.candidate_id);
  const database = candidate?.resources.find(
    ({ kind, id }) => kind === "database" && id === value.database_id,
  );
  if (
    !database ||
    database.offer_id === database.source_offer_id ||
    value.placement_status !== candidate?.status ||
    value.source.environment !== database.source_environment ||
    value.target.environment !== database.environment ||
    value.source.offer !== database.source_offer_id ||
    value.target.offer !== database.offer_id
  )
    return false;
  const { forward, recovery } = value.directions;
  const contract = value.service_contract;
  if (
    contract !== null &&
    (!record(contract) ||
      contract.service_id !== application ||
      !text(contract.tenant_id) ||
      !count(contract.revision) ||
      !hash(contract.contract_digest) ||
      !count(contract.max_write_admission_pause_ms))
  )
    return false;
  if (record(contract)) {
    const limit = Number(contract.max_write_admission_pause_ms);
    if (
      [...forward.checks, ...recovery.checks].some(
        ({ metric, budget }) => metric === "write_pause_ms" && budget > limit,
      )
    )
      return false;
  }
  return (
    value.status ===
    replicationStatuses.find(
      (status) => status === forward.status || status === recovery.status,
    )
  );
}

export function validImage(
  value: unknown,
  scenarioDigest: string,
  candidates: Candidate[],
) {
  if (value == null) return true;
  if (
    !record(value) ||
    !bound(value, scenarioDigest) ||
    value.mode !== "local_image_descriptor_review" ||
    value.execution_verified !== false ||
    value.signature_verified !== false ||
    !digest(value.index_digest) ||
    !count(value.unresolved_descriptors) ||
    value.unresolved_descriptors > 128 ||
    !Array.isArray(value.platforms) ||
    !value.platforms.length ||
    value.platforms.length > 8 ||
    !value.platforms.every(
      (row) =>
        record(row) &&
        text(row.platform) &&
        platformName.test(row.platform) &&
        imageStatuses.some((status) => status === row.status) &&
        (row.status === "DESCRIPTOR_PRESENT"
          ? digest(row.manifest_digest)
          : row.manifest_digest === null),
    ) ||
    new Set(value.platforms.map(({ platform }) => platform)).size !==
      value.platforms.length
  )
    return false;
  const candidate = candidates.find(({ id }) => id === value.candidate_id);
  const component = candidate?.resources.find(
    ({ id }) => id === value.component,
  );
  return (
    !!component &&
    component.offer_id === value.target_offer_id &&
    component.environment === value.target_environment &&
    value.status ===
      (value.platforms.every(({ status }) => status === "DESCRIPTOR_PRESENT")
        ? "DESCRIPTORS_PRESENT"
        : "NEEDS_IMAGE_REVIEW")
  );
}
