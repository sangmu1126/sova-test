import type { Candidate } from "./workspace";

const stages = [
  "SOURCE_BASELINE",
  "FORWARD_OVERLAP",
  "RECOVERY_OVERLAP",
  "TARGET_STEADY",
] as const;
const dimensions = ["cpu_millicores", "memory_mib", "storage_gib"] as const;
type Status =
  "CAPACITY_SHORTFALL" | "NEEDS_ESTIMATE" | "WITHIN_ESTIMATED_BUDGET";
type Pool = {
  environment: string;
  dimension: (typeof dimensions)[number];
  known_demand: number;
  available: number | null;
  missing_demand: string[];
  assumption: "supported" | "unsupported" | "unknown";
};
export type TransitionCapacity = {
  candidate_id: string;
  basis: string;
  assumptions_digest: string;
  status: Status;
  moved_members: string[];
  stages: { stage: (typeof stages)[number]; status: Status; pools: Pool[] }[];
};

const object = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const count = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const text = (value: unknown): value is string =>
  typeof value === "string" && value.length > 0 && value.length <= 512;

function state(pools: Pool[]): Status {
  if (pools.some((pool) => pool.assumption === "unsupported"))
    return "CAPACITY_SHORTFALL";
  if (pools.some((pool) => pool.assumption === "unknown"))
    return "NEEDS_ESTIMATE";
  return "WITHIN_ESTIMATED_BUDGET";
}

function validPool(value: unknown): value is Pool {
  if (
    !object(value) ||
    !text(value.environment) ||
    !dimensions.some((dimension) => dimension === value.dimension) ||
    !count(value.known_demand) ||
    (value.available !== null && !count(value.available)) ||
    !Array.isArray(value.missing_demand) ||
    value.missing_demand.length > 129 ||
    !value.missing_demand.every(text) ||
    new Set(value.missing_demand).size !== value.missing_demand.length
  )
    return false;
  const expected =
    value.available !== null && value.known_demand > value.available
      ? "unsupported"
      : value.available === null || value.missing_demand.length
        ? "unknown"
        : "supported";
  return value.assumption === expected;
}

export function validCapacity(
  value: unknown,
  scenarioDigest: string,
  candidates: Candidate[],
) {
  if (value === undefined || value === null) return true;
  if (
    !object(value) ||
    value.schema_version !== 1 ||
    value.mode !== "estimated_transition_capacity" ||
    value.live_verified !== false ||
    value.authorizes_execution !== false ||
    value.scenario_digest !== scenarioDigest ||
    !text(value.basis) ||
    typeof value.assumptions_digest !== "string" ||
    !/^[a-f0-9]{64}$/.test(value.assumptions_digest) ||
    !Array.isArray(value.moved_members) ||
    !Array.isArray(value.stages) ||
    value.stages.length !== stages.length
  )
    return false;
  const candidate = candidates.find((row) => row.id === value.candidate_id);
  if (!candidate || value.placement_status !== candidate.status) return false;
  const moved = new Set(
    candidate.resources
      .filter((row) => row.offer_id !== row.source_offer_id)
      .map((row) => row.id),
  );
  if (
    value.moved_members.length !== moved.size ||
    !value.moved_members.every((member) => moved.delete(member))
  )
    return false;

  const source = candidate.resources.map((row) => row.source_environment);
  const target = candidate.resources.map((row) => row.environment);
  const overlap = [...source, ...target];
  const budgets = new Map<string, number | null>();
  const pools: Pool[] = [];
  for (const [index, environments] of [
    source,
    overlap,
    overlap,
    target,
  ].entries()) {
    const stage = value.stages[index];
    const allowed = new Set(
      environments.flatMap((environment) =>
        dimensions.map((dimension) => JSON.stringify([environment, dimension])),
      ),
    );
    if (
      !object(stage) ||
      stage.stage !== stages[index] ||
      !Array.isArray(stage.pools) ||
      stage.pools.length !== allowed.size ||
      !stage.pools.every(validPool) ||
      stage.status !== state(stage.pools)
    )
      return false;
    for (const pool of stage.pools) {
      const key = JSON.stringify([pool.environment, pool.dimension]);
      if (
        !allowed.delete(key) ||
        (budgets.has(key) && budgets.get(key) !== pool.available)
      )
        return false;
      budgets.set(key, pool.available);
      pools.push(pool);
    }
  }
  return value.status === state(pools);
}
