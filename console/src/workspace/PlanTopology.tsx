import { useEffect, useState } from "react";
import { WorkloadMap } from "../components/WorkloadMap";
import type { Health, Topology } from "../types";
import { api } from "./auth";

const resourceKinds = [
  "service",
  "database",
  "storage",
  "worker",
  "queue",
  "identity",
  "secret",
  "ai",
  "observability",
  "edge",
];
const relationNames = {
  calls: "호출",
  reads: "읽기",
  writes: "쓰기",
  uses: "사용",
  replicates: "복제",
} as const;
const healthKinds = [
  "sova.workload.ready",
  "sova.workload.degraded",
  "sova.workload.recovered",
];

type Resource = {
  id: string;
  name: string;
  kind: string;
  backend: string;
  environment_id: string;
  resource_id: string;
  selected: boolean;
  security_hold: boolean;
  health: { kind: string; observed_at: string; valid_until: string } | null;
};
type FrozenGraph = {
  state: "current" | "historical";
  snapshot_sha256: string;
  snapshot_origin: string;
  source_environment_id: string;
  target_environment_id: string;
  observed_at: string;
  valid_until: string;
  nodes: Resource[];
  relations: {
    source: string;
    target: string;
    kind: keyof typeof relationNames;
    required: boolean;
  }[];
};

function boundedText(value: unknown, limit = 256) {
  return typeof value === "string" && value.length > 0 && value.length <= limit;
}

export function checkedPlanTopology(
  raw: unknown,
  plan: string,
  digest: string,
): FrozenGraph | null {
  const value = raw as FrozenGraph & {
    plan_id: string;
    plan_digest: string;
    authorizes_execution: false;
  };
  const invalid = () =>
    new Error("계획의 워크로드 지도 범위를 확인하지 못했습니다.");
  if (
    value?.plan_id !== plan ||
    value.plan_digest !== digest ||
    value.authorizes_execution !== false
  )
    throw invalid();
  if (String(value.state) === "unavailable") return null;
  if (
    !["current", "historical"].includes(value.state) ||
    !/^[a-f0-9]{64}$/.test(value.snapshot_sha256) ||
    ![
      "registration",
      "kubernetes_snapshot",
      "kubernetes_api",
      "local_demo",
    ].includes(value.snapshot_origin) ||
    !boundedText(value.source_environment_id) ||
    !boundedText(value.target_environment_id) ||
    value.source_environment_id === value.target_environment_id ||
    !Number.isFinite(Date.parse(value.observed_at)) ||
    !Number.isFinite(Date.parse(value.valid_until)) ||
    !Array.isArray(value.nodes) ||
    !value.nodes.length ||
    value.nodes.length > 128 ||
    !Array.isArray(value.relations) ||
    value.relations.length > 512
  )
    throw invalid();
  const ids = new Set<string>();
  const observed = Date.parse(value.observed_at);
  for (const node of value.nodes) {
    if (
      !node ||
      ids.has(node.id) ||
      ![node.id, node.name, node.backend, node.environment_id].every((field) =>
        boundedText(field),
      ) ||
      !boundedText(node.resource_id, 2048) ||
      !resourceKinds.includes(node.kind) ||
      typeof node.selected !== "boolean" ||
      typeof node.security_hold !== "boolean"
    )
      throw invalid();
    if (
      node.health !== null &&
      (!node.health ||
        !healthKinds.includes(node.health.kind) ||
        !Number.isFinite(Date.parse(node.health.observed_at)) ||
        !Number.isFinite(Date.parse(node.health.valid_until)) ||
        Date.parse(node.health.observed_at) > observed ||
        Date.parse(node.health.valid_until) <= observed)
    )
      throw invalid();
    ids.add(node.id);
  }
  const edges = new Set<string>();
  for (const edge of value.relations) {
    if (
      !edge ||
      !ids.has(edge.source) ||
      !ids.has(edge.target) ||
      !Object.hasOwn(relationNames, edge.kind) ||
      typeof edge.required !== "boolean" ||
      edges.has(JSON.stringify([edge.source, edge.target, edge.kind]))
    )
      throw invalid();
    edges.add(JSON.stringify([edge.source, edge.target, edge.kind]));
  }
  return value;
}

function currentGraph(graph: FrozenGraph, now: number) {
  return graph.state === "current" && now < Date.parse(graph.valid_until);
}

export function drawPlanTopology(graph: FrozenGraph, now: number): Topology {
  const current = currentGraph(graph, now);
  const status = new Map(
    graph.nodes.map((node): [string, Health] => {
      if (!current) return [node.id, "unknown"];
      if (node.health && now < Date.parse(node.health.valid_until))
        return [
          node.id,
          node.health.kind === "sova.workload.degraded"
            ? "failed"
            : node.security_hold
              ? "impacted"
              : "healthy",
        ];
      return [node.id, node.security_hold ? "impacted" : "unknown"];
    }),
  );
  return {
    nodes: graph.nodes.map((node) => ({
      key: node.id,
      label: node.name,
      kind: node.kind === "database" ? "storage" : node.kind,
      subtitle: [node.backend, node.selected ? "이전 범위" : "의존성"].join(
        " · ",
      ),
      health: status.get(node.id)!,
      statusLabel: current && node.security_hold ? "보안 보류" : undefined,
      detail: node.resource_id,
      potential:
        current &&
        status.get(node.id) !== "failed" &&
        graph.relations.some(
          (edge) =>
            edge.required &&
            edge.source === node.id &&
            ["failed", "impacted"].includes(status.get(edge.target)!),
        ),
    })),
    edges: graph.relations.map((edge) => ({
      id: JSON.stringify([edge.source, edge.target, edge.kind]),
      source: edge.source,
      target: edge.target,
      label: relationNames[edge.kind] + (edge.required ? " · 필수" : " · 선택"),
      state: "idle",
    })),
  };
}

export function PlanTopology({
  application,
  plan,
  digest,
  owner,
  tick,
}: {
  application: string;
  plan: string;
  digest: string;
  owner?: string;
  tick: number;
}) {
  const [map, setMap] = useState<FrozenGraph | null>(null);
  const [selected, setSelected] = useState("");
  const [message, setMessage] = useState("등록된 워크로드를 읽는 중입니다.");
  useEffect(() => {
    let active = true;
    let timer: number | undefined;
    async function read() {
      try {
        const path =
          "/applications/" +
          encodeURIComponent(application) +
          "/plans/" +
          encodeURIComponent(plan) +
          "/workload-map";
        const graph = checkedPlanTopology(await api(path), plan, digest);
        if (active) {
          setMap(graph);
          setMessage(
            graph ? "" : "계획이 참조한 워크로드 조사를 확인할 수 없습니다.",
          );
        }
      } catch {
        if (active) {
          setMap(null);
          setMessage("현재 워크로드 지도를 확인할 수 없습니다.");
        }
      } finally {
        if (active) timer = window.setTimeout(() => void read(), 6500);
      }
    }
    void read();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [application, plan, digest]);
  const current = map ? currentGraph(map, tick) : false;
  const resource = map?.nodes.find((node) => node.id === selected);
  return (
    <section
      className="native-card workspace-plan-map"
      aria-label="계획에 연결된 워크로드 지도"
    >
      <h2>워크로드 지도</h2>
      {map ? (
        <>
          <p>
            {map.source_environment_id} → {map.target_environment_id}
            {owner ? " · 업무 권한 " + owner : ""}
          </p>
          <p>
            {current
              ? "계획의 조사에서 확인한 의존성을 표시합니다."
              : "이 계획이 참조한 과거 조사입니다."}{" "}
            선은 등록된 의존성입니다.
          </p>
          <WorkloadMap
            topology={drawPlanTopology(map, tick)}
            selected={resource ? [resource.id] : []}
            onSelect={setSelected}
            connected={current}
            identity={map.snapshot_sha256}
            view="plan"
          />
          {resource && (
            <dl className="workspace-selection">
              <div>
                <dt>선택 자원</dt>
                <dd>
                  {resource.name} · {resource.environment_id}
                </dd>
              </div>
              <div>
                <dt>보안 보류</dt>
                <dd>
                  {current && resource.security_hold
                    ? "원장 보류 확인"
                    : current
                      ? "이 자원의 보류 기록 없음"
                      : "미확인"}
                </dd>
              </div>
              <div>
                <dt>최근 응답 근거</dt>
                <dd>
                  {current &&
                  resource.health &&
                  tick < Date.parse(resource.health.valid_until)
                    ? new Date(resource.health.observed_at).toLocaleTimeString(
                        "ko-KR",
                      )
                    : "미확인"}
                </dd>
              </div>
            </dl>
          )}
        </>
      ) : (
        <p aria-live="polite">{message}</p>
      )}
    </section>
  );
}
