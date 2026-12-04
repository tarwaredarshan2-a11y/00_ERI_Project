import React, { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Background,
  Controls,
  MarkerType,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { apiFetch } from "../services/api";

const ENTITY_COLORS: Record<string, string> = {
  user: "#60A5FA",
  file: "#34D399",
  ip: "#FBBF24",
  domain: "#F472B6",
  device: "#C4B5FD",
  incident: "#EF4444",
};

interface GraphApiResponse {
  nodes: { id: string; label: string; kind: string; meta: Record<string, unknown> }[];
  edges: { id: string; source: string; target: string; label: string; link_kind: string; reason?: string }[];
}

export const CorrelationExplorer: React.FC = () => {
  const [incidentFilter, setIncidentFilter] = useState("INC-2026-001");
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const { data } = useQuery({
    queryKey: ["correlation-graph", incidentFilter],
    queryFn: () =>
      apiFetch<GraphApiResponse>(
        incidentFilter
          ? `/api/correlation-graph?incident_id=${encodeURIComponent(incidentFilter)}`
          : "/api/correlation-graph"
      ),
  });

  const { nodes, edges } = useMemo(() => {
    const rawNodes = data?.nodes || [];
    const rawEdges = data?.edges || [];

    const rfNodes: Node[] = rawNodes.map((n, idx) => {
      const col = idx % 3;
      const row = Math.floor(idx / 3);
      const color = ENTITY_COLORS[n.kind] || "#94A3B8";
      return {
        id: n.id,
        position: { x: 60 + col * 240, y: 40 + row * 120 },
        data: { label: `${n.kind.toUpperCase()}: ${n.label}` },
        style: {
          background: "#172337",
          color: "#F8FAFC",
          border: `2px solid ${color}`,
          borderRadius: "8px",
          fontSize: "12px",
          fontFamily: "JetBrains Mono, monospace",
          padding: "8px 12px",
          width: 210,
        },
      };
    });

    const rfEdges: Edge[] = rawEdges.map((e) => ({
      id: e.id,
      source: e.source,
      target: e.target,
      label: `${e.label} (${e.link_kind})`,
      animated: e.link_kind === "inferred",
      style: {
        stroke: e.link_kind === "inferred" ? "#F59E0B" : "#60A5FA",
        strokeDasharray: e.link_kind === "inferred" ? "5 5" : undefined,
      },
      labelStyle: { fill: "#CBD5E1", fontSize: 10 },
      labelBgStyle: { fill: "#0F172A" },
      markerEnd: { type: MarkerType.ArrowClosed, color: "#60A5FA" },
    }));

    return { nodes: rfNodes, edges: rfEdges };
  }, [data]);

  const selectedNode = data?.nodes.find((n) => n.id === selectedNodeId) || null;

  return (
    <MainLayout
      title="Correlation Explorer"
      subtitle="Explore observed and inferred relationships between users, files, domains, devices and incidents."
    >
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left 280px-equivalent filter & entity list */}
        <Card className="xl:col-span-3 space-y-4">
          <div>
            <label className="block text-[12px] font-semibold text-eri-secondary mb-1">
              Scope by Incident
            </label>
            <select
              value={incidentFilter}
              onChange={(e) => setIncidentFilter(e.target.value)}
              className="w-full h-[40px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[13px]"
            >
              <option value="INC-2026-001">INC-2026-001 (4-Agent Chain)</option>
              <option value="">All Correlated Entities</option>
            </select>
          </div>

          <div className="space-y-1.5 text-[12px]">
            <div className="font-semibold text-eri-secondary uppercase text-[11px]">
              Legend (Observed vs Inferred)
            </div>
            <div className="flex items-center gap-2">
              <span className="w-6 h-0.5 bg-[#60A5FA]" />
              <span>Direct Observed Relationship</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="w-6 h-0.5 border-t-2 border-dashed border-[#F59E0B]" />
              <span>Inferred Relationship</span>
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="font-semibold text-eri-secondary uppercase text-[11px]">
              Entities ({data?.nodes.length || 0})
            </div>
            <div className="max-h-[320px] overflow-y-auto space-y-1.5">
              {(data?.nodes || []).map((n) => (
                <button
                  key={n.id}
                  onClick={() => setSelectedNodeId(n.id)}
                  className={`w-full text-left px-2.5 py-2 rounded-[6px] border text-[12px] flex items-center gap-2 ${
                    selectedNodeId === n.id
                      ? "bg-eri-card-hover border-eri-blue"
                      : "bg-eri-surface border-eri-border"
                  }`}
                >
                  <span
                    className="w-2.5 h-2.5 rounded-full shrink-0"
                    style={{ backgroundColor: ENTITY_COLORS[n.kind] || "#94A3B8" }}
                  />
                  <span className="font-mono truncate">{n.label}</span>
                </button>
              ))}
            </div>
          </div>
        </Card>

        {/* Centre Graph */}
        <Card className="xl:col-span-6 p-0 overflow-hidden h-[560px]">
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodeClick={(_, node) => setSelectedNodeId(node.id)}
            fitView
          >
            <Background color="#29364A" gap={20} />
            <Controls />
          </ReactFlow>
        </Card>

        {/* Right 360px-equivalent entity details */}
        <Card className="xl:col-span-3 space-y-3">
          <h2 className="text-[16px] font-semibold">Entity Details</h2>
          {selectedNode ? (
            <div className="space-y-3 text-[13px]">
              <div className="p-3 rounded bg-eri-surface border border-eri-border space-y-1">
                <div className="text-[11px] uppercase font-semibold text-eri-muted">
                  {selectedNode.kind}
                </div>
                <div className="font-mono text-[13px] break-all text-eri-text">
                  {selectedNode.label}
                </div>
              </div>
              <pre className="p-3 rounded bg-eri-input border border-eri-border font-mono text-[12px] overflow-x-auto">
                {JSON.stringify(selectedNode.meta, null, 2)}
              </pre>
            </div>
          ) : (
            <p className="text-[13px] text-eri-secondary">
              Select a node in the graph or entity list to inspect its metadata and provenance.
            </p>
          )}

          <div className="pt-3 border-t border-eri-border space-y-2">
            <h3 className="text-[13px] font-semibold text-eri-text">
              Relationship Provenance ({data?.edges.length || 0})
            </h3>
            <div className="space-y-1.5 max-h-[240px] overflow-y-auto pr-1">
              {(data?.edges || []).map((edge) => (
                <div
                  key={edge.id}
                  className="p-2 rounded bg-eri-surface border border-eri-border text-[11px] space-y-0.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-eri-text">{edge.label}</span>
                    <span
                      className={`px-1.5 py-0.5 rounded uppercase text-[10px] font-semibold ${
                        edge.link_kind === "observed"
                          ? "bg-[#1E3A5F] text-[#93C5FD]"
                          : "bg-[#422006] text-[#FCD34D]"
                      }`}
                    >
                      {edge.link_kind}
                    </span>
                  </div>
                  <div className="text-eri-secondary">{edge.reason || `${edge.source} → ${edge.target}`}</div>
                </div>
              ))}
            </div>
          </div>
        </Card>
      </div>
    </MainLayout>
  );
};
