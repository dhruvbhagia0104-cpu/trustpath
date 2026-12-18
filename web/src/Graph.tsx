import { useMemo } from "react";
import type { AttackPath, PathSeverity } from "./types";

/* The boundary graph: GitHub world on the left, Azure world on the right,
   federated credentials sitting on the seam where trust is granted. */

const W = 1240;
const COLS = [
  { key: "tier", x: 20, w: 170, label: "Who" },
  { key: "repo", x: 222, w: 150, label: "Repository" },
  { key: "entry", x: 404, w: 196, label: "Way in" },
  { key: "cred", x: 640, w: 150, label: "Azure trusts" },
  { key: "ident", x: 830, w: 170, label: "Becomes" },
  { key: "grant", x: 1032, w: 188, label: "Can do" },
] as const;
type ColKey = (typeof COLS)[number]["key"];
const SEAM_X = 715;
const ROW = 46;
const TOP = 74;
const NODE_H = 32;

const SEV_RANK: Record<PathSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3, defended: 4 };

interface GNode {
  id: string;
  col: ColKey;
  label: string;
  sub?: string;
  y: number;
  worst: PathSeverity;
  paths: string[];
}
interface GEdge {
  id: string;
  from: string;
  to: string;
  worst: PathSeverity;
  paths: string[];
}

export function nodeIds(p: AttackPath): [ColKey, string, string, string?][] {
  const entryLabel = p.entry.job
    ? p.entry.job.split("/").pop()!.replace(".yml#", " › ").replace(".yaml#", " › ")
    : shortContext(p.entry.context);
  return [
    ["tier", `t:${p.tier}`, p.tier_label],
    ["repo", `r:${p.repo}`, p.repo, p.repo.startsWith("(") ? "created by the attacker" : p.repo_visibility],
    ["entry", `e:${p.repo}|${p.entry.job ?? p.entry.context}`, entryLabel, p.entry.job ? "workflow job" : "writer action"],
    ["cred", `c:${p.identity.id}|${p.credential.name}`, shortPattern(p.credential.pattern), p.credential.flexible ? "wildcard rule" : "exact subject"],
    ["ident", `i:${p.identity.id}`, p.identity.name, p.identity.kind === "managed_identity" ? "managed identity" : "app registration"],
    ["grant", `g:${p.identity.id}|${p.target}`, p.grant ? p.grant.role : "no roles", p.grant ? shortScope(p.grant) : ""],
  ];
}

function shortContext(ctx: string): string {
  if (ctx === "pull_request") return "opens a pull request";
  if (ctx.startsWith("environment:")) return `deploys to ${ctx.slice(12)}`;
  if (ctx.startsWith("ref:refs/heads/")) return `pushes branch ${ctx.slice(15)}`;
  if (ctx.startsWith("ref:refs/tags/")) return `pushes tag ${ctx.slice(14)}`;
  return ctx;
}
function shortPattern(p: string): string {
  const m = p.match(/^repo:[^:]+:(.*)$/);
  const rest = m ? m[1] : p.replace(/^repo_owner:[^:]+:?/, "any repo, ");
  return rest.replace("ref:refs/heads/", "branch ").replace("ref:refs/tags/", "tag ").replace("environment:", "env ") || p;
}
function shortScope(g: { kind: string; label: string; role: string }): string {
  if (g.kind === "graph") return "Microsoft Graph";
  return g.label.slice(g.role.length + 4);
}

export function Graph({
  paths,
  highlight,
  selected,
  onSelect,
  onHoverNode,
  hoverNode,
}: {
  paths: AttackPath[];
  highlight: Set<string> | null;
  selected: string | null;
  onSelect: (id: string) => void;
  onHoverNode: (id: string | null) => void;
  hoverNode: string | null;
}) {
  const { nodes, edges, height } = useMemo(() => layout(paths), [paths]);
  const nodeById = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);

  const hoverPaths = hoverNode ? new Set(nodeById.get(hoverNode)?.paths ?? []) : null;
  const active = selected ? new Set([selected]) : hoverPaths ?? highlight;
  const isActive = (ps: string[]) => !active || ps.some((p) => active.has(p));

  const colX = (c: ColKey) => COLS.find((k) => k.key === c)!;

  return (
    <div className="graph-wrap">
      <svg viewBox={`0 0 ${W} ${height}`} className="graph" role="img" aria-label="Attack paths from GitHub to Azure">
        <defs>
          <pattern id="grid" width="24" height="24" patternUnits="userSpaceOnUse">
            <path d="M24 0H0V24" fill="none" className="gridline" />
          </pattern>
        </defs>
        <rect x={0} y={0} width={W} height={height} fill="url(#grid)" />
        <rect x={SEAM_X} y={0} width={W - SEAM_X} height={height} className="azure-side" />
        <line x1={SEAM_X} x2={SEAM_X} y1={8} y2={height - 8} className="seam" />
        <text x={SEAM_X - 12} y={26} textAnchor="end" className="world">GitHub</text>
        <text x={SEAM_X + 12} y={26} className="world">Azure</text>
        {COLS.map((c) => (
          <text key={c.key} x={c.x} y={54} className="col-label">
            {c.label}
          </text>
        ))}

        {edges.map((e) => {
          const a = nodeById.get(e.from)!;
          const b = nodeById.get(e.to)!;
          const ax = colX(a.col).x + colX(a.col).w;
          const bx = colX(b.col).x;
          const ay = a.y + NODE_H / 2;
          const by = b.y + NODE_H / 2;
          const mx = (ax + bx) / 2;
          const on = isActive(e.paths);
          const sel = selected && e.paths.includes(selected);
          return (
            <path
              key={e.id}
              d={`M${ax},${ay} C${mx},${ay} ${mx},${by} ${bx},${by}`}
              className={`edge s-${e.worst}${on ? "" : " dim"}${sel ? " sel" : ""}`}
              onClick={() => onSelect(bestPath(e.paths, paths))}
            />
          );
        })}

        {nodes.map((n) => {
          const c = colX(n.col);
          const on = isActive(n.paths);
          const sel = selected && n.paths.includes(selected);
          return (
            <g
              key={n.id}
              className={`node c-${n.col} s-${n.worst}${on ? "" : " dim"}${sel ? " sel" : ""}`}
              transform={`translate(${c.x},${n.y})`}
              tabIndex={0}
              role="button"
              aria-label={`${n.label}${n.sub ? `, ${n.sub}` : ""}: ${n.paths.length} path(s)`}
              onMouseEnter={() => onHoverNode(n.id)}
              onMouseLeave={() => onHoverNode(null)}
              onFocus={() => onHoverNode(n.id)}
              onBlur={() => onHoverNode(null)}
              onClick={() => onSelect(bestPath(n.paths, paths))}
              onKeyDown={(ev) => (ev.key === "Enter" || ev.key === " ") && onSelect(bestPath(n.paths, paths))}
            >
              <rect width={c.w} height={NODE_H} rx={n.col === "cred" ? 16 : 5} />
              <rect width={4} height={NODE_H} rx={2} className="sev-bar" />
              <text x={12} y={n.sub ? 14 : 20} className="n-label">
                {clip(n.label, c.w)}
              </text>
              {n.sub && (
                <text x={12} y={26} className="n-sub">
                  {clip(n.sub, c.w + 14)}
                </text>
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
}

function clip(s: string, w: number): string {
  const max = Math.floor((w - 18) / 6.6);
  return s.length > max ? s.slice(0, max - 1) + "…" : s;
}

function bestPath(ids: string[], paths: AttackPath[]): string {
  const set = new Set(ids);
  return paths.filter((p) => set.has(p.id)).sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || b.score - a.score)[0]
    .id;
}

function layout(paths: AttackPath[]) {
  const nodes = new Map<string, GNode>();
  const edges = new Map<string, GEdge>();
  const order: Record<ColKey, string[]> = { tier: [], repo: [], entry: [], cred: [], ident: [], grant: [] };
  const sorted = [...paths].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || b.score - a.score);

  for (const p of sorted) {
    const ids = nodeIds(p);
    ids.forEach(([col, id, label, sub], i) => {
      let n = nodes.get(id);
      if (!n) {
        n = { id, col, label, sub, y: 0, worst: p.severity, paths: [] };
        nodes.set(id, n);
        order[col].push(id);
      }
      n.paths.push(p.id);
      if (SEV_RANK[p.severity] < SEV_RANK[n.worst]) n.worst = p.severity;
      if (i > 0) {
        const from = ids[i - 1][1];
        const key = `${from}>${id}`;
        let e = edges.get(key);
        if (!e) {
          e = { id: key, from, to: id, worst: p.severity, paths: [] };
          edges.set(key, e);
        }
        e.paths.push(p.id);
        if (SEV_RANK[p.severity] < SEV_RANK[e.worst]) e.worst = p.severity;
      }
    });
  }
  // Spread each column over the tallest column's height so lines stay calm.
  const maxRows = Math.max(...Object.values(order).map((o) => o.length), 1);
  const span = (maxRows - 1) * ROW;
  for (const col of Object.keys(order) as ColKey[]) {
    const ids = order[col];
    const step = ids.length > 1 ? Math.min(span / (ids.length - 1), ROW * 1.6) : 0;
    const block = step * (ids.length - 1);
    const start = TOP + (span - block) / 2;
    ids.forEach((id, i) => (nodes.get(id)!.y = start + i * step));
  }
  // Draw quiet edges first, loud ones on top.
  const edgeList = [...edges.values()].sort((a, b) => SEV_RANK[b.worst] - SEV_RANK[a.worst]);
  return { nodes: [...nodes.values()], edges: edgeList, height: TOP + span + NODE_H + 24 };
}
