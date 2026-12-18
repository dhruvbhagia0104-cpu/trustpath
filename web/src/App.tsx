import { useEffect, useMemo, useState } from "react";
import { Graph } from "./Graph";
import type { AttackPath, Finding, Report, ReportSummary, Severity, Tier } from "./types";

const SEV_TEXT: Record<string, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  defended: "Defended",
};
const TIER_SHORT: Record<Tier, string> = {
  external: "Anyone on the internet",
  org_member: "Any org member",
  writer: "Repo writers",
  supply_chain: "Compromised action",
};
const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, defended: 4 };

async function getJSON<T>(url: string): Promise<T> {
  const r = await fetch(url, { cache: "no-store" });
  if (!r.ok) throw new Error(`${r.status} loading ${url}`);
  return r.json();
}

function useHash(): string {
  const [h, setH] = useState(window.location.hash);
  useEffect(() => {
    const on = () => setH(window.location.hash);
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return h.replace(/^#\/?/, "");
}

export default function App() {
  const hash = useHash();
  const [list, setList] = useState<ReportSummary[] | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getJSON<{ reports: ReportSummary[] }>("api/reports.json")
      .then((d) => setList(d.reports))
      .catch((e) => setError(String(e.message)));
  }, []);

  const [rid, pathFromHash] = hash.split("/path/");
  const reportId = rid || list?.[0]?.id;

  useEffect(() => {
    if (!reportId) return;
    setReport(null);
    getJSON<Report>(`api/reports/${reportId}.json`)
      .then(setReport)
      .catch((e) => setError(String(e.message)));
  }, [reportId]);

  return (
    <div className="app">
      <header className="bar">
        <a className="brand" href="#/">
          <svg viewBox="0 0 40 24" aria-hidden="true">
            <path d="M2 19C14 19 12 5 20 5s6 14 18 14" className="b-path" />
            <path d="M20 1v22" className="b-seam" />
          </svg>
          trustpath
        </a>
        {list && list.length > 1 && (
          <label className="picker">
            <span>Snapshot</span>
            <select value={reportId} onChange={(e) => (window.location.hash = `#/${e.target.value}`)}>
              {list.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name}, {new Date(r.generated_at).toLocaleDateString()}
                </option>
              ))}
            </select>
          </label>
        )}
      </header>
      <main>
        {error && <p className="notice">Couldn't load reports: {error}. Is `trustpath serve` running?</p>}
        {list && list.length === 0 && <Empty />}
        {report && <ReportView r={report} pathId={pathFromHash ?? null} />}
        {!report && !error && list?.length !== 0 && <p className="muted pad">Loading…</p>}
      </main>
    </div>
  );
}

function Empty() {
  return (
    <section className="empty">
      <h1>No snapshots yet</h1>
      <p>
        Run <code>trustpath demo</code> to analyse the sample company, or collect your own with{" "}
        <code>trustpath collect github --org YOUR_ORG</code> and <code>trustpath collect azure</code>, then{" "}
        <code>trustpath analyze --github github.json --azure azure.json</code>.
      </p>
    </section>
  );
}

/* ------------------------------------------------------------------ report */

function ReportView({ r, pathId }: { r: Report; pathId: string | null }) {
  const [tiers, setTiers] = useState<Set<Tier>>(new Set(["external", "org_member", "writer", "supply_chain"]));
  const [showDefended, setShowDefended] = useState(false);
  const [hoverNode, setHoverNode] = useState<string | null>(null);
  const [focusFinding, setFocusFinding] = useState<Finding | null>(null);

  const visible = useMemo(
    () => r.paths.filter((p) => tiers.has(p.tier) && (showDefended || p.severity !== "defended")),
    [r, tiers, showDefended],
  );
  const selected = pathId && r.paths.find((p) => p.id === pathId) ? pathId : null;
  const select = (id: string) => {
    setFocusFinding(null);
    window.location.hash = `#/${r.id}/path/${id}`;
  };
  const highlight = focusFinding ? new Set(focusFinding.paths) : null;
  const s = r.summary;
  const sel = selected ? r.paths.find((p) => p.id === selected)! : null;
  const findingsById = useMemo(() => new Map(r.findings.map((f) => [f.id, f])), [r]);

  return (
    <>
      <section className="lead">
        <p className="org">
          {r.snapshot_name}
          {r.tenant.domain ? `, tenant ${r.tenant.domain}` : ""}
        </p>
        <h1>
          {s.open_paths === 0 ? (
            "No open way from GitHub into Azure."
          ) : (
            <>
              {words(s.open_paths)} open {s.open_paths === 1 ? "way" : "ways"} from GitHub into Azure.
              {s.by_severity.critical > 0 && (
                <span className="crit-line">
                  {" "}
                  {words(s.by_severity.critical)} {s.by_severity.critical === 1 ? "is" : "are"} critical.
                </span>
              )}
            </>
          )}
        </h1>
        <p className="lede">
          Checked {s.repos} repositories, {s.oidc_jobs} workflow jobs that can request Azure tokens, and {s.identities}{" "}
          Azure identities with {s.federated_credentials} federated credentials. {s.defended_paths} more{" "}
          {s.defended_paths === 1 ? "path is" : "paths are"} already blocked by branch protection or environment
          reviewers.
        </p>
        <SevStrip s={s.by_severity} defended={s.defended_paths} />
      </section>

      <section className="graph-section" aria-labelledby="g-h">
        <div className="graph-head">
          <h2 id="g-h">Attack map</h2>
          <div className="filters" role="group" aria-label="Filter attackers">
            {(Object.keys(TIER_SHORT) as Tier[]).map((t) => {
              const n = r.paths.filter((p) => p.tier === t && (showDefended || p.severity !== "defended")).length;
              return (
                <button
                  key={t}
                  className={`chip${tiers.has(t) ? " on" : ""}`}
                  aria-pressed={tiers.has(t)}
                  disabled={n === 0}
                  onClick={() => {
                    const next = new Set(tiers);
                    next.has(t) ? next.delete(t) : next.add(t);
                    setTiers(next);
                  }}
                >
                  {TIER_SHORT[t]} <span>{n}</span>
                </button>
              );
            })}
            <label className="toggle">
              <input type="checkbox" checked={showDefended} onChange={(e) => setShowDefended(e.target.checked)} />
              Show defended paths
            </label>
          </div>
        </div>
        <p className="hint">
          Point at any box to trace everything that flows through it. Click to open the step-by-step attack.
        </p>
        {visible.length ? (
          <Graph
            paths={visible}
            highlight={highlight}
            selected={selected}
            onSelect={select}
            hoverNode={hoverNode}
            onHoverNode={setHoverNode}
          />
        ) : (
          <p className="muted pad">No paths match these filters.</p>
        )}
      </section>

      <section className="split">
        <PathList paths={visible} selected={selected} onSelect={select} />
        <div className="walk-col">
          {sel ? (
            <Walkthrough p={sel} findings={sel.causes.map((c) => findingsById.get(c)!).filter(Boolean)} />
          ) : (
            <div className="walk-empty">
              <h2>Pick a path</h2>
              <p className="muted">
                Choose one from the list or the map to see exactly how the attack works, step by step, and what
                closes it.
              </p>
            </div>
          )}
        </div>
      </section>

      <FixFirst findings={r.findings} focus={focusFinding} onFocus={setFocusFinding} />
      <Inventory r={r} />
      <footer className="foot muted">
        Generated {new Date(r.generated_at).toLocaleString()} by trustpath {r.tool_version}. Read-only analysis: nothing
        was changed in GitHub or Azure.
      </footer>
    </>
  );
}

function words(n: number): string {
  const w = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten", "Eleven", "Twelve"];
  return n < w.length ? w[n] : String(n);
}

function SevStrip({ s, defended }: { s: Record<Severity, number>; defended: number }) {
  const parts: [string, number][] = [
    ["critical", s.critical],
    ["high", s.high],
    ["medium", s.medium],
    ["low", s.low],
    ["defended", defended],
  ];
  const total = parts.reduce((a, [, n]) => a + n, 0) || 1;
  return (
    <div className="strip">
      <div className="strip-bar" aria-hidden="true">
        {parts.map(([k, n]) => n > 0 && <span key={k} className={`s-${k}`} style={{ flexGrow: n / total }} />)}
      </div>
      <ul className="strip-legend">
        {parts.map(([k, n]) => (
          <li key={k} className={`s-${k}`}>
            <b>{n}</b> {SEV_TEXT[k].toLowerCase()}
          </li>
        ))}
      </ul>
    </div>
  );
}

function PathList({ paths, selected, onSelect }: { paths: AttackPath[]; selected: string | null; onSelect: (id: string) => void }) {
  const sorted = [...paths].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || b.score - a.score);
  return (
    <div className="plist">
      <h2>Paths, worst first</h2>
      <ul>
        {sorted.map((p) => (
          <li key={p.id}>
            <button className={`prow s-${p.severity}${selected === p.id ? " sel" : ""}`} onClick={() => onSelect(p.id)}>
              <span className="sev-tag">{SEV_TEXT[p.severity]}</span>
              <span className="p-who">{p.tier_label}</span>
              <span className="p-route">
                <code>{p.repo}</code> to <b>{p.target}</b>
              </span>
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Walkthrough({ p, findings }: { p: AttackPath; findings: Finding[] }) {
  const steps: { title: React.ReactNode; body: React.ReactNode }[] = [
    {
      title: `${p.tier_label}`,
      body:
        p.tier === "external"
          ? `${p.repo} is a public repository, so this needs no account access at all.`
          : p.tier === "org_member"
            ? "Every member of the GitHub organisation can create a new repository by default."
            : p.tier === "supply_chain"
              ? "No one at the company has to do anything wrong: the attacker controls code the workflow downloads."
              : `Anyone with write access to ${p.repo}: an employee, a contractor, or a stolen developer token.`,
    },
    {
      title: <Md text={p.entry.how.charAt(0).toUpperCase() + p.entry.how.slice(1)} />,
      body: p.entry.job ? (
        <>
          Workflow job <code>{p.entry.job}</code>
        </>
      ) : (
        <>
          They control the workflow file on their own branch, so they can ask for a token for <code>{p.entry.context}</code>.
        </>
      ),
    },
    {
      title: "GitHub issues a signed token",
      body: (
        <>
          The token's subject is <code className="subject">{p.entry.subject}</code>
        </>
      ),
    },
    {
      title: `Azure accepts it as ${p.identity.name}`,
      body: (
        <>
          Federated credential <code>{p.credential.name}</code> trusts{" "}
          <code className="subject">{p.credential.pattern}</code>
          {p.credential.flexible ? " (a wildcard rule)" : ""}. No password or secret is involved.
        </>
      ),
    },
    {
      title: p.grant ? `${p.grant.label}` : "The identity has no Azure roles",
      body: p.grant ? (
        <>
          This identity {p.grant.meaning}.
          {p.grant.resources.length > 0 && (
            <ul className="res">
              {p.grant.resources.slice(0, 8).map((r) => (
                <li key={r.id}>
                  <code>{r.name}</code> <span className="muted">{r.type.split("/").pop()}</span>
                  {r.prod && <span className="prod">production</span>}
                </li>
              ))}
              {p.grant.resources.length > 8 && <li className="muted">and {p.grant.resources.length - 8} more</li>}
            </ul>
          )}
        </>
      ) : (
        "Nothing to steal yet, but any role added later is instantly exposed."
      ),
    },
  ];

  return (
    <article className={`walk s-${p.severity}`} aria-live="polite">
      <div className="walk-head">
        <span className="sev-tag big">{SEV_TEXT[p.severity]}</span>
        <h2>
          {p.tier_label} can become <code>{p.identity.name}</code>
        </h2>
      </div>
      {p.blocked_by && (
        <p className="blocked">
          Blocked: {p.blocked_by}. Keep this control in place. Without it, this path opens.
        </p>
      )}
      <ol className="steps">
        {steps.map((st, i) => (
          <li key={i}>
            <h3>{st.title}</h3>
            <div className="step-body">{st.body}</div>
          </li>
        ))}
      </ol>
      {findings.length > 0 && (
        <div className="why">
          <h3>What makes this possible, and how to close it</h3>
          {findings.map((f) => (
            <div key={f.id} className="cause">
              <h4>{f.title}</h4>
              <p className="muted small">{f.where}</p>
              <p>
                <Md text={f.why} />
              </p>
              <p className="fix">
                <strong>Fix:</strong> <Md text={f.fix} />
              </p>
            </div>
          ))}
        </div>
      )}
    </article>
  );
}

/** Tiny `code` renderer for backtick spans in rule text. */
function Md({ text }: { text: string }) {
  return (
    <>
      {text.split(/(`[^`]+`)/).map((part, i) =>
        part.startsWith("`") ? <code key={i}>{part.slice(1, -1)}</code> : <span key={i}>{part}</span>,
      )}
    </>
  );
}

function FixFirst({ findings, focus, onFocus }: { findings: Finding[]; focus: Finding | null; onFocus: (f: Finding | null) => void }) {
  const open = findings.filter((f) => f.open_paths > 0);
  if (!open.length) return null;
  return (
    <section className="fixes" aria-labelledby="fix-h">
      <h2 id="fix-h">Fix first</h2>
      <p className="muted">
        Each fix below closes every path that depends on it. Point at one to see those paths on the map.
      </p>
      <ol>
        {open.map((f) => (
          <li
            key={f.id}
            className={`fix-row s-${f.severity}${focus?.id === f.id ? " on" : ""}`}
            onMouseEnter={() => onFocus(f)}
            onMouseLeave={() => onFocus(null)}
          >
            <div className="fix-main">
              <span className="sev-tag">{SEV_TEXT[f.severity]}</span>
              <h3>{f.title}</h3>
              <span className="closes">
                closes {f.open_paths} {f.open_paths === 1 ? "path" : "paths"}
              </span>
            </div>
            <p className="where">{f.where}</p>
            <p>
              <Md text={f.fix} />
            </p>
          </li>
        ))}
      </ol>
    </section>
  );
}

function Inventory({ r }: { r: Report }) {
  return (
    <section className="inv" aria-labelledby="inv-h">
      <h2 id="inv-h">What was checked</h2>
      <div className="inv-grid">
        <details>
          <summary>
            {r.inventory.repos.length} repositories in {r.org}
          </summary>
          <table>
            <thead>
              <tr>
                <th>Repository</th>
                <th>Job</th>
                <th>Can get Azure token</th>
                <th>Risks</th>
              </tr>
            </thead>
            <tbody>
              {r.inventory.repos.flatMap((repo) =>
                repo.jobs.map((j, i) => (
                  <tr key={repo.name + j.key}>
                    <td>{i === 0 ? <code>{repo.name}</code> : ""}</td>
                    <td>
                      <code>{j.key.split("/").pop()}</code>
                    </td>
                    <td>{j.id_token ? (j.environment ? `yes, via ${j.environment}` : "yes") : "no"}</td>
                    <td>{j.risks.join(", ") || "none"}</td>
                  </tr>
                )),
              )}
            </tbody>
          </table>
        </details>
        <details>
          <summary>{r.inventory.identities.length} Azure identities trusting GitHub</summary>
          <table>
            <thead>
              <tr>
                <th>Identity</th>
                <th>Trusts</th>
                <th>Access</th>
              </tr>
            </thead>
            <tbody>
              {r.inventory.identities.map((i) => (
                <tr key={i.id}>
                  <td>
                    <code>{i.name}</code>
                  </td>
                  <td>
                    {i.credentials.map((c) => (
                      <code key={c.name} className="block-code">
                        {c.pattern}
                      </code>
                    ))}
                  </td>
                  <td>{i.grants.map((g) => g.label).join("; ") || "none"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      </div>
    </section>
  );
}
