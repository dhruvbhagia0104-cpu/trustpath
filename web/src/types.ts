export type Severity = "critical" | "high" | "medium" | "low";
export type PathSeverity = Severity | "defended";
export type Tier = "external" | "org_member" | "writer" | "supply_chain";

export interface Grant {
  role: string;
  scope: string;
  label: string;
  impact: Severity;
  meaning: string;
  kind: "rbac" | "graph";
  resources: { name: string; type: string; id: string; prod: boolean }[];
}

export interface AttackPath {
  id: string;
  tier: Tier;
  tier_label: string;
  repo: string;
  repo_visibility: string;
  entry: { how: string; context: string; subject: string; job: string | null };
  credential: { name: string; pattern: string; flexible: boolean };
  identity: { id: string; name: string; kind: string };
  grant: Grant | null;
  target: string;
  severity: PathSeverity;
  score: number;
  blocked_by: string | null;
  causes: string[];
}

export interface Finding {
  id: string;
  rule: string;
  title: string;
  why: string;
  fix: string;
  where: string;
  detail: string;
  paths: string[];
  open_paths: number;
  severity: Severity;
}

export interface Report {
  id: string;
  tool_version: string;
  generated_at: string;
  snapshot_name: string;
  org: string;
  tenant: { id?: string; domain?: string };
  summary: {
    repos: number;
    workflows: number;
    oidc_jobs: number;
    identities: number;
    federated_credentials: number;
    open_paths: number;
    defended_paths: number;
    by_severity: Record<Severity, number>;
    worst: Severity | null;
  };
  paths: AttackPath[];
  findings: Finding[];
  inventory: {
    repos: {
      name: string;
      visibility: string;
      default_branch: string;
      jobs: { key: string; triggers: string[]; id_token: boolean; environment: string | null; azure_login: boolean; risks: string[] }[];
    }[];
    identities: {
      id: string;
      name: string;
      kind: string;
      credentials: { name: string; pattern: string; flexible: boolean }[];
      grants: { label: string; impact: Severity }[];
    }[];
  };
}

export interface ReportSummary {
  id: string;
  name: string;
  generated_at: string;
  open_paths: number;
  worst: Severity | null;
  by_severity: Record<Severity, number>;
}
