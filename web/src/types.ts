export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type ViewId = "overview" | "findings" | "hosts" | "access" | "timeline";

export interface BoardEngagement {
  name: string;
  platform: string;
  domain: string;
  scope: string[];
  headline: string;
  domainOwned: boolean;
  userCount: number;
  userTagLine: string;
  timer: string;
  refreshSeconds: number;
  masked: boolean;
  created: string;
}

export interface BoardProgress {
  checksDone: number;
  checksTotal: number;
  checksPct: number;
  ownedHosts: number;
  totalHosts: number;
  ownedPct: number;
  questionsDone: number;
  questionsTotal: number;
  questionsPct: number;
  flagCount: number;
  totalServices: number;
  credCount: number;
  findingCount: number;
  segmentCount: number;
}

export interface FindingItem {
  id: number;
  severity: Severity;
  title: string;
  host: string;
  detail: string;
  evidence: string;
  added: string;
}

export interface ServiceItem {
  key: string;
  port: number;
  proto: string;
  name: string;
  version: string;
  done: number;
  total: number;
  pct: number;
}

export interface HostPathItem {
  service: string;
  status: number;
  path: string;
  vhost: string;
}

export interface HostTechItem {
  service: string;
  label: string;
}

export interface HostShareItem {
  name: string;
  perm: string;
  user: string;
}

export interface HostLocalClue {
  key: string;
  text: string;
  note: string;
  done: boolean;
}

export interface HostItem {
  ip: string;
  hostnames: string[];
  os: string;
  tags: string[];
  owned: boolean;
  checksDone: number;
  checksTotal: number;
  checksPct: number;
  findingCount: number;
  services: ServiceItem[];
  paths: HostPathItem[];
  tech: HostTechItem[];
  shares: HostShareItem[];
  local: HostLocalClue[];
}

export interface TopologySegment {
  network: string;
  hostCount: number;
  hosts: string[];
  reach: string;
}

export interface PivotItem {
  host: string;
  network: string;
  via?: string;
}

export interface CredItem {
  id: number;
  who: string;
  user: string;
  domain: string;
  kind: string;
  secret: string;
  source: string;
  validOn: string[];
  invalidOn: string[];
}

export interface SharedSecretGroup {
  count: number;
  kind: string;
  maskedSecret: string;
  users: string[];
}

export interface MultiHostCred {
  id: number;
  who: string;
  hosts: string[];
}

export interface AccessMatrixRow {
  who: string;
  targets: string[];
}

export interface AnswerRow {
  label: string;
  answered: boolean;
  value: string | null;
}

export interface SuggestionItem {
  host: string;
  service: string;
  topicId: string;
  text: string;
  note: string;
}

export interface TimelineEvent {
  at: string;
  timeLabel: string;
  kind: string;
  host: string;
  text: string;
}

export interface BoardPayload {
  engagement: BoardEngagement;
  progress: BoardProgress;
  summary: {
    counts: Record<Severity, number>;
    top: FindingItem[];
    owned: string[];
    path: string[];
    answered: number;
    questions: number;
  };
  findings: FindingItem[];
  hosts: HostItem[];
  topology: TopologySegment[];
  pivots: PivotItem[];
  access: {
    creds: CredItem[];
    sharedSecrets: SharedSecretGroup[];
    multiHost: MultiHostCred[];
    matrix: AccessMatrixRow[];
  };
  answers: AnswerRow[];
  nextSteps: {
    gaps: string[];
    suggestions: SuggestionItem[];
  };
  timeline: TimelineEvent[];
}
