export interface User {
  id: number;
  email: string;
  full_name: string;
  role: string;
  is_active: boolean;
  created_at: string;
}

export interface AuthToken {
  access_token: string;
  token_type: string;
}

export interface Conversation {
  id: number;
  title: string;
  is_active: boolean;
  created_at: string;
  updated_at: string;

  context_state?: Record<string, unknown> | null;
}

export interface ChatMessage {
  id: number;
  conversation_id: number;
  sender: "user" | "assistant" | "system" | string;
  content: string;
  detected_intent?: string | null;
  extracted_entities?: Record<string, unknown> | null;
  created_at: string;
  nlp_metadata?: Record<string, unknown> | null;
}

export interface ChatTurn {
  conversation: Conversation;
  user_message: ChatMessage;
  assistant_message: ChatMessage;
}

export interface ChatContext {
  active_asset_id?: number | null;
  active_cve_id?: string | null;
  active_finding_id?: number | null;
}

export type AssetType =
  | "server"
  | "workstation"
  | "web_app"
  | "network_device";

export type AssetEnvironment = "production" | "staging" | "dev";
export type AssetCriticality = "low" | "medium" | "high" | "critical";

export interface Asset {
  id: number;
  name: string;
  asset_type: string;
  ip_address: string | null;
  hostname: string | null;
  environment: string;
  criticality: string;
  description: string | null;
  owner_id: number | null;
  created_at: string;
  updated_at: string;
}

export interface AssetPayload {
  name: string;
  asset_type: AssetType;
  ip_address: string | null;
  hostname: string | null;
  environment: AssetEnvironment;
  criticality: AssetCriticality;
  description: string | null;
}

export interface AssetFilters {
  search?: string;
  asset_type?: string;
  environment?: string;
  criticality?: string;
}

export type VulnerabilitySeverity = "low" | "medium" | "high" | "critical";
export type FindingStatus = "open" | "confirmed" | "mitigated" | "false_positive";
export type ApplicabilityStatus = "affected" | "not_affected" | "unknown" | "needs_review";

export interface Vulnerability {
  id: number;
  cve_id: string;
  title: string;
  description: string;
  severity: string;
  cvss_score: number | null;
  cvss_vector: string | null;
  affected_cpes: string[] | null;
  references: string[] | null;
  source_id: number | null;
  published_at: string | null;
  created_at: string;
}

export interface ThreatIntelligenceSourceSummary {
  id: number;
  name: string;
  source_type: string;
  base_url: string | null;
  last_synced_at: string | null;
}

export interface ProviderAdvisory {
  id: number;
  source_id: number;
  native_id: string;
  cve_id: string | null;
  title: string | null;
  summary: string | null;
  severity: string | null;
  cvss_score: number | null;
  cvss_vector: string | null;
  package_ecosystem: string | null;
  package_name: string | null;
  affected_ranges: unknown[] | null;
  aliases: string[] | null;
  references: string[] | null;
  known_exploited: boolean | null;
  date_added: string | null;
  due_date: string | null;
  published_at: string | null;
  modified_at: string | null;
  retrieved_at: string;
  source: ThreatIntelligenceSourceSummary;
}

export interface VulnerabilityDetail extends Vulnerability {
  advisories: ProviderAdvisory[];
}

export interface Finding {
  id: number;
  asset_id: number;
  vulnerability_id: number;
  software_version_id: number | null;
  status: FindingStatus;
  applicability_status: ApplicabilityStatus;
  confidence_score: number;
  applicability_reason: string | null;
  detected_at: string;
  updated_at: string;
}

export interface FindingUpdate {
  status?: FindingStatus;
  applicability_status?: ApplicabilityStatus;
  confidence_score?: number;
  applicability_reason?: string | null;
}

export interface VulnerabilityFilters {
  cve_id?: string;
  severity?: string;
}

export interface FindingFilters {
  asset_id?: number;
  status?: string;
  severity?: string;
}

export interface Evidence {
  id: number;
  finding_id: number;
  evidence_type: string;
  source_tool: string | null;
  raw_data: string;
  structured_data: Record<string, unknown> | null;
  collected_at: string;
}

export interface EvidenceCreate {
  finding_id: number;
  evidence_type: string;
  source_tool?: string | null;
  raw_data: string;
  structured_data?: Record<string, unknown> | null;
}

export type AlertSeverity = "info" | "low" | "medium" | "high" | "critical";
export type AlertStatus = "acknowledged" | "unacknowledged";

export interface Alert {
  id: number;
  asset_id: number | null;
  finding_id: number | null;
  severity: AlertSeverity;
  title: string;
  message: string;
  is_acknowledged: boolean;
  acknowledged_at: string | null;
  created_at: string;
}

export interface AlertCreate {
  asset_id?: number | null;
  finding_id?: number | null;
  severity: AlertSeverity;
  title: string;
  message: string;
}

export interface AlertFilters {
  severity?: string;
  status?: AlertStatus | "";
}

export type RemediationStatus =
  | "planned"
  | "in_progress"
  | "completed"
  | "failed";

export type RemediationSource = "recommended" | "user_reported";

export interface Remediation {
  id: number;
  finding_id: number;
  action_type: string;
  action_source: RemediationSource;
  summary: string;
  steps_taken: string | null;
  status: RemediationStatus;
  performed_by: string | null;
  created_at: string;
  completed_at: string | null;
}

export interface RemediationCreate {
  action_type: string;
  action_source?: RemediationSource;
  summary: string;
  steps_taken?: string | null;
  status?: RemediationStatus;
  performed_by?: string | null;
}

export interface RemediationUpdate {
  action_type?: string;
  summary?: string;
  steps_taken?: string | null;
  status?: RemediationStatus;
  performed_by?: string | null;
}

export type VerificationMethod =
  | "rescan"
  | "version_check"
  | "manual_review";

export type VerificationOutcome =
  | "VERIFIED_FIXED"
  | "STILL_AFFECTED"
  | "UNABLE_TO_VERIFY"
  | "NEEDS_REVIEW";

export interface Verification {
  id: number;
  finding_id: number;
  remediation_id: number | null;
  verification_method: VerificationMethod;
  outcome: VerificationOutcome;
  is_resolved: boolean;
  notes: string | null;
  verified_by: string | null;
  verified_at: string;
}

export interface VerificationCreate {
  remediation_id?: number | null;
  verification_method: VerificationMethod;
  outcome?: VerificationOutcome;
  is_resolved?: boolean;
  notes?: string | null;
  verified_by?: string | null;
}

export interface DashboardOverview {
  total_assets: number;
  total_technologies: number;
  total_unique_vulnerabilities: number;
  total_findings: number;
  affected_findings: number;
  open_alerts: number;
}

export interface DashboardDistribution {
  key: string;
  count: number;
}

export interface DashboardAssetExposure {
  asset_id: number;
  asset_name: string;
  asset_type: string;
  criticality: string;
  affected_findings: number;
  critical_high_findings: number;
  latest_finding_at: string | null;
}

export interface DashboardRecentFinding {
  finding_id: number;
  asset_id: number;
  asset_name: string;
  product: string | null;
  version: string | null;
  cve_id: string;
  title: string;
  severity: string;
  applicability_status: string;
  confidence_score: number;
  workflow_status: string;
  updated_at: string;
}

export interface DashboardRecentAlert {
  alert_id: number;
  asset_id: number | null;
  asset_name: string | null;
  finding_id: number | null;
  severity: string;
  title: string;
  message: string;
  is_acknowledged: boolean;
  created_at: string;
}

export interface DashboardThreatSource {
  provider: string;
  last_successful_sync: string | null;
  last_attempt: string | null;
  status: string;
  records_processed: number;
  latest_error: string | null;
}


export interface Day3ApplicabilityAssessmentResponse {
  finding_id: number;
  vulnerability_id: string;
  applicability_status: ApplicabilityStatus;
  confidence_score: number;
  applicability_reason: string;
  evidence_id: number;
  assessment_note: string;
}

export interface Day3RemediationAssessmentResponse {
  finding_id: number;
  status: string | null;
  note: string;
  execution_performed: false;
  recommendations: Array<{
    id: number;
    summary: string;
    status: RemediationStatus;
    action_source: RemediationSource;
  }>;
}

export interface Day3VerificationAssessmentRequest {
  remediation_reported_by_user?: boolean;
  observed_version?: string | null;
  expected_fixed_version?: string | null;
  technical_evidence_id?: number | null;
}

export interface Day3VerificationAssessmentResponse {
  verification_persisted: false;
  finding_closed: false;
  note: string;
  status?: string;
  verified?: boolean;
  explanation?: string;
  [key: string]: unknown;
}
