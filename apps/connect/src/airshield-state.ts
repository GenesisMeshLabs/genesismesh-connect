/** A bounded display projection from the native, read-only local adapter. */
export interface AirShieldSnapshot {
  observed_at: string;
  version: string;
  health: {
    state: string;
    connected: boolean;
    operational_ready: boolean;
    identity_verified: boolean;
    known_nodes: number;
    queue_depth: number;
    telemetry_age_seconds: number | null;
  };
  incidents: {
    key: string;
    protocol: string;
    title: string;
    severity: string;
    state: string;
    last_seen: string | null;
    occurrences: number | null;
  }[];
  matched_count: number;
}

export function airShieldReadiness(health: AirShieldSnapshot["health"]): string {
  if (!health.connected) return "Radio disconnected at last read";
  if (!health.identity_verified) return "Radio identity unconfirmed at last read";
  return health.operational_ready
    ? "Monitoring ready at last read"
    : "Monitoring needs attention at last read";
}

export function airShieldDate(value: string | null): string {
  if (!value) return "Not reported";
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toLocaleString() : "Not reported";
}

export function airShieldState(value: string): string {
  return ({ open: "Open", acknowledged: "Acknowledged", resolved: "Resolved", observed: "One-time observation" } as Record<string, string>)[value] || "Unspecified state";
}

export function airShieldSeverity(value: string): string {
  return ({ info: "Information", low: "Low", medium: "Medium", high: "High", critical: "Critical", warning: "Warning" } as Record<string, string>)[value] || "Unspecified severity";
}
