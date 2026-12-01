import type { AxiosInstance, AxiosResponse } from "axios";
import { handleAxiosError, debug } from "@/services/logger";
import { createAuthenticatedApiClient } from "@/services/httpClient";

import type AuthService from "@/services/auth";
import type { ActiveBreakglass, AvailableBreakglass, Breakglass, SessionCR } from "@/model/breakglass";
import type { MessageOfTheDay } from "@/model/motd";

function normalizeList<T>(value: unknown): T[] {
  if (Array.isArray(value)) {
    return value as T[];
  }
  if (value && typeof value === "object") {
    const items = (value as { items?: unknown }).items;
    if (Array.isArray(items)) {
      return items as T[];
    }
  }
  return [];
}

export type SessionSearchParams = {
  mine?: boolean;
  approver?: boolean;
  approvedByMe?: boolean;
  activeOnly?: boolean;
  state?: string;
  cluster?: string;
  user?: string;
  group?: string;
  name?: string;
};

export default class BreakglassService {
  public async fetchMyOutstandingRequests(): Promise<SessionCR[]> {
    // Use RESTful endpoint with filtering
    debug("BreakglassService.fetchMyOutstandingRequests", "Fetching outstanding requests");
    try {
      const r = await this.client.get("/breakglassSessions", {
        params: { mine: true, approver: false, state: "pending,waitingforscheduledtime" },
      });
      const sessions = normalizeList<SessionCR>(r.data);
      debug("BreakglassService.fetchMyOutstandingRequests", "Fetched outstanding requests", {
        count: sessions.length,
      });
      return sessions;
    } catch (e) {
      handleAxiosError("BreakglassService.fetchMyOutstandingRequests", e, "Failed to fetch outstanding requests");
      debug("BreakglassService.fetchMyOutstandingRequests", "Request failed", { errorMessage: (e as Error)?.message });
      throw e; // Re-throw so UI can show error state
    }
  }
  private client: AxiosInstance;
  private auth: AuthService;

  constructor(auth: AuthService) {
    this.auth = auth;
    debug("BreakglassService", "Initializing authenticated API client");
    this.client = createAuthenticatedApiClient(this.auth);
    // Note: Error handling is done in individual methods to provide context-specific messages.
    // Do NOT add a response interceptor that calls handleAxiosError here, as it would cause
    // duplicate error toasts (interceptor + method catch block).
  }

  // Backend endpoints:
  // GET /api/breakglassEscalations -> []BreakglassEscalationSpec
  // GET /api/breakglassSessions -> []BreakglassSession
  private async fetchAvailableEscalations(): Promise<AvailableBreakglass[]> {
    try {
      debug("BreakglassService.fetchAvailableEscalations", "Fetching available escalations");
      const r = await this.client.get("/breakglassEscalations");
      // Each escalation spec has: allowed (clusters, groups), approvers (users, groups), escalatedGroup, maxValidFor, retainFor, idleTimeout, clusterConfigRefs, denyPolicyRefs
      // We explode multi-cluster escalations into individual entries per cluster so UI can show sessions per cluster.
      const data = normalizeList<Record<string, unknown>>(r.data);
      const output: AvailableBreakglass[] = [];
      data.forEach((item: Record<string, unknown>) => {
        const spec = (item?.spec || {}) as Record<string, unknown>;
        const allowed = (spec.allowed || {}) as Record<string, unknown>;
        const approvers = (spec.approvers || {}) as Record<string, unknown>;
        const clusters: string[] = Array.isArray(allowed.clusters) ? (allowed.clusters as string[]) : [];
        const clusterRefs: string[] = Array.isArray(spec.clusterConfigRefs) ? (spec.clusterConfigRefs as string[]) : [];
        const scope = Array.from(new Set([...clusters, ...clusterRefs]));
        const concrete = scope.filter((cl) => !isClusterPattern(cl));
        const allowedGroups: string[] = Array.isArray(allowed.groups) ? (allowed.groups as string[]) : [];
        const escalatedGroup: string = (spec.escalatedGroup ||
          spec.escalatedgroup ||
          spec.escalated_group ||
          "") as string;
        const basePartial = {
          escalationName: ((item.metadata as Record<string, unknown> | undefined)?.name || "") as string,
          escalationUID: ((item.metadata as Record<string, unknown> | undefined)?.uid || "") as string,
          displayName: (spec.displayName ||
            (item.metadata as Record<string, unknown> | undefined)?.name ||
            "") as string,
          from: allowedGroups[0] || "",
          to: escalatedGroup,
          duration: parseDuration(spec.maxValidFor as string | undefined) || 3600,
          selfApproval: !hasApprovers(approvers),
          approvalGroups: Array.isArray(approvers.groups) ? (approvers.groups as string[]) : [],
          requestReason: spec.requestReason
            ? {
                mandatory: !!(spec.requestReason as Record<string, unknown>).mandatory,
                description: ((spec.requestReason as Record<string, unknown>).description || "") as string,
              }
            : undefined,
          approvalReason: spec.approvalReason
            ? {
                mandatory: !!(spec.approvalReason as Record<string, unknown>).mandatory,
                description: ((spec.approvalReason as Record<string, unknown>).description || "") as string,
              }
            : undefined,
          motd: toMotd(spec.motd),
        };
        concrete.forEach((cl) => output.push({ ...basePartial, cluster: cl }));
        if (concrete.length < scope.length) {
          // A pattern needs a concrete target: one card with a cluster picker.
          const options = Array.isArray(item.clusterOptions) ? (item.clusterOptions as string[]) : [];
          output.push({ ...basePartial, cluster: "", clusterOptions: options });
        } else if (scope.length === 0) {
          output.push({ ...basePartial, cluster: "" });
        }
      });
      debug("BreakglassService.fetchAvailableEscalations", "Built available escalations", { count: output.length });
      return output;
    } catch (e) {
      handleAxiosError("BreakglassService.fetchAvailableEscalations", e, "Failed to fetch escalations");
      debug("BreakglassService.fetchAvailableEscalations", "Request failed", {
        errorMessage: (e as Error)?.message,
      });
      throw e;
    }
  }

  public async fetchActiveSessions(): Promise<ActiveBreakglass[]> {
    try {
      debug("BreakglassService.fetchActiveSessions", "Fetching active sessions");
      const r = await this.client.get("/breakglassSessions", {
        params: { state: "approved", mine: true, approver: false, activeOnly: true },
      });
      const data = normalizeList<SessionCR>(r.data);
      debug("BreakglassService.fetchActiveSessions", "Fetched active sessions", { count: data.length });
      // Normalize approved sessions to a shape that includes metadata/spec/status so
      // callers (getBreakglasses) can build sessionActive/sessionPending consistently.
      return data.map((ses: SessionCR) => ({
        name: ses?.metadata?.name || ses.name || "",
        metadata: ses?.metadata || {},
        spec: ses?.spec || {},
        status: ses?.status || {},
        // canonical convenience fields used by matching logic
        group: (ses?.spec && ses.spec.grantedGroup) || ses?.group || "",
        expiry:
          ses?.status && ses.status.expiresAt ? new Date(ses.status.expiresAt).getTime() / 1000 : ses?.expiry || 0,
        cluster: (ses?.spec && ses.spec.cluster) || ses?.cluster || "",
        state: (ses?.status && ses.status.state) || "Approved",
        // include full session object for downstream UI
        sessionActive: ses,
      }));
    } catch (e) {
      handleAxiosError("BreakglassService.fetchActiveSessions", e, "Failed to fetch active sessions");
      debug("BreakglassService.fetchActiveSessions", "Request failed", { errorMessage: (e as Error)?.message });
      return [];
    }
  }

  // Fetch sessions in pending state that the current user can approve
  public async fetchPendingSessionsForApproval(): Promise<SessionCR[]> {
    try {
      debug("BreakglassService.fetchPendingSessionsForApproval", "Fetching pending sessions for approval");
      const r = await this.client.get("/breakglassSessions", {
        params: { state: "pending", approver: true, mine: false },
      });
      const data = normalizeList<SessionCR>(r.data);
      debug("BreakglassService.fetchPendingSessionsForApproval", "Fetched pending sessions", { count: data.length });

      // Backend now returns sessions with approvalReason populated from session.spec.approvalReasonConfig
      // For backward compatibility with older sessions that don't have the config stored,
      // fall back to enriching from escalations if approvalReason is missing
      const needsEnrichment = data.some(
        (p: SessionCR) => !(p as unknown as Record<string, unknown>).approvalReason && !p.spec?.approvalReasonConfig,
      );

      if (!needsEnrichment) {
        // All sessions have approvalReason from backend, no enrichment needed
        return data.map((p: SessionCR) => {
          // Normalize: if approvalReason is at top level (backend enriched), use it
          // Otherwise, fall back to spec.approvalReasonConfig
          const out = { ...p } as SessionCR & { approvalReason?: unknown };
          if (!(p as unknown as Record<string, unknown>).approvalReason && p.spec?.approvalReasonConfig) {
            out.approvalReason = p.spec.approvalReasonConfig;
          }
          return out;
        });
      }

      // Fetch available escalations to enrich older sessions that lack approvalReason config
      let escalations: AvailableBreakglass[] = [];
      try {
        escalations = await this.fetchAvailableEscalations();
      } catch {
        // ignore; we can proceed without config
        escalations = [];
      }
      // Map pending sessions to include approvalReason based on cluster+grantedGroup
      return data.map((p: SessionCR) => {
        // Use backend-provided approvalReason or spec.approvalReasonConfig if available
        if ((p as unknown as Record<string, unknown>).approvalReason) {
          return p;
        }
        if (p.spec?.approvalReasonConfig) {
          const out = { ...p } as SessionCR & { approvalReason?: unknown };
          out.approvalReason = p.spec.approvalReasonConfig;
          return out;
        }
        // Fallback: look up from escalations (for old sessions without stored config)
        const cluster = (p.spec && p.spec.cluster) || p.cluster || "";
        const group = (p.spec && p.spec.grantedGroup) || p.group || "";
        const match = escalations.find(
          (e: AvailableBreakglass) =>
            e.cluster === cluster && (e.to === group || (e as unknown as Record<string, unknown>).group === group),
        );
        if (match && match.approvalReason) {
          const out = { ...p } as SessionCR & { approvalReason?: unknown };
          out.approvalReason = match.approvalReason;
          return out;
        }
        return p;
      });
    } catch (e) {
      handleAxiosError("BreakglassService.fetchPendingSessionsForApproval", e, "Failed to fetch pending sessions");
      debug("BreakglassService.fetchPendingSessionsForApproval", "Request failed", {
        errorMessage: (e as Error)?.message,
      });
      throw e;
    }
  }

  public async searchSessions(params: SessionSearchParams = {}): Promise<SessionCR[]> {
    try {
      debug("BreakglassService.searchSessions", "Searching sessions", { params });
      const response = await this.client.get("/breakglassSessions", {
        params,
      });
      const results = normalizeList<SessionCR>(response.data);
      debug("BreakglassService.searchSessions", "Search complete", { count: results.length });
      return results;
    } catch (e) {
      const { message } = handleAxiosError("BreakglassService.searchSessions", e, "Failed to search sessions", false);
      debug("BreakglassService.searchSessions", "Search failed", { errorMessage: message });
      throw new Error(message);
    }
  }

  public async requestBreakglass(
    transition: Breakglass,
    reason?: string,
    duration?: number,
    scheduledStartTime?: string,
    ticketSystemID?: string,
  ): Promise<AxiosResponse> {
    // Backend expects POST /api/breakglassSessions with body { cluster, user, group, reason, duration, scheduledStartTime, ticketSystemID }
    try {
      debug("BreakglassService.requestBreakglass", "Requesting breakglass", {
        transition,
        duration,
        scheduledStartTime,
      });
      const username = await this.auth.getUserEmail(); // Derive username from auth service
      // backend expects short schema keys: cluster, user, group
      const body: {
        cluster: string;
        group: string;
        user: string;
        escalationName?: string;
        reason?: string;
        duration?: number;
        scheduledStartTime?: string;
        ticketSystemID?: string;
      } = { cluster: transition.cluster, group: transition.to, user: username };
      if (transition.escalationName) body.escalationName = transition.escalationName;
      if (reason && reason.trim().length > 0) body.reason = reason;
      if (duration && duration > 0) body.duration = Math.floor(duration);
      if (scheduledStartTime) body.scheduledStartTime = scheduledStartTime;
      if (ticketSystemID !== undefined) body.ticketSystemID = ticketSystemID;
      const response = await this.client.post("/breakglassSessions", body);
      debug("BreakglassService.requestBreakglass", "Request submitted", { status: response.status });
      return response;
    } catch (e) {
      handleAxiosError("BreakglassService.requestBreakglass", e, "Failed to request breakglass");
      debug("BreakglassService.requestBreakglass", "Request failed", { errorMessage: (e as Error)?.message });
      throw e;
    }
  }

  // Approve a pending breakglass session by session name (metadata.name)
  public async approveBreakglass(sessionName: string, reason?: string): Promise<AxiosResponse> {
    // RESTful: POST /api/breakglassSessions/:sessionName/approve
    try {
      debug("BreakglassService.approveBreakglass", "Approving breakglass", { sessionName });
      const body: Record<string, string> = {};
      if (reason && reason.trim().length > 0) body.reason = reason;
      const response = await this.client.post(`/breakglassSessions/${encodeURIComponent(sessionName)}/approve`, body);
      debug("BreakglassService.approveBreakglass", "Approval submitted", { status: response.status });
      return response;
    } catch (e) {
      handleAxiosError("BreakglassService.approveBreakglass", e, "Failed to approve breakglass");
      debug("BreakglassService.approveBreakglass", "Approval failed", { errorMessage: (e as Error)?.message });
      throw e;
    }
  }

  // Reject a pending breakglass session by session name (metadata.name)
  public async rejectBreakglass(sessionName: string, reason?: string): Promise<AxiosResponse> {
    // RESTful: POST /api/breakglassSessions/:sessionName/reject
    try {
      debug("BreakglassService.rejectBreakglass", "Rejecting breakglass", { sessionName });
      const body: Record<string, string> = {};
      if (reason && reason.trim().length > 0) body.reason = reason;
      const response = await this.client.post(`/breakglassSessions/${encodeURIComponent(sessionName)}/reject`, body);
      debug("BreakglassService.rejectBreakglass", "Rejection submitted", { status: response.status });
      return response;
    } catch (e) {
      handleAxiosError("BreakglassService.rejectBreakglass", e, "Failed to reject breakglass");
      debug("BreakglassService.rejectBreakglass", "Rejection failed", { errorMessage: (e as Error)?.message });
      throw e;
    }
  }

  private async dropSessionByName(
    sessionName: string,
    logContext: string,
    errorMessage: string,
    pushToUI = true,
  ): Promise<AxiosResponse> {
    try {
      debug(logContext, "Dropping breakglass session", { sessionName });
      const response = await this.client.post(`/breakglassSessions/${encodeURIComponent(sessionName)}/drop`);
      debug(logContext, "Drop submitted", { status: response.status });
      return response;
    } catch (e) {
      handleAxiosError(logContext, e, errorMessage, pushToUI);
      debug(logContext, "Drop failed", { errorMessage: (e as Error)?.message });
      throw e;
    }
  }

  public async dropBreakglass(breakglass: Breakglass): Promise<AxiosResponse> {
    // Call backend drop endpoint: POST /api/breakglassSessions/:name/drop
    const bg: Breakglass = breakglass;
    const name =
      bg.sessionActive?.metadata?.name ||
      bg.sessionPending?.metadata?.name ||
      bg.name ||
      bg.sessionActive?.name ||
      bg.sessionPending?.name;
    if (!name) throw new Error("Missing session name for drop");
    return this.dropSessionByName(name, "BreakglassService.dropBreakglass", "Failed to drop breakglass session");
  }

  public async fetchHistoricalSessions(): Promise<ActiveBreakglass[]> {
    try {
      debug("BreakglassService.fetchHistoricalSessions", "Fetching historical sessions");
      const response = await this.client.get("/breakglassSessions", {
        params: { state: "rejected,withdrawn,expired,idleexpired", mine: true, approver: false },
      });
      const all = normalizeList<SessionCR>(response.data);
      debug("BreakglassService.fetchHistoricalSessions", "Fetched historical sessions", { count: all.length });
      return all.map((ses: SessionCR) => ({
        name: ses?.metadata?.name || "",
        metadata: ses.metadata,
        group: ses?.spec?.grantedGroup || "",
        expiry: ses?.status?.expiresAt ? new Date(ses.status.expiresAt).getTime() / 1000 : 0,
        cluster: ses?.spec?.cluster || "",
        state: ses?.status?.state || "Unknown", // Use canonical state from backend
        started: (ses?.status?.startedAt as string) || ses?.metadata?.creationTimestamp || "",
        ended: (ses?.status?.endedAt as string) || ses?.status?.expiresAt || "",
        reasonEnded: ses?.status?.reasonEnded || "",
      }));
    } catch (e) {
      handleAxiosError(
        "BreakglassService.fetchHistoricalSessions",
        e,
        "Unable to load historical sessions. Showing recent activity only.",
      );
      debug("BreakglassService.fetchHistoricalSessions", "Request failed", { errorMessage: (e as Error)?.message });
      return [];
    }
  }

  // Fetch sessions belonging to the current user (approved + expired/timed-out + historical)
  public async fetchMySessions(): Promise<ActiveBreakglass[]> {
    try {
      debug("BreakglassService.fetchMySessions", "Fetching my sessions");
      const [activeResp, timedOutResp, historical] = await Promise.all([
        this.client.get("/breakglassSessions", {
          params: { mine: true, approver: false, state: "approved", activeOnly: true },
        }),
        this.client.get("/breakglassSessions", { params: { mine: true, approver: false, state: "timeout" } }),
        this.fetchHistoricalSessions(),
      ]);
      const approved = normalizeList<SessionCR>(activeResp.data);
      const timedOut = normalizeList<SessionCR>(timedOutResp.data);

      // Normalize entries to ActiveBreakglass shape
      const approvedNormalized = approved.map((ses) => this.normalizeSessionRecord(ses));
      const timedOutNormalized = timedOut.map((ses) => this.normalizeSessionRecord(ses));

      // Merge all session sources (approved + timed-out + historical) and dedupe by session name
      const combined = [...approvedNormalized, ...timedOutNormalized, ...historical];
      const seen = new Map<string, ActiveBreakglass>();
      for (const s of combined) {
        const key = s?.name || (s?.metadata && s.metadata.name) || `${s.group}-${s.cluster}-${s.expiry}`;
        if (!seen.has(key)) seen.set(key, s);
      }
      const result = Array.from(seen.values());
      debug("BreakglassService.fetchMySessions", "Compiled my sessions", { count: result.length });
      return result;
    } catch (e) {
      handleAxiosError("BreakglassService.fetchMySessions", e, "Failed to fetch my sessions");
      debug("BreakglassService.fetchMySessions", "Request failed", { errorMessage: (e as Error)?.message });
      return [];
    }
  }

  // Fetch sessions that the current user approved (includes approved + timed-out sessions)
  public async fetchSessionsIApproved(): Promise<ActiveBreakglass[]> {
    try {
      debug("BreakglassService.fetchSessionsIApproved", "Fetching sessions I approved");
      const response = await this.client.get("/breakglassSessions", {
        params: { state: "approved,timeout", mine: false, approver: false, approvedByMe: true },
      });
      const data = normalizeList<SessionCR>(response.data);

      const combined = data.map((ses) => this.normalizeSessionRecord(ses));
      const seen = new Map<string, ActiveBreakglass>();
      for (const s of combined) {
        const key = s?.name || `${s.group}-${s.cluster}-${s.expiry}`;
        if (!seen.has(key)) seen.set(key, s);
      }
      const result = Array.from(seen.values());
      debug("BreakglassService.fetchSessionsIApproved", "Compiled sessions I approved", { count: result.length });
      return result;
    } catch (e) {
      handleAxiosError("BreakglassService.fetchSessionsIApproved", e, "Failed to fetch sessions I approved");
      debug("BreakglassService.fetchSessionsIApproved", "Request failed", { errorMessage: (e as Error)?.message });
      return [];
    }
  }

  public async getBreakglasses(): Promise<Breakglass[]> {
    debug("BreakglassService.getBreakglasses", "Aggregating breakglass data");
    const [available, active, pending, historical] = await Promise.all([
      this.fetchAvailableEscalations(),
      this.fetchActiveSessions(),
      this.fetchMyOutstandingRequests(),
      this.fetchHistoricalSessions(),
    ]);
    debug("BreakglassService.getBreakglasses", "Fetched collections", {
      available: available.length,
      active: active.length,
      pending: pending.length,
      historical: historical.length,
    });
    const ownedBy = (av: AvailableBreakglass, session: Pick<SessionCR, "metadata">) => {
      const owner = session.metadata?.ownerReferences?.find(
        (reference) => reference.controller && reference.kind === "BreakglassEscalation",
      );
      return (
        !owner ||
        !av.escalationName ||
        (owner.name === av.escalationName && (!av.escalationUID || owner.uid === av.escalationUID))
      );
    };
    // A pattern card keeps its picker; each picked cluster with a session also
    // gets its own card, so the session can be seen, withdrawn or dropped.
    const expanded = available.flatMap((av) => [
      av,
      ...(av.clusterOptions || [])
        .filter(
          (cl) =>
            active.some((a) => a.group === av.to && a.cluster === cl && ownedBy(av, a)) ||
            pending.some((p) => p.spec?.grantedGroup === av.to && p.spec?.cluster === cl && ownedBy(av, p)) ||
            historical.some((h) => h.group === av.to && h.cluster === cl && ownedBy(av, h)),
        )
        .map((cl) => ({ ...av, cluster: cl, clusterOptions: undefined })),
    ]);
    const result = expanded.map((av) => {
      const belongsToPolicy = (session: Pick<SessionCR, "metadata">) => ownedBy(av, session);
      const match = active.find((a) => a.group === av.to && a.cluster === av.cluster && belongsToPolicy(a));
      const pendingMatch = pending.find(
        (p) => p.spec?.grantedGroup === av.to && p.spec?.cluster === av.cluster && belongsToPolicy(p),
      );
      const historyMatch = historical.find((h) => h.group === av.to && h.cluster === av.cluster && belongsToPolicy(h));
      // Ensure sessionActive is a full session object with metadata/spec for drop/withdraw
      let sessionActive = null;
      if (match && typeof match === "object") {
        const m = match;
        sessionActive = {
          metadata: {
            ...m.metadata,
            name: m.metadata?.name || m.name || m.group || "",
            creationTimestamp: (m.metadata?.creationTimestamp as string) || "",
          },
          spec: { grantedGroup: m.spec?.grantedGroup || m.group, cluster: m.spec?.cluster || m.cluster },
          status: { expiresAt: m.status?.expiresAt || String(m.expiry), state: m.status?.state || m.state },
        };
      }
      let sessionPending = null;
      if (pendingMatch && typeof pendingMatch === "object") {
        const p = pendingMatch;
        sessionPending = {
          metadata: {
            ...p.metadata,
            name: p.metadata?.name || p.name || p.spec?.grantedGroup || p.group || "",
            creationTimestamp: (p.metadata?.creationTimestamp as string) || "",
          },
          spec: {
            grantedGroup: p.spec?.grantedGroup || p.group,
            cluster: p.spec?.cluster || p.cluster,
            scheduledStartTime: p.spec?.scheduledStartTime,
          },
          status: {
            expiresAt: p.status?.expiresAt || String(p.expiry),
            state: p.status?.state,
            timeoutAt: p.status?.timeoutAt,
          },
        };
      }
      return {
        ...av,
        group: av.to,
        expiry: match ? match.expiry : 0,
        cluster: av.cluster,
        state: match ? "Active" : pendingMatch ? "Pending" : historyMatch ? historyMatch.state : "Available",
        sessionPending,
        sessionActive,
      } as Breakglass;
    });
    debug("BreakglassService.getBreakglasses", "Aggregated breakglasses", { count: result.length });
    return result;
  }

  private normalizeSessionRecord(ses: SessionCR): ActiveBreakglass {
    return {
      name: ses?.metadata?.name || ses?.name || "",
      group: ses?.spec?.grantedGroup || ses?.group || "",
      cluster: ses?.spec?.cluster || ses?.cluster || "",
      expiry: (ses?.status?.expiresAt as unknown as number) || 0,
      state: (ses?.status?.state as string) || "Approved",
      metadata: ses?.metadata || {},
      spec: ses?.spec || {},
      status: ses?.status || {},
    };
  }

  // Withdraw (cancel) a pending breakglass session request by the user
  public async withdrawMyRequest(req: SessionCR): Promise<void> {
    // Use the new RESTful withdraw endpoint
    // RESTful: POST /api/breakglassSessions/:name/withdraw
    const sessionName = req.metadata?.name;
    if (!sessionName) throw new Error("Missing session name");
    try {
      // backend withdraw endpoint requires only the session name path.
      debug("BreakglassService.withdrawMyRequest", "Withdrawing request", { sessionName });
      await this.client.post(`/breakglassSessions/${encodeURIComponent(sessionName)}/withdraw`);
      debug("BreakglassService.withdrawMyRequest", "Withdraw complete");
    } catch (e) {
      handleAxiosError("BreakglassService.withdrawMyRequest", e, "Failed to withdraw request");
      debug("BreakglassService.withdrawMyRequest", "Withdraw failed", { errorMessage: (e as Error)?.message });
      throw e;
    }
  }

  public async dropMySession(req: SessionCR): Promise<void> {
    const sessionName = req.metadata?.name;
    if (!sessionName) throw new Error("Missing session name");
    await this.dropSessionByName(sessionName, "BreakglassService.dropMySession", "Failed to drop session", false);
  }
}

// Helper: parse simple duration strings like "1h", "30m"; default seconds fallback
function parseDuration(input: string | undefined): number | undefined {
  if (!input) return undefined;
  const match = /^(\d+)([smhd])$/.exec(input);
  if (!match) return undefined;
  // match: [full, digits, unit]
  const raw = match[1] ?? "";
  const unit = match[2] ?? "";
  const val = raw ? parseInt(raw, 10) : NaN;
  if (Number.isNaN(val)) return undefined;
  switch (unit) {
    case "s":
      return val;
    case "m":
      return val * 60;
    case "h":
      return val * 3600;
    case "d":
      return val * 86400;
    default:
      return undefined;
  }
}

// Glob metacharacters of the backend's filepath.Match cluster patterns.
function isClusterPattern(cluster: string): boolean {
  return /[*?[]/.test(cluster);
}

function hasApprovers(appr: Record<string, unknown>): boolean {
  if (!appr) return false;
  const users = Array.isArray(appr.users) ? appr.users : [];
  const groups = Array.isArray(appr.groups) ? appr.groups : [];
  return users.length + groups.length > 0;
}

function toMotd(value: unknown): MessageOfTheDay | undefined {
  if (!value || typeof value !== "object") return undefined;
  const motd = value as Record<string, unknown>;
  if (typeof motd.message !== "string" || !motd.message) return undefined;
  return {
    message: motd.message,
    runbookURL: typeof motd.runbookURL === "string" ? motd.runbookURL : undefined,
  };
}
