import { vi, type Mock } from "vitest";
import BreakglassService from "./breakglass";
import { createAuthenticatedApiClient } from "@/services/httpClient";
import { pushError } from "@/services/errors";
import type { Breakglass, SessionCR } from "@/model/breakglass";
import type { AxiosInstance } from "axios";

vi.mock("@/services/httpClient");
vi.mock("@/services/errors", () => ({
  pushError: vi.fn(),
  pushSuccess: vi.fn(),
  dismissError: vi.fn(),
  useErrors: vi.fn(),
}));
const mockedCreateClient = createAuthenticatedApiClient as Mock<typeof createAuthenticatedApiClient>;

type MockAxiosClient = {
  get: Mock;
  post: Mock;
  interceptors: { request: { use: Mock }; response: { use: Mock } };
};

type FakeAuth = ConstructorParameters<typeof BreakglassService>[0];

describe("BreakglassService", () => {
  const fakeAuth = { getAccessToken: async () => "fake-token" } as unknown as FakeAuth;
  let service: BreakglassService;
  let mockClient: MockAxiosClient;

  beforeEach(() => {
    mockClient = {
      get: vi.fn(),
      post: vi.fn(),
      interceptors: {
        request: { use: vi.fn() },
        response: { use: vi.fn() },
      },
    };
    mockedCreateClient.mockReturnValue(mockClient as unknown as AxiosInstance);
    service = new BreakglassService(fakeAuth);
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  it.each(["active", "pending", "historical"])(
    "associates %s sessions only with their exact owner policy",
    async (state) => {
      const ownerReferences = [
        { controller: true, kind: "BreakglassEscalation", name: "firstline", uid: "policy-uid" },
      ];
      const session = {
        metadata: { name: "selected-session", ownerReferences },
        spec: { cluster: "prod", grantedGroup: "emergency" },
        status: { state: state === "active" ? "Approved" : state === "pending" ? "Pending" : "Expired" },
      };
      vi.spyOn(service, "fetchAvailableEscalations").mockResolvedValue(
        [
          {
            escalationName: "firstline",
            escalationUID: "policy-uid",
            cluster: "prod",
            to: "emergency",
            from: "fixed-core",
          },
          {
            escalationName: "platform",
            escalationUID: "other-uid",
            cluster: "prod",
            to: "emergency",
            from: "poweruser",
          },
          {
            escalationName: "firstline",
            escalationUID: "replacement-uid",
            cluster: "prod",
            to: "emergency",
            from: "fixed-core",
          },
        ].map((policy) => ({ ...policy, duration: 3600, selfApproval: false, approvalGroups: [] })),
      );
      const normalized = { ...session, cluster: "prod", group: "emergency", expiry: 1, state: session.status.state };
      vi.spyOn(service, "fetchActiveSessions").mockResolvedValue(state === "active" ? [normalized] : []);
      vi.spyOn(service, "fetchMyOutstandingRequests").mockResolvedValue(state === "pending" ? [session] : []);
      vi.spyOn(service, "fetchHistoricalSessions").mockResolvedValue(state === "historical" ? [normalized] : []);
      const cards = await service.getBreakglasses();
      expect(cards[0]!.state).toBe(state === "active" ? "Active" : state === "pending" ? "Pending" : "Expired");
      expect(cards[1]!.state).toBe("Available");
      expect(cards[2]!.state).toBe("Available");
      if (state !== "historical") {
        const selected = state === "active" ? cards[0]!.sessionActive : cards[0]!.sessionPending;
        expect(selected!.metadata!.ownerReferences).toEqual(ownerReferences);
      }
    },
  );

  it.each(["policy-uid", "replacement-uid"])(
    "keeps historical owner identity through API normalization for %s",
    async (policyUID) => {
      const ownerReferences = [
        { controller: true, kind: "BreakglassEscalation", name: "firstline", uid: "policy-uid" },
      ];
      mockClient.get.mockImplementation(async (url, config) => {
        if (url === "/breakglassEscalations") {
          return {
            data: [
              {
                metadata: { name: "firstline", uid: policyUID },
                spec: {
                  allowed: { groups: ["fixed-core"], clusters: ["prod"] },
                  escalatedGroup: "emergency",
                },
              },
              {
                metadata: { name: "platform", uid: "other-uid" },
                spec: {
                  allowed: { groups: ["poweruser"], clusters: ["prod"] },
                  escalatedGroup: "emergency",
                },
              },
            ],
          };
        }
        return {
          data: config?.params?.state?.includes("rejected")
            ? [
                {
                  metadata: { name: "ended-session", ownerReferences },
                  spec: { cluster: "prod", grantedGroup: "emergency" },
                  status: { state: "Expired" },
                },
              ]
            : [],
        };
      });
      const cards = await service.getBreakglasses();
      expect(cards[0]!.escalationUID).toBe(policyUID);
      expect(cards[0]!.state).toBe(policyUID === "policy-uid" ? "Expired" : "Available");
      expect(cards[1]!.state).toBe("Available");
      const historical = await service.fetchHistoricalSessions();
      expect(historical[0]!.metadata!.ownerReferences).toEqual(ownerReferences);
    },
  );

  it("maps withdrawn and rejected sessions using status.state", async () => {
    mockClient.get.mockResolvedValueOnce({
      data: [
        {
          metadata: { name: "withdrawn1" },
          spec: { grantedGroup: "g1", cluster: "c1" },
          status: { state: "Withdrawn" },
        },
        {
          metadata: { name: "rejected1" },
          spec: { grantedGroup: "g2", cluster: "c2" },
          status: { state: "Rejected" },
        },
      ],
    });

    const sessions = await service.fetchHistoricalSessions();
    expect(sessions).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ name: "withdrawn1", state: "Withdrawn" }),
        expect.objectContaining({ name: "rejected1", state: "Rejected" }),
      ]),
    );
  });

  it("returns an empty list when historical sessions call fails", async () => {
    mockClient.get.mockRejectedValueOnce(new Error("network issue"));

    const sessions = await service.fetchHistoricalSessions();
    expect(sessions).toEqual([]);
    expect(mockClient.get).toHaveBeenCalledTimes(1);
  });

  it("explodes escalations and parses duration strings for all supported units", async () => {
    mockClient.get.mockResolvedValueOnce({
      data: {
        items: [
          { spec: { allowed: { groups: ["ops"], clusters: ["alpha"] }, escalatedGroup: "ops", maxValidFor: "15s" } },
          { spec: { allowed: { groups: ["db"], clusters: ["beta"] }, escalatedGroup: "db", maxValidFor: "10m" } },
          { spec: { allowed: { groups: ["sec"], clusters: ["gamma"] }, escalatedGroup: "sec", maxValidFor: "2h" } },
          { spec: { allowed: { groups: ["sre"], clusters: ["delta"] }, escalatedGroup: "sre", maxValidFor: "1d" } },
          { spec: { allowed: { groups: ["qa"], clusters: ["epsilon"] }, escalatedGroup: "qa", maxValidFor: "999x" } },
        ],
        total: 5,
      },
    });

    const escalations = await (
      service as unknown as { fetchAvailableEscalations: () => Promise<Record<string, unknown>[]> }
    ).fetchAvailableEscalations();
    const durationByCluster = new Map(escalations.map((e: Record<string, unknown>) => [e.cluster, e.duration]));

    expect(durationByCluster.get("alpha")).toBe(15);
    expect(durationByCluster.get("beta")).toBe(600);
    expect(durationByCluster.get("gamma")).toBe(7200);
    expect(durationByCluster.get("delta")).toBe(86400);
    expect(durationByCluster.get("epsilon")).toBe(3600);
  });

  it("offers a cluster picker instead of a pattern as the session target", async () => {
    mockClient.get.mockResolvedValueOnce({
      data: {
        items: [
          {
            metadata: { name: "global" },
            spec: { allowed: { groups: ["ops"], clusters: ["*", "edge"] }, escalatedGroup: "ops" },
            clusterOptions: ["prod-a", "prod-b"],
          },
          {
            metadata: { name: "refs" },
            spec: { allowed: { groups: ["ops"] }, clusterConfigRefs: ["prod-*"], escalatedGroup: "sre" },
          },
        ],
      },
    });

    const escalations = await (
      service as unknown as { fetchAvailableEscalations: () => Promise<Breakglass[]> }
    ).fetchAvailableEscalations();

    expect(escalations.map((e) => [e.escalationName, e.cluster, e.clusterOptions])).toEqual([
      ["global", "edge", undefined],
      ["global", "", ["prod-a", "prod-b"]],
      ["refs", "", []],
    ]);
    expect(escalations.some((e) => e.cluster === "*" || e.cluster === "prod-*")).toBe(false);
  });

  it("requests a pattern escalation for the picked cluster and shows its open session", async () => {
    mockClient.get
      .mockResolvedValueOnce({
        data: [
          {
            metadata: { name: "global" },
            spec: { allowed: { groups: ["ops"], clusters: ["*"] }, escalatedGroup: "ops" },
            clusterOptions: ["prod-a", "prod-b"],
          },
        ],
      })
      .mockResolvedValueOnce({ data: [] })
      .mockResolvedValueOnce({
        data: [
          {
            metadata: { name: "pending-a" },
            spec: { grantedGroup: "ops", cluster: "prod-a" },
            status: { state: "Pending" },
          },
        ],
      })
      .mockResolvedValueOnce({ data: [] })
      .mockResolvedValueOnce({ data: [] });

    const breakglasses = await service.getBreakglasses();
    expect(breakglasses.map((bg) => [bg.cluster, bg.state])).toEqual([
      ["", "Available"],
      ["prod-a", "Pending"],
    ]);
    expect(breakglasses[0]!.clusterOptions).toEqual(["prod-a", "prod-b"]);
    expect(breakglasses[1]!.clusterOptions).toBeUndefined();
  });

  it("normalizes active sessions so getBreakglasses() can match them", async () => {
    // fetchAvailableEscalations -> returns one available escalation
    mockClient.get
      .mockResolvedValueOnce({
        data: [
          { spec: { allowed: { groups: ["test-user"], clusters: ["c1"] }, escalatedGroup: "g1", maxValidFor: "1h" } },
        ],
      })
      // fetchActiveSessions -> returns approved session with nested metadata/spec/status
      .mockResolvedValueOnce({
        data: [
          {
            metadata: { name: "s1" },
            spec: { grantedGroup: "g1", cluster: "c1" },
            status: { expiresAt: new Date().toISOString(), state: "Approved" },
          },
        ],
      })
      // fetchMyOutstandingRequests -> none
      .mockResolvedValueOnce({ data: [] })
      // fetchHistoricalSessions -> rejected and withdrawn (two sequential GETs inside helper)
      .mockResolvedValueOnce({ data: [] })
      .mockResolvedValueOnce({ data: [] });

    const service = new BreakglassService({ getAccessToken: async () => "t" } as unknown as FakeAuth);
    const res = await service.getBreakglasses();
    expect(res).toHaveLength(1);
    const first = res[0] as Breakglass;
    expect(first.sessionActive).not.toBeNull();
    expect(first.sessionActive?.metadata).toBeDefined();
    expect(first.sessionActive?.spec).toBeDefined();
  });

  it("populates pending and historical matches when combining breakglass sources", async () => {
    const timestamp = new Date().toISOString();
    mockClient.get
      .mockResolvedValueOnce({
        data: [
          { spec: { allowed: { groups: ["ops"], clusters: ["alpha"] }, escalatedGroup: "ops", maxValidFor: "30m" } },
          { spec: { allowed: { groups: ["sec"], clusters: ["beta"] }, escalatedGroup: "sec" } },
        ],
      })
      .mockResolvedValueOnce({ data: [] })
      .mockResolvedValueOnce({
        data: [
          {
            metadata: { name: "pending-1", creationTimestamp: timestamp },
            spec: { grantedGroup: "ops", cluster: "alpha" },
            status: { expiresAt: timestamp, state: "Pending" },
          },
        ],
      })
      .mockResolvedValueOnce({
        data: [
          {
            metadata: { name: "history-1" },
            spec: { grantedGroup: "sec", cluster: "beta" },
            status: { state: "Withdrawn" },
          },
        ],
      });

    const breakglasses = await service.getBreakglasses();
    expect(breakglasses).toHaveLength(2);

    const pendingEntry = breakglasses.find((bg) => bg.cluster === "alpha") as Breakglass;
    expect(pendingEntry.state).toBe("Pending");
    expect(pendingEntry.sessionPending?.metadata?.name).toBe("pending-1");
    expect(pendingEntry.sessionActive).toBeNull();

    const historicalEntry = breakglasses.find((bg) => bg.cluster === "beta") as Breakglass;
    expect(historicalEntry.state).toBe("Withdrawn");
    expect(historicalEntry.sessionPending).toBeNull();
    expect(historicalEntry.sessionActive).toBeNull();
  });

  it("keeps the approval deadline and the scheduled start on the card's session", async () => {
    mockClient.get
      .mockResolvedValueOnce({
        data: [
          { spec: { allowed: { groups: ["ops"], clusters: ["alpha"] }, escalatedGroup: "ops" } },
          { spec: { allowed: { groups: ["sec"], clusters: ["beta"] }, escalatedGroup: "sec" } },
        ],
      })
      .mockResolvedValueOnce({ data: [] })
      .mockResolvedValueOnce({
        data: [
          {
            metadata: { name: "pending-1" },
            spec: { grantedGroup: "ops", cluster: "alpha" },
            status: { state: "Pending", timeoutAt: "2026-12-01T01:00:00Z" },
          },
          {
            metadata: { name: "scheduled-1" },
            spec: { grantedGroup: "sec", cluster: "beta", scheduledStartTime: "2026-12-01T02:00:00Z" },
            status: { state: "WaitingForScheduledTime" },
          },
        ],
      })
      .mockResolvedValueOnce({ data: [] });

    const breakglasses = await service.getBreakglasses();

    const pending = breakglasses.find((bg) => bg.cluster === "alpha") as Breakglass;
    expect(pending.sessionPending?.status?.timeoutAt).toBe("2026-12-01T01:00:00Z");

    const scheduled = breakglasses.find((bg) => bg.cluster === "beta") as Breakglass;
    expect(scheduled.sessionPending?.status?.state).toBe("WaitingForScheduledTime");
    expect(scheduled.sessionPending?.spec?.scheduledStartTime).toBe("2026-12-01T02:00:00Z");
  });

  it("includes provided reason when requesting breakglass for test-user", async () => {
    const fakeAuth2 = {
      getAccessToken: async () => "tok",
      getUserEmail: async () => "test-user@example.com",
    } as unknown as FakeAuth;
    const mockClient2: MockAxiosClient = {
      post: vi.fn(),
      get: vi.fn(),
      interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } },
    };
    mockedCreateClient.mockReturnValueOnce(mockClient2 as unknown as AxiosInstance);
    const svc = new BreakglassService(fakeAuth2);
    mockClient2.post.mockResolvedValueOnce({ status: 201 });

    const transition = {
      cluster: "c1",
      to: "g1",
      duration: 3600,
      escalationName: "firstline-emergency",
    } as unknown as Breakglass;
    await svc.requestBreakglass(transition, "needed for testing");
    expect(mockClient2.post).toHaveBeenCalledWith(
      "/breakglassSessions",
      expect.objectContaining({
        reason: "needed for testing",
        user: "test-user@example.com",
        escalationName: "firstline-emergency",
      }),
    );
  });

  it("includes custom duration when requesting breakglass", async () => {
    const fakeAuth = {
      getAccessToken: async () => "tok",
      getUserEmail: async () => "user@example.com",
    } as unknown as FakeAuth;
    const mockClient: MockAxiosClient = {
      post: vi.fn(),
      get: vi.fn(),
      interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } },
    };
    mockedCreateClient.mockReturnValueOnce(mockClient as unknown as AxiosInstance);
    const svc = new BreakglassService(fakeAuth);
    mockClient.post.mockResolvedValueOnce({ status: 201 });

    const transition = { cluster: "c1", to: "g1", duration: 3600 } as unknown as Breakglass;
    const customDuration = 1800; // 30 minutes instead of 3600
    await svc.requestBreakglass(transition, "testing", customDuration);
    expect(mockClient.post).toHaveBeenCalledWith(
      "/breakglassSessions",
      expect.objectContaining({ duration: 1800, user: "user@example.com" }),
    );
  });

  it("includes scheduled start time when requesting breakglass", async () => {
    const fakeAuth = {
      getAccessToken: async () => "tok",
      getUserEmail: async () => "user@example.com",
    } as unknown as FakeAuth;
    const mockClient: MockAxiosClient = {
      post: vi.fn(),
      get: vi.fn(),
      interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } },
    };
    mockedCreateClient.mockReturnValueOnce(mockClient as unknown as AxiosInstance);
    const svc = new BreakglassService(fakeAuth);
    mockClient.post.mockResolvedValueOnce({ status: 201 });

    const transition = { cluster: "c1", to: "g1", duration: 3600 } as unknown as Breakglass;
    const futureTime = new Date(Date.now() + 3600000).toISOString(); // 1 hour from now
    await svc.requestBreakglass(transition, "scheduled access", 3600, futureTime);
    expect(mockClient.post).toHaveBeenCalledWith(
      "/breakglassSessions",
      expect.objectContaining({
        duration: 3600,
        scheduledStartTime: futureTime,
        user: "user@example.com",
      }),
    );
  });

  it("omits duration when not provided (uses server default)", async () => {
    const fakeAuth = {
      getAccessToken: async () => "tok",
      getUserEmail: async () => "user@example.com",
    } as unknown as FakeAuth;
    const mockClient: MockAxiosClient = {
      post: vi.fn(),
      get: vi.fn(),
      interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } },
    };
    mockedCreateClient.mockReturnValueOnce(mockClient as unknown as AxiosInstance);
    const svc = new BreakglassService(fakeAuth);
    mockClient.post.mockResolvedValueOnce({ status: 201 });

    const transition = { cluster: "c1", to: "g1" } as unknown as Breakglass;
    await svc.requestBreakglass(transition, "needs access");
    // When duration is not provided, it should be 0 or not sent
    expect(mockClient.post).toHaveBeenCalledWith(
      "/breakglassSessions",
      expect.objectContaining({ user: "user@example.com" }),
    );
  });

  it("rejects a breakglass session with reason", async () => {
    const mockClient2: MockAxiosClient = {
      get: vi.fn(),
      post: vi.fn(),
      interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } },
    };
    mockedCreateClient.mockReturnValueOnce(mockClient2 as unknown as AxiosInstance);
    const svc = new BreakglassService(fakeAuth);
    mockClient2.post.mockResolvedValueOnce({ status: 200 });

    const result = await svc.rejectBreakglass("test-session", "Not needed");
    expect(mockClient2.post).toHaveBeenCalledWith("/breakglassSessions/test-session/reject", { reason: "Not needed" });
    expect(result.status).toBe(200);
  });

  it("rejects a breakglass session without reason", async () => {
    const mockClient2: MockAxiosClient = {
      get: vi.fn(),
      post: vi.fn(),
      interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } },
    };
    mockedCreateClient.mockReturnValueOnce(mockClient2 as unknown as AxiosInstance);
    const svc = new BreakglassService(fakeAuth);
    mockClient2.post.mockResolvedValueOnce({ status: 200 });

    const result = await svc.rejectBreakglass("test-session");
    expect(mockClient2.post).toHaveBeenCalledWith("/breakglassSessions/test-session/reject", {});
    expect(result.status).toBe(200);
  });

  it("rejects a breakglass session and ignores empty reason string", async () => {
    const mockClient2: MockAxiosClient = {
      get: vi.fn(),
      post: vi.fn(),
      interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } },
    };
    mockedCreateClient.mockReturnValueOnce(mockClient2 as unknown as AxiosInstance);
    const svc = new BreakglassService(fakeAuth);
    mockClient2.post.mockResolvedValueOnce({ status: 200 });

    const result = await svc.rejectBreakglass("test-session", "   ");
    expect(mockClient2.post).toHaveBeenCalledWith("/breakglassSessions/test-session/reject", {});
    expect(result.status).toBe(200);
  });

  it("approves a breakglass session with reason", async () => {
    const mockClient2: MockAxiosClient = {
      get: vi.fn(),
      post: vi.fn(),
      interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } },
    };
    mockedCreateClient.mockReturnValueOnce(mockClient2 as unknown as AxiosInstance);
    const svc = new BreakglassService(fakeAuth);
    mockClient2.post.mockResolvedValueOnce({ status: 200 });

    const result = await svc.approveBreakglass("test-session", "Approved");
    expect(mockClient2.post).toHaveBeenCalledWith("/breakglassSessions/test-session/approve", { reason: "Approved" });
    expect(result.status).toBe(200);
  });

  it("approves a breakglass session without reason", async () => {
    const mockClient2: MockAxiosClient = {
      get: vi.fn(),
      post: vi.fn(),
      interceptors: { request: { use: vi.fn() }, response: { use: vi.fn() } },
    };
    mockedCreateClient.mockReturnValueOnce(mockClient2 as unknown as AxiosInstance);
    const svc = new BreakglassService(fakeAuth);
    mockClient2.post.mockResolvedValueOnce({ status: 200 });

    const result = await svc.approveBreakglass("test-session");
    expect(mockClient2.post).toHaveBeenCalledWith("/breakglassSessions/test-session/approve", {});
    expect(result.status).toBe(200);
  });

  it("fetches outstanding requests and rethrows errors", async () => {
    mockClient.get.mockResolvedValueOnce({ data: { items: [{ metadata: { name: "req" } }], total: 1 } });
    const outstanding = await service.fetchMyOutstandingRequests();
    expect(mockClient.get).toHaveBeenCalledWith("/breakglassSessions", {
      params: { mine: true, approver: false, state: "pending,waitingforscheduledtime" },
    });
    expect(outstanding).toHaveLength(1);

    mockClient.get.mockRejectedValueOnce(new Error("down"));
    await expect(service.fetchMyOutstandingRequests()).rejects.toThrow("down");
  });

  it("normalizes approved sessions when fetching active sessions", async () => {
    mockClient.get.mockResolvedValueOnce({
      data: {
        items: [
          {
            metadata: { name: "sess" },
            spec: { grantedGroup: "ops", cluster: "c-1" },
            status: { expiresAt: new Date().toISOString(), state: "Approved" },
          },
        ],
        total: 1,
      },
    });

    const sessions = await service.fetchActiveSessions();
    expect(mockClient.get).toHaveBeenCalledWith("/breakglassSessions", {
      params: { state: "approved", mine: true, approver: false, activeOnly: true },
    });
    expect(sessions[0]).toEqual(
      expect.objectContaining({
        name: "sess",
        group: "ops",
        cluster: "c-1",
        state: "Approved",
        sessionActive: expect.any(Object),
      }),
    );
  });

  it("enriches pending sessions with approval reasons when escalation config matches", async () => {
    mockClient.get
      .mockResolvedValueOnce({
        data: [
          {
            metadata: { name: "pending" },
            spec: { cluster: "c-1", grantedGroup: "ops" },
          },
        ],
      })
      .mockResolvedValueOnce({
        data: [
          {
            spec: {
              allowed: { groups: ["ops"], clusters: ["c-1"] },
              approvers: { groups: ["sec"] },
              escalatedGroup: "ops",
              approvalReason: { mandatory: true, description: "Need manager approval" },
            },
          },
        ],
      });

    const pending = await service.fetchPendingSessionsForApproval();
    const enriched = pending[0] as unknown as Record<string, unknown>;
    expect(enriched.approvalReason).toEqual({ mandatory: true, description: "Need manager approval" });
  });

  it("continues when available escalations cannot be fetched", async () => {
    mockClient.get
      .mockResolvedValueOnce({ data: [{ metadata: { name: "pending" }, spec: {} }] })
      .mockRejectedValueOnce(new Error("config down"));

    const pending = await service.fetchPendingSessionsForApproval();
    expect(pending).toHaveLength(1);
    expect((pending[0] as unknown as Record<string, unknown>).approvalReason).toBeUndefined();
  });

  it("searches sessions with arbitrary parameters and rethrows failures", async () => {
    mockClient.get.mockResolvedValueOnce({ data: [{ metadata: { name: "s" } }] });
    const results = await service.searchSessions({ mine: true, state: "approved" });
    expect(results).toHaveLength(1);

    mockClient.get.mockRejectedValueOnce(new Error("search boom"));
    await expect(service.searchSessions({ mine: true })).rejects.toThrow("search boom");

    mockClient.get.mockRejectedValueOnce({
      response: { data: { error: "normalized search failure" }, status: 503 },
    });
    await expect(service.searchSessions({ mine: true })).rejects.toThrow("normalized search failure");
  });

  it("drops breakglass sessions using the active session metadata", async () => {
    mockClient.post.mockResolvedValueOnce({ status: 200 });
    const bg = {
      sessionActive: {
        metadata: { name: "session/1" },
      },
    } as unknown as Breakglass;

    await service.dropBreakglass(bg);
    expect(mockClient.post).toHaveBeenCalledWith("/breakglassSessions/session%2F1/drop");

    await expect(service.dropBreakglass({} as unknown as Breakglass)).rejects.toThrow("Missing session name");
  });

  it("merges approved, timed-out, expired, idle-expired and historical sessions for fetchMySessions", async () => {
    const now = Date.now();
    mockClient.get
      .mockResolvedValueOnce({
        data: [{ metadata: { name: "dup" }, spec: { grantedGroup: "ops", cluster: "c1" }, status: { expiresAt: now } }],
      })
      .mockResolvedValueOnce({
        data: [{ metadata: { name: "dup" }, spec: { grantedGroup: "ops", cluster: "c1" }, status: { expiresAt: now } }],
      })
      .mockResolvedValueOnce({
        data: [
          { metadata: { name: "dup" }, spec: { grantedGroup: "ops", cluster: "c1" }, status: { state: "Expired" } },
          { metadata: { name: "expired" }, spec: { grantedGroup: "ops", cluster: "c1" }, status: { state: "Expired" } },
          {
            metadata: { name: "idle-expired" },
            spec: { grantedGroup: "ops", cluster: "c1" },
            status: { state: "IdleExpired" },
          },
          { metadata: { name: "hist" }, spec: { grantedGroup: "ops", cluster: "c1" }, status: { state: "Rejected" } },
        ],
      });

    const sessions = await service.fetchMySessions();
    const names = sessions.map((s) => s.name);
    expect(names).toContain("dup");
    expect(names).toContain("expired");
    expect(names).toContain("idle-expired");
    expect(names).toContain("hist");
    expect(sessions).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ name: "expired", state: "Expired" }),
        expect.objectContaining({ name: "idle-expired", state: "IdleExpired" }),
      ]),
    );
    expect(new Set(names).size).toBe(names.length);
    expect(mockClient.get).toHaveBeenNthCalledWith(1, "/breakglassSessions", {
      params: { mine: true, approver: false, state: "approved", activeOnly: true },
    });
    expect(mockClient.get).toHaveBeenNthCalledWith(2, "/breakglassSessions", {
      params: { mine: true, approver: false, state: "timeout" },
    });
    expect(mockClient.get).toHaveBeenNthCalledWith(3, "/breakglassSessions", {
      params: { state: "rejected,withdrawn,expired,idleexpired", mine: true, approver: false },
    });
  });

  it("returns deduplicated sessions approved by the user", async () => {
    mockClient.get.mockResolvedValueOnce({
      data: [
        { metadata: { name: "same" }, spec: { grantedGroup: "ops", cluster: "c1" }, status: { expiresAt: 1 } },
        { metadata: { name: "same" }, spec: { grantedGroup: "ops", cluster: "c1" }, status: { expiresAt: 1 } },
      ],
    });

    const sessions = await service.fetchSessionsIApproved();
    expect(sessions).toHaveLength(1);
    expect(mockClient.get).toHaveBeenCalledWith("/breakglassSessions", {
      params: { state: "approved,timeout", mine: false, approver: false, approvedByMe: true },
    });
  });

  it("withdraws pending requests and errors when metadata is missing", async () => {
    mockClient.post.mockResolvedValueOnce({ status: 204 });
    await service.withdrawMyRequest({ metadata: { name: "pending" } } as SessionCR);
    expect(mockClient.post).toHaveBeenCalledWith("/breakglassSessions/pending/withdraw");

    await expect(service.withdrawMyRequest({ metadata: {} } as SessionCR)).rejects.toThrow("Missing session name");
  });

  it("drops scheduled own sessions and errors when metadata is missing", async () => {
    mockClient.post.mockResolvedValueOnce({ status: 204 });
    await service.dropMySession({ metadata: { name: "scheduled" } } as SessionCR);
    expect(mockClient.post).toHaveBeenCalledWith("/breakglassSessions/scheduled/drop");

    await expect(service.dropMySession({ metadata: {} } as SessionCR)).rejects.toThrow("Missing session name");
  });

  it("rethrows errors when withdrawing requests fails", async () => {
    mockClient.post.mockRejectedValueOnce(new Error("withdraw failed"));

    await expect(service.withdrawMyRequest({ metadata: { name: "oops" } } as SessionCR)).rejects.toThrow(
      "withdraw failed",
    );
    expect(mockClient.post).toHaveBeenCalledWith("/breakglassSessions/oops/withdraw");
  });

  it("rethrows errors when dropping own sessions fails", async () => {
    mockClient.post.mockRejectedValueOnce(new Error("drop failed"));

    await expect(service.dropMySession({ metadata: { name: "oops" } } as SessionCR)).rejects.toThrow("drop failed");
    expect(mockClient.post).toHaveBeenCalledWith("/breakglassSessions/oops/drop");
    expect(pushError).not.toHaveBeenCalled();
  });

  it("rethrows failures when rejecting a session", async () => {
    const error = new Error("rejection failed");
    mockClient.post.mockRejectedValueOnce(error);
    await expect(service.rejectBreakglass("session")).rejects.toBe(error);
    expect(mockClient.post).toHaveBeenCalledWith("/breakglassSessions/session/reject", {});
  });
});
