/**
 * Tests for BreakglassView component
 *
 * @vitest-environment jsdom
 */

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { mount, flushPromises } from "@vue/test-utils";
import { createRouter, createMemoryHistory } from "vue-router";
import { ref } from "vue";
import BreakglassView from "@/views/BreakglassView.vue";
import { pushError } from "@/services/toast";
import { AuthKey } from "@/keys";

// Module-level mock functions for breakglass service methods
const mockGetBreakglasses = vi.fn();
const mockDropBreakglass = vi.fn();
const mockRequestBreakglass = vi.fn();
const mockWithdrawMyRequest = vi.fn();

// Mock the breakglass service
vi.mock("@/services/breakglass", () => ({
  default: class MockBreakglassService {
    getBreakglasses = mockGetBreakglasses;
    dropBreakglass = mockDropBreakglass;
    requestBreakglass = mockRequestBreakglass;
    withdrawMyRequest = mockWithdrawMyRequest;
  },
}));

// Mock toast service
vi.mock("@/services/toast", () => {
  const pushError = vi.fn();
  return {
    pushError,
    pushSuccess: vi.fn(),
    reportError: vi.fn((err: unknown, fallback: string) =>
      pushError((err instanceof Error ? err.message : undefined) || fallback),
    ),
  };
});

// Mock logger
vi.mock("@/services/logger", () => ({
  debug: vi.fn(),
  handleAxiosError: vi.fn(),
}));

// Mock currentTime composable
vi.mock("@/utils/currentTime", () => ({
  default: () => ref(Date.now()),
}));

describe("BreakglassView", () => {
  let router: ReturnType<typeof createRouter>;

  const mockAuth = {
    user: ref({ email: "test@example.com" }),
    token: ref("test-token"),
    isAuthenticated: ref(true),
    login: vi.fn(),
    logout: vi.fn(),
  };

  beforeEach(() => {
    mockGetBreakglasses.mockResolvedValue([
      {
        name: "test-escalation",
        cluster: "test-cluster",
        to: "admin-group",
        from: "user-group",
        requestingGroups: ["user-group", "developer-group"],
        minApprovals: 1,
        maxDuration: "4h",
      },
      {
        name: "prod-escalation",
        cluster: "prod-cluster",
        to: "prod-admin",
        from: "sre-group",
        requestingGroups: ["sre-group"],
        minApprovals: 2,
        maxDuration: "2h",
      },
    ]);
    router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: "/", name: "home", component: BreakglassView }],
    });
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  const createWrapper = async (queryParams: Record<string, string> = {}, stubCard = true) => {
    const query = new URLSearchParams(queryParams).toString();
    await router.push(query ? `/?${query}` : "/");
    await router.isReady();

    const wrapper = mount(BreakglassView, {
      global: {
        plugins: [router],
        stubs: {
          PageHeader: true,
          LoadingState: true,
          EmptyState: {
            name: "EmptyState",
            props: ["variant", "description"],
            template: '<section><slot name="actions" /></section>',
          },
          BreakglassCard: stubCard,
          "scale-text-field": true,
          "scale-button": true,
        },
        provide: {
          [AuthKey as symbol]: mockAuth,
        },
      },
    });

    await flushPromises();
    return wrapper;
  };

  describe("Initial Rendering", () => {
    it("renders the component", async () => {
      const wrapper = await createWrapper();
      expect(wrapper.exists()).toBe(true);
    });

    it("mounts without throwing errors", async () => {
      expect(async () => {
        await createWrapper();
      }).not.toThrow();
    });

    it("has proper DOM structure", async () => {
      const wrapper = await createWrapper();
      expect(wrapper.element.tagName).toBeDefined();
    });

    it("throws a clear error when auth provider is missing", async () => {
      await router.push("/");
      await router.isReady();

      expect(() => {
        mount(BreakglassView, {
          global: {
            plugins: [router],
            stubs: {
              PageHeader: true,
              LoadingState: true,
              EmptyState: true,
              BreakglassCard: true,
              "scale-text-field": true,
              "scale-button": true,
            },
          },
        });
      }).toThrow("BreakglassView requires an Auth provider");
    });
  });

  describe("Query Parameters", () => {
    it("deduplicates resource-name fallback identities without merging cards", async () => {
      mockGetBreakglasses.mockResolvedValueOnce([
        { escalationName: "fallback-id", displayName: "fallback-id", cluster: "prod", to: "admin", from: "ops" },
      ]);
      const wrapper = await createWrapper({ search: "fallback-id" });
      const cards = wrapper.findAllComponents({ name: "BreakglassCard" });
      expect(cards).toHaveLength(1);
      expect(cards[0]!.props("breakglass")).toMatchObject({
        escalationName: "fallback-id",
        displayName: "fallback-id",
        escalationIdentities: ["fallback-id"],
        cluster: "prod",
        to: "admin",
      });
    });

    it.each(["First admin", "first-id", "SECOND ADMIN", "second-id"])(
      "searches the selected policy without merging another policy for the same grant: %s",
      async (search) => {
        mockGetBreakglasses.mockResolvedValueOnce([
          { escalationName: "first-id", displayName: "First admin", cluster: "prod", to: "admin", from: "ops" },
          { escalationName: "second-id", displayName: "Second admin", cluster: "prod", to: "admin", from: "dev" },
          { escalationName: "unrelated", displayName: "Other access", cluster: "staging", to: "view", from: "dev" },
        ]);
        const wrapper = await createWrapper({ search });
        const cards = wrapper.findAllComponents({ name: "BreakglassCard" });
        expect(cards).toHaveLength(1);
        const breakglass = cards[0]!.props("breakglass");
        const second = search.toLowerCase().includes("second");
        expect(breakglass).toMatchObject({
          escalationName: second ? "second-id" : "first-id",
          displayName: second ? "Second admin" : "First admin",
          cluster: "prod",
          to: "admin",
          requestingGroups: second ? ["dev"] : ["ops"],
          escalationIdentities: second ? ["second-id", "Second admin"] : ["first-id", "First admin"],
        });
        const ticketSystemID = "external tracker / arbitrary reference";
        await cards[0]!.vm.$emit("request", "Incident repair", 3600, undefined, ticketSystemID);
        await flushPromises();
        expect(mockRequestBreakglass).toHaveBeenCalledWith(
          breakglass,
          "Incident repair",
          3600,
          undefined,
          ticketSystemID,
        );
      },
    );

    it("requests a pattern escalation for the cluster picked on its card", async () => {
      mockGetBreakglasses.mockResolvedValue([
        {
          escalationName: "global",
          from: "ops",
          to: "admin",
          cluster: "",
          clusterOptions: ["prod-a", "prod-b"],
          duration: 3600,
          selfApproval: true,
          approvalGroups: [],
          group: "admin",
          expiry: 0,
          state: "Available",
        },
      ]);
      const wrapper = await createWrapper();
      const card = wrapper.findComponent({ name: "BreakglassCard" });
      await card.vm.$emit("request", "Incident repair", 3600, null, "", "prod-b");
      await flushPromises();
      expect(mockRequestBreakglass).toHaveBeenCalledWith(
        expect.objectContaining({ escalationName: "global", cluster: "prod-b" }),
        "Incident repair",
        3600,
        undefined,
        "",
      );
    });

    it("groups a policy's explicit and pattern targets without mixing other policies", async () => {
      const pending = { metadata: { name: "pending-a" }, spec: { cluster: "prod-a", grantedGroup: "admin" } };
      const active = { metadata: { name: "active-b" }, spec: { cluster: "prod-b", grantedGroup: "admin" } };
      mockGetBreakglasses.mockResolvedValueOnce([
        { escalationName: "global", escalationUID: "uid-1", cluster: "prod-a", to: "admin", sessionPending: pending },
        {
          escalationName: "global",
          escalationUID: "uid-1",
          cluster: "",
          to: "admin",
          clusterOptions: ["prod-b", "prod-c"],
        },
        { escalationName: "global", escalationUID: "uid-1", cluster: "prod-b", to: "admin", sessionActive: active },
        { escalationName: "other", escalationUID: "uid-2", cluster: "prod-a", to: "admin" },
      ]);
      const wrapper = await createWrapper({ search: "prod-c" });
      const cards = wrapper.findAllComponents({ name: "BreakglassCard" });
      expect(cards).toHaveLength(1);
      expect(cards[0]!.props("breakglass")).toMatchObject({
        escalationName: "global",
        clusterOptions: ["prod-a", "prod-b", "prod-c"],
        clusterTargets: [
          { cluster: "prod-a", sessionPending: pending },
          { cluster: "prod-b", sessionActive: active },
        ],
      });
    });

    it("groups two concrete clusters under one escalation", async () => {
      mockGetBreakglasses.mockResolvedValueOnce([
        { escalationName: "global", escalationUID: "uid-1", cluster: "prod-a", to: "admin" },
        { escalationName: "global", escalationUID: "uid-1", cluster: "prod-b", to: "admin" },
      ]);
      const wrapper = await createWrapper();
      const cards = wrapper.findAllComponents({ name: "BreakglassCard" });
      expect(cards).toHaveLength(1);
      expect(cards[0]!.props("breakglass")).toMatchObject({
        clusterOptions: ["prod-a", "prod-b"],
        clusterTargets: [{ cluster: "prod-a" }, { cluster: "prod-b" }],
      });
    });

    it("keeps policies with different UIDs separate", async () => {
      mockGetBreakglasses.mockResolvedValueOnce([
        { escalationName: "global", escalationUID: "uid-1", cluster: "prod-a", to: "admin" },
        { escalationName: "global", escalationUID: "uid-2", cluster: "prod-b", to: "admin" },
      ]);
      const wrapper = await createWrapper();
      expect(wrapper.findAllComponents({ name: "BreakglassCard" })).toHaveLength(2);
    });

    it("routes selected cluster session actions to the selected session", async () => {
      const session = { metadata: { name: "pending-b" }, spec: { cluster: "prod-b", grantedGroup: "admin" } };
      const target = { escalationName: "global", cluster: "prod-b", to: "admin", sessionPending: session };
      mockGetBreakglasses.mockResolvedValue([{ escalationName: "global", cluster: "prod-a", to: "admin" }, target]);
      const wrapper = await createWrapper();
      const card = wrapper.findComponent({ name: "BreakglassCard" });
      await card.vm.$emit("withdraw", target);
      await flushPromises();
      expect(mockWithdrawMyRequest).toHaveBeenCalledWith(session);
      await wrapper.findComponent({ name: "BreakglassCard" }).vm.$emit("drop", target);
      await flushPromises();
      expect(mockDropBreakglass).toHaveBeenCalledWith(target);
    });

    it("keeps the selected cluster and updates its session through a real refresh", async () => {
      const targets = ["prod-a", "prod-b"].map((cluster) => ({
        escalationName: "global",
        cluster,
        to: "admin",
        duration: 3600,
        from: "ops",
        approvalGroups: [],
        selfApproval: true,
      }));
      mockGetBreakglasses.mockResolvedValueOnce(targets).mockResolvedValueOnce([
        targets[0],
        {
          ...targets[1],
          sessionPending: { metadata: { name: "pending-b" }, spec: { cluster: "prod-b", grantedGroup: "admin" } },
        },
      ]);
      const wrapper = await createWrapper({}, false);
      wrapper
        .get('[data-testid="cluster-select"]')
        .element.dispatchEvent(new CustomEvent("scale-change", { bubbles: true, detail: { value: "prod-b" } }));
      await flushPromises();
      const card = wrapper.findComponent({ name: "BreakglassCard" });
      expect(card.find('[data-testid="request-access-button"]').exists()).toBe(true);

      await wrapper.get('[data-testid="refresh-escalations-button"]').trigger("click");
      await flushPromises();

      expect(wrapper.findComponent({ name: "BreakglassCard" }).vm).toBe(card.vm);
      expect(wrapper.find('[data-testid="request-access-button"]').exists()).toBe(false);
      await wrapper.get('[data-testid="withdraw-button"]').trigger("click");
      await flushPromises();
      expect(mockWithdrawMyRequest).toHaveBeenCalledWith(
        expect.objectContaining({
          metadata: { name: "pending-b" },
          spec: { cluster: "prod-b", grantedGroup: "admin" },
        }),
      );
    });

    it("offers distinct policies for the same cluster and grant, while merging requester groups within one policy", async () => {
      mockGetBreakglasses.mockResolvedValueOnce([
        { escalationName: "firstline", cluster: "prod", to: "emergency", from: "fixed-core" },
        { escalationName: "firstline", cluster: "prod", to: "emergency", from: "mobile-core" },
        { escalationName: "platform", cluster: "prod", to: "emergency", from: "poweruser" },
      ]);
      const wrapper = await createWrapper();
      const cards = wrapper.findAllComponents({ name: "BreakglassCard" });
      expect(cards).toHaveLength(2);
      expect(cards[0]!.props("breakglass")).toMatchObject({
        escalationName: "firstline",
        requestingGroups: ["fixed-core", "mobile-core"],
      });
      expect(cards[1]!.props("breakglass")).toMatchObject({
        escalationName: "platform",
        requestingGroups: ["poweruser"],
      });
    });

    it.each(["Production admin", "a1b2c3d4"])(
      "finds escalations by display name or resource name: %s",
      async (search) => {
        mockGetBreakglasses.mockResolvedValueOnce([
          {
            escalationName: "admin-a1b2c3d4",
            displayName: "Production admin",
            cluster: "cluster-a",
            to: "admin",
            from: "dev",
          },
          { escalationName: "other", displayName: "Staging access", cluster: "cluster-b", to: "view", from: "dev" },
        ]);
        const wrapper = await createWrapper({ search });
        const cards = wrapper.findAllComponents({ name: "BreakglassCard" });
        expect(cards).toHaveLength(1);
        expect(cards[0]!.props("breakglass")).toMatchObject({
          escalationName: "admin-a1b2c3d4",
          displayName: "Production admin",
          to: "admin",
        });
      },
    );

    it("handles query parameter on mount", async () => {
      const wrapper = await createWrapper({ search: "test-cluster" });
      expect(wrapper.exists()).toBe(true);
    });

    it("mounts with empty query", async () => {
      const wrapper = await createWrapper({});
      expect(wrapper.exists()).toBe(true);
    });
  });

  describe("Component Lifecycle", () => {
    it("unmounts cleanly", async () => {
      const wrapper = await createWrapper();
      expect(() => wrapper.unmount()).not.toThrow();
    });
  });

  describe("Error Handling", () => {
    it("shows loading instead of an empty access list while retrying a failed initial load", async () => {
      let resolveRetry!: (value: []) => void;
      mockGetBreakglasses.mockRejectedValueOnce(new Error("Network error")).mockReturnValueOnce(
        new Promise<[]>((resolve) => {
          resolveRetry = resolve;
        }),
      );
      const wrapper = await createWrapper();
      expect(wrapper.findComponent({ name: "EmptyState" }).props("variant")).toBe("error");

      await wrapper.get("scale-button").trigger("click");

      expect(wrapper.findComponent({ name: "LoadingState" }).exists()).toBe(true);
      expect(wrapper.findComponent({ name: "EmptyState" }).exists()).toBe(false);
      resolveRetry([]);
      await flushPromises();
      expect(wrapper.findComponent({ name: "LoadingState" }).exists()).toBe(false);
      expect(wrapper.findComponent({ name: "EmptyState" }).exists()).toBe(true);
    });

    it("calls pushError when getBreakglasses throws", async () => {
      const { pushError } = await import("@/services/toast");
      mockGetBreakglasses.mockRejectedValueOnce(new Error("Network error"));

      await createWrapper();

      expect(pushError).toHaveBeenCalledWith("Network error");
    });

    it("sets breakglasses to empty array when fetch fails", async () => {
      mockGetBreakglasses.mockRejectedValueOnce(new Error("Fail"));

      const wrapper = await createWrapper();

      // Component should still mount successfully after error
      expect(wrapper.exists()).toBe(true);
      const errorState = wrapper.findComponent({ name: "EmptyState" });
      expect(errorState.exists()).toBe(true);
      expect(errorState.props("variant")).toBe("error");
      expect(errorState.props("description")).toBe("Fail");
    });

    it("does not throw when getBreakglasses rejects", async () => {
      mockGetBreakglasses.mockRejectedValueOnce(new Error("Server error"));

      await expect(createWrapper()).resolves.toBeDefined();
    });

    it("uses fallback message when error has no message", async () => {
      const { pushError } = await import("@/services/toast");
      mockGetBreakglasses.mockRejectedValueOnce({});

      await createWrapper();

      expect(pushError).toHaveBeenCalledWith("Failed to load escalations");
    });
  });

  describe("onDrop Error Handling", () => {
    it("catches errors from dropBreakglass without propagating", async () => {
      mockDropBreakglass.mockRejectedValueOnce(new Error("Drop failed"));

      const wrapper = await createWrapper();
      const cards = wrapper.findAllComponents({ name: "BreakglassCard" });
      expect(cards.length).toBeGreaterThan(0);

      // Emit the @drop event from the stubbed BreakglassCard
      await cards[0]!.vm.$emit("drop", { cluster: "test-cluster", to: "admin-group" });
      await flushPromises();

      // Component should still be intact (error doesn't propagate)
      expect(wrapper.exists()).toBe(true);
    });

    it("refreshes data after successful drop", async () => {
      mockDropBreakglass.mockResolvedValueOnce(undefined);

      const wrapper = await createWrapper();
      const callCountBefore = mockGetBreakglasses.mock.calls.length;

      const cards = wrapper.findAllComponents({ name: "BreakglassCard" });
      await cards[0]!.vm.$emit("drop", { cluster: "test-cluster", to: "admin-group" });
      await flushPromises();

      // getBreakglasses should have been called again to refresh
      expect(mockGetBreakglasses.mock.calls.length).toBeGreaterThan(callCountBefore);
    });
  });

  describe("onRequest Error Handling", () => {
    it("handles 409 conflict with structured error response", async () => {
      const axiosError = {
        response: {
          status: 409,
          data: {
            error: "already requested",
            message: "Session already exists",
            session: { metadata: { name: "sess-123" }, status: { state: "Pending" } },
          },
        },
        message: "Request failed with status 409",
      };
      mockRequestBreakglass.mockRejectedValueOnce(axiosError);

      const wrapper = await createWrapper();
      const cards = wrapper.findAllComponents({ name: "BreakglassCard" });

      // Emit @request from the stubbed BreakglassCard
      await cards[0]!.vm.$emit("request", { cluster: "test-cluster", to: "admin-group" }, "test reason", 3600);
      await flushPromises();

      expect(pushError).toHaveBeenCalledWith(expect.stringContaining("already requested"));
    });
  });
});
