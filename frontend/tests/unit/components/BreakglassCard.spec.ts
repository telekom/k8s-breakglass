// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

/**
 * @vitest-environment jsdom
 */

import { mount } from "@vue/test-utils";
import { nextTick } from "vue";
import { describe, expect, it } from "vitest";
import BreakglassCard from "@/components/BreakglassCard.vue";
import type { Breakglass } from "@/model/breakglass";

const SCALE_STUBS = {
  SessionSummaryCard: {
    template: `
      <section>
        <slot name="status" />
        <slot name="chips" />
        <slot name="body" />
        <slot name="timeline" />
        <slot name="footer" />
        <slot />
      </section>
    `,
  },
  "scale-button": {
    props: {
      disabled: {
        type: Boolean,
        default: false,
      },
    },
    emits: ["click"],
    template: '<button v-bind="$attrs" :disabled="disabled" @click="$emit(\'click\', $event)"><slot /></button>',
  },
  "scale-modal": {
    template: '<section v-bind="$attrs"><slot /></section>',
  },
  "scale-textarea": {
    props: ["value", "invalid"],
    template: '<textarea v-bind="$attrs" :value="value" :aria-invalid="invalid ? \'true\' : undefined"></textarea>',
  },
  "scale-text-field": {
    props: ["value"],
    template: '<input v-bind="$attrs" :value="value" />',
  },
  "scale-dropdown-select": true,
  "scale-dropdown-select-item": true,
  "scale-tag": true,
};

function makeBreakglass(overrides: Partial<Breakglass> = {}): Breakglass {
  return {
    from: "requester-group",
    to: "admin-group",
    group: "admin-group",
    cluster: "dev",
    duration: 3600,
    expiry: 0,
    state: "Available",
    selfApproval: false,
    approvalGroups: ["approver-group"],
    requestingGroups: ["requester-group"],
    requestReason: { mandatory: true, description: "Explain the operational need" },
    ...overrides,
  };
}

describe("BreakglassCard cluster picker", () => {
  async function openPicker(clusterOptions: string[]) {
    const wrapper = mount(BreakglassCard, {
      props: {
        breakglass: makeBreakglass({ cluster: "", clusterOptions, requestReason: { mandatory: false } }),
        time: Date.now(),
      },
      global: { stubs: SCALE_STUBS },
    });
    return wrapper;
  }

  it("requires a picked cluster and emits it as the session target", async () => {
    const wrapper = await openPicker(["prod-a", "prod-b", "prod-c"]);
    expect(wrapper.find('[data-testid="request-access-button"]').exists()).toBe(false);
    expect(wrapper.emitted("request")).toBeUndefined();

    wrapper
      .get('[data-testid="cluster-select"]')
      .element.dispatchEvent(new CustomEvent("scale-change", { bubbles: true, detail: { value: "prod-c" } }));
    await nextTick();
    await wrapper.get('[data-testid="request-access-button"]').trigger("click");
    expect(wrapper.get('[data-testid="request-target-cluster"]').text()).toContain("prod-c");
    await wrapper.get('[data-testid="submit-request-button"]').trigger("click");
    expect(wrapper.emitted("request")?.[0]?.[4]).toBe("prod-c");
  });

  it("shows both clusters directly without an expand control", async () => {
    const wrapper = await openPicker(["prod-a", "prod-b"]);
    expect(
      wrapper
        .get('[data-testid="cluster-scope-list"]')
        .findAll('[role="listitem"]')
        .map((item) => item.text()),
    ).toEqual(["prod-a", "prod-b"]);
    expect(wrapper.find('[data-testid="toggle-cluster-scope"]').exists()).toBe(false);
  });

  it("expands and collapses larger scopes without selecting a target", async () => {
    const wrapper = await openPicker(["prod-a", "prod-b", "prod-c"]);
    const names = () =>
      wrapper
        .get('[data-testid="cluster-scope-list"]')
        .findAll('[role="listitem"]')
        .map((item) => item.text());
    expect(names()).toEqual(["prod-a", "prod-b"]);
    await wrapper.get('[data-testid="toggle-cluster-scope"]').trigger("click");
    expect(names()).toEqual(["prod-a", "prod-b", "prod-c"]);
    expect(wrapper.get('[data-testid="toggle-cluster-scope"]').text()).toBe("Show fewer clusters");
    expect(wrapper.find('[data-testid="request-access-button"]').exists()).toBe(false);
    await wrapper.get('[data-testid="toggle-cluster-scope"]').trigger("click");
    expect(names()).toEqual(["prod-a", "prod-b"]);
    expect(wrapper.get('[data-testid="toggle-cluster-scope"]').text()).toBe("Show all 3 clusters");
  });

  it("explains that no registered cluster matches", async () => {
    const wrapper = await openPicker([]);
    expect(wrapper.find('[data-testid="cluster-select-empty"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="request-access-button"]').exists()).toBe(false);
    expect(wrapper.emitted("request")).toBeUndefined();
  });

  it("shows and acts on the selected cluster's session only", async () => {
    const pending = makeBreakglass({
      cluster: "prod-a",
      sessionPending: { metadata: { name: "pending-a" }, spec: { cluster: "prod-a", grantedGroup: "admin-group" } },
    });
    const active = makeBreakglass({
      cluster: "prod-b",
      sessionActive: { metadata: { name: "active-b" }, spec: { cluster: "prod-b", grantedGroup: "admin-group" } },
    });
    const wrapper = mount(BreakglassCard, {
      props: {
        breakglass: makeBreakglass({
          cluster: "",
          clusterOptions: ["prod-a", "prod-b", "prod-c"],
          clusterTargets: [pending, active],
        }),
        time: Date.now(),
      },
      global: { stubs: SCALE_STUBS },
    });
    const select = async (value: string) => {
      wrapper
        .get('[data-testid="cluster-select"]')
        .element.dispatchEvent(new CustomEvent("scale-change", { bubbles: true, detail: { value } }));
      await nextTick();
    };
    await select("prod-a");
    expect(wrapper.text()).toContain("Pending request");
    await wrapper.get('[data-testid="withdraw-button"]').trigger("click");
    expect(wrapper.emitted("withdraw")?.[0]).toEqual([pending]);
    await select("prod-b");
    expect(wrapper.text()).toContain("Active session");
    await wrapper.get('[data-testid="drop-button"]').trigger("click");
    expect(wrapper.emitted("drop")?.[0]).toEqual([active]);
    await select("prod-c");
    expect(wrapper.find('[data-testid="request-access-button"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="drop-button"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="withdraw-button"]').exists()).toBe(false);
  });

  it("shows an approved scheduled session as scheduled and offers cancel instead of withdraw", async () => {
    const now = Date.parse("2026-12-01T00:00:00Z");
    const scheduled = makeBreakglass({
      cluster: "prod-a",
      sessionPending: {
        metadata: { name: "scheduled-a" },
        spec: { cluster: "prod-a", grantedGroup: "admin-group", scheduledStartTime: "2026-12-01T01:00:00Z" },
        status: { state: "WaitingForScheduledTime" },
      },
    });
    const wrapper = mount(BreakglassCard, {
      props: {
        breakglass: makeBreakglass({ cluster: "", clusterOptions: ["prod-a"], clusterTargets: [scheduled] }),
        time: now,
      },
      global: { stubs: SCALE_STUBS },
    });
    wrapper
      .get('[data-testid="cluster-select"]')
      .element.dispatchEvent(new CustomEvent("scale-change", { bubbles: true, detail: { value: "prod-a" } }));
    await nextTick();

    expect(wrapper.text()).toContain("Scheduled session");
    expect(wrapper.text()).toContain("Approved. Starts in");
    expect(wrapper.text()).not.toContain("Awaiting approver");
    expect(wrapper.text()).not.toContain("Pending request");
    // The backend rejects withdraw for approved sessions; drop cancels them.
    expect(wrapper.find('[data-testid="withdraw-button"]').exists()).toBe(false);
    await wrapper.get('[data-testid="drop-button"]').trigger("click");
    expect(wrapper.emitted("drop")?.[0]).toEqual([scheduled]);

    // Between the scheduled time and controller activation, do not claim "starts in 0 seconds".
    await wrapper.setProps({ time: Date.parse("2026-12-01T01:02:00Z") });
    expect(wrapper.text()).toContain("Approved. Starting now");
    expect(wrapper.text()).not.toContain("Starts in");
  });

  it("preserves the selected cluster on refresh only while it remains available", async () => {
    const wrapper = await openPicker(["prod-a", "prod-b"]);
    wrapper
      .get('[data-testid="cluster-select"]')
      .element.dispatchEvent(new CustomEvent("scale-change", { bubbles: true, detail: { value: "prod-b" } }));
    await nextTick();
    await wrapper.setProps({
      breakglass: makeBreakglass({
        cluster: "",
        clusterOptions: ["prod-a", "prod-b"],
        requestReason: { mandatory: false },
      }),
    });
    expect(wrapper.find('[data-testid="request-access-button"]').exists()).toBe(true);
    await wrapper.setProps({
      breakglass: makeBreakglass({ cluster: "", clusterOptions: ["prod-a"], requestReason: { mandatory: false } }),
    });
    expect(wrapper.find('[data-testid="request-access-button"]').exists()).toBe(false);
  });

  it("keeps the card cluster for a concrete escalation", async () => {
    const wrapper = mount(BreakglassCard, {
      props: { breakglass: makeBreakglass({ requestReason: { mandatory: false } }), time: Date.now() },
      global: { stubs: SCALE_STUBS },
    });
    expect(wrapper.get('[data-testid="target-cluster"]').text()).toContain("dev");
    await wrapper.find('[data-testid="request-access-button"]').trigger("click");
    expect(wrapper.find('[data-testid="cluster-select"]').exists()).toBe(false);
    await wrapper.get('[data-testid="submit-request-button"]').trigger("click");
    expect(wrapper.emitted("request")?.[0]?.[4]).toBe("dev");
  });
});

describe("BreakglassCard request reason validation", () => {
  it("submits an optional ticket reference verbatim without treating it as a reason", async () => {
    const wrapper = mount(BreakglassCard, {
      props: { breakglass: makeBreakglass({ requestReason: { mandatory: false } }), time: Date.now() },
      global: { stubs: SCALE_STUBS },
    });
    await wrapper.find('[data-testid="request-access-button"]').trigger("click");
    const ticketSystemID = "arbitrary <reference> ü";
    const input = wrapper.get('[data-testid="ticket-system-id-input"]').element as HTMLInputElement;
    input.value = ticketSystemID;
    input.dispatchEvent(new CustomEvent("scale-change", { bubbles: true, detail: { value: ticketSystemID } }));
    await nextTick();
    await wrapper.get('[data-testid="submit-request-button"]').trigger("click");
    const requests = wrapper.emitted("request");
    expect(requests).toHaveLength(1);
    expect(requests?.[0]?.[3]).toBe(ticketSystemID);
  });
  it.each([
    { ticketSystemID: "ü".repeat(256), submitted: true },
    { ticketSystemID: "\u{1F6A8}".repeat(256), submitted: true },
    { ticketSystemID: "a".repeat(257), submitted: false },
  ])("limits the ticket reference to 256 characters (submitted: $submitted)", async ({ ticketSystemID, submitted }) => {
    const wrapper = mount(BreakglassCard, {
      props: { breakglass: makeBreakglass({ requestReason: { mandatory: false } }), time: Date.now() },
      global: { stubs: SCALE_STUBS },
    });
    await wrapper.find('[data-testid="request-access-button"]').trigger("click");
    const field = wrapper.get('[data-testid="ticket-system-id-input"]');
    const input = field.element as HTMLInputElement;
    input.value = ticketSystemID;
    input.dispatchEvent(new CustomEvent("scale-change", { bubbles: true, detail: { value: ticketSystemID } }));
    await nextTick();
    await wrapper.get('[data-testid="submit-request-button"]').trigger("click");
    expect(wrapper.emitted("request")?.length ?? 0).toBe(submitted ? 1 : 0);
  });
  it.each([
    { displayName: "Production admin", escalationName: "admin-a1b2c3d4", expected: "Production admin" },
    { displayName: "", escalationName: "admin-a1b2c3d4", expected: "admin-a1b2c3d4" },
    { displayName: undefined, escalationName: "admin-a1b2c3d4", expected: "admin-a1b2c3d4" },
    { displayName: undefined, escalationName: undefined, expected: "admin-group" },
  ])("renders the escalation title with fallback: $expected", ({ displayName, escalationName, expected }) => {
    const wrapper = mount(BreakglassCard, {
      props: { breakglass: makeBreakglass({ displayName, escalationName }), time: Date.now() },
      global: { stubs: { ...SCALE_STUBS, SessionSummaryCard: false } },
    });
    expect(wrapper.get('[data-testid="summary-card-title"]').text()).toBe(expected);
    expect(wrapper.findAll('[data-testid="escalation-name"]')).toHaveLength(1);
    expect(wrapper.get('[data-testid="escalation-name"]').text()).toBe("admin-group");
    expect(wrapper.get('[data-testid="escalation-card"]').attributes("data-escalation-name")).toBe(escalationName);
    expect(wrapper.text()).toContain("Granted group");
    expect(wrapper.text()).toContain("admin-group");
  });

  it("exposes every deduplicated identity without replacing the legacy granted-group selector", () => {
    const identities = ["admin-a1b2c3d4", "Production admin", "admin-e5f6a7b8", "Secondary admin"];
    const wrapper = mount(BreakglassCard, {
      props: {
        breakglass: makeBreakglass({
          escalationName: identities[0],
          displayName: identities[1],
          escalationIdentities: identities,
        }),
        time: Date.now(),
      },
      global: { stubs: { ...SCALE_STUBS, SessionSummaryCard: false } },
    });
    expect(
      JSON.parse(wrapper.get('[data-testid="escalation-card"]').attributes("data-escalation-identities")!),
    ).toEqual(identities);
    expect(wrapper.get('[data-testid="summary-card-title"]').text()).toBe("Production admin");
    expect(wrapper.get('[data-testid="escalation-name"]').text()).toBe("admin-group");
  });

  it("shows a visible required reason error until the requester enters text", async () => {
    const wrapper = mount(BreakglassCard, {
      props: {
        breakglass: makeBreakglass(),
        time: Date.now(),
      },
      global: {
        stubs: SCALE_STUBS,
      },
    });

    await wrapper.find('[data-testid="request-access-button"]').trigger("click");

    const reasonError = wrapper.find('[data-testid="reason-error"]');
    expect(reasonError.exists()).toBe(true);
    expect(reasonError.text()).toContain("Reason is required");

    wrapper.find('[data-testid="reason-input"]').element.dispatchEvent(
      new CustomEvent("scale-change", {
        bubbles: true,
        detail: { value: "Emergency production repair" },
      }),
    );
    await nextTick();

    expect(wrapper.find('[data-testid="reason-error"]').exists()).toBe(false);
  });
});
