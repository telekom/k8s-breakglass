<script setup lang="ts">
import BreakglassCard from "@/components/BreakglassCard.vue";
import { inject, onMounted, reactive, computed } from "vue";
import { useRoute } from "vue-router";
import { pushError, pushSuccess, reportError } from "@/services/toast";
import { handleAxiosError } from "@/services/logger";
import { AuthKey } from "@/keys";
import BreakglassService from "@/services/breakglass";
import useCurrentTime from "@/utils/currentTime";
import { PageHeader, LoadingState, EmptyState } from "@/components/common";
import type { Breakglass, SessionCR } from "@/model/breakglass";

const auth = inject(AuthKey);
if (!auth) {
  throw new Error("BreakglassView requires an Auth provider");
}
const breakglassService = new BreakglassService(auth);
const time = useCurrentTime();

type BreakglassWithSession = Breakglass & {
  requestingGroups?: string[];
  approvalGroups?: string[];
  sessionActive?: SessionCR | null;
  sessionPending?: SessionCR | null;
  state?: string;
};
const route = useRoute();
const state = reactive<{
  breakglasses: BreakglassWithSession[];
  loading: boolean;
  refreshing: boolean;
  search: string;
  error: string;
}>({
  breakglasses: [],
  loading: true,
  refreshing: false,
  search: "",
  error: "",
});

async function fetchAll() {
  state.loading = !state.refreshing || state.breakglasses.length === 0;
  state.error = "";
  try {
    // getBreakglasses() returns merged escalation/session info
    state.breakglasses = await breakglassService.getBreakglasses();
  } catch (e: unknown) {
    state.error = (e instanceof Error ? e.message : undefined) || "Failed to load escalations";
    reportError(e, state.error);
    state.breakglasses = [];
  } finally {
    state.loading = false;
  }
}

onMounted(() => {
  // Prepopulate search from the query parameter 'search' so links like /?search=my-cluster work.
  if (route.query && route.query.search) {
    // route.query.search can be string | string[] | undefined
    if (Array.isArray(route.query.search)) {
      state.search = String(route.query.search[0] || "");
    } else {
      state.search = String(route.query.search || "");
    }
  }
  fetchAll();
});

async function refresh() {
  state.refreshing = true;
  await fetchAll();
  state.refreshing = false;
}

function updateSearch(ev: Event) {
  state.search = valueFromScaleEvent(ev);
}

function valueFromScaleEvent(ev: Event): string {
  const target = ev.target as HTMLInputElement | HTMLTextAreaElement | null;
  if (target && typeof target.value === "string") {
    return target.value;
  }
  const detail = (ev as CustomEvent<{ value?: string }>).detail;
  if (detail && typeof detail.value === "string") {
    return detail.value;
  }
  return "";
}

const dedupedBreakglasses = computed(() => {
  const map = new Map<string, BreakglassWithSession>();

  const collectRequesterGroups = (bg: BreakglassWithSession): string[] => {
    const groups = new Set<string>();
    const provided = Array.isArray(bg.requestingGroups) ? bg.requestingGroups : [];
    provided.filter(Boolean).forEach((g: string) => groups.add(g));
    if (bg.from) {
      groups.add(bg.from);
    }
    return Array.from(groups);
  };

  state.breakglasses.forEach((bg) => {
    const identities = Array.from(
      new Set([bg.escalationName, bg.displayName].filter((value): value is string => Boolean(value))),
    );
    const key = JSON.stringify([bg.cluster, bg.to, bg.escalationName, bg.escalationUID]);
    const existing = map.get(key);
    if (!existing) {
      const groups = collectRequesterGroups(bg);
      const clone: BreakglassWithSession = {
        ...bg,
        escalationIdentities: identities,
        requestingGroups: groups,
        from: groups[0] ?? bg.from,
      };
      map.set(key, clone);
      return;
    }

    const mergedGroups = new Set<string>([...(existing.requestingGroups || []), ...collectRequesterGroups(bg)]);
    const mergedGroupsArray = Array.from(mergedGroups);

    const next: BreakglassWithSession = {
      ...existing,
      escalationIdentities: Array.from(new Set([...(existing.escalationIdentities || []), ...identities])),
      requestingGroups: mergedGroupsArray,
      from: mergedGroupsArray[0] ?? existing.from,
    };

    if (!existing.sessionActive && bg.sessionActive) {
      next.sessionActive = bg.sessionActive;
      next.state = bg.state;
    } else if (bg.state === "Active") {
      next.state = "Active";
      next.sessionActive = bg.sessionActive ?? existing.sessionActive ?? undefined;
    }

    if (!existing.sessionPending && bg.sessionPending) {
      next.sessionPending = bg.sessionPending;
      if (!next.state || next.state === "Available") {
        next.state = "Pending";
      }
    }

    if (
      (!existing.approvalGroups || existing.approvalGroups.length === 0) &&
      Array.isArray(bg.approvalGroups) &&
      bg.approvalGroups.length > 0
    ) {
      next.approvalGroups = bg.approvalGroups;
    }

    map.set(key, next);
  });

  const policies = new Map<string, BreakglassWithSession[]>();
  for (const bg of map.values()) {
    const key = JSON.stringify([bg.escalationName, bg.escalationUID, bg.to, bg.escalationName ? "" : bg.cluster]);
    const targets = policies.get(key) || [];
    targets.push(bg);
    policies.set(key, targets);
  }

  return Array.from(policies.values(), (targets) => {
    if (targets.length === 1) return targets[0]!;
    const base = targets.find((target) => Array.isArray(target.clusterOptions)) || targets[0]!;
    const clusterOptions = Array.from(
      new Set(targets.flatMap((target) => [target.cluster, ...(target.clusterOptions || [])]).filter(Boolean)),
    ).sort();
    return {
      ...base,
      cluster: "",
      clusterOptions,
      clusterTargets: targets.filter((target) => Boolean(target.cluster)),
      state: "Available",
      expiry: 0,
      sessionActive: undefined,
      sessionPending: undefined,
    };
  });
});

const filteredBreakglasses = computed(() => {
  let bgs = dedupedBreakglasses.value;
  if (state.search !== "") {
    const s = state.search.toLowerCase();
    bgs = bgs.filter((bg) => {
      return (
        bg.escalationIdentities?.some((identity) => identity.toLowerCase().includes(s)) ||
        (bg.to && bg.to.toLowerCase().includes(s)) ||
        (bg.from && bg.from.toLowerCase().includes(s)) ||
        (bg.cluster && bg.cluster.toLowerCase().includes(s)) ||
        bg.clusterOptions?.some((cluster) => cluster.toLowerCase().includes(s)) ||
        (bg.approvalGroups && bg.approvalGroups.some((g: string) => g.toLowerCase().includes(s)))
      );
    });
  }
  return bgs;
});

async function onRequest(
  bg: Breakglass,
  reason?: string,
  duration?: number,
  scheduledStartTime?: string | null,
  ticketSystemID?: string,
  cluster?: string,
) {
  if (cluster !== undefined) bg = { ...bg, cluster };
  try {
    await breakglassService.requestBreakglass(bg, reason, duration, scheduledStartTime ?? undefined, ticketSystemID);
    // Success path: created/ok
    pushSuccess(`Requested group '${bg.to}' for cluster '${bg.cluster}': request submitted successfully!`);
    await refresh();
  } catch (e: unknown) {
    // Axios throws on non-2xx responses — handle 409 conflict specially
    const axiosLike = e as {
      response?: { status?: number; data?: Record<string, unknown> | string };
      message?: string;
    };
    const resp = axiosLike?.response;
    if (resp && resp.status === 409) {
      const data = resp.data;
      // Expecting { error: '<code>', message: '...', session: { ... } } OR legacy plain string like 'already requested'
      if (data && typeof data === "object") {
        const code = (data as Record<string, unknown>).error;
        const session = (data as Record<string, unknown>).session as Record<string, unknown> | undefined;
        const sessionMeta = session?.metadata as Record<string, unknown> | undefined;
        const sessionStatus = session?.status as Record<string, unknown> | undefined;
        if (code === "already requested") {
          // Show informative toast linking to existing request
          if (session && sessionMeta && sessionMeta.name) {
            pushError(
              `You already requested '${bg.to}' on '${bg.cluster}' (session ${sessionMeta.name}, state=${sessionStatus?.state || "unknown"}).`,
            );
          } else {
            pushError(`You have already requested group '${bg.to}' for cluster '${bg.cluster}'.`);
          }
        } else if (code === "already approved") {
          if (session && sessionMeta && sessionMeta.name) {
            pushError(`A session for '${bg.to}' on '${bg.cluster}' is already approved (session ${sessionMeta.name}).`);
          } else {
            pushError(`A session for group '${bg.to}' on cluster '${bg.cluster}' is already approved.`);
          }
        } else {
          pushError(
            String(
              (data as Record<string, unknown>).message ||
                `Request conflict for group '${bg.to}' on cluster '${bg.cluster}'.`,
            ),
          );
        }
      } else if (typeof data === "string") {
        // legacy simple string response
        if (data === "already requested") {
          pushError(`You have already requested group '${bg.to}' for cluster '${bg.cluster}'.`);
        } else if (data === "already approved") {
          pushError(`A session for group '${bg.to}' on cluster '${bg.cluster}' is already approved.`);
        } else {
          pushError(data);
        }
      } else {
        pushError(`Request conflict for group '${bg.to}' on cluster '${bg.cluster}'.`);
      }
      // refresh data after handling conflict to reflect current server state
      try {
        await refresh();
      } catch {
        // Best-effort refresh after conflict — failure is non-critical
      }
      return;
    }

    // Fallback for other errors
    handleAxiosError("BreakglassView.onRequest", e, "Failed to request breakglass");
  }
}

async function onWithdraw(bg: Breakglass) {
  const pending = bg.sessionPending;
  if (!pending || !pending.metadata?.name || !pending.spec?.cluster || !pending.spec?.grantedGroup) {
    pushError("Cannot withdraw: session information is missing or invalid.");
    return;
  }
  try {
    await breakglassService.withdrawMyRequest(pending);
    pushSuccess(`Withdrawn request for group '${bg.to}' on cluster '${bg.cluster}'.`);
    await refresh();
  } catch (e: unknown) {
    const axiosLike = e as { response?: { data?: Record<string, unknown> }; message?: string };
    if (axiosLike?.response?.data && typeof axiosLike.response.data === "object" && axiosLike.response.data.session) {
      pushError(
        `Withdraw failed: ${axiosLike.response.data.error || axiosLike.message}. Session: ${JSON.stringify(axiosLike.response.data.session)}`,
      );
    } else {
      pushError(axiosLike?.message || "Failed to withdraw request");
    }
    handleAxiosError("BreakglassView.onWithdraw", e, "Withdraw failed", false);
  }
}

async function onDrop(bg: Breakglass) {
  try {
    await breakglassService.dropBreakglass(bg);
    await refresh();
  } catch {
    // Error already handled by breakglassService (pushError with CID)
  }
}
</script>

<template>
  <div class="ui-page breakglass-page">
    <PageHeader
      title="Request access"
      subtitle="Browse the escalations that match your groups. Use search to filter by cluster, requester group, or approver."
    />

    <LoadingState v-if="state.loading" message="Loading escalations..." />
    <EmptyState
      v-else-if="state.error"
      variant="error"
      title="Unable to load escalations"
      :description="state.error"
      data-testid="escalations-error-state"
    >
      <template #actions>
        <scale-button variant="primary" @click="refresh()">Retry</scale-button>
      </template>
    </EmptyState>

    <template v-else-if="state.breakglasses.length > 0">
      <div class="ui-toolbar" data-testid="breakglass-toolbar">
        <div class="ui-toolbar-field">
          <scale-text-field
            id="breakglass-search"
            data-testid="escalation-search"
            type="search"
            label="Search escalations"
            placeholder="Cluster, group or approver"
            :value="state.search"
            @scale-change="updateSearch"
          ></scale-text-field>
        </div>
        <div class="ui-toolbar-actions ui-toolbar-actions--end">
          <scale-loading-spinner
            v-if="state.refreshing"
            class="ui-toolbar-icon-control"
            size="small"
            aria-label="Refreshing escalations"
          ></scale-loading-spinner>
          <scale-tooltip v-else content="Refresh escalations" placement="top">
            <scale-button
              data-testid="refresh-escalations-button"
              icon-only="true"
              icon-position="before"
              variant="secondary"
              inner-aria-label="Refresh escalations"
              @click="refresh()"
            >
              <scale-icon-action-refresh decorative></scale-icon-action-refresh>
            </scale-button>
          </scale-tooltip>
        </div>
        <div class="ui-toolbar-info" data-testid="toolbar-info">
          Showing {{ filteredBreakglasses.length }} of {{ dedupedBreakglasses.length }} escalations
        </div>
      </div>

      <div class="breakglass-grid" data-testid="escalation-list">
        <BreakglassCard
          v-for="bg in filteredBreakglasses"
          :key="JSON.stringify([bg.escalationName, bg.escalationUID, bg.cluster, bg.to])"
          :breakglass="bg"
          :time="time"
          @request="
            (
              reason: string,
              duration: number,
              scheduledStartTime: string | null,
              ticketSystemID: string,
              cluster: string,
            ) => {
              onRequest(bg, reason, duration, scheduledStartTime, ticketSystemID, cluster);
            }
          "
          @drop="
            (target: Breakglass) => {
              onDrop(target);
            }
          "
          @withdraw="
            (target: Breakglass) => {
              onWithdraw(target);
            }
          "
        >
        </BreakglassCard>
      </div>
    </template>
    <EmptyState
      v-else
      icon="content-lock"
      title="No requestable breakglass groups found"
      description="No requestable breakglass groups were found for your current identity provider or group membership."
    />
  </div>
</template>

<style scoped>
.breakglass-page {
  padding-bottom: clamp(2.5rem, 5vw, 4.5rem);
}

.breakglass-grid {
  column-width: 360px;
  column-gap: var(--space-lg);
}

.breakglass-grid > * {
  display: inline-block;
  width: 100%;
  margin: 0 0 var(--space-lg);
  break-inside: avoid;
}
</style>
