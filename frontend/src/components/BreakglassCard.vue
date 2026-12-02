<script setup lang="ts">
import DisabledReason from "@/components/common/DisabledReason.vue";
import HintTooltip from "@/components/common/HintTooltip.vue";
import MotdNotice from "@/components/common/MotdNotice.vue";
import { computed, ref, useId, watch } from "vue";
import { pushError } from "@/services/toast";
import { format24HourWithTZ } from "@/utils/dateTime";
import {
  formatDurationSeconds,
  humanizeDurationShort,
  parseDurationInput,
  sanitizeReason,
  validateDuration,
} from "@/utils/breakglassSession";
import { useModalBehavior } from "@/composables/useModalBehavior";
import { isScheduled } from "@/composables/useSessionActions";
import SessionSummaryCard from "@/components/SessionSummaryCard.vue";
import type { Breakglass } from "@/model/breakglass";

const props = defineProps<{ breakglass: Breakglass; time: number }>();
const emit = defineEmits<{
  request: [
    reason: string,
    duration: number,
    scheduledStartTime: string | null,
    ticketSystemID: string,
    cluster: string,
  ];
  drop: [target: Breakglass];
  withdraw: [target: Breakglass];
}>();

// Unique id suffix for this card instance to avoid duplicate DOM ids in v-for
const cardUid = useId();

const requestReason = ref("");
const ticketSystemID = ref("");
const selectedCluster = ref("");
const needsClusterChoice = computed(() => Array.isArray(props.breakglass.clusterOptions));
const selectedDuration = ref<number | null>(null);
const durationInput = ref<string>("");
const showRequestModal = ref(false);
const scheduledStartTime = ref<string | null>(null);
const showScheduleOptions = ref(false);
const showDurationHints = ref(false);
const scheduleDateTimeLocal = ref("");
const scheduleDatePart = ref("");
const scheduleHourPart = ref("00");
const scheduleMinutePart = ref("00");
const showAllRequesterGroups = ref(false);
const showAllApprovalGroups = ref(false);
const showAllClusters = ref(false);
const hourOptions = Array.from({ length: 24 }, (_, idx) => String(idx).padStart(2, "0"));
const minuteOptions = Array.from({ length: 60 }, (_, idx) => String(idx).padStart(2, "0"));
const minScheduleDate = computed(() => (minDateTime.value.includes("T") ? minDateTime.value.split("T")[0] : ""));
let suppressPartSync = false;

function closeRequestModal() {
  showRequestModal.value = false;
  requestReason.value = "";
  ticketSystemID.value = "";
  selectedDuration.value = null;
  durationInput.value = "";
  scheduledStartTime.value = null;
  showScheduleOptions.value = false;
  showDurationHints.value = false;
  scheduleDateTimeLocal.value = "";
  showAllRequesterGroups.value = false;
  showAllApprovalGroups.value = false;
  showAllClusters.value = false;
}

useModalBehavior(showRequestModal, closeRequestModal);

watch(
  () => props.breakglass,
  () => {
    requestReason.value = "";
    ticketSystemID.value = "";
    if (!props.breakglass.clusterOptions?.includes(selectedCluster.value)) selectedCluster.value = "";
    selectedDuration.value = null;
    durationInput.value = "";
    scheduledStartTime.value = null;
    showScheduleOptions.value = false;
    showDurationHints.value = false;
    scheduleDateTimeLocal.value = "";
    showAllRequesterGroups.value = false;
    showAllApprovalGroups.value = false;
  },
);

const reasonCharLimit = 1024;
// Mirrors breakglassv1alpha1.MaxTicketSystemIDLength in Unicode code points; enforced on submit
// because native maxlength counts UTF-16 units.
const ticketSystemIDCharLimit = 256;
const reasonCharCount = computed(() => requestReason.value.length);

const minDateTime = computed(() => {
  const now = new Date();
  now.setMinutes(now.getMinutes() + 5);
  return now.toISOString().slice(0, 16);
});

const minDateTimeAsDate = computed(() => {
  const [datePart, timePart] = minDateTime.value.split("T");
  if (!datePart || !timePart) return null;
  const datePieces = datePart.split("-");
  const timePieces = timePart.split(":");
  if (datePieces.length !== 3 || timePieces.length < 2) return null;
  const [yearStr, monthStr, dayStr] = datePieces;
  const [hourStr, minuteStr] = timePieces;
  const year = Number(yearStr);
  const month = Number(monthStr);
  const day = Number(dayStr);
  const hours = Number(hourStr);
  const minutes = Number(minuteStr);
  if ([year, month, day, hours, minutes].some((n) => Number.isNaN(n))) return null;
  return new Date(year, month - 1, day, hours, minutes, 0, 0);
});

const earliestSchedulePreview = computed(() => {
  if (!minDateTimeAsDate.value) return "";
  return format24HourWithTZ(minDateTimeAsDate.value.toISOString());
});

function formatLocalDateTime(date: Date): string {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  const hours = String(date.getHours()).padStart(2, "0");
  const minutes = String(date.getMinutes()).padStart(2, "0");
  return `${year}-${month}-${day}T${hours}:${minutes}`;
}

function parseDateTimeLocal(value: string): Date | null {
  if (!value || !value.includes("T")) {
    return null;
  }

  const [datePart, timePart] = value.split("T");
  if (!datePart || !timePart) return null;

  const datePieces = datePart.split("-");
  const timePieces = timePart.split(":");
  if (datePieces.length !== 3 || timePieces.length < 2) return null;

  const [yearStr, monthStr, dayStr] = datePieces;
  const [hourStr, minuteStr] = timePieces;
  const year = Number(yearStr);
  const month = Number(monthStr);
  const day = Number(dayStr);
  const hours = Number(hourStr);
  const minutes = Number(minuteStr);
  if ([year, month, day, hours, minutes].some((n) => Number.isNaN(n))) {
    return null;
  }

  return new Date(year, month - 1, day, hours, minutes, 0, 0);
}

watch(
  () => scheduledStartTime.value,
  (next) => {
    if (!next) {
      scheduleDateTimeLocal.value = "";
      return;
    }
    const dt = new Date(next);
    scheduleDateTimeLocal.value = formatLocalDateTime(dt);
  },
  { immediate: true },
);

watch(
  () => scheduleDateTimeLocal.value,
  (value) => {
    suppressPartSync = true;
    const dt = parseDateTimeLocal(value);
    if (!dt) {
      scheduleDatePart.value = "";
      scheduleHourPart.value = "00";
      scheduleMinutePart.value = "00";
    } else {
      scheduleDatePart.value = `${dt.getFullYear()}-${String(dt.getMonth() + 1).padStart(2, "0")}-${String(dt.getDate()).padStart(2, "0")}`;
      scheduleHourPart.value = String(dt.getHours()).padStart(2, "0");
      scheduleMinutePart.value = String(dt.getMinutes()).padStart(2, "0");
    }
    suppressPartSync = false;
  },
  { immediate: true },
);

watch([scheduleDatePart, scheduleHourPart, scheduleMinutePart], () => {
  if (suppressPartSync) return;
  if (!scheduleDatePart.value) {
    if (scheduleDateTimeLocal.value) {
      scheduleDateTimeLocal.value = "";
      scheduledStartTime.value = null;
    }
    return;
  }
  scheduleDateTimeLocal.value = `${scheduleDatePart.value}T${scheduleHourPart.value}:${scheduleMinutePart.value}`;
  updateScheduledFromInput();
});

function updateScheduledFromInput() {
  if (!scheduleDateTimeLocal.value) {
    scheduledStartTime.value = null;
    return;
  }

  const dt = parseDateTimeLocal(scheduleDateTimeLocal.value);
  if (!dt) {
    return;
  }

  if (minDateTimeAsDate.value && dt.getTime() < minDateTimeAsDate.value.getTime()) {
    const minLocal = formatLocalDateTime(minDateTimeAsDate.value);
    scheduleDateTimeLocal.value = minLocal;
    scheduledStartTime.value = minDateTimeAsDate.value.toISOString();
    return;
  }

  scheduledStartTime.value = dt.toISOString();
}

function clearScheduledSelection() {
  scheduleDatePart.value = "";
  scheduleHourPart.value = "00";
  scheduleMinutePart.value = "00";
  scheduleDateTimeLocal.value = "";
  scheduledStartTime.value = null;
}

const requiresReason = computed(() => Boolean(props.breakglass?.requestReason?.mandatory));
const isReasonMissing = computed(() => requiresReason.value && !(requestReason.value || "").toString().trim());

const selectedTarget = computed(() => {
  if (!needsClusterChoice.value) return props.breakglass;
  if (!props.breakglass.clusterOptions?.includes(selectedCluster.value)) return undefined;
  return (
    props.breakglass.clusterTargets?.find((target) => target.cluster === selectedCluster.value) || {
      ...props.breakglass,
      cluster: selectedCluster.value,
      sessionActive: undefined,
      sessionPending: undefined,
    }
  );
});
const sessionPending = computed(() => selectedTarget.value?.sessionPending);
// Approved sessions waiting for their scheduled start are returned with the pending ones,
// but they no longer await an approver and can only be dropped, not withdrawn.
const sessionScheduled = computed(() => !!sessionPending.value && isScheduled(sessionPending.value));
const sessionActive = computed(() => selectedTarget.value?.sessionActive);
const MAX_VISIBLE_CLUSTERS = 2;
const clusterOptions = computed(() => props.breakglass.clusterOptions || []);
const visibleClusters = computed(() =>
  showAllClusters.value ? clusterOptions.value : clusterOptions.value.slice(0, MAX_VISIBLE_CLUSTERS),
);

function clusterOptionLabel(cluster: string): string {
  const target = props.breakglass.clusterTargets?.find((target) => target.cluster === cluster);
  if (target?.sessionActive) return `${cluster} (active)`;
  if (target?.sessionPending) return `${cluster} (${isScheduled(target.sessionPending) ? "scheduled" : "pending"})`;
  return cluster;
}

const requesterGroups = computed(() => {
  const provided = Array.isArray(props.breakglass?.requestingGroups)
    ? props.breakglass.requestingGroups
    : props.breakglass?.from
      ? [props.breakglass.from]
      : [];
  const uniq = Array.from(new Set((provided as string[]).filter((g) => typeof g === "string" && g.trim().length > 0)));
  return uniq;
});

const MAX_VISIBLE_REQUESTER_GROUPS = 2;
const MAX_VISIBLE_APPROVAL_GROUPS = 2;
const visibleRequesterGroups = computed(() => {
  if (showAllRequesterGroups.value) {
    return requesterGroups.value;
  }
  return requesterGroups.value.slice(0, MAX_VISIBLE_REQUESTER_GROUPS);
});

const hiddenRequesterGroupCount = computed(() => {
  if (showAllRequesterGroups.value) {
    return 0;
  }
  return Math.max(requesterGroups.value.length - MAX_VISIBLE_REQUESTER_GROUPS, 0);
});

const approvalGroupsList = computed<string[]>(() => {
  if (!Array.isArray(props.breakglass?.approvalGroups)) {
    return [] as string[];
  }
  const filtered = props.breakglass.approvalGroups
    .filter((group: string) => typeof group === "string" && group.trim().length)
    .map((group: string) => group.trim());
  return Array.from(new Set(filtered));
});

const visibleApprovalGroups = computed(() => {
  if (showAllApprovalGroups.value) {
    return approvalGroupsList.value;
  }
  return approvalGroupsList.value.slice(0, MAX_VISIBLE_APPROVAL_GROUPS);
});

const hiddenApprovalGroupCount = computed(() => {
  if (showAllApprovalGroups.value) {
    return 0;
  }
  return Math.max(approvalGroupsList.value.length - MAX_VISIBLE_APPROVAL_GROUPS, 0);
});

type TagVariant = "primary" | "secondary" | "info" | "warning" | "danger" | "success" | "neutral";

type StatusTone = "neutral" | "info" | "warning" | "danger" | "success" | "muted";

const sessionSubtitle = computed(() => {
  const maxDur = props.breakglass?.duration;
  if (maxDur) {
    return `Up to ${humanizeDurationShort(maxDur * 1000)}`;
  }
  return "Available escalation";
});

const statusTone = computed<StatusTone>(() => {
  if (sessionActive.value) return "success";
  if (sessionPending.value) return "warning";
  return "info";
});

const statusLabel = computed(() => {
  if (!selectedTarget.value) return "Select a cluster";
  if (sessionActive.value) return "Active session";
  if (sessionScheduled.value) return "Scheduled session";
  if (sessionPending.value) return "Pending request";
  return "Available";
});

const statusDetail = computed(() => {
  if (sessionActive.value && expiryHumanized.value) {
    return `Expires in ${expiryHumanized.value}`;
  }
  if (sessionScheduled.value && scheduledStartHumanized.value) {
    return scheduledStartHumanized.value;
  }
  if (sessionPending.value && !sessionScheduled.value && timeoutHumanized.value) {
    return `Timeout in ${timeoutHumanized.value}`;
  }
  // An available escalation's maximum duration is already the card subtitle.
  return "";
});

const ctaCopy = computed(() => {
  if (!selectedTarget.value) return "Select a target cluster to manage access.";
  if (sessionScheduled.value) {
    return "Approved; access starts at the scheduled time. Drop it to cancel.";
  }
  if (sessionPending.value) {
    return "Request pending approval. We'll notify you if anything changes.";
  }
  if (sessionActive.value) {
    return "Session is active. Drop it once you're done.";
  }
  if (requiresReason.value) {
    return "Describe why you need access before requesting.";
  }
  return "Request access instantly or schedule a window.";
});

type MetaBadge = { label: string; variant: TagVariant; hint: string };

const metaBadges = computed<MetaBadge[]>(() => {
  const badges: MetaBadge[] = [];
  // Approval type badge
  if (!props.breakglass?.selfApproval && props.breakglass?.approvalGroups?.length) {
    badges.push({ label: "Needs approval", variant: "warning", hint: "An approver must approve your request" });
  } else if (props.breakglass?.selfApproval) {
    badges.push({
      label: "Self approval",
      variant: "success",
      hint: "No approvers are configured; the request does not need approval",
    });
  }
  // Status, cluster, requester groups and reason are shown elsewhere on the card to avoid duplication
  return badges;
});

const stateChipVariant = computed<TagVariant>(() => {
  if (sessionActive.value) return "success";
  if (sessionPending.value) return "warning";
  return "info";
});

const expiryHumanized = computed(() => {
  if (sessionActive.value && sessionActive.value.expiry) {
    const duration = sessionActive.value.expiry * 1000 - props.time;
    return humanizeDurationShort(duration);
  }
  return "";
});

const scheduledStartMs = computed(() => {
  const start = sessionPending.value?.spec?.scheduledStartTime;
  return sessionScheduled.value && start ? new Date(start).getTime() - props.time : null;
});

// The controller activates the session shortly after the scheduled time, so a passed start is "starting now".
const scheduledStartHumanized = computed(() => {
  if (scheduledStartMs.value === null) return "";
  return scheduledStartMs.value > 0 ? `Starts in ${humanizeDurationShort(scheduledStartMs.value)}` : "Starting now";
});

const timeoutHumanized = computed(() => {
  if (sessionPending.value && sessionPending.value.status?.timeoutAt) {
    const t = new Date(sessionPending.value.status.timeoutAt).getTime() - props.time;
    return humanizeDurationShort(t);
  }
  return "";
});

function openRequest() {
  showRequestModal.value = true;
  selectedDuration.value = props.breakglass.duration || 7200;
  if (selectedDuration.value) {
    durationInput.value = formatDurationSeconds(selectedDuration.value);
  }
}

function toggleScheduleOptions() {
  showScheduleOptions.value = !showScheduleOptions.value;
  if (!showScheduleOptions.value) {
    scheduledStartTime.value = null;
    scheduleDateTimeLocal.value = "";
  }
}

function extractScaleValue(ev: Event): string {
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

function handleDurationChange(ev: Event) {
  durationInput.value = extractScaleValue(ev);
}

function handleReasonChange(ev: Event) {
  requestReason.value = extractScaleValue(ev);
}

function request() {
  if (needsClusterChoice.value && !props.breakglass.clusterOptions?.includes(selectedCluster.value)) {
    pushError("Select the target cluster");
    return;
  }
  const parsedDuration = parseDurationInput(durationInput.value);
  if (!parsedDuration) {
    pushError("Please enter a valid duration (e.g., '1h', '30m', '3600')");
    return;
  }

  const maxAllowed = props.breakglass.duration || 7200;
  const validation = validateDuration(parsedDuration, maxAllowed);
  if (!validation.valid) {
    pushError(validation.error || "Invalid duration");
    return;
  }

  if (requiresReason.value && !requestReason.value.trim()) {
    pushError("Reason is required for this escalation");
    return;
  }

  if (Array.from(ticketSystemID.value).length > ticketSystemIDCharLimit) {
    pushError(`Ticket system ID must be at most ${ticketSystemIDCharLimit} characters`);
    return;
  }

  const sanitizedReason = sanitizeReason(requestReason.value);

  const cluster = needsClusterChoice.value ? selectedCluster.value : props.breakglass.cluster;
  emit("request", sanitizedReason, parsedDuration, scheduledStartTime.value, ticketSystemID.value, cluster);
  requestReason.value = "";
  ticketSystemID.value = "";
  selectedDuration.value = null;
  durationInput.value = "";
  scheduledStartTime.value = null;
  showRequestModal.value = false;
}

function withdraw() {
  if (selectedTarget.value) emit("withdraw", selectedTarget.value);
}

function drop() {
  if (selectedTarget.value) emit("drop", selectedTarget.value);
}
</script>

<template>
  <SessionSummaryCard
    class="breakglass-card"
    data-testid="escalation-card"
    :data-escalation-name="breakglass.escalationName"
    :data-escalation-identities="
      JSON.stringify(breakglass.escalationIdentities || [breakglass.escalationName].filter(Boolean))
    "
    eyebrow="Escalation target"
    :title="breakglass.displayName || breakglass.escalationName || breakglass.to"
    :subtitle="sessionSubtitle"
    :status-tone="statusTone"
  >
    <template #status>
      <scale-tag size="small" :variant="stateChipVariant">{{ statusLabel }}</scale-tag>
      <p v-if="statusDetail" class="status-detail">{{ statusDetail }}</p>
    </template>

    <template v-if="metaBadges.length" #chips>
      <HintTooltip v-for="badge in metaBadges" :key="badge.label" :hint="badge.hint">
        <scale-tag size="small" :variant="badge.variant">
          {{ badge.label }}
        </scale-tag>
      </HintTooltip>
    </template>

    <template #body>
      <div v-if="needsClusterChoice" class="session-section">
        <template v-if="clusterOptions.length">
          <div class="session-section__header">
            <span class="label">Target clusters</span>
            <scale-tag size="small" variant="neutral">
              {{ clusterOptions.length }} {{ clusterOptions.length === 1 ? "cluster" : "clusters" }}
            </scale-tag>
          </div>
          <div class="session-pill-list" data-testid="cluster-scope-list" role="list" aria-label="Target clusters">
            <span v-for="name in visibleClusters" :key="name" role="listitem">
              <scale-tag size="small" variant="neutral"
                ><span class="cluster-name">{{ name }}</span></scale-tag
              >
            </span>
          </div>
          <scale-button
            v-if="clusterOptions.length > MAX_VISIBLE_CLUSTERS"
            size="small"
            variant="secondary"
            class="inline-action"
            data-testid="toggle-cluster-scope"
            @click="showAllClusters = !showAllClusters"
          >
            {{ showAllClusters ? "Show fewer clusters" : `Show all ${clusterOptions.length} clusters` }}
          </scale-button>
        </template>
        <!-- Scale snapshots slotted labels; rebuild when target/session labels change. -->
        <scale-dropdown-select
          :id="`cluster-select-${cardUid}`"
          :key="JSON.stringify(breakglass.clusterOptions?.map(clusterOptionLabel))"
          data-testid="cluster-select"
          label="Target cluster"
          :value="selectedCluster"
          @scale-change="selectedCluster = extractScaleValue($event)"
        >
          <scale-dropdown-select-item value="">Select a cluster</scale-dropdown-select-item>
          <scale-dropdown-select-item v-for="name in breakglass.clusterOptions" :key="name" :value="name">{{
            clusterOptionLabel(name)
          }}</scale-dropdown-select-item>
        </scale-dropdown-select>
        <p v-if="!breakglass.clusterOptions?.length" class="helper error" data-testid="cluster-select-empty">
          No registered cluster matches this escalation.
        </p>
      </div>
      <div v-else-if="breakglass.cluster" class="session-section" data-testid="target-cluster">
        <span class="label">Target cluster</span>
        <scale-tag size="small" variant="neutral">{{ breakglass.cluster }}</scale-tag>
      </div>
      <div class="session-section">
        <div class="session-section__header">
          <span class="label">Granted group</span>
        </div>
        <scale-tag size="small" variant="neutral"
          ><span data-testid="escalation-name">{{ breakglass.to }}</span></scale-tag
        >
      </div>
      <div v-if="requesterGroups.length" class="session-section">
        <div class="session-section__header">
          <span class="label">Available via</span>
          <scale-tag size="small" variant="neutral"
            >{{ requesterGroups.length }} {{ requesterGroups.length === 1 ? "group" : "groups" }}</scale-tag
          >
        </div>
        <div class="session-pill-list">
          <scale-tag v-for="group in visibleRequesterGroups" :key="group" size="small" variant="primary">
            {{ group }}
          </scale-tag>
        </div>
        <scale-button
          v-if="hiddenRequesterGroupCount > 0"
          size="small"
          variant="secondary"
          class="inline-action"
          @click="showAllRequesterGroups = !showAllRequesterGroups"
        >
          {{ showAllRequesterGroups ? "Show fewer groups" : `Show all ${requesterGroups.length} groups` }}
        </scale-button>
      </div>

      <div v-if="approvalGroupsList.length" class="session-section">
        <div class="session-section__header">
          <span class="label">Approval groups</span>
          <scale-tag size="small" variant="neutral"
            >{{ approvalGroupsList.length }} {{ approvalGroupsList.length === 1 ? "group" : "groups" }}</scale-tag
          >
        </div>
        <div class="session-pill-list">
          <scale-tag v-for="group in visibleApprovalGroups" :key="group" size="small" variant="primary">
            {{ group }}
          </scale-tag>
        </div>
        <scale-button
          v-if="hiddenApprovalGroupCount > 0"
          size="small"
          variant="secondary"
          class="inline-action"
          @click="showAllApprovalGroups = !showAllApprovalGroups"
        >
          {{ showAllApprovalGroups ? "Show fewer groups" : `Show all ${approvalGroupsList.length} groups` }}
        </scale-button>
      </div>
    </template>

    <template v-if="sessionPending || sessionActive" #timeline>
      <div class="session-timeline">
        <div v-if="sessionPending" class="timeline-callout tone-callout tone-callout--warning">
          <span class="eyebrow">{{ sessionScheduled ? "Scheduled session" : "Pending request" }}</span>
          <p v-if="sessionScheduled">
            {{
              scheduledStartHumanized
                ? `Approved. ${scheduledStartHumanized}`
                : "Approved; access starts at the scheduled time"
            }}
          </p>
          <p v-else>{{ timeoutHumanized || "Awaiting approver" }}</p>
          <code v-if="sessionPending.metadata?.name" class="session-id">{{ sessionPending.metadata.name }}</code>
        </div>
        <div v-if="sessionActive" class="timeline-callout tone-callout tone-callout--success">
          <span class="eyebrow">Active session</span>
          <p>{{ expiryHumanized || "Running" }}</p>
          <code v-if="sessionActive.metadata?.name" class="session-id">{{ sessionActive.metadata.name }}</code>
        </div>
      </div>
    </template>

    <template #footer>
      <div class="breakglass-card__cta">
        <p>{{ ctaCopy }}</p>
      </div>
      <div class="actions-row ui-actions">
        <scale-button v-if="sessionScheduled" variant="secondary" data-testid="drop-button" @click="drop"
          >Cancel scheduled session</scale-button
        >
        <scale-button v-else-if="sessionPending" variant="secondary" data-testid="withdraw-button" @click="withdraw"
          >Withdraw</scale-button
        >
        <scale-button v-else-if="sessionActive" variant="secondary" data-testid="drop-button" @click="drop"
          >Drop session</scale-button
        >
        <scale-button v-else-if="selectedTarget" data-testid="request-access-button" @click="openRequest"
          >Request access</scale-button
        >
      </div>
    </template>
  </SessionSummaryCard>

  <scale-modal
    v-if="showRequestModal"
    class="request-modal"
    heading="Request breakglass"
    size="default"
    data-testid="request-modal"
    :opened="showRequestModal"
    @scale-close="closeRequestModal"
  >
    <p v-if="selectedTarget?.cluster" data-testid="request-target-cluster">
      Target cluster: <strong>{{ selectedTarget.cluster }}</strong>
    </p>
    <div class="duration-selector">
      <scale-text-field
        id="duration-input"
        data-testid="duration-select"
        label="Duration"
        type="text"
        :value="durationInput"
        :placeholder="`e.g., '1h', '30m', '2h 30m', or '3600' (seconds) - defaults to ${humanizeDurationShort(breakglass.duration * 1000)}`"
        @scale-change="handleDurationChange"
      ></scale-text-field>
      <p class="helper">
        Max allowed: {{ humanizeDurationShort(breakglass.duration * 1000) }}. Minimum: 1 minute. Enter a shorter
        duration if needed.
      </p>
      <p v-if="durationInput" class="helper">
        Your requested duration: {{ formatDurationSeconds(parseDurationInput(durationInput) || 0) }}
      </p>
      <scale-button
        size="small"
        variant="secondary"
        class="inline-action"
        @click="showDurationHints = !showDurationHints"
      >
        {{ showDurationHints ? "Hide common durations" : "Show common durations" }}
      </scale-button>
      <div v-if="showDurationHints" class="hint-box">
        <p>
          Examples: 30m, 1h, 2h, 4h (all less than max
          {{ humanizeDurationShort(breakglass.duration * 1000) }})
        </p>
      </div>
    </div>

    <div class="schedule-section" data-testid="schedule-section">
      <scale-button
        size="small"
        variant="secondary"
        class="inline-action"
        data-testid="schedule-toggle"
        @click="toggleScheduleOptions"
      >
        {{ showScheduleOptions ? "Hide schedule options" : "Schedule for future date (optional)" }}
      </scale-button>

      <div v-if="showScheduleOptions" class="schedule-details" data-testid="schedule-details">
        <p class="schedule-intro">Use the 24-hour date & time picker below. Leave it empty to start immediately.</p>
        <div class="schedule-picker" data-testid="schedule-picker">
          <scale-text-field
            :id="'scheduled-date-' + breakglass.to"
            data-testid="schedule-date"
            label="Date"
            type="date"
            :min="minScheduleDate"
            :value="scheduleDatePart"
            style="flex: 2"
            @scale-change="scheduleDatePart = $event.target.value"
          ></scale-text-field>
          <scale-dropdown-select
            :id="'scheduled-hour-' + breakglass.to"
            data-testid="schedule-hour"
            label="Hour (24h)"
            :value="scheduleHourPart"
            style="flex: 1"
            @scale-change="scheduleHourPart = $event.target.value"
          >
            <scale-dropdown-select-item v-for="hour in hourOptions" :key="hour" :value="hour">{{
              hour
            }}</scale-dropdown-select-item>
          </scale-dropdown-select>
          <scale-dropdown-select
            :id="'scheduled-minute-' + breakglass.to"
            data-testid="schedule-minute"
            label="Minute"
            :value="scheduleMinutePart"
            style="flex: 1"
            @scale-change="scheduleMinutePart = $event.target.value"
          >
            <scale-dropdown-select-item v-for="minute in minuteOptions" :key="minute" :value="minute">{{
              minute
            }}</scale-dropdown-select-item>
          </scale-dropdown-select>
        </div>
        <div v-if="scheduleDatePart" class="schedule-picker-actions">
          <scale-button
            size="small"
            variant="secondary"
            class="inline-action"
            data-testid="clear-schedule"
            @click="clearScheduledSelection"
          >
            Clear selection
          </scale-button>
        </div>
        <p :id="'schedule-time-hint-' + breakglass.to" class="schedule-locale-hint">
          Earliest allowed start: <strong>{{ earliestSchedulePreview || "Soonest available" }}</strong>
        </p>

        <div v-if="scheduledStartTime" class="schedule-preview">
          <p><strong>Request will start at (UTC):</strong> {{ new Date(scheduledStartTime).toUTCString() }}</p>
          <p class="muted">Your local time: {{ format24HourWithTZ(scheduledStartTime) }}</p>
        </div>
      </div>
    </div>

    <MotdNotice :motd="breakglass.motd" />

    <div class="reason-field">
      <scale-text-field
        :id="`ticket-system-id-${cardUid}`"
        data-testid="ticket-system-id-input"
        label="Ticket system ID"
        :value="ticketSystemID"
        :helper-text="`Optional reference for the audit trail, max ${ticketSystemIDCharLimit} characters. Not otherwise validated.`"
        @scale-change="ticketSystemID = extractScaleValue($event)"
      />
      <scale-textarea
        :id="`reason-field-input-${cardUid}`"
        data-testid="reason-input"
        label="Reason"
        :value="requestReason"
        :max-length="reasonCharLimit"
        :invalid="isReasonMissing"
        :aria-describedby="isReasonMissing ? `reason-error-${cardUid}` : undefined"
        helper-text-invalid="This field is required."
        :placeholder="
          (breakglass.requestReason && breakglass.requestReason.description) || 'Optional reason (max 1024 characters)'
        "
        @scale-change="handleReasonChange"
      ></scale-textarea>
      <p
        v-if="isReasonMissing"
        :id="`reason-error-${cardUid}`"
        class="helper error"
        data-testid="reason-error"
        aria-live="polite"
      >
        Reason is required.
      </p>
      <p v-if="reasonCharCount >= reasonCharLimit * 0.9" class="helper warning" aria-live="polite">
        <scale-icon-alert-warning size="16" decorative></scale-icon-alert-warning>
        Character limit approaching
        <span aria-hidden="true"> ({{ reasonCharLimit - reasonCharCount }} characters remaining) </span>
      </p>
    </div>

    <div slot="action" class="modal-actions">
      <scale-button variant="secondary" data-testid="cancel-request-button" @click="closeRequestModal"
        >Cancel</scale-button
      >
      <DisabledReason :reason="isReasonMissing ? 'Enter a reason to submit the request.' : ''" placement="bottom">
        <scale-button :disabled="isReasonMissing" data-testid="submit-request-button" @click="request">
          Confirm Request
        </scale-button>
      </DisabledReason>
    </div>
  </scale-modal>
</template>

<style scoped>
.breakglass-card {
  display: flex;
  flex-direction: column;
  gap: var(--space-lg);
}

.status-detail {
  margin: 0;
  font: var(--telekom-text-style-caption);
  font-weight: 500;
  color: var(--telekom-color-text-and-icon-standard);
}

.session-section {
  display: flex;
  flex-direction: column;
  gap: var(--space-sm);
  padding: var(--space-md);
  background-color: var(--surface-card-subtle);
  border: 1px solid var(--telekom-color-ui-border-standard);
  border-radius: var(--radius-md);
}

.session-section__header {
  display: flex;
  gap: var(--space-xs);
  align-items: center;
  font: var(--telekom-text-style-caption);
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--telekom-color-text-and-icon-standard);
}

.session-pill-list {
  display: flex;
  flex-wrap: wrap;
  gap: var(--space-xs);
}

.cluster-name {
  white-space: normal;
  overflow-wrap: anywhere;
}

.inline-action {
  align-self: flex-start;
}

.session-timeline {
  display: flex;
  flex-wrap: wrap;
  gap: var(--space-sm);
}

.timeline-callout {
  flex: 1 1 220px;
  min-width: 0;
  padding: var(--space-md);
  border-radius: var(--radius-lg);
  display: flex;
  flex-direction: column;
  gap: var(--space-2xs);
}

.timeline-callout p {
  margin: 0;
}

.timeline-callout .session-id {
  font: var(--telekom-text-style-small);
  color: inherit;
  word-break: break-all;
  margin-top: var(--space-2xs);
}

.eyebrow {
  text-transform: uppercase;
  font: var(--telekom-text-style-small);
  letter-spacing: 0.1em;
  color: currentColor;
}

.breakglass-card__cta {
  flex: 1 1 320px;
  color: var(--telekom-color-text-and-icon-standard);
}

.breakglass-card__cta p {
  margin: 0;
}

/* Modal internal styles */
.request-modal {
  /* Keep bottom help inside Scale's clipping window instead of flipping over Cancel. */
  --spacing-actions: var(--space-lg) var(--space-xl) var(--space-3xl);
}

.duration-selector,
.schedule-section,
.reason-field {
  display: flex;
  flex-direction: column;
  gap: var(--space-xs);
}

.helper {
  font: var(--telekom-text-style-caption);
  color: var(--telekom-color-text-and-icon-additional);
  margin: 0;
}

.helper.warning {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--space-xs);
  color: var(--tone-chip-warning-text);
}

.helper.error {
  /* AAA contrast: use tone-chip-danger-text (#8a0700 light / #ffc4bd dark) instead of
     functional-danger-standard (#e82010) which only achieves 4.52:1 on white */
  color: var(--tone-chip-danger-text);
}

.hint-box {
  background: var(--tone-chip-info-bg);
  padding: var(--space-sm) var(--space-md);
  border-radius: var(--radius-sm);
  border: 1px solid var(--tone-chip-info-border);
  border-left: 3px solid var(--telekom-color-functional-informational-standard);
  margin: 0;
  font: var(--telekom-text-style-caption);
  color: var(--tone-chip-info-text);
}

.schedule-details {
  margin-top: var(--space-md);
  padding: var(--space-md);
  background: var(--tone-chip-info-bg);
  border-radius: var(--radius-sm);
  border: 1px solid var(--tone-chip-info-border);
  border-left: 3px solid var(--telekom-color-functional-informational-standard);
}

.schedule-intro {
  margin-top: 0;
  font: var(--telekom-text-style-caption);
  color: var(--telekom-color-text-and-icon-additional);
}

.schedule-picker {
  display: flex;
  gap: var(--space-md);
  flex-wrap: wrap;
  margin-bottom: var(--space-md);
}

.schedule-preview {
  margin-top: var(--space-md);
  padding-top: var(--space-xs);
  border-top: 1px solid var(--telekom-color-ui-border-standard);
  font: var(--telekom-text-style-caption);
}

:deep(input::placeholder),
:deep(textarea::placeholder) {
  color: var(--telekom-color-text-and-icon-additional);
  opacity: 1;
}

@media (max-width: 640px) {
  /* The card footer stacks vertically on narrow screens; a 320px flex-basis
     would then become a 320px tall blank gap above the action button. */
  .breakglass-card__cta {
    flex: 0 1 auto;
  }
}
</style>
