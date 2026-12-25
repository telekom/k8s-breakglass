// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

import { execFileSync, spawnSync } from "node:child_process";
import { test, expect } from "@playwright/test";
import {
  APICleanupHelper,
  AuthHelper,
  TEST_USERS,
  fillScaleTextarea,
  selectScaleDropdownOption,
  waitForScaleModal,
} from "./helpers";
import type { SessionCR } from "@/model/breakglass";

const policy = "ui-multicluster-targets";
const group = "breakglass-pods-admin";
const clusters = ["spoke-cluster-a", "spoke-cluster-b"] as const;

function kubeconfig(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required; run the multi-cluster environment first`);
  return value;
}

function sessions(): SessionCR[] {
  const result = execFileSync(
    "kubectl",
    [
      "--kubeconfig",
      kubeconfig("E2E_HUB_KUBECONFIG"),
      "get",
      "breakglasssessions",
      "-n",
      "breakglass-system",
      "-o",
      "json",
    ],
    { encoding: "utf8", timeout: 15000 },
  );
  return (JSON.parse(result) as { items: SessionCR[] }).items.filter(
    (session) =>
      session.spec?.user === TEST_USERS.uiE2eReqSession.email &&
      session.metadata?.ownerReferences?.some(
        (owner) => owner.kind === "BreakglassEscalation" && owner.name === policy,
      ),
  );
}

function canCreatePods(config: string): boolean {
  const result = spawnSync(
    "kubectl",
    [
      "--kubeconfig",
      config,
      "auth",
      "can-i",
      "create",
      "pods",
      "-n",
      "default",
      "--as",
      TEST_USERS.uiE2eReqSession.email,
      "--as-group",
      "ui-e2e-req-session-requester",
      "--as-group",
      "system:authenticated",
    ],
    { encoding: "utf8", timeout: 15000 },
  );
  if (result.error) throw result.error;
  const answer = result.stdout.trim().split(/\s+/, 1)[0];
  expect(answer, result.stderr).toMatch(/^(yes|no)$/);
  expect(result.status).toBe(answer === "yes" ? 0 : 1);
  return answer === "yes";
}

test.afterEach(async ({ page }) => {
  const cleanup = new APICleanupHelper(page);
  for (const session of sessions()) {
    const name = session.metadata?.name;
    if (!name) continue;
    if (session.status?.state === "Pending") expect(await cleanup.withdrawSession(name)).toBe(true);
    if (session.status?.state === "Approved") expect(await cleanup.dropSession(name)).toBe(true);
  }
});

test("one card isolates requests, grants, drops and withdrawals across two real spokes", async ({ page, browser }) => {
  const spokeA = kubeconfig("E2E_SPOKE_A_KUBECONFIG");
  const spokeB = kubeconfig("E2E_SPOKE_B_KUBECONFIG");
  await new AuthHelper(page).loginViaKeycloak(TEST_USERS.uiE2eReqSession, "Main IDP (Employees)");
  const card = page.locator(`[data-escalation-name="${policy}"]`);
  await expect(card).toHaveCount(1);
  await expect(card.getByTestId("cluster-scope-list").getByRole("listitem")).toHaveText([...clusters]);
  await expect(card.getByTestId("toggle-cluster-scope")).toHaveCount(0);
  const picker = `[data-escalation-name="${policy}"] [data-testid="cluster-select"]`;
  for (const cluster of clusters) {
    await expect(card.locator(`scale-dropdown-select-item[value="${cluster}"]`).first()).toBeAttached();
  }
  expect(canCreatePods(spokeA)).toBe(false);
  expect(canCreatePods(spokeB)).toBe(false);

  const request = async (cluster: string) => {
    await selectScaleDropdownOption(page, picker, cluster);
    await card.getByTestId("request-access-button").click();
    await waitForScaleModal(page, '[data-testid="request-modal"]');
    await expect(page.getByTestId("request-target-cluster")).toContainText(cluster);
    await fillScaleTextarea(page, '[data-testid="reason-input"]', `Verify isolated access to ${cluster}`);
    const responsePromise = page.waitForResponse(
      (response) => response.request().method() === "POST" && response.url().endsWith("/api/breakglassSessions"),
    );
    await page.getByTestId("submit-request-button").click();
    const response = await responsePromise;
    expect(response.ok()).toBe(true);
    expect(response.request().postDataJSON()).toMatchObject({ escalationName: policy, cluster, group });
    const created = (await response.json()) as SessionCR;
    const name = created.metadata?.name;
    if (!name) throw new Error("Session creation response did not contain a resource name");
    await expect(card.getByTestId("withdraw-button")).toBeVisible();
    await expect
      .poll(() => sessions().find((session) => session.metadata?.name === name)?.status?.state)
      .toBe("Pending");
    const session = sessions().find((item) => item.metadata?.name === name);
    expect(session?.spec).toMatchObject({ cluster, grantedGroup: group, user: TEST_USERS.uiE2eReqSession.email });
    return session!;
  };

  const sessionA = await request(clusters[0]);
  const sessionB = await request(clusters[1]);
  expect(sessionA.metadata?.name).not.toBe(sessionB.metadata?.name);
  expect(canCreatePods(spokeA)).toBe(false);
  expect(canCreatePods(spokeB)).toBe(false);

  const approverContext = await browser.newContext({
    baseURL: new URL(page.url()).origin,
    ignoreHTTPSErrors: true,
  });
  try {
    const approver = await approverContext.newPage();
    await new AuthHelper(approver).loginViaKeycloak(TEST_USERS.uiE2eApprover, "Main IDP (Employees)");
    await approver.goto(`/session/${sessionA.metadata!.name}/approve`);
    await expect(approver.getByTestId("requester")).toContainText(TEST_USERS.uiE2eReqSession.email);
    const reason = approver.getByTestId("approval-reason-input");
    if (await reason.isVisible()) {
      await fillScaleTextarea(approver, '[data-testid="approval-reason-input"]', "Approve spoke A only");
    }
    await approver.getByRole("button", { name: /Confirm Approve/i }).click();
    await expect
      .poll(() => sessions().find((session) => session.metadata?.name === sessionA.metadata?.name)?.status?.state)
      .toBe("Approved");
    await expect.poll(() => canCreatePods(spokeA), { timeout: 30000 }).toBe(true);
    expect(canCreatePods(spokeB)).toBe(false);

    await page.getByTestId("refresh-escalations-button").click();
    await expect(card.getByTestId("withdraw-button")).toBeVisible();
    await selectScaleDropdownOption(page, picker, clusters[0]);
    await expect(card.getByTestId("drop-button")).toBeVisible();
    await card.getByTestId("drop-button").click();
    await expect.poll(() => canCreatePods(spokeA), { timeout: 30000 }).toBe(false);
    expect(canCreatePods(spokeB)).toBe(false);
    expect(sessions().find((session) => session.metadata?.name === sessionB.metadata?.name)?.status?.state).toBe(
      "Pending",
    );

    await selectScaleDropdownOption(page, picker, clusters[1]);
    const withdrawResponse = page.waitForResponse((response) =>
      response.url().endsWith(`/api/breakglassSessions/${sessionB.metadata!.name}/withdraw`),
    );
    await card.getByTestId("withdraw-button").click();
    expect((await withdrawResponse).ok()).toBe(true);
    await expect
      .poll(() => sessions().find((session) => session.metadata?.name === sessionB.metadata?.name)?.status?.state)
      .toBe("Withdrawn");
    expect(canCreatePods(spokeA)).toBe(false);
    expect(canCreatePods(spokeB)).toBe(false);
    await expect(card).toHaveCount(1);
  } finally {
    await approverContext.close();
  }
});
