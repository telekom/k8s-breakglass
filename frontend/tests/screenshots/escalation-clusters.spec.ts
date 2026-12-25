// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

import { test, expect } from "@playwright/test";
import { openScaleDropdown, selectScaleDropdownOption, waitForScaleModal } from "../e2e/helpers/scale-components";
import { performMockLogin, setTheme } from "./helpers";
import { SCREENSHOT_TIME } from "./clock";

for (const viewport of [
  { name: "desktop", width: 1280, height: 900 },
  { name: "mobile", width: 390, height: 844 },
]) {
  for (const theme of ["light", "dark", "high-contrast", "high-contrast-dark"] as const) {
    test(`cluster states ${viewport.name} ${theme}`, async ({ page }) => {
      await page.setViewportSize(viewport);
      await page.route("**/api/breakglassEscalations*", (route) =>
        route.fulfill({
          json: [
            {
              metadata: { name: "multi-cluster-admin", uid: "policy-uid" },
              spec: {
                displayName: "Multi-cluster administrators",
                allowed: { clusters: ["prod-a", "prod-b", "prod-c"], groups: ["operators"] },
                approvers: { groups: ["approvers"] },
                escalatedGroup: "admin",
                maxValidFor: "1h",
                requestReason: { mandatory: true },
              },
            },
          ],
        }),
      );
      await page.route("**/api/breakglassSessions*", (route) => {
        const state = new URL(route.request().url()).searchParams.get("state");
        const items =
          state === "approved"
            ? [
                {
                  metadata: { name: "active-b" },
                  spec: { cluster: "prod-b", grantedGroup: "admin" },
                  status: {
                    state: "Approved",
                    expiresAt: new Date(Date.parse(SCREENSHOT_TIME) + 60 * 60 * 1000).toISOString(),
                  },
                },
              ]
            : state?.includes("pending")
              ? [
                  {
                    metadata: { name: "pending-a" },
                    spec: { cluster: "prod-a", grantedGroup: "admin" },
                    status: { state: "Pending" },
                  },
                ]
              : [];
        return route.fulfill({ json: { items, total: items.length } });
      });
      await performMockLogin(page);
      await setTheme(page, theme);
      const card = page.getByTestId("escalation-card");
      await expect(card).toHaveCount(1);
      await expect(card.getByTestId("summary-card-title")).toHaveText("Multi-cluster administrators");
      const scope = card.getByTestId("cluster-scope-list").getByRole("listitem");
      await expect(scope).toHaveText(["prod-a", "prod-b"]);
      const name = `escalation-clusters-${viewport.name}-${theme}`;
      await expect(page).toHaveScreenshot(`${name}-unselected.png`, { fullPage: true });
      await card.getByRole("button", { name: "Show all 3 clusters", exact: true }).click();
      await expect(scope).toHaveText(["prod-a", "prod-b", "prod-c"]);
      await expect(page).toHaveScreenshot(`${name}-scope-expanded.png`, { fullPage: true });
      await card.getByRole("button", { name: "Show fewer clusters", exact: true }).click();
      await expect(scope).toHaveText(["prod-a", "prod-b"]);

      const picker = '[data-testid="cluster-select"]';
      await openScaleDropdown(page, picker);
      await expect(card.getByRole("option", { name: "prod-b (active)", exact: true })).toBeVisible();
      await expect(card.getByRole("option", { name: "prod-a (pending)", exact: true })).toBeVisible();
      await expect(page).toHaveScreenshot(`${name}-picker-open.png`, { fullPage: true });
      await page.keyboard.press("Escape");

      await selectScaleDropdownOption(page, picker, "prod-b");
      await expect(card.getByTestId("drop-button")).toBeVisible();
      await expect(card).toContainText("1 hour");
      await expect(page).toHaveScreenshot(`${name}-active.png`, { fullPage: true });
      await selectScaleDropdownOption(page, picker, "prod-a");
      await expect(card.getByTestId("withdraw-button")).toBeVisible();
      await expect(page).toHaveScreenshot(`${name}-pending.png`, { fullPage: true });
      await selectScaleDropdownOption(page, picker, "prod-c");
      await card.getByTestId("request-access-button").click();
      await waitForScaleModal(page, '[data-testid="request-modal"]');
      await expect(page.getByTestId("request-target-cluster")).toHaveText("Target cluster: prod-c");
      const modal = page.getByTestId("request-modal");
      await modal.getByTestId("disabled-reason").focus();
      await expect(modal.locator("scale-tooltip")).toHaveAttribute("opened", "");
      await expect(page).toHaveScreenshot(`${name}-request.png`, { fullPage: false });
      await modal.getByTestId("cancel-request-button").click();
      await expect(modal).toHaveCount(0);
    });
  }
}
