// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

import { test, expect } from "@playwright/test";
import {
  fillScaleTextarea,
  fillScaleTextField,
  mockLogin,
  selectScaleDropdownOption,
  waitForScaleModal,
} from "./helpers";
import type { SessionCR } from "@/model/breakglass";

test.use({ viewport: { width: 390, height: 844 } });

for (const scope of ["explicit", "pattern"]) {
  test(`one escalation card manages each ${scope} cluster independently`, async ({ page }) => {
    const clusters = ["prod-a", "prod-b", "prod-c"];
    let pending: SessionCR[] = [];
    let active: SessionCR[] = [
      {
        metadata: { name: "active-b" },
        spec: { cluster: "prod-b", grantedGroup: "admin" },
        status: { state: "Approved", expiresAt: "2099-01-01T00:00:00Z" },
      },
    ];
    await page.route("**/api/breakglassEscalations*", (route) =>
      route.fulfill({
        json: {
          items: [
            {
              metadata: { name: "global-admin", uid: "policy-uid" },
              spec: {
                displayName: "Administrator",
                allowed: { clusters: scope === "explicit" ? clusters : ["prod-*"], groups: ["ops"] },
                escalatedGroup: "admin",
                maxValidFor: "1h",
                requestReason: { mandatory: true },
              },
              ...(scope === "pattern" ? { clusterOptions: clusters } : {}),
            },
          ],
          total: 1,
        },
      }),
    );
    await page.route("**/api/breakglassSessions*", async (route) => {
      if (route.request().method() === "POST") {
        const body = route.request().postDataJSON() as { cluster: string; group: string };
        pending = [
          {
            metadata: { name: "pending-c" },
            spec: { cluster: body.cluster, grantedGroup: body.group },
            status: { state: "Pending" },
          },
        ];
        await route.fulfill({ status: 201, json: pending[0] });
        return;
      }
      const state = new URL(route.request().url()).searchParams.get("state");
      const items = state === "approved" ? active : state?.includes("pending") ? pending : [];
      await route.fulfill({ json: { items, total: items.length } });
    });
    await page.route("**/api/breakglassSessions/pending-c/withdraw", async (route) => {
      pending = [];
      await route.fulfill({ json: {} });
    });
    await page.route("**/api/breakglassSessions/active-b/drop", async (route) => {
      active = [];
      await route.fulfill({ json: {} });
    });

    await mockLogin(page);
    const card = page.getByTestId("escalation-card");
    await expect(card).toHaveCount(1);
    await expect(card.getByTestId("summary-card-title")).toHaveText("Administrator");
    const scopeItems = card.getByTestId("cluster-scope-list").getByRole("listitem");
    await expect(scopeItems).toHaveText(["prod-a", "prod-b"]);
    await card.getByRole("button", { name: "Show all 3 clusters", exact: true }).focus();
    await page.keyboard.press("Enter");
    await expect(scopeItems).toHaveText(["prod-a", "prod-b", "prod-c"]);
    await card.getByRole("button", { name: "Show fewer clusters", exact: true }).click();
    await expect(scopeItems).toHaveText(["prod-a", "prod-b"]);
    const picker = '[data-testid="cluster-select"]';
    const selectedLabel = card.getByTestId("cluster-select").locator('[part="combobox-value"]');
    await selectScaleDropdownOption(page, picker, "prod-b");
    await expect(selectedLabel).toHaveText("prod-b (active)");
    await expect(card.getByTestId("drop-button")).toBeVisible();
    await card.getByTestId("drop-button").click();
    await expect(card.getByTestId("request-access-button")).toBeVisible();
    await expect(selectedLabel).toHaveText("prod-b");

    await selectScaleDropdownOption(page, picker, "prod-c");
    await card.getByTestId("request-access-button").click();
    await waitForScaleModal(page, '[data-testid="request-modal"]');
    await expect(page.getByTestId("request-target-cluster")).toHaveText("Target cluster: prod-c");
    await fillScaleTextField(page, '[data-testid="duration-select"]', "30m");
    await fillScaleTextarea(page, '[data-testid="reason-input"]', "Investigating an incident");
    const request = page.waitForRequest(
      (req) => new URL(req.url()).pathname === "/api/breakglassSessions" && req.method() === "POST",
    );
    await page.getByTestId("submit-request-button").click();
    expect((await request).postDataJSON()).toMatchObject({
      escalationName: "global-admin",
      cluster: "prod-c",
      group: "admin",
      duration: 1800,
    });
    await expect(card.getByTestId("withdraw-button")).toBeVisible();
    await expect(selectedLabel).toHaveText("prod-c (pending)");
    await expect(card).toHaveCount(1);
    await card.getByTestId("withdraw-button").click();
    await expect(card.getByTestId("request-access-button")).toBeVisible();
    await expect(selectedLabel).toHaveText("prod-c");
    await selectScaleDropdownOption(page, picker, "prod-a");
    await expect(card.getByTestId("request-access-button")).toBeVisible();
    await expect(card.getByTestId("withdraw-button")).toHaveCount(0);
    await expect(card.getByTestId("drop-button")).toHaveCount(0);
    await card.getByTestId("request-access-button").click();
    await waitForScaleModal(page, '[data-testid="request-modal"]');
    const modal = page.getByTestId("request-modal");
    await modal.getByTestId("disabled-reason").focus();
    await expect(modal.locator("scale-tooltip")).toHaveAttribute("opened", "");
    await modal.getByTestId("cancel-request-button").click();
    await expect(modal).toHaveCount(0);
  });
}
