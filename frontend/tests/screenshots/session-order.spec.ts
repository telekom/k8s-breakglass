// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

import { test, expect } from "@playwright/test";
import { navigateWithRouter, performMockLogin } from "./helpers";
import { SCREENSHOT_TIME } from "./clock";

test("debug sessions keep their order after a shuffled refresh", async ({ page }) => {
  let reverse = false;
  await page.route("**/api/debugSessions?*", async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    if (reverse) body.sessions.reverse();
    await route.fulfill({ response, json: body });
  });
  await performMockLogin(page);
  await navigateWithRouter(page, "/debug-sessions");
  expect(await page.evaluate(() => Date.now())).toBe(Date.parse(SCREENSHOT_TIME));
  const cards = page.locator('[data-testid^="debug-session-card-"]');
  const expected = [
    "debug-ephemeral-002",
    "debug-logs-only-001",
    "debug-network-001",
    "debug-storage-bench-001",
    "debug-scheduled-001",
    "debug-pending-approval",
  ].map((name) => `debug-session-card-${name}`);
  await expect(cards).toHaveCount(expected.length);
  expect(await cards.evaluateAll((elements) => elements.map((element) => element.getAttribute("data-testid")))).toEqual(
    expected,
  );
  reverse = true;
  const refreshed = page.waitForResponse((response) => response.url().includes("/api/debugSessions?"));
  await page.getByTestId("refresh-button").click();
  await refreshed;
  await expect(page.getByTestId("debug-session-results-status")).toBeVisible();
  expect(await cards.evaluateAll((elements) => elements.map((element) => element.getAttribute("data-testid")))).toEqual(
    expected,
  );
});
