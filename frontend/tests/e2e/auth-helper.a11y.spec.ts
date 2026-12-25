// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

import { test, expect } from "@playwright/test";
import { AuthHelper } from "./helpers/auth";

for (const state of [
  { name: "loading redirect", html: '<main aria-busy="true">Loading</main>', authenticated: false },
  { name: "Keycloak sign-in", html: "<main><button>Sign In</button></main>", authenticated: false },
  {
    name: "authenticated app",
    html: '<main data-testid="escalation-list">Available access</main>',
    authenticated: true,
  },
]) {
  test(`auth helper identifies ${state.name} from positive app indicators`, async ({ page }) => {
    await page.setContent(state.html);
    expect(await new AuthHelper(page).isAuthenticated()).toBe(state.authenticated);
  });
}
