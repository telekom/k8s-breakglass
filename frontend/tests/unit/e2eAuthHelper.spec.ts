// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it, vi } from "vitest";
import type { Page } from "@playwright/test";
import { AuthHelper } from "../e2e/helpers/auth";

describe("E2E authentication detection", () => {
  it("does not mistake a redirect or Keycloak page without Log In for an authenticated app", async () => {
    const page = {
      locator: vi.fn(() => ({ isVisible: vi.fn().mockResolvedValue(false) })),
    } as unknown as Page;
    expect(await new AuthHelper(page).isAuthenticated()).toBe(false);
  });

  it("still recognizes a visible authenticated app indicator", async () => {
    const page = {
      locator: vi.fn(() => ({ isVisible: vi.fn().mockResolvedValue(true) })),
    } as unknown as Page;
    expect(await new AuthHelper(page).isAuthenticated()).toBe(true);
  });
});
