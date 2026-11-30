// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

import { defineConfig } from "@playwright/test";
import base from "./playwright.e2e.config";

export default defineConfig(base, {
  testMatch: "**/*.multicluster.spec.ts",
  testIgnore: [],
  timeout: 180000,
  outputDir: "test-results-multicluster",
  reporter: [["html", { outputFolder: "playwright-report-multicluster" }], ["list"]],
});
