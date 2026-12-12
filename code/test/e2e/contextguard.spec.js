// End-to-end UI tests. The synthetic fixture (acme-orders) always ships with the app; the atlas-order-services
// scenarios run only when its archive has been placed in repo-archives/ (it is not distributed with this repository).
const { test, expect } = require("@playwright/test");

async function hasRepo(request, name) {
  const res = await request.get("/api/repos");
  return res.ok() && (await res.json()).some((r) => r.name === name);
}

test("acme-orders: full scan, evidence and verified remediation", async ({ page }) => {
  await page.goto("/#full");
  await page.getByTestId("repo-select").selectOption("acme-orders");
  await page.getByTestId("run-full").click();
  await expect(page.getByTestId("finding-row").first()).toBeVisible({ timeout: 60_000 });
  await expect(page.getByTestId("gate")).toContainText("failed");
  await page.getByTestId("finding-row").filter({ hasText: "reports.py:8" }).first().click();
  const drawer = page.getByTestId("finding-drawer");
  await expect(drawer).toContainText("OS command built from untrusted input");
  await page.getByTestId("btn-verify").click();
  await expect(page.getByTestId("verification")).toContainText("Fix verified", { timeout: 80_000 });
});

test("acme-orders: every finding status is produced for PR-101", async ({ page }) => {
  await page.goto("/#diff");
  await page.getByTestId("patch-select").selectOption("acme-orders::pr-101-customer-lookup-and-discounts");
  await page.getByTestId("run-diff").click();
  await expect(page.getByTestId("context-panel")).toContainText("REMOVED", { timeout: 60_000 });
  for (const s of ["newly introduced", "modified", "exposed by the change", "pre-existing but relevant", "resolved",
                   "pre-existing and unrelated", "likely non-actionable"]) {
    await expect(page.locator(".stats")).toContainText(s, { ignoreCase: true });
  }
});

test("End-to-end pipeline: gate fails, fixes verified, gate passes, deploys", async ({ page }) => {
  await page.goto("/#pipeline");
  await page.getByTestId("run-pipeline").click();
  await expect(page.getByTestId("pipeline-result")).toBeVisible({ timeout: 85_000 });
  await expect(page.getByTestId("pipeline-result")).toContainText("Pipeline finished");
  await expect(page.getByTestId("stage-deploy")).toContainText("Deployed");
});

test.describe("atlas-order-services (optional archive)", () => {
  test.beforeEach(async ({ request }) => {
    test.skip(!(await hasRepo(request, "atlas-order-services")), "atlas-order-services archive not in repo-archives/");
  });

  test("Scenario A: full scan of atlas, evidence and verified remediation", async ({ page }) => {
    await page.goto("/#full");
    await page.getByTestId("repo-select").selectOption("atlas-order-services");
    await expect(page.getByTestId("repo-select")).toHaveValue("atlas-order-services");
    await page.getByTestId("run-full").click();
    await expect(page.getByTestId("finding-row").first()).toBeVisible({ timeout: 60_000 });
    await expect(page.getByTestId("gate")).toContainText("failed");
    await page.getByTestId("finding-row").filter({ hasText: "product_queries.py:10" }).first().click();
    const drawer = page.getByTestId("finding-drawer");
    await expect(drawer).toContainText("SQL query built from untrusted input");
    await expect(page.getByTestId("flow")).toContainText("/api/v1/products/search");
    await page.getByTestId("btn-verify").click();
    await expect(page.getByTestId("verification")).toContainText("Fix verified", { timeout: 80_000 });
    await expect(page.getByTestId("verification")).toContainText("blocked");
  });

  test("Scenario B: candidate-b introduces SQLi + missing auth, context explains why", async ({ page }) => {
    await page.goto("/#diff");
    await page.getByTestId("patch-select").selectOption("atlas-order-services::candidate-b");
    await page.getByTestId("run-diff").click();
    const ctx = page.getByTestId("context-panel");
    await expect(ctx).toContainText("auth_control", { timeout: 60_000 });
    await expect(ctx).toContainText("peer_pattern");
    await expect(ctx).toContainText("Considered but not selected");
    await expect(page.locator(".stats")).toContainText("newly introduced", { ignoreCase: true });
    await expect(page.getByTestId("gate")).toContainText("failed");
    await expect(page.getByTestId("findings-table").first()).toContainText("services.py:35");
    await expect(page.getByTestId("findings-table").first()).toContainText("routers.py:80");
  });

  test("Scenario B: candidate-a passes the gate", async ({ page }) => {
    await page.goto("/#diff");
    await page.getByTestId("patch-select").selectOption("atlas-order-services::candidate-a");
    await page.getByTestId("run-diff").click();
    await expect(page.getByTestId("gate")).toContainText("passed", { timeout: 60_000 });
  });

  test("Scenario C: historical precedent surfaced, never applied; engineer adopts it with lineage", async ({ page }) => {
    await page.goto("/#full");
    await page.getByTestId("repo-select").selectOption("atlas-order-services");
    await page.getByTestId("run-full").click();
    await expect(page.getByTestId("finding-row").first()).toBeVisible({ timeout: 60_000 });
    await page.getByTestId("finding-row").filter({ hasText: "product_queries.py:20" }).first().click();
    const match = page.getByTestId("memory-match").filter({ hasText: "HIST-003" }).first();
    await expect(match).toContainText("out of scope");
    await page.getByTestId("reviewer").fill("e2e reviewer (Dev)");
    await match.getByTestId("btn-confirm").click();
    await expect(page.getByTestId("decision-msg")).toContainText("confirmed_prior");
    await expect(page.getByTestId("decision-msg")).toContainText("#3 →");
    await page.goto("/#memory");
    await page.reload();
    await expect(page.getByTestId("decisions-table")).toContainText("HIST-003");
    await expect(page.getByTestId("decisions-table")).toContainText("based on #3");
  });
});
