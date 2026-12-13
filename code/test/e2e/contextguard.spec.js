// End-to-end UI tests. The synthetic fixture (acme-orders) always ships with the app; the atlas-order-services
// scenarios run only when its archive has been placed in repo-archives/ (it is not distributed with this repository).
// Login is on, as in production: each test signs in (the server's admin password comes from the config).
const { test, expect } = require("@playwright/test");

const ADMIN = { username: process.env.CG_E2E_ADMIN_USER || "admin", password: process.env.CG_E2E_ADMIN_PASSWORD || "e2e-admin-password" };

async function signIn(request, user = ADMIN) {
  const res = await request.post("/api/auth/login", { data: user });
  expect(res.ok(), await res.text()).toBeTruthy();
}

async function hasRepo(request, name) {
  await signIn(request);
  const res = await request.get("/api/repos");
  return res.ok() && (await res.json()).some((r) => r.name === name);
}

// every test starts signed in as the admin unless it opens its own browser context
test.beforeEach(async ({ page }) => { await signIn(page.request); });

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

test("login page: wrong password refused, then signed in", async ({ browser }) => {
  const ctx = await browser.newContext({ baseURL: test.info().project.use.baseURL });
  const page = await ctx.newPage();
  await page.goto("/#full");
  await expect(page.getByTestId("login-form")).toBeVisible();
  await page.getByTestId("login-username").fill(ADMIN.username);
  await page.getByTestId("login-password").fill("not-the-password");
  await page.getByTestId("login-submit").click();
  await expect(page.getByRole("alert")).toContainText("invalid username or password");
  await page.getByTestId("login-password").fill(ADMIN.password);
  await page.getByTestId("login-submit").click();
  await expect(page.getByTestId("signed-in-as")).toContainText(ADMIN.username);
  await page.getByTestId("btn-sign-out").click();
  await expect(page.getByTestId("login-form")).toBeVisible();
  await ctx.close();
});

test("roles and maker ≠ checker with signed-in identities", async ({ page, browser }) => {
  const sfx = Date.now().toString(36);
  const dev = { username: `dev.${sfx}`, password: "dev-password-1" };
  const lead = { username: `lead.${sfx}`, password: "lead-password-1" };
  // the admin creates two accounts on the Account & users page
  await page.goto("/#account");
  await await page.reload();
  for (const [u, role] of [[dev, "developer"], [lead, "approver"]]) {
    await page.getByTestId("new-username").fill(u.username);
    await page.getByTestId("new-role").selectOption(role);
    await page.getByTestId("new-password").fill(u.password);
    await page.getByTestId("btn-create-user").click();
    await expect(page.getByTestId("users-msg")).toContainText(`user ${u.username} created`);
  }
  const as = async (u) => {
    const ctx = await browser.newContext({ baseURL: test.info().project.use.baseURL });
    const p = await ctx.newPage();
    await p.goto("/#full");
    await p.getByTestId("login-username").fill(u.username);
    await p.getByTestId("login-password").fill(u.password);
    await p.getByTestId("login-submit").click();
    await expect(p.getByTestId("signed-in-as")).toContainText(u.username);
    return [ctx, p];
  };
  // the developer records a risk acceptance: the reviewer is their identity and cannot be typed over
  const [devCtx, d] = await as(dev);
  await d.getByTestId("repo-select").selectOption("acme-orders");
  await d.getByTestId("run-full").click();
  await d.getByTestId("finding-row").filter({ hasText: "files.py:7" }).first().click();
  await expect(d.getByTestId("reviewer")).toHaveValue(dev.username);
  await expect(d.getByTestId("reviewer")).toHaveAttribute("readonly", "");
  await d.getByTestId("disposition").selectOption("accepted_risk");
  await d.getByTestId("btn-record").click();
  await expect(d.getByTestId("decision-msg")).toContainText("Gate: FAILED");
  // a developer cannot approve anything
  await d.goto("/#memory");
  await await d.reload();
  await expect(d.getByTestId("approver-role-note")).toBeVisible();
  await expect(d.getByTestId("btn-approve")).toHaveCount(0);
  await devCtx.close();
  // the approver approves it under their own name
  const [leadCtx, l] = await as(lead);
  await l.goto("/#memory");
  await await l.reload();
  await expect(l.getByTestId("approver")).toHaveValue(lead.username);
  const row = l.getByTestId("decisions-table").locator("tr").filter({ hasText: "files.py" }).filter({ hasText: dev.username }).first();
  await row.getByTestId("btn-approve").click();
  await expect(l.getByTestId("approval-msg")).toContainText(`approved by ${lead.username}`);
  await expect(row.getByTestId("approval-cell")).toContainText(`approved by ${lead.username}`);
  await l.goto("/#audit");
  await await l.reload();
  await expect(l.getByTestId("audit-chain")).toContainText("Hash chain intact");
  await expect(l.getByTestId("audit-table")).toContainText("decision.approved");
  await expect(l.getByTestId("audit-table")).toContainText(lead.username);
  await leadCtx.close();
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
    await expect(page.getByTestId("reviewer")).toHaveValue(ADMIN.username);  // the signed-in user
    await match.getByTestId("btn-confirm").click();
    await expect(page.getByTestId("decision-msg")).toContainText("confirmed_prior");
    await expect(page.getByTestId("decision-msg")).toContainText("#3 →");
    await page.goto("/#memory");
    await page.reload();
    await expect(page.getByTestId("decisions-table")).toContainText("HIST-003");
    await expect(page.getByTestId("decisions-table")).toContainText("based on #3");
  });
});
