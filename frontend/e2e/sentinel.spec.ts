import { expect, test, type Page } from "@playwright/test";

const ADMIN = { user: "e2eadmin", pass: "E2e@Sentinel2026" };
const SHOTS = process.env.E2E_SHOTS; // set to a folder to save full-page screenshots

const PAGES: [string, RegExp][] = [
  ["/", /Threat Command/], ["/events", /Security Event Stream/], ["/incidents", /Incidents/], ["/threats", /Threat Detection/],
  ["/response", /Response Center/], ["/simulation", /Attack Simulation Lab/], ["/topology", /Network Topology/],
  ["/network-monitor", /Device Monitoring/], ["/endpoints", /Endpoint Security/], ["/ad-health", /AD Health/],
  ["/vulnerabilities", /Vulnerabilities/], ["/compliance", /Compliance/], ["/reports", /Reports/], ["/backups", /Backup & Recovery/],
  ["/access-control", /Roles & Operators/], ["/directory", /./], ["/users", /./], ["/zero-trust", /./], ["/network-lab", /./],
  ["/logs", /./], ["/settings", /./],
];

async function login(page: Page) {
  await page.goto("/login");
  await page.getByLabel(/username/i).or(page.locator("input[autocomplete=username]")).first().fill(ADMIN.user);
  await page.locator("input[type=password]").first().fill(ADMIN.pass);
  await page.getByRole("button", { name: /authenticate/i }).click();
  await expect(page.getByText("Threat Command")).toBeVisible();
}

test.describe.serial("NEXUS SENTINEL UI", () => {
  test("first-time setup creates the administrator", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByText("Initialise the console")).toBeVisible();
    const inputs = page.locator("form input");
    await inputs.nth(0).fill("E2E Admin");
    await inputs.nth(1).fill("e2e@corp.example.test");
    await inputs.nth(2).fill(ADMIN.user);
    await inputs.nth(3).fill(ADMIN.pass);
    await inputs.nth(4).fill(ADMIN.pass);
    await page.getByRole("button", { name: /create administrator/i }).click();
    await expect(page.getByText("Threat Command")).toBeVisible();
  });

  test("wrong password is rejected and recorded", async ({ page }) => {
    await page.goto("/login");
    await page.locator("input[autocomplete=username]").fill(ADMIN.user);
    await page.locator("input[type=password]").fill("wrong-password");
    await page.getByRole("button", { name: /authenticate/i }).click();
    await expect(page.getByText(/invalid administrator credentials/i)).toBeVisible();
  });

  test("every module renders without errors", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await login(page);
    for (const [path, heading] of PAGES) {
      await page.goto(path);
      await expect(page.locator("main")).toContainText(heading);
      await page.waitForTimeout(900);
      if (SHOTS) await page.screenshot({ path: `${SHOTS}/${path === "/" ? "soc" : path.slice(1).replace(/\//g, "_")}.png`, fullPage: true });
    }
    expect(errors).toEqual([]);
  });

  test("simulation → incident → approve response", async ({ page }) => {
    await login(page);
    await page.goto("/simulation");
    await page.getByRole("button", { name: /launch simulation/i }).first().click(); // first card = brute force
    await expect(page.getByText("Simulation executed.")).toBeVisible();
    await page.goto("/incidents");
    await expect(page.getByText(/Brute-force source detected/).first()).toBeVisible();
    await page.goto("/response");
    await page.getByRole("button", { name: /approve & execute/i }).first().click();
    await expect(page.getByText(/approved and executed/i)).toBeVisible();
    if (SHOTS) await page.screenshot({ path: `${SHOTS}/response_after.png`, fullPage: true });
  });

  test("topology animation and ACL replay", async ({ page }) => {
    await login(page);
    await page.goto("/topology");
    await page.getByRole("button", { name: /replay hr/i }).click();
    await expect(page.locator("svg text", { hasText: "DENIED" })).toHaveCount(1);
    await page.getByText("HQ-Core-R1").first().click();
  });

  test("backup and report download", async ({ page }) => {
    await login(page);
    await page.goto("/backups");
    await page.getByRole("button", { name: /back up now/i }).click();
    await expect(page.getByText("Backup created.")).toBeVisible();
    await page.goto("/reports");
    const dl = page.waitForEvent("download");
    await page.getByRole("button", { name: "PDF" }).first().click();
    expect((await dl).suggestedFilename()).toMatch(/\.pdf$/);
  });
});
