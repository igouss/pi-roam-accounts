// Component tests for Global → Accounts Settings UI running in real Chromium via `componentPage`.
import assert from "node:assert/strict";
import { it } from "node:test";
import { componentPage } from "@earendil-works/pi-roam/v1/testing/component";
import { Settings } from "@earendil-works/pi-roam/v1/web";
import { waitFor } from "@testing-library/dom";
import { AccountConnection } from "../contract.ts";

it("renders Accounts settings for the owner, allows editing/saving config, and runs manual sync", async () => {
  const page = await componentPage({ as: "owner" });
  const connection = await page.make(AccountConnection, { name: "Accounts" });
  page.render(<Settings target={{ kind: "thing", workspace: page.team, thing: connection }} />);

  // Status telemetry section renders with initial status and counts.
  await page.screen.findByText("Last roster sync");
  await waitFor(() => {
    const status = document.querySelector("[data-accounts-status]")?.textContent ?? "";
    assert.ok(status.length > 0, "expected status value to be rendered");
  });

  // Owner sees configuration inputs and Save + Test connection + Sync now buttons.
  const publicUrlInput = (await page.screen.findByLabelText(
    "Public URL (Tailscale Serve origin)",
  )) as HTMLInputElement;
  await page.user.click(publicUrlInput);
  await page.user.type(publicUrlInput, "https://pi-roam.mist-walleye.ts.net");

  const ownerInput = (await page.screen.findByLabelText(
    "Owner identity (Tailscale login / email)",
  )) as HTMLInputElement;
  await page.user.click(ownerInput);
  await page.user.type(ownerInput, "owner@example.com");

  const saveBtn = await page.screen.findByRole("button", { name: "Save settings" });
  await page.user.click(saveBtn);
  await page.screen.findByText("Settings saved.");

  // Manual sync button triggers syncNow and displays summary.
  const syncBtn = await page.screen.findByRole("button", { name: "Sync now" });
  await page.user.click(syncBtn);
  await page.screen.findByText("Synced 0 users and 0 groups.");

  // Test connection renders result without React errors.
  const testBtn = await page.screen.findByRole("button", { name: "Test connection" });
  await page.user.click(testBtn);
  await page.loaded();

  // Empty identity audit list renders cleanly.
  await page.screen.findByText("No external identities linked yet.");
});

it("shows read-only configuration with owner-only notice for a non-owner Admin", async () => {
  const page = await componentPage({ as: "admin" });
  const connection = await page.make(AccountConnection, { name: "Accounts" });
  page.render(<Settings target={{ kind: "thing", workspace: page.team, thing: connection }} />);

  await page.screen.findByText("Only the machine owner can change external account settings.");
  assert.ok(
    page.screen.queryByRole("button", { name: "Save settings" }) === null,
    "non-owner Admin must not see Save settings button",
  );
  assert.ok(
    page.screen.queryByRole("button", { name: "Test connection" }) === null,
    "non-owner Admin must not see Test connection button",
  );
  // Admin can still trigger Sync now.
  await page.screen.findByRole("button", { name: "Sync now" });
});
