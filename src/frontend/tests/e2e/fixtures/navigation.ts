import { expect, type Page } from "@playwright/test";

export async function openMobileNavigation(page: Page) {
  // The toggle is mounted on every viewport, but desktop hides it with CSS.
  // Wait for Svelte to mount it before deciding whether mobile navigation is needed.
  const menu = page.locator(".mobile-dropdown-btn");
  await expect(menu).toBeAttached();
  if ((await menu.isVisible()) && (await menu.getAttribute("aria-expanded")) !== "true")
    await menu.click();
}
