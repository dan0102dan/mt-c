import { fileURLToPath } from "node:url";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vite";
import { ViteMinifyPlugin } from "vite-plugin-minify";

export default defineConfig(({ command }) => ({
  publicDir: "static",
  resolve: {
    alias: {
      "#platform/settings": fileURLToPath(
        new URL(
          process.env.VITE_ENTWARE_KN === "1"
            ? "./src/modules/settings/keenetic/PolicyPanel.svelte"
            : "./src/modules/settings/PlatformSettings.empty.svelte",
          import.meta.url,
        ),
      ),
    },
  },
  plugins: [
    svelte({
      // Shorten the repeated scope prefix while keeping the full Svelte hash.
      // Let the dev server generate its own stable classes for HMR.
      compilerOptions:
        command === "build"
          ? { cssHash: ({ hash, filename, css }) => `s-${hash(filename ?? css)}` }
          : {},
      onwarn(warning, defaultHandler) {
        if (warning.code === "a11y_interactive_supports_focus") return;
        if (warning.code === "a11y_click_events_have_key_events") return;
        if (warning.code === "a11y_no_static_element_interactions") return;

        defaultHandler(warning);
      },
    }),
    ViteMinifyPlugin(),
  ],
  build: {
    // Both variants have one self-contained entry and standalone workers.
    modulePreload: { polyfill: false },
    // Reduce the gzip JavaScript footprint in router packages.
    minify: "terser" as const,
    terserOptions: { compress: { hoist_funs: true, passes: 2 } },
    cssTarget: "firefox115",
    emptyOutDir: true,
    target: "esnext",
  },
}));
