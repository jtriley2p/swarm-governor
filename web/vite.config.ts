import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const adminTarget = process.env.GOVERNOR_ADMIN_URL || "http://127.0.0.1:8788";

const PROD_META_CSP =
  "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; img-src 'self' data:; font-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self' https: http://127.0.0.1:* http://localhost:* http://[::1]:*;";

/**
 * Inject a defense-in-depth `<meta http-equiv="Content-Security-Policy">` ONLY on
 * production builds so Vite dev mode's inline React Fast Refresh preamble is not blocked.
 * (In production, `governor serve --ui-dir` also sends the full HTTP `Content-Security-Policy`
 * header including `frame-ancestors 'none'`.)
 */
function productionCspMetaPlugin(): Plugin {
  return {
    name: "governor-production-csp-meta",
    apply: "build",
    transformIndexHtml() {
      return [
        {
          tag: "meta",
          attrs: {
            "http-equiv": "Content-Security-Policy",
            content: PROD_META_CSP,
          },
          injectTo: "head",
        },
      ];
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), productionCspMetaPlugin()],
  server: {
    port: 5173,
    proxy: {
      "/admin": {
        target: adminTarget,
        changeOrigin: true,
      },
    },
  },
});
