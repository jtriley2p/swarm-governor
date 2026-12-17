import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const adminTarget = process.env.GOVERNOR_ADMIN_URL || "http://127.0.0.1:8788";

export default defineConfig({
  plugins: [react(), tailwindcss()],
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
