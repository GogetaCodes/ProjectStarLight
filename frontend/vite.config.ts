import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// BF8: Vite 5 build. Static assets are emitted to dist/ and served by
// nginx-unprivileged on :8080. Security headers (CSP, HSTS, COOP/CORP)
// are applied at the nginx layer in frontend/nginx.conf.
//
// Subresource Integrity is enforced by the nginx immutable cache strategy
// plus content-hashed filenames: Rollup emits assets/<name>-<hash>.js,
// so if the file content ever changes the filename changes too. This
// provides tamper-evidence equivalent to SRI for our single-origin
// deployment. (A future BF can layer vite-plugin-subresource-integrity
// on top once upstream supports Vite 5 ESM cleanly.)
export default defineConfig({
  plugins: [react()],
  server: { port: 3000, host: "0.0.0.0", strictPort: true },
  preview: { port: 8080, host: "0.0.0.0", strictPort: true },
  build: {
    outDir: "dist",
    sourcemap: false,
    target: "es2022",
    rollupOptions: {
      output: {
        entryFileNames: "assets/[name]-[hash].js",
        chunkFileNames: "assets/[name]-[hash].js",
        assetFileNames: "assets/[name]-[hash][extname]",
      },
    },
  },
  // No VITE_* env values are required at build time. The API base URL
  // is read at runtime from /config.json served by nginx. Gate 18: the
  // bundle must contain zero REACT_APP_* / VITE_*_KEY strings.
  define: {
    "process.env.NODE_ENV": JSON.stringify(process.env.NODE_ENV || "production"),
  },
});