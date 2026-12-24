import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { readFileSync } from "node:fs";
import { fileURLToPath, URL } from "node:url";
export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    {
      name: "community-wordmark-license",
      generateBundle() {
        this.emitFile({
          type: "asset",
          fileName: "firebreak-song-hei-OFL.txt",
          source: readFileSync(new URL("./branding/OFL.txt", import.meta.url)),
        });
      },
    },
  ],
  publicDir: false,
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  base: "/assets/",
  build: {
    outDir: "static/assets",
    emptyOutDir: true,
    cssCodeSplit: false,
    assetsInlineLimit: 0,
    rolldownOptions: {
      input: "src/community/main.tsx",
      output: {
        // Lazy modules import React from this entry. Use the same hashed URL
        // throughout the graph, including the HTML bootstrap.
        entryFileNames: "console-[hash].js",
        assetFileNames: "[name]-[hash][extname]",
      },
    },
  },
});
