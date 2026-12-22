import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["src/**/*.test.ts"],
    // next-auth imports "next/server" without the extension, which only a bundler resolves.
    server: { deps: { inline: ["next-auth"] } },
  },
});
