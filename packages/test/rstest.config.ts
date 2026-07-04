import { defineConfig } from "@rstest/core";

export default defineConfig({
  globals: true,
  include: [
    "unit/**/*.test.ts",
    "integration/**/*.test.ts",
    "e2e/**/*.test.ts",
    "src/**/*.test.ts",
  ],
  testEnvironment: "node",
  resolve: {
    alias: {
      "@kaffee/espresso": "../espresso/src/index.ts",
    },
  },
});
