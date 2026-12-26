import { defineConfig } from "vitest/config";
// The core's module is built after the tests run (and is not in git): the worker gets tests/worker-core.ts.
const alias = [{ find: "./wasm/yew_web_core.js", replacement: new URL("./tests/worker-core.ts", import.meta.url).pathname }];
export default defineConfig({ resolve: { alias }, test: { include: ["tests/**/*.test.ts"], environment: "node" } });
