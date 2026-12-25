// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// What src/worker.ts loads in the tests instead of the WebAssembly module (vitest.config.ts): the two
// calls of the private sending files' download, recorded as the core would get them.
export const asked: unknown[] = [];
export const calls: string[] = [];
export default async function init() {}
export async function fetch_params(progress: (p: unknown) => void, sources: unknown) { asked.push(sources); progress({ name: "x", bytesDone: 1, bytesTotal: 2 }); }
export function cancel_params() { calls.push("cancel_params"); }
