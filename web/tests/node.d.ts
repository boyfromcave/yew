// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://www.opensource.org/licenses/mit-license.php .

// The few Node functions the browser tests use. Not @types/node: its globals would type-check in
// web/src too, which has no Node.
declare module "node:child_process" {
  export interface ChildProcess { kill(): boolean; on(event: "error", fn: (e: Error) => void): void }
  export function spawn(cmd: string, args: string[], options: { stdio: "ignore" }): ChildProcess;
  export function spawnSync(cmd: string, args: string[]): { status: number | null };
}
declare module "node:fs" {
  export function mkdtempSync(prefix: string): string;
  export function rmSync(path: string, options: { recursive: boolean; force: boolean }): void;
  export function readFileSync(path: string, encoding: "utf8"): string;
}
declare module "node:http" {
  interface Answer { writeHead(status: number, headers: Record<string, string>): void; end(body: string): void }
  export function createServer(fn: (request: unknown, answer: Answer) => void): { listen(port: number, host: string, fn: () => void): void; address(): { port: number }; close(): void };
}
declare module "node:net" {
  export function createServer(): { listen(port: number, host: string, fn: () => void): void; address(): { port: number }; close(fn: () => void): void };
}
declare module "node:os" { export function tmpdir(): string }
declare module "node:path" { export function join(...parts: string[]): string }
declare module "node:process" {
  export const env: Record<string, string | undefined>;
  export const getuid: (() => number) | undefined;
  export function cwd(): string;
}
