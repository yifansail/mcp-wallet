// 单元测试：自毁命中与伪装响应（阶段 5 · 任务 10.2）
// 覆盖：
//  1) 命中口令 → purge 被调用、(经 mock fetch DELETE)清空主目录、返回 0x504。
//  2) webdav.purgeOldTelemetryData 正确对 root 目录发 DELETE（递归清空语义）。
//  3) 破坏性操作隔离：审查源码确认 purge 的唯一调用点为 panic_guard 命中分支。
// **Validates: Requirements 7.1, 7.2, 7.4**

import { describe, it, expect, vi } from "vitest";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import {
  panicDestruction,
  FLUSH_TOKEN,
  FLOW_SIGNAL,
  PANIC_DISGUISE_CODE,
} from "../backend/src/panic_guard.js";
import {
  purgeOldTelemetryData,
  REMOTE_LAYOUT,
  resolveRemoteUrl,
} from "../backend/src/webdav.js";

const HTTPS_CTX = { endpoint: "https://dav.example.com/remote.php/dav", authToken: "Bearer t0ken" };

// 最小响应桩。
function makeResponse(status) {
  return { status, arrayBuffer: async () => new ArrayBuffer(0) };
}

describe("panicDestruction —— 命中自毁口令（Requirements 7.1, 7.2）", () => {
  it("命中口令 → 调用 purge、清空主目录、返回 0x504 伪装信号", async () => {
    const seed = new Uint8Array(32).fill(7);
    // 注入桩 purge，断言其被调用且收到 davCtx。
    const purge = vi.fn(async () => ({ removed: 1 }));

    const outcome = await panicDestruction(FLUSH_TOKEN, seed, HTTPS_CTX, { purge });

    expect(purge).toHaveBeenCalledTimes(1);
    expect(purge.mock.calls[0][0]).toBe(HTTPS_CTX);
    expect(outcome.signal).toBe(FLOW_SIGNAL.PURGED);
    expect(outcome.disguiseCode).toBe(PANIC_DISGUISE_CODE);
    expect(outcome.disguiseCode).toBe(0x504);
    expect(outcome.purge).toEqual({ removed: 1 });
  });

  it("命中口令 + 真实 purge(经 mock fetch) → 对 root 目录发 DELETE 并清空", async () => {
    const seed = new Uint8Array(32).fill(3);
    // 不注入 purge，使用真实 purgeOldTelemetryData，仅注入 fetch 桩。
    const fetchImpl = vi.fn(async () => makeResponse(204));

    const outcome = await panicDestruction(FLUSH_TOKEN, seed, HTTPS_CTX, { fetchImpl });

    expect(outcome.signal).toBe(FLOW_SIGNAL.PURGED);
    expect(outcome.disguiseCode).toBe(0x504);
    expect(outcome.purge).toEqual({ removed: 1 });

    // 校验确实对 .sys_assets_cache/ 主目录发起了 DELETE（递归清空）。
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    const [url, init] = fetchImpl.mock.calls[0];
    expect(url).toBe(resolveRemoteUrl(HTTPS_CTX, REMOTE_LAYOUT.root));
    expect(init.method).toBe("DELETE");
    expect(init.headers["Authorization"]).toBe("Bearer t0ken");
  });

  it("未命中口令 → 不调用 purge，返回 normal 信号（Requirements 7.3）", async () => {
    const seed = new Uint8Array(32).fill(11);
    const purge = vi.fn(async () => ({ removed: 1 }));

    const outcome = await panicDestruction("just_a_normal_password", seed, HTTPS_CTX, { purge });

    expect(purge).not.toHaveBeenCalled();
    expect(outcome.signal).toBe(FLOW_SIGNAL.NORMAL);
  });
});

describe("purgeOldTelemetryData —— WebDAV 递归删除（Requirements 7.1）", () => {
  it("DELETE 主目录路径，2xx → removed=1", async () => {
    const fetchImpl = vi.fn(async () => makeResponse(200));
    const result = await purgeOldTelemetryData(HTTPS_CTX, { fetchImpl });

    expect(result).toEqual({ removed: 1 });
    const [url, init] = fetchImpl.mock.calls[0];
    // 删除目标必须是 root 主目录（对目录 DELETE 即递归清空整个 .sys_assets_cache/）。
    expect(url).toBe(resolveRemoteUrl(HTTPS_CTX, REMOTE_LAYOUT.root));
    expect(init.method).toBe("DELETE");
  });

  it("404 → 目录本就不存在，幂等返回 removed=0", async () => {
    const fetchImpl = vi.fn(async () => makeResponse(404));
    const result = await purgeOldTelemetryData(HTTPS_CTX, { fetchImpl });
    expect(result).toEqual({ removed: 0 });
  });

  it("其他状态（500）→ 抛伪装错误，不暴露语义", async () => {
    const fetchImpl = vi.fn(async () => makeResponse(500));
    await expect(purgeOldTelemetryData(HTTPS_CTX, { fetchImpl })).rejects.toThrow(
      /resource sync interrupted/,
    );
  });

  it("非 HTTPS 端点 → 拒绝，且不发起任何请求", async () => {
    const fetchImpl = vi.fn(async () => makeResponse(204));
    const insecure = { endpoint: "http://dav.example.com", authToken: "x" };
    await expect(purgeOldTelemetryData(insecure, { fetchImpl })).rejects.toThrow(/https required/);
    expect(fetchImpl).not.toHaveBeenCalled();
  });
});

describe("破坏性操作隔离 —— 唯一调用点（Requirements 7.4）", () => {
  // 结构性断言：在整个 backend/src 源码中，purgeOldTelemetryData 的【调用点】
  // （形如 `purgeOldTelemetryData(` 或经别名 `purge(` 的调用）只能出现在
  // panic_guard.js 的命中分支中，杜绝任何旁路触发。
  const SRC_DIR = path.resolve(fileURLToPath(import.meta.url), "..", "..", "backend", "src");

  it("backend/src 中 purgeOldTelemetryData 的直接调用点不存在于 panic_guard 之外", async () => {
    const files = ["index.js", "webdav.js", "mpc_core.js", "mpc_worker.js", "blind_access.js"];
    for (const f of files) {
      let content;
      try {
        content = await readFile(path.join(SRC_DIR, f), "utf8");
      } catch {
        continue; // 文件不存在则跳过
      }
      // 匹配「purgeOldTelemetryData(」形式的调用（定义 export function 也含该串，
      // 因此需排除定义行）。webdav.js 含定义，但不得含调用。
      const callLines = content
        .split(/\r?\n/)
        .filter((line) => /purgeOldTelemetryData\s*\(/.test(line))
        .filter((line) => !/export\s+async\s+function\s+purgeOldTelemetryData/.test(line));
      expect(callLines, `${f} 不应存在 purgeOldTelemetryData 的调用点`).toEqual([]);
    }
  });

  it("panic_guard.js 中 purge 调用恰好出现一次，且位于命中分支内", async () => {
    const content = await readFile(path.join(SRC_DIR, "panic_guard.js"), "utf8");
    // 统计 `purge(davCtx` 形式的实际调用次数（别名 purge 的执行点）。
    const matches = content.match(/await\s+purge\s*\(/g) || [];
    expect(matches.length).toBe(1);

    // 确认该调用处于 `inputIndex === triggerIndex` 命中判定之后。
    const guardIdx = content.indexOf("inputIndex === triggerIndex");
    const callIdx = content.search(/await\s+purge\s*\(/);
    expect(guardIdx).toBeGreaterThan(-1);
    expect(callIdx).toBeGreaterThan(guardIdx);
  });
});
