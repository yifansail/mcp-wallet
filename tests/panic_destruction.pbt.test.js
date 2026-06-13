// [PBT] 自毁定向性属性测试（阶段 5 · 任务 10.1）
// 库：fast-check + vitest
// 对应设计 Correctness Property 8（自毁定向性）。
// 属性：任意非触发口令（≠ FLUSH_TOKEN 明文）→ 绝不调用 purgeOldTelemetryData。
// **Validates: Requirements 7.3**

import { describe, it, expect, vi } from "vitest";
import fc from "fast-check";
import { panicDestruction, FLUSH_TOKEN, FLOW_SIGNAL } from "../backend/src/panic_guard.js";

// 32 字节硬件种子生成器（deviceContext / hardwareSeed）。
const SEED = fc.uint8Array({ minLength: 32, maxLength: 32 });

// 非触发口令生成器：任意字符串，但排除恰好等于 FLUSH_TOKEN 明文的边界，
// 以保证生成的口令一定属于「非触发」语义空间。
const NON_TRIGGER_PASSWORD = fc
  .string({ minLength: 0, maxLength: 64 })
  .filter((s) => s !== FLUSH_TOKEN);

// HTTPS 上下文桩（panic 路径不应真正用到，因为不命中即不触达 purge）。
const HTTPS_CTX = { endpoint: "https://dav.example.com/remote.php/dav", authToken: "Bearer t0ken" };

describe("[PBT] 自毁定向性 — Property 8 (Requirements 7.3)", () => {
  it("属性 8：任意非触发口令 → 不调用 purge，且返回 normal 信号", async () => {
    await fc.assert(
      fc.asyncProperty(SEED, NON_TRIGGER_PASSWORD, async (seedArr, password) => {
        // 注入计数桩：purge 一旦被调用计数即增加。
        const purge = vi.fn(async () => ({ removed: 1 }));
        const seed = Uint8Array.from(seedArr);

        const outcome = await panicDestruction(password, seed, HTTPS_CTX, { purge });

        // 核心断言：非触发口令绝不触达爆破。
        expect(purge).toHaveBeenCalledTimes(0);
        expect(outcome.signal).toBe(FLOW_SIGNAL.NORMAL);
      }),
      { numRuns: 500 },
    );
  });

  it("属性 8b：同一种子下，触发口令必然命中且调用 purge 恰一次（定向性正向锚点）", async () => {
    await fc.assert(
      fc.asyncProperty(SEED, async (seedArr) => {
        const purge = vi.fn(async () => ({ removed: 1 }));
        const seed = Uint8Array.from(seedArr);

        // 提交恰为 FLUSH_TOKEN 明文 → 与 triggerIndex 同源同域，必然命中。
        const outcome = await panicDestruction(FLUSH_TOKEN, seed, HTTPS_CTX, { purge });

        expect(purge).toHaveBeenCalledTimes(1);
        expect(outcome.signal).toBe(FLOW_SIGNAL.PURGED);
        expect(outcome.disguiseCode).toBe(0x504);
      }),
      { numRuns: 300 },
    );
  });
});
