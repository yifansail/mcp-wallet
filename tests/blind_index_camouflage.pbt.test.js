// [PBT] blindIndex 无禁用词属性测试
// 库：fast-check + vitest
// 对应设计 Correctness Property 6（伪装完整性）在盲分流输出上的体现。
// **Validates: Requirements 2.5**

import { describe, it, expect } from "vitest";
import fc from "fast-check";
import { deriveBlindIndex } from "../frontend/js/mpc_client.js";
import { containsForbiddenWord } from "../tools/camouflage-audit.mjs";

const SEED = fc.uint8Array({ minLength: 32, maxLength: 32 });

// 覆盖路径 A 与路径 B 的盐值输入。
const ANY_SALT = fc.oneof(
  fc.constant(undefined),
  fc.constant(null),
  fc.constant(""),
  fc.string(),
);

describe("[PBT] blindIndex 无禁用词 — Property (Requirements 2.5)", () => {
  it("属性：任意派生的 blindIndex → 不含审计禁用词集合", () => {
    fc.assert(
      fc.property(SEED, ANY_SALT, (seed, salt) => {
        const blindIndex = deriveBlindIndex(Uint8Array.from(seed), salt);
        // 复用审计工具的判定，确保口径与静态扫描一致。
        expect(containsForbiddenWord(blindIndex)).toBe(false);
      }),
      { numRuns: 500 },
    );
  });

  it("属性补充：blindIndex 恒为纯小写十六进制短串", () => {
    fc.assert(
      fc.property(SEED, ANY_SALT, (seed, salt) => {
        const blindIndex = deriveBlindIndex(Uint8Array.from(seed), salt);
        expect(blindIndex).toMatch(/^[0-9a-f]+$/);
        expect(blindIndex.length).toBeGreaterThanOrEqual(8);
        expect(blindIndex.length).toBeLessThanOrEqual(16);
      }),
      { numRuns: 300 },
    );
  });
});
