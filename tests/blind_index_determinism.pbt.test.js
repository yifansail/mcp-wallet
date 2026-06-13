// [PBT] 盲分流确定性属性测试
// 库：fast-check + vitest
// 对应设计 Correctness Property 1（确定性派生）。
// **Validates: Requirements 2.3**

import { describe, it, expect } from "vitest";
import fc from "fast-check";
import { deriveBlindIndex } from "../frontend/js/mpc_client.js";

// 生成恰为 32 字节的确定性种子（prf 结果固定长度）。
const SEED = fc.uint8Array({ minLength: 32, maxLength: 32 });

// 可选盐值：覆盖路径 A（无 accessKey）与路径 B（任意字符串）。
//  - undefined / null / "" 三种等价于路径 A。
//  - 非空字符串为路径 B。
const OPTIONAL_SALT = fc.oneof(
  fc.constant(undefined),
  fc.constant(null),
  fc.constant(""),
  fc.string(),
);

describe("[PBT] 盲分流确定性 — Property 1 (Requirements 2.3)", () => {
  it("属性 1：任意 (seed, salt) → deriveBlindIndex 多次调用结果恒等", () => {
    fc.assert(
      fc.property(SEED, OPTIONAL_SALT, (seed, salt) => {
        // 每次以全新副本调用，避免入参被意外复用影响结论。
        const first = deriveBlindIndex(Uint8Array.from(seed), salt);
        const second = deriveBlindIndex(Uint8Array.from(seed), salt);
        const third = deriveBlindIndex(Uint8Array.from(seed), salt);
        expect(second).toBe(first);
        expect(third).toBe(first);
      }),
      { numRuns: 500 },
    );
  });

  it("属性 1b：路径 A 的多种空输入（undefined/null/\"\"）等价恒等", () => {
    fc.assert(
      fc.property(SEED, (seed) => {
        const viaUndefined = deriveBlindIndex(Uint8Array.from(seed), undefined);
        const viaNull = deriveBlindIndex(Uint8Array.from(seed), null);
        const viaEmpty = deriveBlindIndex(Uint8Array.from(seed), "");
        expect(viaNull).toBe(viaUndefined);
        expect(viaEmpty).toBe(viaUndefined);
      }),
      { numRuns: 300 },
    );
  });
});
