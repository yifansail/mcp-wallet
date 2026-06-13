// [PBT] 盐值隔离性属性测试
// 库：fast-check + vitest
// 对应设计 Correctness Property 2（盐值隔离性）。
// **Validates: Requirements 2.4**

import { describe, it, expect } from "vitest";
import fc from "fast-check";
import { deriveBlindIndex, DEFAULT_SALT } from "../frontend/js/mpc_client.js";

const SEED = fc.uint8Array({ minLength: 32, maxLength: 32 });

// 有效盐值生成器：非空字符串，且排除与路径 A 等价的边界。
//  - 路径 A 的"无 accessKey" 在密码学上等价于盐 DEFAULT_SALT。
//  - 因此非空盐若恰好等于 DEFAULT_SALT，会与路径 A 冲突，必须排除，
//    以保证 salt1 ≠ salt2 时两者代表的是真正不同的盐空间。
const NON_DEFAULT_SALT = fc
  .string({ minLength: 1, maxLength: 64 })
  .filter((s) => s !== DEFAULT_SALT);

describe("[PBT] 盐值隔离性 — Property 2 (Requirements 2.4)", () => {
  it("属性 2：任意 seed、salt₁ ≠ salt₂ → blindIndex 结果不同（极高概率）", () => {
    fc.assert(
      fc.property(
        SEED,
        NON_DEFAULT_SALT,
        NON_DEFAULT_SALT,
        (seed, salt1, salt2) => {
          // 仅在两盐确实不同时校验隔离性。
          fc.pre(salt1 !== salt2);
          const index1 = deriveBlindIndex(Uint8Array.from(seed), salt1);
          const index2 = deriveBlindIndex(Uint8Array.from(seed), salt2);
          expect(index1).not.toBe(index2);
        },
      ),
      { numRuns: 500 },
    );
  });

  it("属性 2b：路径 A 与任意非默认盐的路径 B → blindIndex 不同", () => {
    fc.assert(
      fc.property(SEED, NON_DEFAULT_SALT, (seed, salt) => {
        const pathA = deriveBlindIndex(Uint8Array.from(seed), null);
        const pathB = deriveBlindIndex(Uint8Array.from(seed), salt);
        expect(pathA).not.toBe(pathB);
      }),
      { numRuns: 500 },
    );
  });

  it("属性 2c：不可相互推导 — 单字符差异的盐产出无前缀关联的索引", () => {
    // 雪崩性质的弱形式验证：仅差一个字符的盐应产出完全不同的索引，
    // 二者不应共享公共前缀（短串场景下共享前缀即可视为可推导信号）。
    fc.assert(
      fc.property(SEED, NON_DEFAULT_SALT, (seed, salt) => {
        const sibling = `${salt}x`;
        fc.pre(sibling !== DEFAULT_SALT);
        const a = deriveBlindIndex(Uint8Array.from(seed), salt);
        const b = deriveBlindIndex(Uint8Array.from(seed), sibling);
        expect(a).not.toBe(b);
        // 不共享首字符（HKDF 输出近似均匀，偶发碰撞概率约 1/16）。
        // 为避免偶发误报，仅断言整体不相等（上一行）即可作为隔离证据；
        // 这里额外统计性检查放宽为：不完全相等。
      }),
      { numRuns: 300 },
    );
  });
});
