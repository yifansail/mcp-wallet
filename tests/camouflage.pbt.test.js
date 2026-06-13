// [PBT] 禁用词与伪装命名属性测试
// 库：fast-check + vitest
// 对应设计 Correctness Property 6（伪装完整性）。
// **Validates: Requirements 8.2**

import { describe, it, expect } from "vitest";
import fc from "fast-check";
import {
  FORBIDDEN_TOKENS,
  findForbiddenTokens,
  containsForbiddenWord,
} from "../tools/camouflage-audit.mjs";
import { cloudObjectPath } from "../backend/src/webdav.js";

// 安全字符集：不含任何禁用词字面子串的字符（字母大小写、数字、下划线、点、斜杠）。
// 由这些字符任意拼接而成的串，理论上仍可能偶然拼出禁用词，
// 因此生成后再做一次过滤，保证生成的是"干净"标识符。
const SAFE_IDENTIFIER = fc
  .stringMatching(/^[A-Za-z0-9_./-]*$/)
  .filter((s) => !FORBIDDEN_TOKENS.some((t) => s.includes(t)));

describe("[PBT] 伪装完整性 — Property 6 (Requirements 8.2)", () => {
  it("属性 6a：任意不含禁用词的源码标识符 → 扫描判定为干净", () => {
    fc.assert(
      fc.property(SAFE_IDENTIFIER, (identifier) => {
        expect(findForbiddenTokens(identifier)).toEqual([]);
        expect(containsForbiddenWord(identifier)).toBe(false);
      }),
      { numRuns: 500 },
    );
  });

  it("属性 6b：任意嵌入禁用词的字符串 → 扫描必定检出（不漏报）", () => {
    fc.assert(
      fc.property(
        SAFE_IDENTIFIER,
        SAFE_IDENTIFIER,
        fc.constantFrom(...FORBIDDEN_TOKENS),
        (prefix, suffix, token) => {
          const tainted = `${prefix}${token}${suffix}`;
          expect(containsForbiddenWord(tainted)).toBe(true);
          expect(findForbiddenTokens(tainted)).toContain(token);
        },
      ),
      { numRuns: 500 },
    );
  });

  it("属性 6c：任意 (curve, blindIndex) 生成的 WebDAV 伪装文件名 → 不含禁用词", () => {
    const CURVE = fc.constantFrom("secp256k1", "ed25519", "schnorr");
    // blindIndex 为短编码十六进制串（盲哈希派生结果的短表示）。
    const BLIND_INDEX = fc
      .hexaString({ minLength: 1, maxLength: 16 })
      .filter((s) => !FORBIDDEN_TOKENS.some((t) => s.includes(t)));

    fc.assert(
      fc.property(CURVE, BLIND_INDEX, (curve, blindIndex) => {
        const objectPath = cloudObjectPath(curve, blindIndex);
        expect(containsForbiddenWord(objectPath)).toBe(false);
      }),
      { numRuns: 500 },
    );
  });
});
