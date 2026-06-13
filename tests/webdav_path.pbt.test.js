// [PBT] WebDAV 伪装路径属性测试
// 库：fast-check + vitest
// 对应设计 Correctness Property 6（伪装完整性）在 WebDAV 路径上的体现。
// **Validates: Requirements 3.5**

import { describe, it, expect } from "vitest";
import fc from "fast-check";
import { FORBIDDEN_TOKENS, containsForbiddenWord } from "../tools/camouflage-audit.mjs";
import { cloudObjectPath, REMOTE_LAYOUT, SUPPORTED_CURVES } from "../backend/src/webdav.js";

// 伪装文件名前缀（字体元数据目录 + font_core_ 前缀）与后缀（.dat）。
const CAMOUFLAGE_PREFIX = `${REMOTE_LAYOUT.fontsMeta}font_core_`;
const CAMOUFLAGE_SUFFIX = ".dat";

describe("[PBT] WebDAV 伪装路径 — Property 6 / Requirements 3.5", () => {
  // 曲线取支持集合；blindIndex 为短十六进制串（盲哈希派生短表示）。
  const CURVE = fc.constantFrom(...SUPPORTED_CURVES);
  const BLIND_INDEX = fc
    .hexaString({ minLength: 1, maxLength: 16 })
    .filter((s) => !FORBIDDEN_TOKENS.some((t) => s.includes(t)));

  it("属性 3.5a：任意 (curve, blindIndex) → 路径符合伪装前缀/后缀模式", () => {
    fc.assert(
      fc.property(CURVE, BLIND_INDEX, (curve, blindIndex) => {
        const objectPath = cloudObjectPath(curve, blindIndex);
        // 前缀必须是隐藏字体元数据目录下的 font_core_ 形式。
        expect(objectPath.startsWith(CAMOUFLAGE_PREFIX)).toBe(true);
        // 后缀必须伪装为 .dat 数据缓存文件。
        expect(objectPath.endsWith(CAMOUFLAGE_SUFFIX)).toBe(true);
        // 整体路径仍位于主隐藏目录之下。
        expect(objectPath.startsWith(REMOTE_LAYOUT.root)).toBe(true);
      }),
      { numRuns: 500 },
    );
  });

  it("属性 3.5b：任意 (curve, blindIndex) → 生成路径不含任何禁用词", () => {
    fc.assert(
      fc.property(CURVE, BLIND_INDEX, (curve, blindIndex) => {
        const objectPath = cloudObjectPath(curve, blindIndex);
        expect(containsForbiddenWord(objectPath)).toBe(false);
      }),
      { numRuns: 500 },
    );
  });
});
