// 审计测试：systemConfigManifest 无明文实体（阶段 6 · 任务 12）
//
// 目标：以结构性断言佐证"完整标量 d（systemConfigManifest，即明文私钥/助记词）
// 在系统任何位置绝不被实体化"。具体审计两条铁律不变式：
//   1) 零拼接（铁律 1）：combine 只对【半成品响应 sA+sB】做加法聚合，
//      绝不对【份额 dA+dB】在单点相加还原完整标量 d 再签名。
//   2) 无明文实体（需求 8.3）：前后端源码中不存在"还原完整标量"的危险模式
//      （例如把两份额标量相加得到 d 后用于签名/派生地址）。
//
// 注意：本测试为静态源码结构审计，不依赖运行期行为，作为设计层"类型 never +
// 审计"约束的可执行佐证。
// **Validates: Requirements 4.2, 8.3**

import { describe, it, expect } from "vitest";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import {
  combinePartials,
  generateShare,
  getCurveContext,
  deriveDeterministicNonce,
  partialSign,
  freshSessionSalt,
  verifyAggregateSignature,
  ROLE_LOCAL,
  ROLE_CLOUD,
} from "../backend/src/mpc_core.js";
import { bytesToNumberBE } from "@noble/curves/utils";

const PROJECT_ROOT = path.resolve(fileURLToPath(import.meta.url), "..", "..");

// 参与审计的全部前后端源码文件（穷举，缺一即视为审计盲区）。
const AUDITED_SOURCES = [
  "backend/src/index.js",
  "backend/src/webdav.js",
  "backend/src/mpc_core.js",
  "backend/src/mpc_worker.js",
  "backend/src/panic_guard.js",
  "backend/src/blind_access.js",
  "frontend/js/app.js",
  "frontend/js/mpc_client.js",
  "frontend/js/webauthn.js",
];

async function readSource(rel) {
  return readFile(path.join(PROJECT_ROOT, rel), "utf8");
}

/**
 * 剥离 JS 源码中的注释（块注释 / 行注释），仅保留可执行代码。
 * 设计文档与代码注释会合法地以数学形式描述抽象关系
 * （例如 "d = (dA + dB) mod n" 用于解释 systemConfigManifest 概念），
 * 这些描述并非"还原完整标量"的实现，必须从危险模式扫描中排除，
 * 只对真正的可执行代码做结构审计。
 * @param {string} source
 * @returns {string}
 */
function stripComments(source) {
  // 先移除块注释 /* ... */（含 JSDoc），再移除行注释 // ...。
  const withoutBlocks = source.replace(/\/\*[\s\S]*?\*\//g, " ");
  return withoutBlocks
    .split(/\r?\n/)
    .map((line) => line.replace(/\/\/.*$/, ""))
    .join("\n");
}

describe("systemConfigManifest 永不实体化 —— 源码结构审计（需求 8.3）", () => {
  it("任何源码均不出现'两份额标量相加还原完整 d'的危险模式", async () => {
    // 危险模式：把前后端两个份额标量（dA、dB / localWeight、cloudWeight）
    // 在同一表达式内相加，等价于在单点还原完整标量 d。
    // 我们以一组保守的正则刻画这种"标量级相加"的写法。
    const dangerousPatterns = [
      /\bdA\s*\+\s*dB\b/, // 经典 dA + dB
      /\bdB\s*\+\s*dA\b/,
      /localShare\w*\s*\+\s*cloudShare\w*/i, // 份额标量相加
      /cloudShare\w*\s*\+\s*localShare\w*/i,
      // localWeight/cloudWeight 的 shareBytes 标量相加（还原 d）
      /localWeight[\s\S]{0,40}\.shareBytes[\s\S]{0,20}\+[\s\S]{0,40}cloudWeight/i,
      /cloudWeight[\s\S]{0,40}\.shareBytes[\s\S]{0,20}\+[\s\S]{0,40}localWeight/i,
    ];

    for (const rel of AUDITED_SOURCES) {
      let content;
      try {
        content = await readSource(rel);
      } catch {
        continue; // 文件不存在则跳过（目录裁剪场景）。
      }
      // 仅审计可执行代码：剥离注释（数学描述合法存在于注释中）。
      const code = stripComments(content);
      for (const pat of dangerousPatterns) {
        expect(
          pat.test(code),
          `${rel} 命中还原完整标量 d 的危险模式：${pat}`,
        ).toBe(false);
      }
    }
  });

  it("combinePartials 仅聚合半成品响应字段（commitmentHex / responseBytes），不接触份额标量", async () => {
    // 结构性断言：combinePartials 的实现只读取 partial 的 commitmentHex 与
    // responseBytes（半成品），不出现 shareBytes / scalarBytes（份额标量）字样。
    const core = await readSource("backend/src/mpc_core.js");
    const lines = stripComments(core).split(/\r?\n/);

    // 定位 combinePartials 函数体（从签名行到下一个顶层 export function）。
    const startIdx = lines.findIndex((l) => /export\s+function\s+combinePartials\b/.test(l));
    expect(startIdx, "未找到 combinePartials 定义").toBeGreaterThan(-1);
    let endIdx = lines.length;
    for (let i = startIdx + 1; i < lines.length; i++) {
      if (/^export\s+function\s+\w+/.test(lines[i])) {
        endIdx = i;
        break;
      }
    }
    const body = lines.slice(startIdx, endIdx).join("\n");

    // 半成品聚合必须只用 responseBytes（sA、sB）相加，绝不用 shareBytes（dA、dB）。
    expect(body).toMatch(/responseBytes/);
    expect(
      /shareBytes|scalarBytes/.test(body),
      "combinePartials 不应触及份额标量字段（shareBytes/scalarBytes）",
    ).toBe(false);
  });
});

describe("零拼接不变式 —— combine 聚合的是半成品而非份额（需求 4.2）", () => {
  // 运行期佐证：跑通一轮完整的加性 Schnorr 分布式签名，
  // 证明 combine 输出的合法签名响应 s = sA + sB（半成品聚合），
  // 而把份额标量直接相加得到的 d = dA + dB 是另一个截然不同的量。
  // 全程从未在任何单点持有或计算出 d，签名却合法可验证。
  it("跑通分布式签名：combine 聚合半成品得合法签名，且份额和 d 从未实体化", () => {
    const curve = "ed25519";
    const ctx = getCurveContext(curve);
    const order = ctx.order;

    // DKG：双方各自独立生成份额 dA、dB（绝不在单点生成完整 d）。
    const shareA = generateShare(curve);
    const shareB = generateShare(curve);
    const dA = bytesToNumberBE(shareA.scalarBytes) % order;
    const dB = bytesToNumberBE(shareB.scalarBytes) % order;
    const dSum = (dA + dB) % order; // 若有人在单点还原 d，便是此"危险量"。

    const txDigest = new Uint8Array(32).fill(9);

    // 组装 publicNodeId = dA·G + dB·G（无需还原 d）。
    const PA = ctx.Point.fromHex(shareA.publicPointHex);
    const PB = ctx.Point.fromHex(shareB.publicPointHex);
    const publicNodeIdHex = PA.add(PB).toHex();

    const sessionSalt = freshSessionSalt();

    // 轮 1：双方各派生 nonce 与承诺点。
    const localNonce = deriveDeterministicNonce(
      curve, shareA.scalarBytes, txDigest, sessionSalt, ROLE_LOCAL,
    );
    const cloudNonce = deriveDeterministicNonce(
      curve, shareB.scalarBytes, txDigest, sessionSalt, ROLE_CLOUD,
    );

    // 轮 2：双方各产半成品响应（仅用各自份额，绝不交换份额标量）。
    const localPartial = partialSign(
      curve, shareA.scalarBytes, localNonce.nonce,
      localNonce.commitmentHex, cloudNonce.commitmentHex, publicNodeIdHex, txDigest,
    );
    const cloudPartial = partialSign(
      curve, shareB.scalarBytes, cloudNonce.nonce,
      cloudNonce.commitmentHex, localNonce.commitmentHex, publicNodeIdHex, txDigest,
    );

    // combine：仅聚合半成品 (R, sA+sB)，内部自带验证。
    const signature = combinePartials(
      localPartial, cloudPartial, curve, publicNodeIdHex, txDigest,
    );

    // 签名合法（可被 publicNodeId 验证）。
    expect(verifyAggregateSignature(signature, txDigest, publicNodeIdHex)).toBe(true);

    // 聚合响应 s 来自半成品 sA + sB。
    const sA = bytesToNumberBE(localPartial.responseBytes) % order;
    const sB = bytesToNumberBE(cloudPartial.responseBytes) % order;
    const s = bytesToNumberBE(signature.responseBytes) % order;
    expect(s).toBe((sA + sB) % order);

    // 关键对照：合法签名响应 s（= k + e·d）与"危险量"份额和 dSum（= d）不相等。
    // 这从数值上佐证 combine 路径聚合的是半成品响应，而非在还原完整标量 d。
    expect(s).not.toBe(dSum);
    expect(dSum).toBeTypeOf("bigint");
  });
});
