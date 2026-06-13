// [PBT] 分布式签名合法性属性测试
// 库：fast-check + vitest
// 对应设计 Correctness Property 4（签名合法性）。
//
// 属性：任意 txDigest（32 字节）→ 前端 dA（deriveLocalWeight）与后端 dB
//       （initCloudWeight）各自产半成品 → combineSignatures 融合后，签名
//       可被对应 publicNodeId 验证通过。对 secp256k1 与 ed25519 均成立。
// 全程不还原 systemConfigManifest（零拼接），仅聚合半成品。
// **Validates: Requirements 4.3**

import { describe, it, expect } from "vitest";
import fc from "fast-check";
import {
  deriveLocalWeight,
  produceLocalPartialSignature,
  combineSignatures,
  zeroize,
} from "../frontend/js/mpc_client.js";
import {
  initCloudWeight,
  unsealCloudWeight,
  produceCloudPartialSignature,
} from "../backend/src/mpc_worker.js";
import {
  combinePublicNodeId,
  freshSessionSalt,
  verifyAggregateSignature,
} from "../backend/src/mpc_core.js";

const CURVES = ["secp256k1", "ed25519"];

// 生成器：恰为 32 字节的硬件种子与待签摘要。
const SEED = fc.uint8Array({ minLength: 32, maxLength: 32 });
const TX_DIGEST = fc.uint8Array({ minLength: 32, maxLength: 32 });
// 盲索引：纯小写十六进制短串（与 deriveBlindIndex 输出形态一致）。
const BLIND_INDEX = fc.hexaString({ minLength: 8, maxLength: 16 }).filter((s) => s.length > 0);

/**
 * 跑完整的两轮加性分布式签名：前端 dA + 后端 dB → combine。
 * 返回 { signature, publicNodeIdHex } 供属性断言验证。
 */
function runFullDistributedSign(curve, hardwareSeed, blindIndex, txDigest) {
  // 前端碎片 A：由 hardwareSeed 确定性派生。
  const localWeight = deriveLocalWeight(hardwareSeed, blindIndex, curve);
  // 后端碎片 B：DKG 独立生成份额并解封为内存态。
  const sealedCloud = initCloudWeight(blindIndex, curve);
  const cloudWeight = unsealCloudWeight(sealedCloud.ciphertext, { endpoint: "https://x", authToken: "t" });

  // 由双方公开点组装 publicNodeId（无需还原 d）。
  const publicNodeIdHex = combinePublicNodeId(curve, localWeight.publicPointHex, sealedCloud.publicPointHex);
  const sessionSalt = freshSessionSalt();

  // 轮 1：双方各自承诺。
  const localRound1 = produceLocalPartialSignature(txDigest, localWeight, { sessionSalt });
  const cloudRound1 = produceCloudPartialSignature(txDigest, cloudWeight, { sessionSalt });

  // 轮 2：双方拿到对方承诺与聚合公钥后各产完整半成品。
  const localPartial = produceLocalPartialSignature(txDigest, localWeight, {
    sessionSalt,
    peerCommitmentHex: cloudRound1.commitmentHex,
    publicNodeIdHex,
  });
  const cloudPartial = produceCloudPartialSignature(txDigest, cloudWeight, {
    sessionSalt,
    peerCommitmentHex: localRound1.commitmentHex,
    publicNodeIdHex,
  });

  // 融合半成品为合法签名（内部已断言可验证）。
  const signature = combineSignatures(localPartial, cloudPartial, curve, { publicNodeIdHex, txDigest });

  // 签名结束清零内存态份额。
  zeroize(localWeight);
  zeroize(cloudWeight);

  return { signature, publicNodeIdHex };
}

describe.each(CURVES)("[PBT] 分布式签名合法性 — Property 4 [%s] (Requirements 4.3)", (curve) => {
  it("属性 4：任意 txDigest → combine 后签名可被 publicNodeId 验证通过", () => {
    fc.assert(
      fc.property(SEED, BLIND_INDEX, TX_DIGEST, (seed, blindIndex, txDigest) => {
        const { signature, publicNodeIdHex } = runFullDistributedSign(
          curve,
          Uint8Array.from(seed),
          blindIndex,
          Uint8Array.from(txDigest),
        );
        expect(verifyAggregateSignature(signature, Uint8Array.from(txDigest), publicNodeIdHex)).toBe(true);
      }),
      { numRuns: 60 },
    );
  });
});
