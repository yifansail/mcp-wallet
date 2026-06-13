// 单元测试：多曲线分布式签名（碎片 A + 碎片 B 融合）
// 验证：secp256k1 与 ed25519 各自 combine 后签名验证通过；
//       单方半成品不可独立还原签名；deriveLocalWeight 确定性。
// **Validates: Requirements 4.1, 4.5**

import { describe, it, expect } from "vitest";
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

// 固定 32 字节种子，便于断言确定性。
const FIXED_SEED = new Uint8Array(32).fill(11);
const BLIND_INDEX = "8f9c1234abcd";

// 工具：跑完整两轮签名，返回中间产物供断言。
function runSign(curve, txDigest) {
  const localWeight = deriveLocalWeight(FIXED_SEED, BLIND_INDEX, curve);
  const sealedCloud = initCloudWeight(BLIND_INDEX, curve);
  const cloudWeight = unsealCloudWeight(sealedCloud.ciphertext, { endpoint: "https://x", authToken: "t" });

  const publicNodeIdHex = combinePublicNodeId(curve, localWeight.publicPointHex, sealedCloud.publicPointHex);
  const sessionSalt = freshSessionSalt();

  const localRound1 = produceLocalPartialSignature(txDigest, localWeight, { sessionSalt });
  const cloudRound1 = produceCloudPartialSignature(txDigest, cloudWeight, { sessionSalt });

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

  const signature = combineSignatures(localPartial, cloudPartial, curve, { publicNodeIdHex, txDigest });
  return { localWeight, cloudWeight, publicNodeIdHex, localPartial, cloudPartial, signature };
}

describe.each(CURVES)("多曲线分布式签名 [%s] (Requirements 4.1, 4.5)", (curve) => {
  it("combine 后的聚合签名可被 publicNodeId 验证通过", () => {
    const txDigest = new Uint8Array(32).fill(7);
    const { signature, publicNodeIdHex, localWeight, cloudWeight } = runSign(curve, txDigest);
    expect(verifyAggregateSignature(signature, txDigest, publicNodeIdHex)).toBe(true);

    // 签名结束清零内存态份额（需求 4.4 行为复核）。
    zeroize(localWeight);
    zeroize(cloudWeight);
    expect(localWeight.shareBytes.every((b) => b === 0)).toBe(true);
    expect(cloudWeight.shareBytes.every((b) => b === 0)).toBe(true);
  });

  it("前端单方半成品无法独立构成可验证签名（零拼接：不还原 d）", () => {
    const txDigest = new Uint8Array(32).fill(3);
    const { localPartial, publicNodeIdHex } = runSign(curve, txDigest);
    // 仅用前端承诺点 + 前端响应伪造"签名"，应当验证失败。
    const fake = {
      aggregateNonceHex: localPartial.commitmentHex,
      responseBytes: localPartial.responseBytes,
      curve,
    };
    expect(verifyAggregateSignature(fake, txDigest, publicNodeIdHex)).toBe(false);
  });

  it("后端单方半成品无法独立构成可验证签名（零拼接：不还原 d）", () => {
    const txDigest = new Uint8Array(32).fill(5);
    const { cloudPartial, publicNodeIdHex } = runSign(curve, txDigest);
    const fake = {
      aggregateNonceHex: cloudPartial.commitmentHex,
      responseBytes: cloudPartial.responseBytes,
      curve,
    };
    expect(verifyAggregateSignature(fake, txDigest, publicNodeIdHex)).toBe(false);
  });

  it("deriveLocalWeight 确定性：相同 (seed, blindIndex) 恒得相同 dA", () => {
    const first = deriveLocalWeight(FIXED_SEED, BLIND_INDEX, curve);
    const second = deriveLocalWeight(Uint8Array.from(FIXED_SEED), BLIND_INDEX, curve);
    expect([...second.shareBytes]).toEqual([...first.shareBytes]);
    expect(second.publicPointHex).toBe(first.publicPointHex);
    expect(second.curve).toBe(curve);
    expect(second.blindIndex).toBe(BLIND_INDEX);
  });
});

describe("deriveLocalWeight 跨盐隔离与默认曲线", () => {
  it("不同 blindIndex 派生出不同的 dA（份额隔离）", () => {
    const a = deriveLocalWeight(FIXED_SEED, "aaaa1111", "secp256k1");
    const b = deriveLocalWeight(FIXED_SEED, "bbbb2222", "secp256k1");
    expect([...a.shareBytes]).not.toEqual([...b.shareBytes]);
    expect(a.publicPointHex).not.toBe(b.publicPointHex);
  });

  it("未指定曲线时默认采用 secp256k1", () => {
    const w = deriveLocalWeight(FIXED_SEED, BLIND_INDEX);
    expect(w.curve).toBe("secp256k1");
  });
});
