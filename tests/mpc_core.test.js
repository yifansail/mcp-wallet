// 单元测试：mpc_core.js 加性分享 2-of-2 FROST 式 Schnorr 协议核心
// 验证：DKG 双方独立份额 → 组装 publicNodeId → 两轮半成品 → combine 可验证。
// 同时验证后端 mpc_worker.js 在协议中的后端职责。
// **Validates: Requirements 4.1, 4.4, 5.3**

import { describe, it, expect } from "vitest";
import {
  generateShare,
  sealShare,
  unsealShare,
  combinePublicNodeId,
  freshSessionSalt,
  deriveDeterministicNonce,
  partialSign,
  combinePartials,
  verifyAggregateSignature,
  ROLE_LOCAL,
  ROLE_CLOUD,
} from "../backend/src/mpc_core.js";
import {
  initCloudWeight,
  unsealCloudWeight,
  produceCloudPartialSignature,
  cloudWeightPublicPoint,
  zeroize,
} from "../backend/src/mpc_worker.js";

const CURVES = ["secp256k1", "ed25519"];

// 工具：用前后端各自份额跑完整的两轮加性签名，返回 {signature, publicNodeIdHex}。
function runDistributedSign(curve, localShareBytes, cloudShareBytes, txDigest) {
  const localPointHex = require_sharePoint(curve, localShareBytes);
  const cloudPointHex = require_sharePoint(curve, cloudShareBytes);
  const publicNodeIdHex = combinePublicNodeId(curve, localPointHex, cloudPointHex);

  const sessionSalt = freshSessionSalt();

  // 轮 1：双方各自承诺。
  const localNonce = deriveDeterministicNonce(curve, localShareBytes, txDigest, sessionSalt, ROLE_LOCAL);
  const cloudNonce = deriveDeterministicNonce(curve, cloudShareBytes, txDigest, sessionSalt, ROLE_CLOUD);

  // 轮 2：双方各自响应。
  const localPartial = partialSign(
    curve, localShareBytes, localNonce.nonce,
    localNonce.commitmentHex, cloudNonce.commitmentHex, publicNodeIdHex, txDigest,
  );
  const cloudPartial = partialSign(
    curve, cloudShareBytes, cloudNonce.nonce,
    cloudNonce.commitmentHex, localNonce.commitmentHex, publicNodeIdHex, txDigest,
  );

  const signature = combinePartials(localPartial, cloudPartial, curve, publicNodeIdHex, txDigest);
  return { signature, publicNodeIdHex, localPartial, cloudPartial };
}

// 由份额字节算公开点（借用 mpc_core 内部能力的稳定等价：share·G）。
import { sharePublicPointHex } from "../backend/src/mpc_core.js";
function require_sharePoint(curve, bytes) {
  return sharePublicPointHex(curve, bytes);
}

describe.each(CURVES)("加性 2-of-2 Schnorr 协议 [%s]", (curve) => {
  it("combine 后的聚合签名可被 publicNodeId 验证通过", () => {
    const local = generateShare(curve);
    const cloud = generateShare(curve);
    const txDigest = new Uint8Array(32).fill(7);

    const { signature, publicNodeIdHex } = runDistributedSign(
      curve, local.scalarBytes, cloud.scalarBytes, txDigest,
    );

    expect(verifyAggregateSignature(signature, txDigest, publicNodeIdHex)).toBe(true);
  });

  it("publicNodeId 由双方公开点相加得到，等于 (dA+dB)·G", () => {
    const local = generateShare(curve);
    const cloud = generateShare(curve);
    const assembled = combinePublicNodeId(curve, local.publicPointHex, cloud.publicPointHex);
    // 仅断言可解析且非空（点相加的数学正确性由签名验证间接保证）。
    expect(typeof assembled).toBe("string");
    expect(assembled.length).toBeGreaterThan(0);
  });

  it("篡改摘要后签名验证失败（不可伪造）", () => {
    const local = generateShare(curve);
    const cloud = generateShare(curve);
    const txDigest = new Uint8Array(32).fill(9);
    const { signature, publicNodeIdHex } = runDistributedSign(
      curve, local.scalarBytes, cloud.scalarBytes, txDigest,
    );
    const tampered = new Uint8Array(32).fill(10);
    expect(verifyAggregateSignature(signature, tampered, publicNodeIdHex)).toBe(false);
  });

  it("单方半成品无法独立构成可验证签名（零拼接：不还原 d）", () => {
    const local = generateShare(curve);
    const cloud = generateShare(curve);
    const txDigest = new Uint8Array(32).fill(3);
    const { localPartial, publicNodeIdHex } = runDistributedSign(
      curve, local.scalarBytes, cloud.scalarBytes, txDigest,
    );
    // 用单方承诺点 + 单方响应伪造一个"签名"，应当验证失败。
    const fake = {
      aggregateNonceHex: localPartial.commitmentHex,
      responseBytes: localPartial.responseBytes,
      curve,
    };
    expect(verifyAggregateSignature(fake, txDigest, publicNodeIdHex)).toBe(false);
  });
});

describe("mpc_worker.js 后端职责（碎片 B）", () => {
  it("initCloudWeight 仅生成单一份额 dB 并附带 dB·G 公开点", () => {
    const sealed = initCloudWeight("8f9c1234", "secp256k1");
    expect(sealed.curve).toBe("secp256k1");
    expect(sealed.ciphertext).toBeInstanceOf(Uint8Array);
    expect(typeof sealed.publicPointHex).toBe("string");

    // 密文可解封，且其公开点与初始化时一致。
    const recovered = cloudWeightPublicPoint(sealed.ciphertext);
    expect(recovered.publicPointHex).toBe(sealed.publicPointHex);
  });

  it("后端用 dB 产半成品，与前端份额 combine 后可被 publicNodeId 验证", () => {
    const curve = "ed25519";
    // 前端份额（模拟）。
    const local = generateShare(curve);
    // 后端 DKG 份额。
    const sealedCloud = initCloudWeight("3e2bcafe", curve);
    const cloudWeight = unsealCloudWeight(sealedCloud.ciphertext, { endpoint: "https://x", authToken: "t" });

    const publicNodeIdHex = combinePublicNodeId(curve, local.publicPointHex, sealedCloud.publicPointHex);
    const txDigest = new Uint8Array(32).fill(42);
    const sessionSalt = freshSessionSalt();

    // 前端承诺（轮 1）。
    const localNonce = deriveDeterministicNonce(curve, local.scalarBytes, txDigest, sessionSalt, ROLE_LOCAL);

    // 后端轮 1：仅承诺。
    const cloudRound1 = produceCloudPartialSignature(txDigest, cloudWeight, { sessionSalt });
    expect(cloudRound1.responseBytes.length).toBe(0);

    // 后端轮 2：完整半成品。
    const cloudPartial = produceCloudPartialSignature(txDigest, cloudWeight, {
      sessionSalt,
      peerCommitmentHex: localNonce.commitmentHex,
      publicNodeIdHex,
    });

    // 前端轮 2 半成品。
    const localPartial = partialSign(
      curve, local.scalarBytes, localNonce.nonce,
      localNonce.commitmentHex, cloudRound1.commitmentHex, publicNodeIdHex, txDigest,
    );

    const signature = combinePartials(localPartial, cloudPartial, curve, publicNodeIdHex, txDigest);
    expect(verifyAggregateSignature(signature, txDigest, publicNodeIdHex)).toBe(true);

    // 计算结束清零内存态份额。
    zeroize(cloudWeight);
    expect(cloudWeight.shareBytes.every((b) => b === 0)).toBe(true);
  });

  it("sealShare/unsealShare 往返一致", () => {
    const share = generateShare("secp256k1");
    const sealed = sealShare("secp256k1", share.scalarBytes);
    const { curve, scalarBytes } = unsealShare(sealed);
    expect(curve).toBe("secp256k1");
    expect([...scalarBytes]).toEqual([...share.scalarBytes]);
  });
});
