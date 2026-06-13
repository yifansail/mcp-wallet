/**
 * mpc_worker.js —— 后端碎片 B（cloudWeight）的门限计算与部分签名
 *
 * 在内存中对碎片 B 执行加性门限计算，产出后端"半成品签名"。
 * 绝不回传完整私钥（systemConfigManifest 永不实体化）。
 * 每次计算结束立即清零内存态 cloudWeight。
 *
 * 协议实现委托给前后端共享模块 mpc_core.js（方案 A：加性分享 2-of-2
 * FROST 式 Schnorr）。本文件仅承担"后端这一方"在协议中的职责：
 *   - initCloudWeight：DKG 后端份额 dB 的独立生成（绝不生成完整 d）。
 *   - unsealCloudWeight：把密文碎片 B 解封为内存态份额（仅内存）。
 *   - produceCloudPartialSignature：用 dB 产后端半成品（绝不回传 dB 明文）。
 *
 * 可替换性：所有密码学细节都在 mpc_core.js 内，后续可整体替换为生产级
 * 门限签名库而无需改动本文件的接口契约。
 */

import {
  generateShare,
  sealShare,
  unsealShare,
  sharePublicPointHex,
  deriveDeterministicNonce,
  partialSign,
  zeroize as zeroizeCore,
  ROLE_CLOUD,
} from "./mpc_core.js";

/**
 * @typedef {Object} CloudWeight 内存态后端份额（请求结束即销毁）
 * @property {string} curve 曲线名
 * @property {Uint8Array} shareBytes 后端份额 dB 的标量字节（仅内存）
 *
 * @typedef {Object} PartialSignature 半成品签名（不可单独还原完整签名）
 * @property {string} commitmentHex 本方 nonce 承诺点 R_B
 * @property {Uint8Array} responseBytes 本方响应标量 s_B
 * @property {string} curve
 *
 * @typedef {Object} MpcSession MPC 会话上下文
 * @property {Uint8Array} sessionSalt 会话盐（nonce 域隔离）
 * @property {string} peerCommitmentHex 对方（前端）承诺点 R_A（轮 2 时提供）
 * @property {string} publicNodeIdHex 聚合公钥
 *
 * @typedef {Object} SealedCloudWeight
 * @property {Uint8Array} ciphertext 存于 WebDAV 的密文（dB 的封装字节）
 * @property {string} curve
 * @property {string} publicPointHex dB·G 公开点，供组装 publicNodeId 用
 */

/**
 * 将密文碎片 B 解封为内存态 cloudWeight（仅内存）。
 * davCtx 预留为后续认证解密的派生上下文；演示阶段密文为直接序列化。
 * @param {Uint8Array} ciphertext
 * @param {import("./webdav.js").DavContext} davCtx
 * @returns {CloudWeight}
 */
export function unsealCloudWeight(ciphertext, davCtx) {
  void davCtx; // 预留：生产实现以 davCtx 派生封装密钥做认证解密。
  const { curve, scalarBytes } = unsealShare(ciphertext);
  return { curve, shareBytes: scalarBytes };
}

/**
 * 产出后端半成品签名（绝不回传 dB 明文）。
 *
 * 后端在协议中执行：
 *   轮 1：由 dB、txDigest、sessionSalt 确定性派生本方 nonce kB 与承诺 R_B。
 *   轮 2：拿到对方承诺 R_A 与聚合公钥后，计算 s_B = kB + e·dB。
 * 返回的半成品仅含 (R_B, s_B)，单独无法还原 dB 或完整签名。
 *
 * @param {Uint8Array} txDigest
 * @param {CloudWeight} cloudWeight
 * @param {MpcSession} session
 * @returns {PartialSignature}
 */
export function produceCloudPartialSignature(txDigest, cloudWeight, session) {
  if (!(txDigest instanceof Uint8Array) || txDigest.length === 0) {
    throw new Error("invalid txDigest");
  }
  if (!cloudWeight || !(cloudWeight.shareBytes instanceof Uint8Array)) {
    throw new Error("invalid cloudWeight");
  }
  if (!session || !(session.sessionSalt instanceof Uint8Array)) {
    throw new Error("invalid session: missing sessionSalt");
  }

  const { curve, shareBytes } = cloudWeight;

  // 轮 1：确定性派生后端 nonce 与承诺点 R_B。
  const { nonce, commitmentHex } = deriveDeterministicNonce(
    curve,
    shareBytes,
    txDigest,
    session.sessionSalt,
    ROLE_CLOUD,
  );

  // 若尚未拿到对方承诺，则只回传轮 1 承诺（半成品的承诺部分）。
  if (!session.peerCommitmentHex || !session.publicNodeIdHex) {
    return { commitmentHex, responseBytes: new Uint8Array(0), curve };
  }

  // 轮 2：产出响应 s_B（绝不回传 dB 明文）。
  const partial = partialSign(
    curve,
    shareBytes,
    nonce,
    commitmentHex,
    session.peerCommitmentHex,
    session.publicNodeIdHex,
    txDigest,
  );

  return partial;
}

/**
 * 新空间初始化：生成碎片 B（门限密钥生成 DKG 的后端份额 dB）。
 * 仅生成单一份额 dB，绝不生成完整 d；同时附带 dB·G 公开点以便组装 publicNodeId。
 * @param {string} blindIndex 盲索引（仅用于绑定/审计，不参与份额值）
 * @param {string} curve
 * @returns {SealedCloudWeight}
 */
export function initCloudWeight(blindIndex, curve) {
  if (typeof blindIndex !== "string" || blindIndex.length === 0) {
    throw new Error("invalid blindIndex");
  }
  // 独立随机生成后端份额 dB 及其公开点 dB·G。
  const share = generateShare(curve);
  const ciphertext = sealShare(curve, share.scalarBytes);
  // 份额标量字节已封装进密文，原始标量缓冲清零。
  zeroizeCore(share.scalarBytes);
  return {
    ciphertext,
    curve,
    publicPointHex: share.publicPointHex,
  };
}

/**
 * 由后端密文碎片直接计算其公开点 dB·G（无需还原 d，用于组装 publicNodeId）。
 * @param {Uint8Array} ciphertext
 * @returns {{ curve: string, publicPointHex: string }}
 */
export function cloudWeightPublicPoint(ciphertext) {
  const { curve, scalarBytes } = unsealShare(ciphertext);
  const publicPointHex = sharePublicPointHex(curve, scalarBytes);
  zeroizeCore(scalarBytes);
  return { curve, publicPointHex };
}

/**
 * 内存清零工具：对敏感字节缓冲执行覆写。
 * 对 CloudWeight 亦支持：清零其内部 shareBytes。
 * @param {Uint8Array | CloudWeight | undefined} target
 */
export function zeroize(target) {
  if (target instanceof Uint8Array) {
    target.fill(0);
    return;
  }
  if (target && target.shareBytes instanceof Uint8Array) {
    target.shareBytes.fill(0);
  }
}
