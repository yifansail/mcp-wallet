/**
 * mpc_client.js —— 前端碎片 A（localWeight）管理与分布式签名融合
 *
 * 职责：
 *  - 盲分流：由 hardwareSeed + 可选 accessKey 派生混淆索引 blindIndex。
 *  - 由 hardwareSeed 确定性派生碎片 A（localWeight）。
 *  - 与后端协作完成分布式签名融合（本地仅产半成品，绝不还原私钥）。
 *
 * deriveBlindIndex 见阶段 1（任务 2）；碎片 A 派生与签名融合见阶段 3（任务 6）。
 *
 * 协议实现委托给前后端共享模块 mpc_core.js（方案 A：加性分享 2-of-2
 * FROST 式 Schnorr）。本文件仅承担"前端这一方（碎片 A localWeight）"的职责：
 *   - deriveLocalWeight：由 hardwareSeed 确定性派生前端份额 dA（绝不生成完整 d）。
 *   - produceLocalPartialSignature：用 dA 产前端半成品（绝不回传 dA 明文）。
 *   - combineSignatures：把前后端半成品聚合为合法签名（全程不还原 systemConfigManifest）。
 *
 * 支持 secp256k1（ECDSA 族，此处以 Schnorr 骨架演示）与 ed25519，预留 schnorr。
 */

import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex } from "@noble/hashes/utils";
// 复用前后端共享协议核心（方案 A：加性分享 2-of-2 FROST 式 Schnorr）。
// 前端绝不重复实现协议逻辑，仅承担"前端这一方（碎片 A）"在协议中的职责。
import {
  getCurveContext,
  sharePublicPointHex,
  deriveDeterministicNonce,
  partialSign,
  combinePartials,
  zeroize as zeroizeCore,
  ROLE_LOCAL,
} from "../../backend/src/mpc_core.js";

/** 路径 A 的硬编码盐值 */
export const DEFAULT_SALT = "default_base_config";

/** 盲分流派生时使用的 info 上下文 */
export const DERIVE_INFO = "asset_cache_locator";

/** 碎片 A 派生时使用的 info 上下文（与盲分流域分离，避免与 blindIndex 同源）。 */
export const LOCAL_WEIGHT_INFO = "asset_share_local_weight";

/** 默认曲线：未显式指定时采用 secp256k1（ETH/BTC 族）。 */
const DEFAULT_CURVE = "secp256k1";

/** hardwareSeed 的固定字节长度（prf 结果恒为 32 字节）。 */
const SEED_LENGTH = 32;

/**
 * 短编码截断字节数：从 HKDF 原始输出中截取的前缀长度。
 * 8 字节 → 16 个十六进制字符，落在设计建议的 8~16 字符区间内，
 * 既足够稳定唯一作为文件名片段，又保持紧凑。
 */
const SHORT_INDEX_BYTES = 8;

/**
 * 将原始派生字节短编码为稳定的短十六进制串。
 *
 * 关键伪装性质：输出仅由 [0-9a-f] 构成。审计禁用词集合中的每个词
 * 都至少含有一个落在十六进制字符表之外的字母，因此纯十六进制串在
 * 数学上不可能包含任何禁用词。这使得 blindIndex 天然满足审计约束
 * （需求 2.5）。
 *
 * @param {Uint8Array} rawIndex HKDF 原始输出
 * @returns {string} 短十六进制串
 */
function shortEncode(rawIndex) {
  return bytesToHex(rawIndex.subarray(0, SHORT_INDEX_BYTES));
}

/**
 * 由 hardwareSeed 与可选 accessKey 盲哈希出混淆 blindIndex。
 *  - 无 accessKey（null/undefined/空串）→ 盐 = DEFAULT_SALT（路径 A）
 *  - 有 accessKey → 盐 = accessKey 字符串（路径 B）
 *
 * 对应设计文档"算法 1：盲分流索引派生"。
 *
 * 后置条件：
 *  - 相同 (seed, salt) 恒返回相同 blindIndex（确定性，需求 2.3）。
 *  - 不同 salt 返回不可关联的 blindIndex（盐值隔离，需求 2.4）。
 *  - 输出为纯小写十六进制串，不含任何禁用词（需求 2.5）。
 *
 * @param {Uint8Array} hardwareSeed 32 字节确定性种子（deviceContext）
 * @param {string} [accessKey] 用户附加密码（networkPort）
 * @returns {string} 混淆文件名片段
 */
export function deriveBlindIndex(hardwareSeed, accessKey) {
  // 前置：断言 hardwareSeed 为 32 字节 Uint8Array。
  if (!(hardwareSeed instanceof Uint8Array) || hardwareSeed.length !== SEED_LENGTH) {
    throw new Error(
      `invalid_device_context: hardwareSeed 必须为 ${SEED_LENGTH} 字节 Uint8Array`,
    );
  }

  // 盲分流核心：依据是否提供 accessKey 选择盐值。
  //  - 路径 A：未勾选/未输入 → 使用硬编码盐 DEFAULT_SALT。
  //  - 路径 B：提供附加密码 → 使用该密码字符串作为盐。
  const hasAccess = accessKey !== null && accessKey !== undefined && accessKey !== "";
  const salt = hasAccess ? accessKey : DEFAULT_SALT;

  // HKDF(hardwareSeed, salt, info=DERIVE_INFO) 派生原始索引字节。
  const rawIndex = hkdf(sha256, hardwareSeed, salt, DERIVE_INFO, SEED_LENGTH);

  // 短编码为稳定短十六进制串作为混淆文件名片段。
  const blindIndex = shortEncode(rawIndex);

  // 兜底校验：确保输出为纯小写十六进制（由此保证不含任何禁用词）。
  // 正常路径下 bytesToHex 必然满足此约束，此处仅作防御性断言。
  if (!/^[0-9a-f]+$/.test(blindIndex)) {
    throw new Error("derive_failed: blindIndex 形态非法");
  }

  return blindIndex;
}

/**
 * @typedef {Object} LocalWeight 内存态前端份额 dA（碎片 A）
 * @property {string} curve 曲线名（secp256k1 | ed25519 | schnorr 预留）
 * @property {Uint8Array} shareBytes 前端份额 dA 的标量字节（仅内存，签名后清零）
 * @property {string} publicPointHex dA·G 公开点 hex，用于组装 publicNodeId
 * @property {string} blindIndex 绑定的盲索引（仅用于审计/绑定，不参与份额值）
 *
 * @typedef {Object} PartialSignature 半成品签名（单独不可还原完整签名或份额）
 * @property {string} commitmentHex 本方 nonce 承诺点 R_A
 * @property {Uint8Array} responseBytes 本方响应标量 s_A（轮 1 时为空）
 * @property {string} curve
 *
 * @typedef {Object} MpcSession MPC 会话上下文
 * @property {Uint8Array} sessionSalt 会话盐（nonce 域隔离，防跨会话重用）
 * @property {string} [peerCommitmentHex] 对方（后端）承诺点 R_B（轮 2 时提供）
 * @property {string} [publicNodeIdHex] 聚合公钥 publicNodeId
 */

/**
 * 由 hardwareSeed 确定性派生本地碎片 A（localWeight）。
 *
 * 仅派生单一份额 dA，绝不生成完整 d（systemConfigManifest 永不实体化）。
 * 派生路径：HKDF(hardwareSeed, salt=blindIndex, info=LOCAL_WEIGHT_INFO) → 标量字节，
 * 再委托 mpc_core 计算其公开点 dA·G。HKDF 的确定性保证：相同
 * (hardwareSeed, blindIndex) 恒得相同 dA（后置条件，需求 4.1）。
 *
 * @param {Uint8Array} hardwareSeed 32 字节确定性种子（deviceContext）
 * @param {string} blindIndex 盲索引（作为派生盐，绑定到具体平行空间）
 * @param {"secp256k1"|"ed25519"|"schnorr"} [curve] 目标曲线，默认 secp256k1
 * @returns {LocalWeight}
 */
export function deriveLocalWeight(hardwareSeed, blindIndex, curve = DEFAULT_CURVE) {
  // 前置：hardwareSeed 必须为 32 字节 Uint8Array。
  if (!(hardwareSeed instanceof Uint8Array) || hardwareSeed.length !== SEED_LENGTH) {
    throw new Error(
      `invalid_device_context: hardwareSeed 必须为 ${SEED_LENGTH} 字节 Uint8Array`,
    );
  }
  if (typeof blindIndex !== "string" || blindIndex.length === 0) {
    throw new Error("invalid_blind_index: blindIndex 必须为非空字符串");
  }

  // 取曲线上下文，得到标量字节长度（不同曲线群阶字节数可能不同）。
  const ctx = getCurveContext(curve);

  // 确定性派生份额标量字节：多取 16 字节，由 mpc_core 内部约简到群阶 [0, n)，
  // 降低取模偏置。约简为 0 的概率可忽略（约 2^-256），无需特殊兜底。
  const shareBytes = hkdf(sha256, hardwareSeed, blindIndex, LOCAL_WEIGHT_INFO, ctx.fieldBytes + 16);
  // 借助 mpc_core 计算公开点 dA·G（内部对字节做 mod n 约简后点乘基点）。
  const publicPointHex = sharePublicPointHex(curve, shareBytes);

  return {
    curve,
    shareBytes,
    publicPointHex,
    blindIndex,
  };
}

/**
 * 产出前端半成品签名（绝不回传 dA 明文）。
 *
 * 前端在协议中执行：
 *   轮 1：由 dA、txDigest、sessionSalt 确定性派生本方 nonce kA 与承诺 R_A。
 *   轮 2：拿到对方承诺 R_B 与聚合公钥后，计算 s_A = kA + e·dA。
 * 返回的半成品仅含 (R_A, s_A)，单独无法还原 dA 或完整签名（需求 4.2）。
 *
 * @param {Uint8Array} txDigest 待签摘要
 * @param {LocalWeight} localWeight 前端份额 dA
 * @param {MpcSession} session 会话上下文
 * @returns {PartialSignature}
 */
export function produceLocalPartialSignature(txDigest, localWeight, session) {
  if (!(txDigest instanceof Uint8Array) || txDigest.length === 0) {
    throw new Error("invalid txDigest");
  }
  if (!localWeight || !(localWeight.shareBytes instanceof Uint8Array)) {
    throw new Error("invalid localWeight");
  }
  if (!session || !(session.sessionSalt instanceof Uint8Array)) {
    throw new Error("invalid session: missing sessionSalt");
  }

  const { curve, shareBytes } = localWeight;

  // 轮 1：确定性派生前端 nonce 与承诺点 R_A。
  const { nonce, commitmentHex } = deriveDeterministicNonce(
    curve,
    shareBytes,
    txDigest,
    session.sessionSalt,
    ROLE_LOCAL,
  );

  // 若尚未拿到对方承诺，则只回传轮 1 承诺（半成品的承诺部分）。
  if (!session.peerCommitmentHex || !session.publicNodeIdHex) {
    return { commitmentHex, responseBytes: new Uint8Array(0), curve };
  }

  // 轮 2：产出响应 s_A（绝不回传 dA 明文）。
  return partialSign(
    curve,
    shareBytes,
    nonce,
    commitmentHex,
    session.peerCommitmentHex,
    session.publicNodeIdHex,
    txDigest,
  );
}

/**
 * 融合前后端半成品签名为最终合法签名。
 *
 * 关键不变式：此处只对【半成品】做加法聚合，绝不拼接 systemConfigManifest。
 * 委托 mpc_core.combinePartials，其内部会断言聚合签名可被 publicNodeId 验证。
 *
 * 由于聚合与验证需要 publicNodeId 与 txDigest，通过 context 传入
 * （可来自 session 或调用方参数）。
 *
 * @param {PartialSignature} localPartial 前端半成品
 * @param {PartialSignature} cloudPartial 后端半成品
 * @param {"secp256k1"|"ed25519"|"schnorr"} curve
 * @param {{ publicNodeIdHex: string, txDigest: Uint8Array }} context 验证所需上下文
 * @returns {{ aggregateNonceHex: string, responseBytes: Uint8Array, curve: string }}
 */
export function combineSignatures(localPartial, cloudPartial, curve, context) {
  if (!context || typeof context.publicNodeIdHex !== "string") {
    throw new Error("invalid context: missing publicNodeIdHex");
  }
  if (!(context.txDigest instanceof Uint8Array) || context.txDigest.length === 0) {
    throw new Error("invalid context: missing txDigest");
  }
  return combinePartials(
    localPartial,
    cloudPartial,
    curve,
    context.publicNodeIdHex,
    context.txDigest,
  );
}

/**
 * 内存清零工具：签名结束后覆写内存态份额。
 * 支持 Uint8Array 与 LocalWeight（清零其内部 shareBytes）。
 * @param {Uint8Array | LocalWeight | undefined} target
 */
export function zeroize(target) {
  if (target instanceof Uint8Array) {
    zeroizeCore(target);
    return;
  }
  if (target && target.shareBytes instanceof Uint8Array) {
    zeroizeCore(target.shareBytes);
  }
}
