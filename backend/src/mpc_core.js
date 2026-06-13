/**
 * mpc_core.js —— 前后端共享的 MPC 协议核心（加性分享 2-of-2 门限签名）
 *
 * ─────────────────────────────────────────────────────────────────────────
 * 方案说明（演示/教学级，务必阅读其密码学局限）
 * ─────────────────────────────────────────────────────────────────────────
 * 本模块实现"方案 A：加性份额分享（additive sharing）"之上的
 * FROST 式两轮加性 Schnorr 签名，目标是得到一个【结构正确、可跑通、能被
 * publicNodeId 验证、严格遵守零拼接铁律】的 2-of-2 门限签名骨架。
 *
 * 数学定义（systemConfigManifest 永不实体化）：
 *   - 抽象完整标量 d（即 systemConfigManifest）在概念上 = (dA + dB) mod n。
 *     其中 dA = localWeight 份额（前端持有），dB = cloudWeight 份额（后端持有）。
 *   - 关键不变式：实际系统中【绝不在任何单点同时持有 dA 与 dB】。
 *     DKG 时双方各自独立随机生成自己的份额；签名时各自只用自己的份额产半成品；
 *     combine 时利用加法同态把两个半成品聚合为合法签名，全程不还原 d。
 *   - 公钥 publicNodeId = d·G = dA·G + dB·G，可由双方公开各自份额的点
 *     （dA·G、dB·G）相加得到，无需还原 d。
 *
 * 两轮加性 Schnorr 协议（对 secp256k1 与 ed25519 群均成立）：
 *   标准 Schnorr：nonce k 随机，R = k·G，e = H(R ‖ P ‖ m)，s = k + e·d (mod n)，
 *   签名 = (R, s)，验证 s·G == R + e·P。
 *   加性分享下令 k = kA + kB、d = dA + dB：
 *     轮 1（承诺）：双方各生成 nonce kA/kB，公开承诺点 RA = kA·G、RB = kB·G。
 *     轮 2（响应）：双方拿到聚合 R = RA + RB 后，计算 e，各自产出
 *        sA = kA + e·dA、sB = kB + e·dB。
 *     combine：s = sA + sB = (kA+kB) + e·(dA+dB) = k + e·d。
 *     于是 (R, s) 是一个【标准、可被 publicNodeId 验证】的 Schnorr 签名。
 *
 * 局限与可替换性（重要）：
 *   1. 本实现是【加性 Schnorr】，而非生产级门限 ECDSA（如 GG20/DKLs）。
 *      对 secp256k1，链上 ECDSA 与此处 Schnorr 验证算法不同；本骨架用我们
 *      自有的 Schnorr 验证（verifyAggregateSignature）来证明"combine 结果
 *      可被 publicNodeId 验证"，不直接产出 ETH/BTC 的 ECDSA 链上签名。
 *   2. nonce 采用确定性派生（含每会话随机 sessionSalt），仅为骨架演示；
 *      生产环境需要更严谨的 nonce 承诺/防重用与恶意安全证明。
 *   3. 标量约简（hash mod n）存在可忽略偏置；演示足够，生产需用规约采样。
 *   设计上把 MPC 引擎收敛到本模块的纯函数接口，便于后续整体替换为生产级库。
 *
 * 伪装命名遵循 AGENTS.md 第 4 节：份额=weight、公钥=publicNodeId、
 * 抽象私钥=systemConfigManifest（永不实体化）。
 */

import { secp256k1 } from "@noble/curves/secp256k1";
import { ed25519 } from "@noble/curves/ed25519";
import { bytesToNumberBE, numberToBytesBE } from "@noble/curves/utils";
import { sha512 } from "@noble/hashes/sha2";
import {
  concatBytes,
  randomBytes,
  utf8ToBytes,
} from "@noble/hashes/utils";

/** 角色标签（仅用于确定性 nonce 域分离，不含任何敏感语义）。 */
export const ROLE_LOCAL = "local_share_round";
export const ROLE_CLOUD = "cloud_share_round";

/**
 * 曲线上下文注册表：把不同曲线抽象为统一的群运算接口。
 * engine.Point 提供点运算；CURVE.n 为群阶；fieldBytes 为标量字节长度。
 */
const CURVE_CONTEXTS = Object.freeze({
  secp256k1: { engine: secp256k1, tag: 1 },
  ed25519: { engine: ed25519, tag: 2 },
  // schnorr 预留：未来扩展专用多签曲线时接入。
});

/** 序列化 tag -> 曲线名 反查表。 */
const TAG_TO_CURVE = Object.freeze({ 1: "secp256k1", 2: "ed25519" });

/**
 * 取曲线上下文（含群阶 order、Point 类、标量字节长度）。
 * @param {"secp256k1"|"ed25519"} curve
 */
export function getCurveContext(curve) {
  const ctx = CURVE_CONTEXTS[curve];
  if (!ctx) {
    throw new Error(`unsupported curve: ${String(curve)}`);
  }
  const order = ctx.engine.CURVE.n;
  return {
    name: curve,
    tag: ctx.tag,
    engine: ctx.engine,
    Point: ctx.engine.Point,
    order,
    fieldBytes: ctx.engine.CURVE.nByteLength ?? 32,
  };
}

/** 标量取模到 [0, n)。 */
function modOrder(value, order) {
  const r = value % order;
  return r >= 0n ? r : r + order;
}

/** 由字节解析标量并约简到群阶（兼容存储份额与哈希输出）。 */
function scalarFromBytes(ctx, bytes) {
  return modOrder(bytesToNumberBE(bytes), ctx.order);
}

/** 群上"点乘标量"，对 0 标量返回单位元（规避 noble 对 0 的拒绝）。 */
function pointMul(point, scalar) {
  if (scalar === 0n) {
    // 单位元：P + (-P)。noble 无公开 ZERO 静态量，用减法构造。
    return point.subtract(point);
  }
  return point.multiplyUnsafe(scalar);
}

/**
 * 生成一个独立随机份额（DKG 的某一方份额，例如 dB）。
 * 绝不生成完整 d：本函数只产出单一份额标量及其公开点 share·G。
 * @param {"secp256k1"|"ed25519"} curve
 * @returns {{ scalarBytes: Uint8Array, publicPointHex: string, curve: string }}
 */
export function generateShare(curve) {
  const ctx = getCurveContext(curve);
  // 多取若干字节再约简，降低取模偏置；确保落在 [1, n)。
  let scalar = 0n;
  while (scalar === 0n) {
    const raw = randomBytes(ctx.fieldBytes + 16);
    scalar = modOrder(bytesToNumberBE(raw), ctx.order);
  }
  const scalarBytes = numberToBytesBE(scalar, ctx.fieldBytes);
  const publicPointHex = ctx.Point.BASE.multiply(scalar).toHex();
  return { scalarBytes, publicPointHex, curve };
}

/**
 * 由份额标量字节计算其公开点 share·G 的 hex。
 * @param {"secp256k1"|"ed25519"} curve
 * @param {Uint8Array} scalarBytes
 * @returns {string}
 */
export function sharePublicPointHex(curve, scalarBytes) {
  const ctx = getCurveContext(curve);
  const scalar = scalarFromBytes(ctx, scalarBytes);
  return ctx.Point.BASE.multiply(scalar).toHex();
}

/**
 * 由双方公开份额点组装 publicNodeId = dA·G + dB·G（无需还原 d）。
 * @param {"secp256k1"|"ed25519"} curve
 * @param {string} localPointHex dA·G
 * @param {string} cloudPointHex dB·G
 * @returns {string} publicNodeId（压缩点 hex）
 */
export function combinePublicNodeId(curve, localPointHex, cloudPointHex) {
  const ctx = getCurveContext(curve);
  const a = ctx.Point.fromHex(localPointHex);
  const b = ctx.Point.fromHex(cloudPointHex);
  return a.add(b).toHex();
}

/**
 * 生成一次签名会话的随机盐值，用于确定性 nonce 的会话级隔离（防跨会话重用）。
 * @returns {Uint8Array}
 */
export function freshSessionSalt() {
  return randomBytes(32);
}

/**
 * 确定性派生本方 nonce 及其承诺点（轮 1）。
 * nonce 仅为本方临时秘密，绝不写入共享会话，更不外泄。
 * @param {"secp256k1"|"ed25519"} curve
 * @param {Uint8Array} shareBytes 本方份额（dA 或 dB）
 * @param {Uint8Array} txDigest 待签摘要
 * @param {Uint8Array} sessionSalt 会话盐
 * @param {string} roleTag ROLE_LOCAL / ROLE_CLOUD（域分离）
 * @returns {{ nonce: bigint, commitmentHex: string }}
 */
export function deriveDeterministicNonce(curve, shareBytes, txDigest, sessionSalt, roleTag) {
  const ctx = getCurveContext(curve);
  const material = concatBytes(shareBytes, txDigest, sessionSalt, utf8ToBytes(roleTag));
  let nonce = modOrder(bytesToNumberBE(sha512(material)), ctx.order);
  if (nonce === 0n) {
    nonce = 1n; // 极小概率兜底，避免零 nonce。
  }
  const commitmentHex = ctx.Point.BASE.multiply(nonce).toHex();
  return { nonce, commitmentHex };
}

/** 计算挑战 e = H(R ‖ publicNodeId ‖ txDigest) mod n。 */
function computeChallenge(ctx, aggregateNonceHex, publicNodeIdHex, txDigest) {
  const rBytes = ctx.Point.fromHex(aggregateNonceHex).toBytes();
  const pBytes = ctx.Point.fromHex(publicNodeIdHex).toBytes();
  return modOrder(bytesToNumberBE(sha512(concatBytes(rBytes, pBytes, txDigest))), ctx.order);
}

/**
 * 产出本方半成品响应（轮 2）：s_i = k_i + e·d_i (mod n)。
 * 返回值仅含本方承诺点与响应标量字节，单独无法还原 d_i 或完整签名。
 * @param {"secp256k1"|"ed25519"} curve
 * @param {Uint8Array} shareBytes 本方份额
 * @param {bigint} nonce 本方 nonce（来自 deriveDeterministicNonce）
 * @param {string} ownCommitmentHex 本方承诺点
 * @param {string} peerCommitmentHex 对方承诺点
 * @param {string} publicNodeIdHex 聚合公钥
 * @param {Uint8Array} txDigest 待签摘要
 * @returns {{ commitmentHex: string, responseBytes: Uint8Array, curve: string }}
 */
export function partialSign(
  curve,
  shareBytes,
  nonce,
  ownCommitmentHex,
  peerCommitmentHex,
  publicNodeIdHex,
  txDigest,
) {
  const ctx = getCurveContext(curve);
  const own = ctx.Point.fromHex(ownCommitmentHex);
  const peer = ctx.Point.fromHex(peerCommitmentHex);
  const aggregateNonceHex = own.add(peer).toHex();
  const e = computeChallenge(ctx, aggregateNonceHex, publicNodeIdHex, txDigest);
  const d = scalarFromBytes(ctx, shareBytes);
  const s = modOrder(nonce + e * d, ctx.order);
  return {
    commitmentHex: ownCommitmentHex,
    responseBytes: numberToBytesBE(s, ctx.fieldBytes),
    curve,
  };
}

/**
 * 融合双方半成品为最终合法签名，并断言可被 publicNodeId 验证。
 * 关键：此处只对【半成品】做加法聚合，绝不拼接 systemConfigManifest。
 * @param {{commitmentHex:string, responseBytes:Uint8Array}} localPartial
 * @param {{commitmentHex:string, responseBytes:Uint8Array}} cloudPartial
 * @param {"secp256k1"|"ed25519"} curve
 * @param {string} publicNodeIdHex
 * @param {Uint8Array} txDigest
 * @returns {{ aggregateNonceHex: string, responseBytes: Uint8Array, curve: string }}
 */
export function combinePartials(localPartial, cloudPartial, curve, publicNodeIdHex, txDigest) {
  const ctx = getCurveContext(curve);
  const ra = ctx.Point.fromHex(localPartial.commitmentHex);
  const rb = ctx.Point.fromHex(cloudPartial.commitmentHex);
  const aggregateNonceHex = ra.add(rb).toHex();
  const sa = scalarFromBytes(ctx, localPartial.responseBytes);
  const sb = scalarFromBytes(ctx, cloudPartial.responseBytes);
  const s = modOrder(sa + sb, ctx.order);
  const signature = {
    aggregateNonceHex,
    responseBytes: numberToBytesBE(s, ctx.fieldBytes),
    curve,
  };
  if (!verifyAggregateSignature(signature, txDigest, publicNodeIdHex)) {
    throw new Error("combine_failed: aggregate signature did not verify");
  }
  return signature;
}

/**
 * 验证聚合签名：s·G == R + e·publicNodeId（标准 Schnorr 验证）。
 * @param {{aggregateNonceHex:string, responseBytes:Uint8Array, curve:string}} signature
 * @param {Uint8Array} txDigest
 * @param {string} publicNodeIdHex
 * @returns {boolean}
 */
export function verifyAggregateSignature(signature, txDigest, publicNodeIdHex) {
  const ctx = getCurveContext(signature.curve);
  const R = ctx.Point.fromHex(signature.aggregateNonceHex);
  const P = ctx.Point.fromHex(publicNodeIdHex);
  const s = scalarFromBytes(ctx, signature.responseBytes);
  const e = computeChallenge(ctx, signature.aggregateNonceHex, publicNodeIdHex, txDigest);
  const lhs = pointMul(ctx.Point.BASE, s);
  const rhs = R.add(pointMul(P, e));
  return lhs.equals(rhs);
}

/**
 * 将份额封装为可持久化的密文字节（演示阶段直接序列化：[tag][scalarBytes]）。
 * 真实实现应以 davCtx 派生的封装密钥做认证加密；此处保留可替换边界。
 * @param {"secp256k1"|"ed25519"} curve
 * @param {Uint8Array} scalarBytes
 * @returns {Uint8Array}
 */
export function sealShare(curve, scalarBytes) {
  const ctx = getCurveContext(curve);
  const out = new Uint8Array(1 + scalarBytes.length);
  out[0] = ctx.tag;
  out.set(scalarBytes, 1);
  return out;
}

/**
 * 解封份额密文为 { curve, scalarBytes }（仅内存）。
 * @param {Uint8Array} ciphertext
 * @returns {{ curve: string, scalarBytes: Uint8Array }}
 */
export function unsealShare(ciphertext) {
  if (!(ciphertext instanceof Uint8Array) || ciphertext.length < 2) {
    throw new Error("invalid sealed share: malformed ciphertext");
  }
  const curve = TAG_TO_CURVE[ciphertext[0]];
  if (!curve) {
    throw new Error(`invalid sealed share: unknown curve tag ${ciphertext[0]}`);
  }
  // 复制出标量字节（与底层密文缓冲解耦，便于独立清零）。
  const scalarBytes = ciphertext.slice(1);
  return { curve, scalarBytes };
}

/**
 * 内存清零工具：对敏感字节缓冲执行覆写。
 * @param {Uint8Array | undefined} buf
 */
export function zeroize(buf) {
  if (buf instanceof Uint8Array) {
    buf.fill(0);
  }
}
