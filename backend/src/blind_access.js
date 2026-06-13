/**
 * blind_access.js —— “以登代创”盲创建逻辑（设计算法 3 · blindCreateOrLogin）
 *
 * 职责：在进入正常登录签名流程之前，先探测目标空间对应的伪装碎片文件
 * （font_core_*.dat）是否已存在于 WebDAV：
 *   1. 已存在（非 NOT_FOUND）           → 返回 Existing，交由上层进入正常登录签名流程。
 *   2. 不存在（NOT_FOUND，对应远端 404）→ 询问用户“是否作为新配置初始化”。
 *      2a. 用户确认 → 通过门限密钥生成（DKG）仅生成后端份额 dB，并上传碎片 B，
 *                     返回 InitializedNew（绝不在单点生成明文完整 systemConfigManifest）。
 *      2b. 用户拒绝 → 返回 Declined，不创建任何文件。
 *
 * 无状态铁律：本模块不持有任何长期状态，davCtx 由调用方临时传入；
 * 仅在内存中编排 download / initCloudWeight / upload 三个动作。
 *
 * 可测试性：所有外部副作用均通过 deps 注入，便于在 node 环境下用桩替换：
 *   - deps.confirmDecision：用户是否初始化的回调（返回 boolean 或 Promise<boolean>）。
 *   - deps.fetchImpl：透传给 webdav 的 fetch 实现（默认走 davCtx.fetchImpl / globalThis.fetch）。
 */

import { download, upload, cloudObjectPath, NOT_FOUND } from "./webdav.js";
import { initCloudWeight } from "./mpc_worker.js";

/**
 * 访问结果枚举（全部使用中性、伪装化命名）。
 * @readonly
 */
export const ACCESS_RESULT = Object.freeze({
  // 目标碎片已存在 → 进入正常登录签名流程。
  EXISTING: "Existing",
  // 目标碎片缺失且用户确认 → 已完成新空间初始化（仅生成后端份额并上传）。
  INITIALIZED_NEW: "InitializedNew",
  // 目标碎片缺失但用户拒绝 → 未创建任何文件。
  DECLINED: "Declined",
});

/**
 * “以登代创”盲创建逻辑（设计算法 3）。
 *
 * @param {string} blindIndex 盲哈希派生的混淆文件名片段
 * @param {import("./webdav.js").DavContext} davCtx 强制 HTTPS 的远端临时上下文
 * @param {"secp256k1"|"ed25519"|"schnorr"} curve 目标曲线（决定伪装算法标签）
 * @param {{
 *   confirmDecision?: () => (boolean | Promise<boolean>),
 *   fetchImpl?: Function
 * }} [deps] 可注入依赖（测试用）
 * @returns {Promise<{ result: string, publicPointHex?: string }>}
 */
export async function blindCreateOrLogin(blindIndex, davCtx, curve, deps = {}) {
  // 拼接伪装路径（含曲线合法性与 blindIndex 非空校验，交由 cloudObjectPath 抛错）。
  const objectPath = cloudObjectPath(curve, blindIndex);

  // 透传 fetch 实现给 webdav 客户端（测试经由 deps.fetchImpl 注入桩）。
  const webdavDeps = deps.fetchImpl ? { fetchImpl: deps.fetchImpl } : undefined;

  // 步骤 1：探测目标碎片是否已存在。
  const sealed = await download(davCtx, objectPath, webdavDeps);

  // 步骤 2：文件存在（非 NOT_FOUND）→ 进入正常登录签名流程。
  if (sealed !== NOT_FOUND) {
    return { result: ACCESS_RESULT.EXISTING };
  }

  // 步骤 3：文件不存在 → 询问用户“是否作为新配置初始化”。
  const confirmDecision = deps.confirmDecision;
  const decision =
    typeof confirmDecision === "function" ? await confirmDecision() : false;

  // 步骤 3b：用户拒绝 → 返回主界面，不创建任何文件（不触发 upload）。
  if (!decision) {
    return { result: ACCESS_RESULT.DECLINED };
  }

  // 步骤 3a：用户确认 → 仅生成后端份额 dB（绝不在单点生成完整私钥），并上传碎片 B。
  const sealedCloudWeight = initCloudWeight(blindIndex, curve);
  await upload(davCtx, objectPath, sealedCloudWeight.ciphertext, webdavDeps);

  return {
    result: ACCESS_RESULT.INITIALIZED_NEW,
    // 仅回传后端份额公开点，供上层组装 publicNodeId；绝不回传份额明文。
    publicPointHex: sealedCloudWeight.publicPointHex,
  };
}
