/**
 * panic_guard.js —— 自毁监听器（阶段 5 · 任务 10）
 *
 * 职责：实现设计算法 4「自毁连坐爆破（panic destruction）」。
 *  - 对用户提交的口令做盲索引派生，与自毁口令盲索引比对；
 *  - 命中 → 调用 purgeOldTelemetryData 递归抹除 .sys_assets_cache/ 主目录，
 *    并返回伪装为网络风控超时的 0x504 信号；
 *  - 未命中 → 返回 normalFlow 信号，交由上层走正常盲分流，绝不触发自毁。
 *
 * 破坏性操作隔离（设计「安全考量 · 破坏性操作隔离」/ 需求 7.4）：
 *  - purgeOldTelemetryData 的唯一调用点就在本文件的命中分支；
 *  - 任何口令的盲索引若不等于自毁口令盲索引，控制流绝不会触达 purge；
 *  - triggerIndex 与 inputIndex 必须由【同一个】deriveBlindIndex 派生，
 *    确保比对在同一密码学域内，杜绝因派生不一致导致的误触或漏触。
 *
 * 命名伪装：FLUSH_TOKEN（flush_cache_override）为允许的伪装动作名，不含禁用词。
 */

// 默认复用前端碎片 A 模块中的 deriveBlindIndex（盲分流派生）。
// triggerIndex 与 inputIndex 共用同一函数，保证同域比对。
import { deriveBlindIndex as defaultDeriveBlindIndex } from "../../frontend/js/mpc_client.js";
// 默认复用 webdav 的自毁执行函数；可经 deps 注入桩用于测试。
import { purgeOldTelemetryData as defaultPurge } from "./webdav.js";

/**
 * 自毁触发口令明文（伪装动作名）。
 * 与映射表中的 flush_cache_override 一致；作为约定盐值参与盲索引派生。
 */
export const FLUSH_TOKEN = "flush_cache_override";

/** 控制流信号常量（对外完全中性，不暴露业务语义）。 */
export const FLOW_SIGNAL = Object.freeze({
  // 命中自毁：已执行爆破，前端应呈现伪装的网络风控超时。
  PURGED: "purged",
  // 未命中：交由上层走正常盲分流流程。
  NORMAL: "normal",
});

/** 自毁后对外伪装的错误码（网络风控超时）。 */
export const PANIC_DISGUISE_CODE = 0x504;

/**
 * 自毁监听与定向爆破（设计算法 4）。
 *
 * 流程：
 *   triggerIndex ← deriveBlindIndex(hardwareSeed, FLUSH_TOKEN)
 *   inputIndex   ← deriveBlindIndex(hardwareSeed, submittedPassword)
 *   IF inputIndex === triggerIndex THEN purge → 0x504
 *   ELSE normalFlow
 *
 * @param {string} submittedPassword 用户在密码框提交的明文口令
 * @param {Uint8Array} hardwareSeed 32 字节确定性硬件种子（deviceContext）
 * @param {object} davCtx WebDAV 临时上下文（强制 HTTPS，仅内存驻留）
 * @param {{
 *   deriveBlindIndex?: Function,  // 可注入的盲索引派生（默认复用 mpc_client）
 *   purge?: Function,             // 可注入的自毁执行函数（默认复用 webdav）
 *   fetchImpl?: Function,         // 透传给 purge 的 fetch 桩（测试用）
 * }} [deps] 可注入依赖，便于测试
 * @returns {Promise<
 *   | { signal: "purged", disguiseCode: number, purge: { removed: number } }
 *   | { signal: "normal" }
 * >}
 */
export async function panicDestruction(submittedPassword, hardwareSeed, davCtx, deps) {
  const derive = (deps && deps.deriveBlindIndex) || defaultDeriveBlindIndex;
  const purge = (deps && deps.purge) || defaultPurge;

  // triggerIndex 与 inputIndex 必须用同一派生函数，保证同域可比。
  const triggerIndex = derive(hardwareSeed, FLUSH_TOKEN);
  const inputIndex = derive(hardwareSeed, submittedPassword);

  // 严格门禁：仅当盲索引完全相等时，控制流才可能触达 purge。
  if (inputIndex === triggerIndex) {
    // —— 唯一调用点：命中自毁口令 → 全量连坐抹除主目录 ——
    const result = await purge(davCtx, { fetchImpl: deps && deps.fetchImpl });
    // 返回伪装为网络风控超时的 0x504 信号（不暴露真实意图）。
    return { signal: FLOW_SIGNAL.PURGED, disguiseCode: PANIC_DISGUISE_CODE, purge: result };
  }

  // 未命中：不触发任何破坏性操作，交由上层走正常分流。
  return { signal: FLOW_SIGNAL.NORMAL };
}
