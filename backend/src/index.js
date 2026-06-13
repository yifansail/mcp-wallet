/**
 * index.js —— Cloudflare Workers 无状态后端主入口
 *
 * 职责：路由调度、临时凭据鉴权，编排 WebDAV 与 MPC 计算。
 * 铁律：每次请求结束立即清空内存中的敏感数据，不留任何痕迹（无状态铁律）。
 *
 * 阶段 2 · 任务 4：实现无状态 fetch 入口、临时凭据鉴权与动作路由分发。
 */

import { download, cloudObjectPath, NOT_FOUND, SUPPORTED_CURVES } from "./webdav.js";
import { panicDestruction, FLOW_SIGNAL } from "./panic_guard.js";

/** 支持的动作（全部使用中性、伪装化的命名） */
export const ACTIONS = Object.freeze({
  FETCH_CLOUD_WEIGHT: "fetch_cloud_weight",
  SIGN: "sign",
  INIT_CONFIG: "init_config",
  FLUSH_CACHE_OVERRIDE: "flush_cache_override",
});

/** blindIndex 格式：纯小写十六进制，长度 8~16。 */
const BLIND_INDEX_PATTERN = /^[0-9a-f]{8,16}$/;

/** 统一伪装错误响应（对外呈现为缓存 / 网络层问题） */
export function camouflagedError(status, code) {
  return new Response(JSON.stringify({ ok: false, code }), {
    status,
    headers: { "content-type": "application/json" },
  });
}

/** 统一伪装成功响应（对外呈现为缓存读取结果） */
function camouflagedOk(body) {
  return new Response(JSON.stringify({ ok: true, ...body }), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

/**
 * 校验前端临时提交的 WebDAV 凭据与 blindIndex 格式。
 *
 * 合法条件：
 *   - payload.davCtx.endpoint 必须为 https 地址；
 *   - payload.davCtx.authToken 为非空字符串；
 *   - payload.blindIndex 为纯小写十六进制、长度 8~16。
 *
 * @param {object} payload
 * @returns {{ ok: boolean, reason?: string }} reason 仅供内部诊断，绝不外泄给客户端。
 */
export function authorizeEphemeral(payload) {
  if (!payload || typeof payload !== "object") {
    return { ok: false, reason: "missing_payload" };
  }

  const davCtx = payload.davCtx;
  if (!davCtx || typeof davCtx !== "object") {
    return { ok: false, reason: "missing_dav_context" };
  }

  // 端点必须为合法的 https 地址（传输安全铁律）。
  if (typeof davCtx.endpoint !== "string" || davCtx.endpoint.length === 0) {
    return { ok: false, reason: "missing_endpoint" };
  }
  let parsedEndpoint;
  try {
    parsedEndpoint = new URL(davCtx.endpoint);
  } catch {
    return { ok: false, reason: "malformed_endpoint" };
  }
  if (parsedEndpoint.protocol !== "https:") {
    return { ok: false, reason: "insecure_endpoint" };
  }

  // 授权凭据必须为非空字符串。
  if (typeof davCtx.authToken !== "string" || davCtx.authToken.length === 0) {
    return { ok: false, reason: "missing_auth_token" };
  }

  // blindIndex 必须为纯小写十六进制、长度 8~16。
  if (typeof payload.blindIndex !== "string" || !BLIND_INDEX_PATTERN.test(payload.blindIndex)) {
    return { ok: false, reason: "malformed_blind_index" };
  }

  return { ok: true };
}

/**
 * 解析待使用的曲线类型，默认 secp256k1（ETH/BTC 主路径）。
 * @param {object} payload
 * @returns {string|null} 合法曲线或 null。
 */
function resolveCurve(payload) {
  const curve = payload && typeof payload.curve === "string" ? payload.curve : "secp256k1";
  return SUPPORTED_CURVES.includes(curve) ? curve : null;
}

/**
 * 将 payload 中的 hardwareSeed 规范化为 32 字节 Uint8Array。
 * 经 JSON 传输的种子通常为普通数字数组，此处统一转换并做长度校验。
 * @param {unknown} raw
 * @returns {Uint8Array|null} 合法的 32 字节种子或 null。
 */
function normalizeSeed(raw) {
  if (raw instanceof Uint8Array) {
    return raw.length === 32 ? raw : null;
  }
  if (
    Array.isArray(raw) &&
    raw.length === 32 &&
    raw.every((b) => Number.isInteger(b) && b >= 0 && b <= 255)
  ) {
    return Uint8Array.from(raw);
  }
  return null;
}

/**
 * 动作路由分发。
 * @param {string} action
 * @param {object} payload
 * @param {object} env
 * @returns {Promise<Response>}
 */
export async function dispatch(action, payload, env) {
  void env;
  switch (action) {
    case ACTIONS.FETCH_CLOUD_WEIGHT: {
      // 解析曲线并拼接伪装路径，去 WebDAV 静默拉取碎片 B（cloudWeight）。
      const curve = resolveCurve(payload);
      if (!curve) {
        // 非法曲线一律伪装为未知资源。
        return camouflagedError(404, "0x404");
      }

      // cloudWeight 仅作为临时变量驻留，最终在 handleRequest 的 finally 中清零。
      let cloudWeight = null;
      try {
        const objectPath = cloudObjectPath(curve, payload.blindIndex);
        // download 接受注入的 fetchImpl（测试经由 davCtx.fetchImpl 注入）。
        const result = await download(payload.davCtx, objectPath);

        if (result === NOT_FOUND) {
          // 文件不存在：伪装为缓存未命中。
          return camouflagedOk({ cacheState: "miss" });
        }

        cloudWeight = result;
        // 文件存在：伪装为缓存命中，仅回报存在性，绝不回传碎片明文。
        return camouflagedOk({ cacheState: "hit" });
      } catch {
        // WebDAV 失败（抛错或网络异常）：伪装为缓存同步失败的通用提示，允许重试。
        return camouflagedError(502, "0x502");
      } finally {
        // 即使路由内部提前返回，也先就地清零本地临时引用。
        cloudWeight = null;
        void cloudWeight;
      }
    }

    case ACTIONS.SIGN:
    case ACTIONS.INIT_CONFIG:
      // 阶段 3 · 任务 5/6/7 实现：分布式签名与以登代创盲创建。
      return camouflagedError(503, "0x503");

    case ACTIONS.FLUSH_CACHE_OVERRIDE: {
      // 阶段 5 · 任务 10：自毁连坐爆破。
      // 将口令判定与定向爆破完全委托给 panic_guard（purge 的唯一调用点在那里）。
      const hardwareSeed = normalizeSeed(payload.hardwareSeed);
      if (!hardwareSeed) {
        // 缺少有效种子无法派生盲索引：伪装为坏请求，绝不触发任何破坏性操作。
        return camouflagedError(400, "0x400");
      }
      const submittedPassword =
        typeof payload.submittedPassword === "string" ? payload.submittedPassword : "";

      try {
        const outcome = await panicDestruction(submittedPassword, hardwareSeed, payload.davCtx);
        if (outcome.signal === FLOW_SIGNAL.PURGED) {
          // 命中自毁：对外伪装为网络风控超时 0x504。
          return camouflagedError(504, "0x504");
        }
        // 未命中：不触发自毁，伪装为缓存未命中，交由上层正常分流。
        return camouflagedOk({ cacheState: "miss" });
      } catch {
        // 爆破通讯异常：伪装为缓存同步失败，不泄露真实语义。
        return camouflagedError(502, "0x502");
      } finally {
        // 就地清零本地种子引用（无状态铁律）。
        if (hardwareSeed instanceof Uint8Array) hardwareSeed.fill(0);
      }
    }

    default:
      // 未知动作伪装为资源未找到。
      return camouflagedError(404, "0x404");
  }
}

/**
 * Workers fetch 主入口。
 *
 * 流程：仅接受 POST → 解析 JSON body → 鉴权 → 路由分发 →
 *       finally 中显式清零内存敏感数据（无状态铁律）。
 *
 * @param {Request} request
 * @param {object} env
 * @returns {Promise<Response>}
 */
export async function handleRequest(request, env) {
  // 仅接受 POST 方法，其余伪装为方法不允许。
  if (request.method !== "POST") {
    return camouflagedError(405, "0x405");
  }

  // 以下临时变量在 finally 中统一清零，确保请求结束不留痕迹。
  let body = null;
  let action = null;
  let payload = null;
  let davCtx = null;
  let cloudWeight = null;
  let hardwareSeed = null;

  try {
    // 解析 JSON body，失败伪装为坏请求。
    try {
      body = await request.json();
    } catch {
      return camouflagedError(400, "0x400");
    }

    if (!body || typeof body !== "object") {
      return camouflagedError(400, "0x400");
    }

    action = body.action;
    payload = body.payload;

    // 鉴权：校验临时凭据与 blindIndex 格式后再路由（reason 不外泄）。
    const decision = authorizeEphemeral(payload);
    if (!decision.ok) {
      return camouflagedError(401, "0x401");
    }

    // 暂存敏感引用，供 finally 显式清零。
    davCtx = payload.davCtx;
    hardwareSeed = payload.hardwareSeed || null;

    return await dispatch(action, payload, env);
  } finally {
    // 无状态铁律：显式清零内存中的敏感数据，不残留任何痕迹。
    body = null;
    action = null;
    payload = null;
    davCtx = null;
    cloudWeight = null;
    hardwareSeed = null;
    // 防止打包器将上述清零视为无用代码而移除。
    void body;
    void action;
    void payload;
    void davCtx;
    void cloudWeight;
    void hardwareSeed;
  }
}

export default {
  fetch: handleRequest,
};
