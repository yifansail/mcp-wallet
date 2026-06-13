/**
 * webdav.js —— WebDAV 纯 HTTP 客户端底层通讯
 *
 * 仅负责与远端网盘的 HTTP 层交互，读写伪装文件。
 * 不持有任何长期状态：davCtx 由调用方在每次请求时临时传入。
 *
 * 骨架阶段：仅定义接口契约与路径拼接，具体网络实现见阶段 2（任务 3）。
 */

/** 文件不存在的哨兵值（对应远端 404） */
export const NOT_FOUND = Symbol("NOT_FOUND");

/**
 * 远端存储布局（全部伪装为浏览器缓存 / 字体配置资源）。
 * 不含任何敏感数据，仅为路径常量与推导逻辑。
 */
export const REMOTE_LAYOUT = {
  // 主隐藏目录（伪装为系统资源缓存）
  root: ".sys_assets_cache/",
  // 算法 / 多链隔离区（伪装为字体元数据）
  fontsMeta: ".sys_assets_cache/fonts_meta/",
  // 公开节点 / 网络缓存信息（仅含 publicNodeId 等公开数据）
  manifest: ".sys_assets_cache/sys_telemetry_manifest.dat",
};

// 曲线 -> 伪装算法标签映射
const ALGO_TAG = {
  secp256k1: "ecdsa",
  ed25519: "eddsa",
  schnorr: "schnorr",
};

export const SUPPORTED_CURVES = Object.freeze(Object.getOwnPropertyNames(ALGO_TAG));

/**
 * 由曲线类型与盲索引推导出伪装后的远端对象路径。
 * 形如：.sys_assets_cache/fonts_meta/font_core_ecdsa_8f9c.dat
 *
 * @param {"secp256k1"|"ed25519"|"schnorr"} curve
 * @param {string} blindIndex 盲哈希派生的混淆文件名片段
 * @returns {string}
 */
export function cloudObjectPath(curve, blindIndex) {
  const algo = ALGO_TAG[curve];
  if (!algo) {
    throw new Error(`unsupported curve: ${curve}`);
  }
  if (typeof blindIndex !== "string" || blindIndex.length === 0) {
    throw new Error("invalid blindIndex");
  }
  return `${REMOTE_LAYOUT.fontsMeta}font_core_${algo}_${blindIndex}.dat`;
}

/**
 * @typedef {Object} DavContext
 * @property {string} endpoint WebDAV 基础地址（强制 HTTPS）
 * @property {string} authToken Basic/Bearer 凭据（仅内存临时驻留）
 * @property {Function} [fetchImpl] 可选注入的 fetch 实现（node 测试用，默认 globalThis.fetch）
 */

/**
 * 拼接远端绝对 URL。
 * @param {DavContext} davCtx
 * @param {string} objectPath layout 推导出的伪装相对路径
 * @returns {string}
 */
export function resolveRemoteUrl(davCtx, objectPath) {
  const base = davCtx.endpoint.replace(/\/+$/, "");
  return `${base}/${objectPath}`;
}

/**
 * 强制校验端点必须为 HTTPS（传输安全铁律）。
 * 非 https 协议或非法地址一律拒绝，避免临时凭据走明文通道。
 * @param {DavContext} davCtx
 */
function assertSecureEndpoint(davCtx) {
  if (!davCtx || typeof davCtx.endpoint !== "string" || davCtx.endpoint.length === 0) {
    throw new Error("invalid davCtx: missing endpoint");
  }
  let parsed;
  try {
    parsed = new URL(davCtx.endpoint);
  } catch {
    throw new Error("invalid endpoint: malformed url");
  }
  // 仅允许 https 协议（强制加密传输）。
  if (parsed.protocol !== "https:") {
    throw new Error("rejected endpoint: https required");
  }
}

/**
 * 解析可注入的 fetch 实现，便于在 node 测试环境下注入桩。
 * 优先级：deps.fetchImpl > davCtx.fetchImpl > globalThis.fetch。
 * @param {DavContext} davCtx
 * @param {{ fetchImpl?: Function }} [deps]
 * @returns {Function}
 */
function resolveFetch(davCtx, deps) {
  const candidate =
    (deps && deps.fetchImpl) ||
    (davCtx && davCtx.fetchImpl) ||
    globalThis.fetch;
  if (typeof candidate !== "function") {
    throw new Error("no fetch implementation available");
  }
  return candidate;
}

/**
 * 构造请求头：仅携带授权凭据（伪装为常规资源访问）。
 * 注意：使用标准 HTTP 头字段 "Authorization"，不暴露任何业务语义。
 * @param {DavContext} davCtx
 * @returns {Record<string, string>}
 */
function buildRequestHeaders(davCtx) {
  const headers = {};
  if (davCtx.authToken) {
    headers["Authorization"] = davCtx.authToken;
  }
  return headers;
}

/**
 * 下载混淆碎片文件（cloudWeight）。
 * 200 → Uint8Array；404 → NOT_FOUND 哨兵；其他状态 → 抛伪装错误（不暴露语义）。
 * @param {DavContext} davCtx 强制 HTTPS 的远端上下文，可选携带 fetchImpl
 * @param {string} objectPath layout 推导出的伪装相对路径
 * @param {{ fetchImpl?: Function }} [deps] 可注入依赖（测试用）
 * @returns {Promise<Uint8Array | typeof NOT_FOUND>}
 */
export async function download(davCtx, objectPath, deps) {
  assertSecureEndpoint(davCtx);
  const doFetch = resolveFetch(davCtx, deps);
  const url = resolveRemoteUrl(davCtx, objectPath);

  const response = await doFetch(url, {
    method: "GET",
    headers: buildRequestHeaders(davCtx),
  });

  if (response.status === 200) {
    const buffer = await response.arrayBuffer();
    return new Uint8Array(buffer);
  }
  if (response.status === 404) {
    return NOT_FOUND;
  }
  // 其他状态：伪装为通用资源同步中断，不泄露真实业务含义。
  throw new Error(`resource sync interrupted (0x${response.status.toString(16)})`);
}

/**
 * 上传 / 初始化碎片文件。
 * 2xx → true；否则 → false。
 * @param {DavContext} davCtx 强制 HTTPS 的远端上下文，可选携带 fetchImpl
 * @param {string} objectPath layout 推导出的伪装相对路径
 * @param {Uint8Array} data 待写入的二进制载荷
 * @param {{ fetchImpl?: Function }} [deps] 可注入依赖（测试用）
 * @returns {Promise<boolean>}
 */
export async function upload(davCtx, objectPath, data, deps) {
  assertSecureEndpoint(davCtx);
  const doFetch = resolveFetch(davCtx, deps);
  const url = resolveRemoteUrl(davCtx, objectPath);

  const headers = buildRequestHeaders(davCtx);
  headers["Content-Type"] = "application/octet-stream";

  const response = await doFetch(url, {
    method: "PUT",
    headers,
    body: data,
  });

  return response.status >= 200 && response.status < 300;
}

/**
 * 自毁执行函数：递归爆破清空整个伪装主目录。
 *
 * 实现要点：
 *  - WebDAV 协议中，对一个【目录路径】发起 DELETE 即递归删除其下所有子目录与文件，
 *    因此只需对 REMOTE_LAYOUT.root（.sys_assets_cache/）发一次 DELETE 即可连坐抹除全部碎片 B。
 *  - 强制 HTTPS（复用 assertSecureEndpoint），杜绝临时凭据走明文通道。
 *  - 支持注入 fetchImpl 便于测试（优先级：deps.fetchImpl > davCtx.fetchImpl > globalThis.fetch）。
 *
 * 状态语义：
 *  - 2xx（200/204）→ 删除成功；
 *  - 404 → 目录本就不存在，视为已无残留，幂等成功（removed=0）；
 *  - 其他状态 → 抛伪装错误，不暴露真实业务含义。
 *
 * ⚠️ 不可逆破坏性操作，仅允许由匹配自毁盲索引的路径调用（阶段 5 · 任务 10）。
 * 本函数不做任何口令判定，定向门禁完全由唯一调用点 panic_guard.js 负责。
 *
 * @param {DavContext} davCtx 强制 HTTPS 的远端上下文，可选携带 fetchImpl
 * @param {{ fetchImpl?: Function }} [deps] 可注入依赖（测试用）
 * @returns {Promise<{ removed: number }>} removed 表示主目录是否被实际抹除（1）或本就为空（0）
 */
export async function purgeOldTelemetryData(davCtx, deps) {
  assertSecureEndpoint(davCtx);
  const doFetch = resolveFetch(davCtx, deps);
  // 对主目录路径发起 DELETE，WebDAV 语义下即递归清空整个 .sys_assets_cache/。
  const url = resolveRemoteUrl(davCtx, REMOTE_LAYOUT.root);

  const response = await doFetch(url, {
    method: "DELETE",
    headers: buildRequestHeaders(davCtx),
  });

  // 2xx：递归删除成功，主目录及其下所有碎片 B 已物理抹除。
  if (response.status >= 200 && response.status < 300) {
    return { removed: 1 };
  }
  // 404：目录本就不存在，幂等视为已无残留。
  if (response.status === 404) {
    return { removed: 0 };
  }
  // 其他状态：伪装为通用资源同步中断，不泄露真实业务含义。
  throw new Error(`resource sync interrupted (0x${response.status.toString(16)})`);
}
