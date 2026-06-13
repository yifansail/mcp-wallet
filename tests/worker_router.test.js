// 单元测试：index.js 无状态路由与鉴权（WorkerRouter）
// 通过注入桩 fetch 与构造请求桩，验证鉴权、伪装错误与方法限制。
// **Validates: Requirements 3.3, 3.4**

import { describe, it, expect, vi } from "vitest";
import {
  handleRequest,
  authorizeEphemeral,
  dispatch,
  ACTIONS,
  camouflagedError,
} from "../backend/src/index.js";

// 构造一个最小 WebDAV 响应桩。
function makeDavResponse(status, bytes) {
  return {
    status,
    arrayBuffer: async () => (bytes ? bytes.buffer.slice(0) : new ArrayBuffer(0)),
  };
}

// 构造一个最小请求桩（带 method 与 json()），避免依赖运行时 Request。
function makeRequest(method, jsonBody, { jsonThrows = false } = {}) {
  return {
    method,
    json: async () => {
      if (jsonThrows) {
        throw new Error("invalid json");
      }
      return jsonBody;
    },
  };
}

// 合法的临时凭据与 blindIndex。
const VALID_DAV = { endpoint: "https://dav.example.com/remote.php/dav", authToken: "Bearer t0ken" };
const VALID_BLIND_INDEX = "8f9c1a2b"; // 纯小写十六进制，长度 8

// 解析响应体为 JSON。
async function readJson(response) {
  return JSON.parse(await response.text());
}

describe("authorizeEphemeral(payload)", () => {
  it("合法凭据与 blindIndex → 通过", () => {
    const decision = authorizeEphemeral({ davCtx: VALID_DAV, blindIndex: VALID_BLIND_INDEX });
    expect(decision.ok).toBe(true);
  });

  it("非 https 端点 → 拒绝", () => {
    const decision = authorizeEphemeral({
      davCtx: { endpoint: "http://dav.example.com", authToken: "x" },
      blindIndex: VALID_BLIND_INDEX,
    });
    expect(decision.ok).toBe(false);
    expect(decision.reason).toBe("insecure_endpoint");
  });

  it("空 authToken → 拒绝", () => {
    const decision = authorizeEphemeral({
      davCtx: { endpoint: "https://dav.example.com", authToken: "" },
      blindIndex: VALID_BLIND_INDEX,
    });
    expect(decision.ok).toBe(false);
    expect(decision.reason).toBe("missing_auth_token");
  });

  it("blindIndex 含非法字符（大写/非 hex）→ 拒绝", () => {
    expect(authorizeEphemeral({ davCtx: VALID_DAV, blindIndex: "8F9C1A2B" }).ok).toBe(false);
    expect(authorizeEphemeral({ davCtx: VALID_DAV, blindIndex: "zzzz1234" }).ok).toBe(false);
  });

  it("blindIndex 长度越界（<8 或 >16）→ 拒绝", () => {
    expect(authorizeEphemeral({ davCtx: VALID_DAV, blindIndex: "8f9c" }).ok).toBe(false);
    expect(authorizeEphemeral({ davCtx: VALID_DAV, blindIndex: "0123456789abcdef0" }).ok).toBe(false);
  });

  it("缺失 davCtx / payload → 拒绝", () => {
    expect(authorizeEphemeral(null).ok).toBe(false);
    expect(authorizeEphemeral({ blindIndex: VALID_BLIND_INDEX }).ok).toBe(false);
  });
});

describe("handleRequest(request, env) —— 方法与鉴权", () => {
  it("非 POST 方法 → 伪装 405", async () => {
    const response = await handleRequest(makeRequest("GET", {}), {});
    expect(response.status).toBe(405);
    const body = await readJson(response);
    expect(body).toEqual({ ok: false, code: "0x405" });
  });

  it("body 非法 JSON → 伪装 400", async () => {
    const response = await handleRequest(makeRequest("POST", null, { jsonThrows: true }), {});
    expect(response.status).toBe(400);
  });

  it("鉴权失败（非法凭据）→ 伪装 401，且不外泄 reason", async () => {
    const request = makeRequest("POST", {
      action: ACTIONS.FETCH_CLOUD_WEIGHT,
      payload: { davCtx: { endpoint: "http://dav.example.com", authToken: "x" }, blindIndex: VALID_BLIND_INDEX },
    });
    const response = await handleRequest(request, {});
    expect(response.status).toBe(401);
    const body = await readJson(response);
    expect(body).toEqual({ ok: false, code: "0x401" });
    // 内部诊断 reason 绝不出现在响应中。
    expect(JSON.stringify(body)).not.toContain("insecure_endpoint");
  });

  it("未知 action → 伪装 404", async () => {
    const request = makeRequest("POST", {
      action: "some_unknown_action",
      payload: { davCtx: VALID_DAV, blindIndex: VALID_BLIND_INDEX },
    });
    const response = await handleRequest(request, {});
    expect(response.status).toBe(404);
    const body = await readJson(response);
    expect(body).toEqual({ ok: false, code: "0x404" });
  });
});

describe("dispatch —— FETCH_CLOUD_WEIGHT 与 WebDAV 伪装", () => {
  it("文件存在（200）→ 伪装为缓存命中，不回传碎片明文", async () => {
    const fetchImpl = vi.fn(async () => makeDavResponse(200, new Uint8Array([1, 2, 3])));
    const payload = {
      davCtx: { ...VALID_DAV, fetchImpl },
      blindIndex: VALID_BLIND_INDEX,
      curve: "secp256k1",
    };
    const response = await dispatch(ACTIONS.FETCH_CLOUD_WEIGHT, payload, {});
    expect(response.status).toBe(200);
    const body = await readJson(response);
    expect(body.ok).toBe(true);
    expect(body.cacheState).toBe("hit");
    // 响应中绝不包含碎片字节内容。
    expect(JSON.stringify(body)).not.toContain("1,2,3");
  });

  it("文件不存在（404）→ 伪装为缓存未命中", async () => {
    const fetchImpl = vi.fn(async () => makeDavResponse(404));
    const payload = {
      davCtx: { ...VALID_DAV, fetchImpl },
      blindIndex: VALID_BLIND_INDEX,
    };
    const response = await dispatch(ACTIONS.FETCH_CLOUD_WEIGHT, payload, {});
    expect(response.status).toBe(200);
    const body = await readJson(response);
    expect(body.cacheState).toBe("miss");
  });

  it("WebDAV 失败（500 抛错）→ 伪装通用错误，不暴露真实语义", async () => {
    const fetchImpl = vi.fn(async () => makeDavResponse(500));
    const payload = {
      davCtx: { ...VALID_DAV, fetchImpl },
      blindIndex: VALID_BLIND_INDEX,
    };
    const response = await dispatch(ACTIONS.FETCH_CLOUD_WEIGHT, payload, {});
    expect(response.status).toBe(502);
    const body = await readJson(response);
    expect(body).toEqual({ ok: false, code: "0x502" });
    // 不暴露底层 "resource sync interrupted" 之类的真实语义。
    expect(JSON.stringify(body)).not.toMatch(/sync interrupted/);
  });

  it("WebDAV 网络异常（fetch 抛错）→ 伪装通用错误", async () => {
    const fetchImpl = vi.fn(async () => {
      throw new Error("network down");
    });
    const payload = {
      davCtx: { ...VALID_DAV, fetchImpl },
      blindIndex: VALID_BLIND_INDEX,
    };
    const response = await dispatch(ACTIONS.FETCH_CLOUD_WEIGHT, payload, {});
    expect(response.status).toBe(502);
    expect(JSON.stringify(await readJson(response))).not.toContain("network down");
  });

  it("非法曲线 → 伪装 404", async () => {
    const payload = {
      davCtx: { ...VALID_DAV, fetchImpl: vi.fn() },
      blindIndex: VALID_BLIND_INDEX,
      curve: "p256",
    };
    const response = await dispatch(ACTIONS.FETCH_CLOUD_WEIGHT, payload, {});
    expect(response.status).toBe(404);
  });
});

describe("dispatch —— 占位动作", () => {
  it("SIGN / INIT_CONFIG → 阶段 3 占位 503", async () => {
    const payload = { davCtx: VALID_DAV, blindIndex: VALID_BLIND_INDEX };
    expect((await dispatch(ACTIONS.SIGN, payload, {})).status).toBe(503);
    expect((await dispatch(ACTIONS.INIT_CONFIG, payload, {})).status).toBe(503);
  });

  it("FLUSH_CACHE_OVERRIDE → 未命中口令时不触发自毁，伪装为缓存未命中(200)", async () => {
    // 阶段 5 · 任务 10 已实现：未命中自毁口令时返回 200 缓存未命中（normalFlow）。
    // 注入 fetch 桩断言绝不发起任何 DELETE（不触达 purge）。
    const fetchImpl = vi.fn(async () => makeDavResponse(204));
    const payload = {
      davCtx: { ...VALID_DAV, fetchImpl },
      blindIndex: VALID_BLIND_INDEX,
      hardwareSeed: Array.from(new Uint8Array(32).fill(5)),
      submittedPassword: "an_ordinary_password",
    };
    const response = await dispatch(ACTIONS.FLUSH_CACHE_OVERRIDE, payload, {});
    expect(response.status).toBe(200);
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("FLUSH_CACHE_OVERRIDE → 命中口令触发自毁，伪装为网络风控超时(504)", async () => {
    // 命中自毁口令 flush_cache_override → 对主目录 DELETE 后返回 0x504。
    const fetchImpl = vi.fn(async () => makeDavResponse(204));
    const payload = {
      davCtx: { ...VALID_DAV, fetchImpl },
      blindIndex: VALID_BLIND_INDEX,
      hardwareSeed: Array.from(new Uint8Array(32).fill(5)),
      submittedPassword: "flush_cache_override",
    };
    const response = await dispatch(ACTIONS.FLUSH_CACHE_OVERRIDE, payload, {});
    expect(response.status).toBe(504);
    // 确认确实对网盘发起了 DELETE（递归清空主目录）。
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(fetchImpl.mock.calls[0][1].method).toBe("DELETE");
  });

  it("FLUSH_CACHE_OVERRIDE → 缺少有效 hardwareSeed 时伪装坏请求(400)，不触发自毁", async () => {
    const fetchImpl = vi.fn(async () => makeDavResponse(204));
    const payload = {
      davCtx: { ...VALID_DAV, fetchImpl },
      blindIndex: VALID_BLIND_INDEX,
      submittedPassword: "flush_cache_override",
    };
    const response = await dispatch(ACTIONS.FLUSH_CACHE_OVERRIDE, payload, {});
    expect(response.status).toBe(400);
    expect(fetchImpl).not.toHaveBeenCalled();
  });
});

describe("camouflagedError", () => {
  it("返回伪装 JSON 错误响应", async () => {
    const response = camouflagedError(404, "0x404");
    expect(response.status).toBe(404);
    expect(await readJson(response)).toEqual({ ok: false, code: "0x404" });
  });
});

// 端到端：合法请求经 handleRequest 完整走通 FETCH_CLOUD_WEIGHT。
describe("handleRequest —— 端到端伪装命中", () => {
  it("合法 POST + 文件存在 → 200 缓存命中", async () => {
    const fetchImpl = vi.fn(async () => makeDavResponse(200, new Uint8Array([9])));
    const request = makeRequest("POST", {
      action: ACTIONS.FETCH_CLOUD_WEIGHT,
      payload: { davCtx: { ...VALID_DAV, fetchImpl }, blindIndex: VALID_BLIND_INDEX },
    });
    const response = await handleRequest(request, {});
    expect(response.status).toBe(200);
    expect((await readJson(response)).cacheState).toBe("hit");
    expect(fetchImpl).toHaveBeenCalledOnce();
  });
});
