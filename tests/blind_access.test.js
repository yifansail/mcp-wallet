// 单元测试：blind_access.js “以登代创”盲创建逻辑（设计算法 3）
// 通过注入桩 fetch 与 confirmDecision 回调，验证存在 / 404+确认 / 404+拒绝 三类路径，
// 并断言对应的 upload 调用行为与伪装路径正确性。
// **Validates: Requirements 5.1, 5.2, 5.3, 5.4**

import { describe, it, expect, vi } from "vitest";
import { blindCreateOrLogin, ACCESS_RESULT } from "../backend/src/blind_access.js";
import { cloudObjectPath, resolveRemoteUrl } from "../backend/src/webdav.js";

// 构造一个最小 WebDAV 响应桩（带 status 与 arrayBuffer）。
function makeDavResponse(status, bytes) {
  return {
    status,
    arrayBuffer: async () => (bytes ? bytes.buffer.slice(0) : new ArrayBuffer(0)),
  };
}

// 合法的临时凭据上下文（强制 HTTPS）。
const HTTPS_CTX = {
  endpoint: "https://dav.example.com/remote.php/dav",
  authToken: "Bearer t0ken",
};
const BLIND_INDEX = "8f9c1a2b"; // 纯小写十六进制，长度 8

describe("blindCreateOrLogin —— 以登代创（设计算法 3）", () => {
  it("碎片已存在（200）→ 返回 Existing，且不触发 upload", async () => {
    // download 命中（200 返回数据），任何 PUT 都视为不应发生。
    const fetchImpl = vi.fn(async (_url, init) => {
      if (init.method === "GET") {
        return makeDavResponse(200, new Uint8Array([1, 2, 3]));
      }
      // 一旦走到 PUT 说明逻辑错误，返回失败以便断言捕获。
      return makeDavResponse(201);
    });
    const confirmDecision = vi.fn(() => true);

    const outcome = await blindCreateOrLogin(BLIND_INDEX, HTTPS_CTX, "secp256k1", {
      fetchImpl,
      confirmDecision,
    });

    expect(outcome.result).toBe(ACCESS_RESULT.EXISTING);
    // 文件已存在时绝不询问用户、绝不上传。
    expect(confirmDecision).not.toHaveBeenCalled();
    // 仅发生一次 GET，没有任何 PUT。
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(fetchImpl.mock.calls[0][1].method).toBe("GET");
  });

  it("碎片不存在（404）+ 用户确认 → 返回 InitializedNew，并以正确伪装路径上传碎片 B", async () => {
    const putCalls = [];
    const fetchImpl = vi.fn(async (url, init) => {
      if (init.method === "GET") {
        return makeDavResponse(404);
      }
      // 记录 PUT 调用以校验路径与载荷。
      putCalls.push({ url, init });
      return makeDavResponse(201);
    });
    const confirmDecision = vi.fn(() => true);

    const outcome = await blindCreateOrLogin(BLIND_INDEX, HTTPS_CTX, "secp256k1", {
      fetchImpl,
      confirmDecision,
    });

    expect(outcome.result).toBe(ACCESS_RESULT.INITIALIZED_NEW);
    // 仅生成后端份额并回传其公开点，绝不回传份额明文。
    expect(typeof outcome.publicPointHex).toBe("string");
    expect(outcome.publicPointHex.length).toBeGreaterThan(0);

    // 询问了用户，并执行了一次上传。
    expect(confirmDecision).toHaveBeenCalledOnce();
    expect(putCalls).toHaveLength(1);

    // 上传必须命中正确的伪装路径：font_core_ecdsa_{blindIndex}.dat。
    const expectedPath = cloudObjectPath("secp256k1", BLIND_INDEX);
    expect(expectedPath).toBe(
      `.sys_assets_cache/fonts_meta/font_core_ecdsa_${BLIND_INDEX}.dat`,
    );
    expect(putCalls[0].url).toBe(resolveRemoteUrl(HTTPS_CTX, expectedPath));

    // 上传载荷为后端份额密文（非空 Uint8Array）。
    expect(putCalls[0].init.body).toBeInstanceOf(Uint8Array);
    expect(putCalls[0].init.body.length).toBeGreaterThan(0);
  });

  it("碎片不存在（404）+ 用户拒绝 → 返回 Declined，且不触发 upload", async () => {
    const fetchImpl = vi.fn(async (_url, init) => {
      if (init.method === "GET") {
        return makeDavResponse(404);
      }
      return makeDavResponse(201);
    });
    const confirmDecision = vi.fn(() => false);

    const outcome = await blindCreateOrLogin(BLIND_INDEX, HTTPS_CTX, "secp256k1", {
      fetchImpl,
      confirmDecision,
    });

    expect(outcome.result).toBe(ACCESS_RESULT.DECLINED);
    expect(outcome.publicPointHex).toBeUndefined();
    // 询问了用户，但拒绝后不上传：仅发生一次 GET。
    expect(confirmDecision).toHaveBeenCalledOnce();
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(fetchImpl.mock.calls[0][1].method).toBe("GET");
  });

  it("缺省 confirmDecision（404 且无回调）→ 视为拒绝，返回 Declined", async () => {
    const fetchImpl = vi.fn(async () => makeDavResponse(404));

    const outcome = await blindCreateOrLogin(BLIND_INDEX, HTTPS_CTX, "ed25519", {
      fetchImpl,
    });

    expect(outcome.result).toBe(ACCESS_RESULT.DECLINED);
    // 无回调时不应发生上传。
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("支持异步 confirmDecision（Promise<boolean>）", async () => {
    const fetchImpl = vi.fn(async (_url, init) =>
      init.method === "GET" ? makeDavResponse(404) : makeDavResponse(201),
    );
    const confirmDecision = vi.fn(async () => true);

    const outcome = await blindCreateOrLogin(BLIND_INDEX, HTTPS_CTX, "ed25519", {
      fetchImpl,
      confirmDecision,
    });

    expect(outcome.result).toBe(ACCESS_RESULT.INITIALIZED_NEW);
    expect(fetchImpl).toHaveBeenCalledTimes(2); // GET + PUT
  });
});
