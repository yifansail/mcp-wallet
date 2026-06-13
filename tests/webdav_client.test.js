// 单元测试：webdav.js 纯 HTTP 客户端（download / upload）
// 通过注入桩 fetch 验证状态码语义、HTTPS 强制与伪装错误。
// **Validates: Requirements 3.1, 3.5**

import { describe, it, expect, vi } from "vitest";
import {
  download,
  upload,
  NOT_FOUND,
  cloudObjectPath,
  resolveRemoteUrl,
} from "../backend/src/webdav.js";

// 构造一个最小响应桩。
function makeResponse(status, bytes) {
  return {
    status,
    arrayBuffer: async () => (bytes ? bytes.buffer.slice(0) : new ArrayBuffer(0)),
  };
}

const HTTPS_CTX = { endpoint: "https://dav.example.com/remote.php/dav", authToken: "Bearer t0ken" };

describe("download(davCtx, objectPath, deps)", () => {
  it("200 → 返回 Uint8Array 数据", async () => {
    const payload = new Uint8Array([1, 2, 3, 4]);
    const fetchImpl = vi.fn(async () => makeResponse(200, payload));
    const objectPath = cloudObjectPath("secp256k1", "8f9c");

    const result = await download(HTTPS_CTX, objectPath, { fetchImpl });

    expect(result).toBeInstanceOf(Uint8Array);
    expect([...result]).toEqual([1, 2, 3, 4]);
    // 校验请求为 GET 且携带 Authorization 头。
    const [url, init] = fetchImpl.mock.calls[0];
    expect(url).toBe(resolveRemoteUrl(HTTPS_CTX, objectPath));
    expect(init.method).toBe("GET");
    expect(init.headers["Authorization"]).toBe("Bearer t0ken");
  });

  it("404 → 返回 NOT_FOUND 哨兵", async () => {
    const fetchImpl = vi.fn(async () => makeResponse(404));
    const result = await download(HTTPS_CTX, cloudObjectPath("ed25519", "3e2b"), { fetchImpl });
    expect(result).toBe(NOT_FOUND);
  });

  it("其他状态（500）→ 抛伪装错误，不暴露语义", async () => {
    const fetchImpl = vi.fn(async () => makeResponse(500));
    await expect(
      download(HTTPS_CTX, cloudObjectPath("schnorr", "5c1d"), { fetchImpl }),
    ).rejects.toThrow(/resource sync interrupted/);
  });

  it("非 HTTPS 端点 → 拒绝", async () => {
    const fetchImpl = vi.fn(async () => makeResponse(200));
    const insecure = { endpoint: "http://dav.example.com", authToken: "x" };
    await expect(download(insecure, cloudObjectPath("secp256k1", "aa"), { fetchImpl })).rejects.toThrow(
      /https required/,
    );
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("支持通过 davCtx.fetchImpl 注入 fetch", async () => {
    const payload = new Uint8Array([9]);
    const ctx = { ...HTTPS_CTX, fetchImpl: vi.fn(async () => makeResponse(200, payload)) };
    const result = await download(ctx, cloudObjectPath("secp256k1", "ab"));
    expect([...result]).toEqual([9]);
    expect(ctx.fetchImpl).toHaveBeenCalledOnce();
  });
});

describe("upload(davCtx, objectPath, data, deps)", () => {
  it("2xx → 返回 true，且为 PUT 请求携带数据", async () => {
    const fetchImpl = vi.fn(async () => makeResponse(201));
    const data = new Uint8Array([7, 7, 7]);
    const objectPath = cloudObjectPath("secp256k1", "8f9c");

    const ok = await upload(HTTPS_CTX, objectPath, data, { fetchImpl });

    expect(ok).toBe(true);
    const [url, init] = fetchImpl.mock.calls[0];
    expect(url).toBe(resolveRemoteUrl(HTTPS_CTX, objectPath));
    expect(init.method).toBe("PUT");
    expect(init.body).toBe(data);
    expect(init.headers["Authorization"]).toBe("Bearer t0ken");
  });

  it("非 2xx（403）→ 返回 false", async () => {
    const fetchImpl = vi.fn(async () => makeResponse(403));
    const ok = await upload(HTTPS_CTX, cloudObjectPath("ed25519", "3e2b"), new Uint8Array([1]), {
      fetchImpl,
    });
    expect(ok).toBe(false);
  });

  it("非 HTTPS 端点 → 拒绝", async () => {
    const fetchImpl = vi.fn(async () => makeResponse(200));
    const insecure = { endpoint: "ftp://dav.example.com", authToken: "x" };
    await expect(
      upload(insecure, cloudObjectPath("secp256k1", "aa"), new Uint8Array([1]), { fetchImpl }),
    ).rejects.toThrow(/https required/);
    expect(fetchImpl).not.toHaveBeenCalled();
  });
});
