// 单元测试：webauthn.js 硬件确定性密钥模块
// 库：vitest
// 覆盖 Requirements 1.1（prf 输出恒为 32 字节）、1.3（不支持环境探测且不暴露安全语义）。
//
// 真实 WebAuthn 依赖浏览器硬件，无法在 node 下运行，
// 因此通过 deps 依赖注入一个确定性 mock authenticator，使逻辑可在 node 环境验证。

import { describe, it, expect, beforeEach } from "vitest";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, utf8ToBytes, concatBytes } from "@noble/hashes/utils";
import {
  DEVICE_CONTEXT_BYTE_LENGTH,
  probePrfSupport,
  ensureSingleCredential,
  requestDeviceContext,
  resetDeviceContextState,
} from "../frontend/js/webauthn.js";

// 构造一个确定性的 mock authenticator。
// prf 结果 = sha256(credentialId 字节 ‖ evalInput)，从而对相同输入确定性返回 32 字节。
function makeMockAuthenticator(fixedCredentialId = "a1b2c3d4") {
  return {
    async create() {
      return { rawId: utf8ToBytes(fixedCredentialId), id: fixedCredentialId };
    },
    async get(options) {
      const allow = options.publicKey.allowCredentials[0];
      const credBytes =
        allow.id instanceof Uint8Array ? allow.id : utf8ToBytes(String(allow.id));
      const evalInput = options.publicKey.extensions.prf.eval.first;
      const seed = sha256(concatBytes(credBytes, evalInput));
      return {
        getClientExtensionResults() {
          return { prf: { results: { first: seed } } };
        },
      };
    },
  };
}

describe("webauthn.js — requestDeviceContext", () => {
  beforeEach(() => {
    resetDeviceContextState();
  });

  it("输出长度恒为 32 字节（Requirements 1.1）", async () => {
    const deps = { authenticator: makeMockAuthenticator() };
    const evalInput = utf8ToBytes("asset_cache_locator");
    const seed = await requestDeviceContext(evalInput, deps);
    expect(seed).toBeInstanceOf(Uint8Array);
    expect(seed.length).toBe(32);
    expect(seed.length).toBe(DEVICE_CONTEXT_BYTE_LENGTH);
  });

  it("对相同 (credentialId, evalInput) 确定性返回相同种子（Requirements 1.1/1.2）", async () => {
    const deps = { authenticator: makeMockAuthenticator("fixed-cred") };
    const evalInput = utf8ToBytes("same-input");
    const a = await requestDeviceContext(evalInput, deps);
    const b = await requestDeviceContext(evalInput, deps);
    expect(bytesToHex(a)).toBe(bytesToHex(b));
  });

  it("非 Uint8Array 的 evalInput 被拒绝", async () => {
    const deps = { authenticator: makeMockAuthenticator() };
    await expect(requestDeviceContext("not-bytes", deps)).rejects.toThrow();
  });

  it("全生命周期仅复用单一凭证（Requirements 1.4）", async () => {
    let createCalls = 0;
    const base = makeMockAuthenticator("single-cred");
    const deps = {
      authenticator: {
        ...base,
        async create(opts) {
          createCalls += 1;
          return base.create(opts);
        },
      },
    };
    await ensureSingleCredential(deps);
    await ensureSingleCredential(deps);
    await requestDeviceContext(utf8ToBytes("x"), deps);
    expect(createCalls).toBe(1);
  });
});

describe("webauthn.js — probePrfSupport（Requirements 1.3）", () => {
  beforeEach(() => {
    resetDeviceContextState();
  });

  it("无 PublicKeyCredential 运行时 → 返回 false", async () => {
    const result = await probePrfSupport({ publicKeyCredentialCtor: null });
    expect(result).toBe(false);
  });

  it("运行时报告不支持 prf 扩展 → 返回 false", async () => {
    const ctor = {
      async getClientCapabilities() {
        return { "extensions:prf": false };
      },
    };
    const result = await probePrfSupport({ publicKeyCredentialCtor: ctor });
    expect(result).toBe(false);
  });

  it("运行时报告支持 prf 扩展 → 返回 true", async () => {
    const ctor = {
      async getClientCapabilities() {
        return { "extensions:prf": true };
      },
    };
    const result = await probePrfSupport({ publicKeyCredentialCtor: ctor });
    expect(result).toBe(true);
  });

  it("探测过程抛错 → 返回 false 且不暴露安全语义", async () => {
    const ctor = {
      async getClientCapabilities() {
        throw new Error("internal boom");
      },
    };
    const result = await probePrfSupport({ publicKeyCredentialCtor: ctor });
    // 返回值只能是中性布尔，绝不向上传递任何错误细节或安全语义。
    expect(result).toBe(false);
    expect(typeof result).toBe("boolean");
  });
});
