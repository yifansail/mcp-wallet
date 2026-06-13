// [PBT] hardwareSeed 确定性属性测试
// 库：fast-check + vitest
// 对应设计文档 Correctness Property 1（确定性派生）在 webauthn 层的体现：
//   对相同 (credentialId, evalInput)，requestDeviceContext 多次调用结果恒等。
// **Validates: Requirements 1.2**
//
// 说明：真实 WebAuthn 依赖硬件，此处通过 deps 注入一个确定性 mock authenticator
//      （prf 结果 = sha256(credentialId ‖ evalInput)），在 node 下验证确定性属性。

import { describe, it, expect } from "vitest";
import fc from "fast-check";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, utf8ToBytes, concatBytes } from "@noble/hashes/utils";
import {
  requestDeviceContext,
  resetDeviceContextState,
} from "../frontend/js/webauthn.js";

// 构造确定性 mock authenticator：以传入的 credentialId 为锚，
// prf 结果 = sha256(credentialId 字节 ‖ evalInput)。
function makeDeterministicDeps(credentialId) {
  return {
    authenticator: {
      async create() {
        return { rawId: utf8ToBytes(credentialId), id: credentialId };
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
    },
  };
}

describe("[PBT] hardwareSeed 确定性 — Property 1 (Requirements 1.2)", () => {
  it("任意 (credentialId, evalInput) → 多次 requestDeviceContext 结果恒等且为 32 字节", async () => {
    await fc.assert(
      fc.asyncProperty(
        // credentialId：非空、十六进制短串（与单凭证标识形态一致）。
        fc.hexaString({ minLength: 1, maxLength: 16 }),
        // evalInput：任意字节序列（含空数组边界）。
        fc.uint8Array({ minLength: 0, maxLength: 64 }),
        async (credentialId, evalArr) => {
          // 每个样例隔离单凭证内存态，确保以本样例的 credentialId 为锚。
          resetDeviceContextState();
          const deps = makeDeterministicDeps(credentialId);
          const evalInput = Uint8Array.from(evalArr);

          const first = await requestDeviceContext(evalInput, deps);
          const second = await requestDeviceContext(evalInput, deps);
          const third = await requestDeviceContext(evalInput, deps);

          // 确定性：多次调用结果完全一致。
          expect(bytesToHex(first)).toBe(bytesToHex(second));
          expect(bytesToHex(second)).toBe(bytesToHex(third));
          // 长度恒为 32 字节。
          expect(first.length).toBe(32);
        },
      ),
      { numRuns: 300 },
    );
  });
});
