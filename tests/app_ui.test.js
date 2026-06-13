// @vitest-environment jsdom
//
// 单元测试：app.js 多链延迟加载主控逻辑（阶段 4 · 任务 9.1）
// 库：vitest（jsdom 环境，仅本文件局部启用，不影响全局 node 环境）
//
// 覆盖：
//   - 需求 6.1：初始未勾选附加密码访问 → 不展开（无 .is-open）。
//   - 需求 6.2：勾选附加密码访问 → 展开（含 .is-open）。
//   - 需求 6.3：未勾选某通道 → 不触发该通道网络调用；勾选后点击同步才触发。

import { describe, it, expect, beforeEach, vi } from "vitest";
import { createVaultController } from "../frontend/js/app.js";

// 构造 index.html 中与任务 9 相关的最小 DOM 子集。
function mountDom() {
  document.body.innerHTML = `
    <span id="public-node-id" data-state="empty">未连接</span>
    <span id="entry-summary" data-state="empty">—</span>

    <label class="field-toggle">
      <input type="checkbox" id="enable-access-port" />
      <span>启用附加密码访问</span>
    </label>
    <div class="field-collapse" id="access-port-slot">
      <input type="password" id="access-port" class="field-input" />
    </div>

    <fieldset class="chain-group">
      <label><input type="checkbox" name="chain" value="secp256k1" /></label>
      <label><input type="checkbox" name="chain" value="ed25519" /></label>
    </fieldset>

    <div class="chain-results">
      <div class="chain-slot field-collapse" id="chain-slot-secp256k1"
           data-chain="secp256k1" data-state="empty">
        <span class="chain-slot__title">通道 A</span>
        <span class="chain-slot__value">暂无缓存条目</span>
      </div>
      <div class="chain-slot field-collapse" id="chain-slot-ed25519"
           data-chain="ed25519" data-state="empty">
        <span class="chain-slot__title">通道 B</span>
        <span class="chain-slot__value">暂无缓存条目</span>
      </div>
    </div>

    <button type="button" id="primary-action">连接并同步</button>
    <p id="status-hint" role="status"></p>
  `;
}

// 构造一组确定性 mock 依赖：刷脸返回固定 32 字节种子、盲分流返回固定串、
// fetchCloudWeight 用 spy 计数以断言"按需才发起网络调用"。
function makeDeps() {
  const fetchCloudWeight = vi.fn(async ({ curve, blindIndex }) => ({
    publicNodeId: `node_${curve}_${blindIndex}`,
    entrySummary: "1 项",
  }));
  return {
    doc: document,
    probePrfSupport: vi.fn(async () => true),
    requestDeviceContext: vi.fn(async () => new Uint8Array(32)),
    deriveBlindIndex: vi.fn(() => "deadbeefdeadbeef"),
    fetchCloudWeight,
  };
}

describe("app.js — 附加密码访问展开联动（需求 6.1 / 6.2）", () => {
  beforeEach(() => {
    mountDom();
  });

  it("初始未勾选时不展开（无 .is-open）", () => {
    const controller = createVaultController(makeDeps());
    controller.bindUiEvents();
    const slot = document.getElementById("access-port-slot");
    expect(slot.classList.contains("is-open")).toBe(false);
  });

  it("勾选后展开（含 .is-open），取消后再次收起", () => {
    const controller = createVaultController(makeDeps());
    controller.bindUiEvents();
    const box = document.getElementById("enable-access-port");
    const slot = document.getElementById("access-port-slot");

    box.checked = true;
    box.dispatchEvent(new Event("change"));
    expect(slot.classList.contains("is-open")).toBe(true);

    box.checked = false;
    box.dispatchEvent(new Event("change"));
    expect(slot.classList.contains("is-open")).toBe(false);
  });
});

describe("app.js — 多链延迟加载（需求 6.3）", () => {
  beforeEach(() => {
    mountDom();
  });

  it("未勾选任何通道 → 点击同步不触发任何网络调用", async () => {
    const deps = makeDeps();
    const controller = createVaultController(deps);
    const loaded = await controller.runPrimaryFlow();
    expect(loaded).toEqual([]);
    expect(deps.fetchCloudWeight).not.toHaveBeenCalled();
    expect(deps.requestDeviceContext).not.toHaveBeenCalled();
  });

  it("仅勾选通道 A → 同步只对通道 A 发起一次网络调用，通道 B 不触发", async () => {
    const deps = makeDeps();
    const controller = createVaultController(deps);
    document.querySelector('input[name="chain"][value="secp256k1"]').checked = true;

    const loaded = await controller.runPrimaryFlow();

    expect(deps.fetchCloudWeight).toHaveBeenCalledTimes(1);
    expect(deps.fetchCloudWeight).toHaveBeenCalledWith({
      curve: "secp256k1",
      blindIndex: "deadbeefdeadbeef",
    });
    expect(loaded).toEqual([
      { curve: "secp256k1", publicNodeId: "node_secp256k1_deadbeefdeadbeef" },
    ]);

    // 通道 B 结果槽保持空占位（未展开、未就绪）。
    const slotB = document.getElementById("chain-slot-ed25519");
    expect(slotB.dataset.state).toBe("empty");
    expect(slotB.classList.contains("is-open")).toBe(false);

    // 通道 A 结果槽被填充为就绪态并展开。
    const slotA = document.getElementById("chain-slot-secp256k1");
    expect(slotA.dataset.state).toBe("ready");
    expect(slotA.classList.contains("is-open")).toBe(true);
  });

  it("勾选两个通道 → 同步对各通道各发起一次网络调用", async () => {
    const deps = makeDeps();
    const controller = createVaultController(deps);
    document.querySelector('input[name="chain"][value="secp256k1"]').checked = true;
    document.querySelector('input[name="chain"][value="ed25519"]').checked = true;

    await controller.runPrimaryFlow();

    expect(deps.fetchCloudWeight).toHaveBeenCalledTimes(2);
    const curves = deps.fetchCloudWeight.mock.calls.map((c) => c[0].curve);
    expect(curves).toContain("secp256k1");
    expect(curves).toContain("ed25519");
  });

  it("勾选并输入附加密码 → 盲分流走路径 B（使用 accessKey 作为盐）", async () => {
    const deps = makeDeps();
    const controller = createVaultController(deps);
    document.getElementById("enable-access-port").checked = true;
    document.getElementById("access-port").value = "789";
    document.querySelector('input[name="chain"][value="secp256k1"]').checked = true;

    await controller.runPrimaryFlow();

    // deriveBlindIndex 应以附加密码作为第二参数被调用（路径 B）。
    expect(deps.deriveBlindIndex).toHaveBeenCalledTimes(1);
    expect(deps.deriveBlindIndex.mock.calls[0][1]).toBe("789");
  });
});
