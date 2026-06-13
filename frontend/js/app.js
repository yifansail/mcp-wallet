/**
 * app.js —— 前端主控逻辑（阶段 4 · 任务 9：多链延迟加载）
 *
 * 串联：刷脸(requestDeviceContext) → 盲分流(deriveBlindIndex)
 *        → 按需拉取碎片B(fetchCloudWeight) → 填充结果槽。
 *
 * 多链（通道 A / 通道 B，即 secp256k1 / ed25519）按需延迟加载：
 *   仅在用户勾选对应通道时才会在主流程中发起该通道的网络计算，
 *   未勾选的通道不发起任何网络调用（需求 6.3）。
 *
 * 附加密码访问复选框：默认不展开，勾选后才以 .is-open 平滑展开（需求 6.1 / 6.2）。
 *
 * 可测试性设计：
 *   - 主控逻辑收敛到 createVaultController(deps) 工厂，所有外部依赖
 *     （document、webauthn、mpc_client、fetchCloudWeight 网络函数）均可注入；
 *   - 默认依赖在浏览器运行时自动接线，测试时可在 jsdom 下注入 mock 验证。
 */

import { utf8ToBytes } from "@noble/hashes/utils";
import { probePrfSupport, requestDeviceContext } from "./webauthn.js";
import { deriveBlindIndex } from "./mpc_client.js";

/** 不支持环境的中性提示文案（绝不暴露任何安全语义）。 */
export const NEUTRAL_UNSUPPORTED_HINT = "当前环境不支持本配置功能，请更换浏览器后重试。";

/** 主流程进行中的中性提示。 */
export const SYNCING_HINT = "正在同步缓存配置…";

/** 主流程完成后的中性提示。 */
export const SYNCED_HINT = "缓存配置已同步。";

/** prf 评估输入（与盲分流域共用同一上下文标识）。 */
export const EVAL_INPUT = utf8ToBytes("asset_cache_locator");

/** 展开态类名：驱动 CSS 平滑展开动画。 */
const OPEN_CLASS = "is-open";

/** 支持的同步通道（伪装命名：通道 = 曲线）。 */
const CHANNELS = Object.freeze(["secp256k1", "ed25519"]);

/**
 * 默认依赖接线：浏览器运行时下的真实实现。
 * @returns {VaultControllerDeps}
 */
function defaultDeps() {
  return {
    doc: typeof document !== "undefined" ? document : null,
    probePrfSupport,
    requestDeviceContext,
    deriveBlindIndex,
    // 默认网络函数占位：真实 WebDAV/Worker 桥接将在后续阶段接入。
    // 当前返回基于 blindIndex 的伪装公开节点标识，便于 UI 呈现且不触达真实业务。
    fetchCloudWeight: defaultFetchCloudWeight,
  };
}

/**
 * 默认 fetchCloudWeight 占位实现（可被注入替换）。
 *
 * 仅依据公开的 blindIndex 生成伪装展示数据，绝不返回或拼接任何敏感数据。
 * 真实实现应向无状态 Worker 提交临时 davCtx 与 blindIndex 拉取碎片B。
 *
 * @param {{ blindIndex: string, curve: string }} request
 * @returns {Promise<{ publicNodeId: string, entrySummary: string }>}
 */
async function defaultFetchCloudWeight({ blindIndex, curve }) {
  // 占位：以 blindIndex 片段拼装一个公开节点标识用于对账展示。
  return {
    publicNodeId: `node_${curve}_${blindIndex}`,
    entrySummary: "1 项",
  };
}

/**
 * @typedef {Object} VaultControllerDeps
 * @property {Document} doc 文档对象（jsdom 下可注入）
 * @property {(deps?: any) => Promise<boolean>} probePrfSupport 能力探测
 * @property {(evalInput: Uint8Array, deps?: any) => Promise<Uint8Array>} requestDeviceContext 刷脸取种子
 * @property {(hardwareSeed: Uint8Array, accessKey?: string) => string} deriveBlindIndex 盲分流派生
 * @property {(request: { blindIndex: string, curve: string }) => Promise<{ publicNodeId: string, entrySummary: string }>} fetchCloudWeight 按需网络计算
 */

/**
 * 创建金库主控器。所有 DOM 与网络副作用均通过注入依赖完成，便于单测。
 * @param {Partial<VaultControllerDeps>} [overrides]
 */
export function createVaultController(overrides = {}) {
  const deps = { ...defaultDeps(), ...overrides };
  const { doc } = deps;

  /** 安全获取元素（doc 缺失或节点不存在时返回 null）。 */
  function byId(id) {
    return doc ? doc.getElementById(id) : null;
  }

  /** 渲染中性状态提示。 */
  function renderHint(text) {
    const slot = byId("status-hint");
    if (slot) {
      slot.textContent = text;
    }
  }

  /**
   * 切换附加密码输入框的展开态（需求 6.1 / 6.2）。
   * @param {boolean} open 是否展开
   */
  function toggleAccessPortSlot(open) {
    const slot = byId("access-port-slot");
    if (!slot) return;
    slot.classList.toggle(OPEN_CLASS, open);
  }

  /**
   * 读取当前附加密码：仅当复选框勾选且输入非空时才返回，否则返回 undefined（走路径 A）。
   * @returns {string | undefined}
   */
  function readAccessKey() {
    const enabled = byId("enable-access-port");
    if (!enabled || !enabled.checked) return undefined;
    const input = byId("access-port");
    const value = input ? input.value : "";
    return value ? value : undefined;
  }

  /**
   * 收集当前已勾选的同步通道（仅勾选项参与延迟加载）。
   * @returns {string[]} 已勾选通道（曲线名）列表
   */
  function collectSelectedChannels() {
    if (!doc) return [];
    const boxes = doc.querySelectorAll('input[name="chain"]');
    const selected = [];
    boxes.forEach((box) => {
      if (box.checked && CHANNELS.includes(box.value)) {
        selected.push(box.value);
      }
    });
    return selected;
  }

  /**
   * 将某通道结果槽填充为就绪态：展开 + data-state=ready + 写入公开节点标识。
   * 绝不写入任何敏感数据，仅展示公开的 publicNodeId 与条目概览。
   * @param {string} curve 通道（曲线名）
   * @param {{ publicNodeId: string, entrySummary: string }} payload
   */
  function fillChannelSlot(curve, payload) {
    const slot = byId(`chain-slot-${curve}`);
    if (!slot) return;
    slot.classList.add(OPEN_CLASS);
    slot.dataset.state = "ready";
    const valueNode = slot.querySelector(".chain-slot__value");
    if (valueNode) {
      valueNode.textContent = payload.publicNodeId;
    }
  }

  /** 更新顶部同步概览（公开节点标识与条目数）。 */
  function updateSummary(payload) {
    const nodeNode = byId("public-node-id");
    if (nodeNode) {
      nodeNode.textContent = payload.publicNodeId;
      nodeNode.dataset.state = "ready";
    }
    const entryNode = byId("entry-summary");
    if (entryNode) {
      entryNode.textContent = payload.entrySummary;
      entryNode.dataset.state = "ready";
    }
  }

  /**
   * 主流程：刷脸 → 盲分流 → 仅对已勾选通道发起按需网络计算（延迟加载）。
   *
   * 关键不变式（需求 6.3）：未勾选的通道在本流程中不会触发任何
   * fetchCloudWeight 调用；仅已勾选通道才发起对应链的网络计算。
   *
   * @returns {Promise<Array<{ curve: string, publicNodeId: string }>>}
   *          本次完成加载的通道结果列表（便于测试断言）。
   */
  async function runPrimaryFlow() {
    const selected = collectSelectedChannels();
    // 没有任何勾选通道：不刷脸、不发起任何网络计算，保持空占位。
    if (selected.length === 0) {
      renderHint("请先选择需要同步的通道。");
      return [];
    }

    // 能力探测：不支持则仅以中性文案提示并中止。
    const supported = await deps.probePrfSupport();
    if (!supported) {
      renderHint(NEUTRAL_UNSUPPORTED_HINT);
      return [];
    }

    renderHint(SYNCING_HINT);

    // 刷脸取确定性种子（仅驻留内存）。
    const hardwareSeed = await deps.requestDeviceContext(EVAL_INPUT);
    // 依据附加密码状态进行盲分流（路径 A / 路径 B）。
    const accessKey = readAccessKey();
    const blindIndex = deps.deriveBlindIndex(hardwareSeed, accessKey);

    // 仅对已勾选通道发起按需网络计算（延迟加载核心）。
    const loaded = [];
    for (const curve of selected) {
      const payload = await deps.fetchCloudWeight({ blindIndex, curve });
      fillChannelSlot(curve, payload);
      updateSummary(payload);
      loaded.push({ curve, publicNodeId: payload.publicNodeId });
    }

    renderHint(SYNCED_HINT);
    return loaded;
  }

  /**
   * 绑定 UI 事件：附加密码复选框联动、主按钮触发主流程。
   */
  function bindUiEvents() {
    const enableBox = byId("enable-access-port");
    if (enableBox) {
      // 勾选 → 展开附加密码框；取消 → 收起（需求 6.1 / 6.2）。
      enableBox.addEventListener("change", () => {
        toggleAccessPortSlot(enableBox.checked);
      });
      // 初始与当前勾选态对齐（默认不勾选 → 不展开）。
      toggleAccessPortSlot(enableBox.checked);
    }

    const primary = byId("primary-action");
    if (primary) {
      primary.addEventListener("click", () => {
        // 点击同步时才触发已勾选通道的按需加载。
        runPrimaryFlow().catch(() => {
          // 任何失败一律以伪装为缓存同步失败的中性提示呈现。
          renderHint("缓存同步失败，请稍后重试。");
        });
      });
    }
  }

  return {
    bindUiEvents,
    runPrimaryFlow,
    toggleAccessPortSlot,
    collectSelectedChannels,
    readAccessKey,
    renderHint,
  };
}

/**
 * 页面初始化：能力探测 + 事件绑定。
 * @param {Partial<VaultControllerDeps>} [overrides]
 */
export async function bootstrap(overrides = {}) {
  const controller = createVaultController(overrides);
  const supported = await (overrides.probePrfSupport ?? probePrfSupport)();
  if (!supported) {
    controller.renderHint(NEUTRAL_UNSUPPORTED_HINT);
    return controller;
  }
  controller.bindUiEvents();
  return controller;
}

if (typeof document !== "undefined") {
  document.addEventListener("DOMContentLoaded", () => {
    bootstrap();
  });
}
