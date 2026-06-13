// 伪装合规静态扫描工具
// 目标：扫描源码标识符与文件名，确保不出现暴露安全意图的禁用词集合。
// 依据：AGENTS.md 第 3.3 铁律 / 第 4 节伪装映射表；spec 需求 8.2。
//
// 匹配策略说明：
//   禁用词以其字面小写形式进行【大小写敏感】子串匹配。
//   这样做的原因是蓝图（AGENTS.md 第 4 节）强制规定的伪装命名采用
//   camelCase，例如 accessKey / publicNodeId。其中的 "Key" 为大写首字母，
//   作为通用 Web2 概念（访问凭据）出现，不暴露资产配置意图，因此应当通过扫描；
//   而原始小写的 key / secret / wallet 等才是真正暴露意图的写法，必须被拦截。

import { readdir, readFile, stat } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";

// 禁用词集合（字面小写形式）。
export const FORBIDDEN_TOKENS = Object.freeze([
  "wallet",
  "key",
  "secret",
  "hidden",
  "nuke",
  "private_key",
  "mnemonic",
]);

// 扫描目录范围与忽略项。
const PROJECT_ROOT = path.resolve(fileURLToPath(import.meta.url), "..", "..");
const SCAN_TARGETS = ["backend", "frontend", "tools", "tests"];
const IGNORED_SEGMENTS = new Set([
  "node_modules",
  ".git",
  ".kiro",
  "dist",
  "build",
  ".wrangler",
]);
// 审计工具自身必须持有禁用词字面量（词表与说明），因此排除自身，避免自我误报。
const SELF_FILENAME = path.basename(fileURLToPath(import.meta.url));
const TEXT_EXTENSIONS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".html",
  ".css",
  ".json",
  ".toml",
  ".yml",
  ".yaml",
]);

/**
 * 判断给定文本是否包含任意禁用词（大小写敏感的字面小写子串）。
 * @param {string} text 待检测文本（标识符、文件名或源码片段）。
 * @returns {string[]} 命中的禁用词列表（去重）。
 */
export function findForbiddenTokens(text) {
  if (typeof text !== "string" || text.length === 0) return [];
  const hits = new Set();
  for (const token of FORBIDDEN_TOKENS) {
    if (text.includes(token)) hits.add(token);
  }
  return [...hits];
}

/**
 * 便捷布尔判断：文本是否含禁用词。
 * @param {string} text
 * @returns {boolean}
 */
export function containsForbiddenWord(text) {
  return findForbiddenTokens(text).length > 0;
}

async function collectFiles(dir, acc) {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return acc;
  }
  for (const entry of entries) {
    if (IGNORED_SEGMENTS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      await collectFiles(full, acc);
    } else if (entry.isFile()) {
      acc.push(full);
    }
  }
  return acc;
}

/**
 * 执行一次完整扫描，返回违规清单。
 * @returns {Promise<Array<{file: string, kind: "filename"|"content", line?: number, token: string, snippet?: string}>>}
 */
export async function runAudit() {
  const violations = [];
  for (const target of SCAN_TARGETS) {
    const base = path.join(PROJECT_ROOT, target);
    try {
      await stat(base);
    } catch {
      continue;
    }
    const files = await collectFiles(base, []);
    for (const file of files) {
      const rel = path.relative(PROJECT_ROOT, file);

      // 审计工具自身持有禁用词词表，跳过以避免自我误报。
      if (path.basename(file) === SELF_FILENAME) continue;

      // 1) 文件名（含路径每一段）禁用词检测
      for (const token of findForbiddenTokens(rel.split(path.sep).join("/"))) {
        violations.push({ file: rel, kind: "filename", token });
      }

      // 2) 文件内容标识符检测（仅文本类扩展名）
      if (!TEXT_EXTENSIONS.has(path.extname(file))) continue;
      const content = await readFile(file, "utf8");
      const lines = content.split(/\r?\n/);
      lines.forEach((lineText, idx) => {
        for (const token of findForbiddenTokens(lineText)) {
          violations.push({
            file: rel,
            kind: "content",
            line: idx + 1,
            token,
            snippet: lineText.trim().slice(0, 120),
          });
        }
      });
    }
  }
  return violations;
}

// 仅在作为脚本直接执行时运行（被测试 import 时不触发）。
const invokedDirectly =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (invokedDirectly) {
  const violations = await runAudit();
  if (violations.length === 0) {
    console.log("[camouflage-audit] PASS — 未发现禁用词。");
    process.exit(0);
  }
  console.error(`[camouflage-audit] FAIL — 发现 ${violations.length} 处违规：`);
  for (const v of violations) {
    if (v.kind === "filename") {
      console.error(`  · 文件名违规 [${v.token}] -> ${v.file}`);
    } else {
      console.error(`  · 内容违规 [${v.token}] -> ${v.file}:${v.line}  ${v.snippet}`);
    }
  }
  process.exit(1);
}
