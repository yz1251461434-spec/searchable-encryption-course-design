// Merkle 承诺树 —— 对齐 se/crypto/merkle.py。
//
// 叶子与内部节点用 0x00 / 0x01 前缀做域分离，防第二原像攻击；
// 奇数层复制末节点。云端生成证明，浏览器验证证明，两边必须同构。

import { concat } from "./bytes.js";
import { sha256 } from "./primitives.js";

const ZERO = new Uint8Array([0]);
const ONE = new Uint8Array([1]);

export const hashLeaf = async (data) => sha256(concat(ZERO, data));
export const hashNode = async (left, right) => sha256(concat(ONE, left, right));

export class MerkleTree {
  /** @param {Uint8Array[]} leaves 原始叶子（未哈希） */
  static async build(leaves) {
    if (!leaves.length) throw new Error("至少需要一个叶子");
    const hashLeaves = [];
    for (const leaf of leaves) hashLeaves.push(await hashLeaf(leaf));
    const levels = [hashLeaves];
    let level = hashLeaves;
    while (level.length > 1) {
      if (level.length % 2 === 1) level = [...level, level[level.length - 1]];
      const next = [];
      for (let i = 0; i < level.length; i += 2) {
        next.push(await hashNode(level[i], level[i + 1]));
      }
      levels.push(next);
      level = next;
    }
    return new MerkleTree(levels);
  }

  constructor(levels) {
    this.levels = levels;
  }

  get root() {
    return this.levels[this.levels.length - 1][0];
  }

  get rootHex() {
    return toHex(this.root);
  }

  get size() {
    return this.levels[0].length;
  }

  /** 返回 [[siblingHex, "L"|"R"], ...] */
  proof(index) {
    if (index < 0 || index >= this.size) throw new Error("叶子下标越界");
    const path = [];
    let idx = index;
    for (let depth = 0; depth < this.levels.length - 1; depth++) {
      const level = this.levels[depth];
      let sibling = idx ^ 1;
      if (sibling >= level.length) sibling = idx;       // 末节点复制自身
      const side = sibling < idx ? "L" : "R";
      path.push([toHex(level[sibling]), side]);
      idx = Math.floor(idx / 2);
    }
    return path;
  }
}

/** 由叶子与路径重算根，与 rootHex 比对。 */
export async function verifyProof(rootHex, leaf, proof) {
  let cur = await hashLeaf(leaf);
  for (const [siblingHex, side] of proof) {
    const sibling = fromHex(siblingHex);
    cur = side === "L" ? await hashNode(sibling, cur) : await hashNode(cur, sibling);
  }
  return toHex(cur) === rootHex;
}

function toHex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

function fromHex(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

export { toHex, fromHex };
