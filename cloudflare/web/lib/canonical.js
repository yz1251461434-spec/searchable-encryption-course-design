// 规范 JSON 序列化 —— 对齐 se/canon.py 的 dumps()。
//
// 规则：对象键按码点升序、无空格分隔、非 ASCII 一律 \uXXXX 转义。
// 同一个对象在 Python 与 JS 必须序列化成同一串字节，否则摘要对不上，
// 上链承诺与应答校验全部失效。

export function canonical(obj) {
  if (obj === null || obj === undefined) return "null";
  const type = typeof obj;
  if (type === "number") {
    if (!Number.isFinite(obj)) throw new Error("NaN/Infinity 不能参与规范编码");
    return Number.isInteger(obj) ? String(obj) : String(obj);
  }
  if (type === "boolean") return obj ? "true" : "false";
  if (type === "string") return quoteAscii(obj);
  if (Array.isArray(obj)) return "[" + obj.map(canonical).join(",") + "]";
  if (type === "object") {
    const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
    return "{" + keys.map((k) => quoteAscii(k) + ":" + canonical(obj[k])).join(",") + "}";
  }
  throw new Error(`无法规范编码的类型：${type}`);
}

/** 与 Python ensure_ascii=True 等价的字符串转义。 */
function quoteAscii(s) {
  let out = '"';
  for (const ch of s) {
    const code = ch.codePointAt(0);
    if (ch === '"') out += '\\"';
    else if (ch === "\\") out += "\\\\";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (code < 0x20) out += "\\u" + code.toString(16).padStart(4, "0");
    else if (code < 0x7f) out += ch;
    else if (code > 0xffff) {
      // Python 输出代理对
      const v = code - 0x10000;
      const hi = 0xd800 + (v >> 10);
      const lo = 0xdc00 + (v & 0x3ff);
      out += "\\u" + hi.toString(16) + "\\u" + lo.toString(16);
    } else out += "\\u" + code.toString(16).padStart(4, "0");
  }
  return out + '"';
}

export function canonicalBytes(obj) {
  return new TextEncoder().encode(canonical(obj));
}
