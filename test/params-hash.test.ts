import { describe, expect, it } from "vitest";
import {
  hashParams,
  MAX_BYTES,
  MAX_CHARS,
  MAX_DEPTH,
  MAX_NODES,
} from "../src/core/params-hash.js";

function nestedObjects(levels: number): Record<string, unknown> {
  let value: Record<string, unknown> = { leaf: true };
  for (let i = 0; i < levels; i++) value = { child: value };
  return value;
}

describe("hashParams", () => {
  it("canonicalizes nested object key order", () => {
    const a = { z: 3, nested: { b: [1, { y: true, x: "v" }], a: null } };
    const b = { nested: { a: null, b: [1, { x: "v", y: true }] }, z: 3 };
    expect(hashParams(a).hash).toBe(hashParams(b).hash);
  });

  it("changes the hash when values change", () => {
    expect(hashParams({ amount: 10 }).hash).not.toBe(hashParams({ amount: 11 }).hash);
  });

  it("returns a bytes32 hash and normalized snapshot", () => {
    const result = hashParams({ enabled: true, count: 4 });
    expect(result.hash).toMatch(/^0x[0-9a-f]{64}$/i);
    expect(result.params).toEqual({ enabled: true, count: 4 });
  });

  it("accepts JSON-compatible values", () => {
    expect(() => hashParams({
      nil: null, yes: true, no: false, text: "hello",
      integer: Number.MAX_SAFE_INTEGER, list: [null, "x", 0, { nested: false }],
    })).not.toThrow();
  });

  it("does not mutate input and deeply freezes the snapshot", () => {
    const input = { nested: { value: 1 }, list: [{ item: 2 }] };
    const before = structuredClone(input);
    const snapshot = hashParams(input).params;
    expect(input).toEqual(before);
    expect(Object.isFrozen(snapshot)).toBe(true);
    expect(Object.isFrozen(snapshot.nested)).toBe(true);
    expect(Object.isFrozen(snapshot.list)).toBe(true);
    const list = snapshot.list;
    expect(Array.isArray(list)).toBe(true);
    if (Array.isArray(list)) expect(Object.isFrozen(list[0])).toBe(true);
  });

  it("normalizes negative zero", () => {
    expect(hashParams({ value: -0 }).hash).toBe(hashParams({ value: 0 }).hash);
  });

  it.each([null, undefined, [], "text", 1, true])(
    "rejects non-object top-level values",
    value => expect(() => hashParams(value)).toThrow(),
  );

  it.each([
    undefined, 1n, () => undefined, Symbol("x"), NaN,
    Infinity, -Infinity, 1.5, Number.MAX_SAFE_INTEGER + 1,
  ])("rejects unsupported values", value => {
    expect(() => hashParams({ value })).toThrow();
  });

  it("rejects non-plain objects", () => {
    class Custom { value = 1; }
    expect(() => hashParams({ value: new Date() })).toThrow();
    expect(() => hashParams({ value: new Map() })).toThrow();
    expect(() => hashParams({ value: new Custom() })).toThrow();
  });

  it("rejects symbol keys and __proto__", () => {
    expect(() => hashParams({ [Symbol("x")]: 1 })).toThrow();
    expect(() => hashParams(JSON.parse('{"__proto__":{"polluted":true}}'))).toThrow();
  });

  it("rejects accessors and non-enumerable properties", () => {
    const accessor = Object.defineProperty({}, "value", {
      enumerable: true, get: () => 1,
    });
    const hidden = Object.defineProperty({}, "value", {
      enumerable: false, value: 1,
    });
    expect(() => hashParams(accessor)).toThrow();
    expect(() => hashParams(hidden)).toThrow();
  });

  it("rejects sparse arrays, extra properties, and array accessors", () => {
    const sparse = new Array(1);
    const extra = Object.assign([1], { extra: 2 });
    const accessor: unknown[] = [];
    Object.defineProperty(accessor, "0", { enumerable: true, get: () => 1 });
    accessor.length = 1;
    expect(() => hashParams({ value: sparse })).toThrow();
    expect(() => hashParams({ value: extra })).toThrow();
    expect(() => hashParams({ value: accessor })).toThrow();
  });

  it("rejects cyclic references", () => {
    const value: Record<string, unknown> = {};
    value.self = value;
    expect(() => hashParams(value)).toThrow(/cyclic/i);
  });

  it("enforces the depth boundary", () => {
    expect(() => hashParams(nestedObjects(MAX_DEPTH - 1))).not.toThrow();
    expect(() => hashParams(nestedObjects(MAX_DEPTH))).toThrow(/depth/i);
  });

  it("enforces the exact node budget, counting property keys", () => {
    const within = Object.fromEntries(Array.from({ length: 127 }, (_, i) => [`k${i}`, 0]));
    const over = Object.fromEntries(Array.from({ length: 128 }, (_, i) => [`k${i}`, 0]));
    expect(() => hashParams(within)).not.toThrow();
    expect(() => hashParams(over)).toThrow(/node limit/i);

    expect(() => hashParams({ a: Array(253).fill(0) })).not.toThrow();
    expect(() => hashParams({ a: Array(254).fill(0) })).toThrow(/node limit/i);

    expect(() => hashParams({ items: Array.from({ length: 84 }, () => ({ k: 0 })) })).not.toThrow();
    expect(() => hashParams({ items: Array.from({ length: 85 }, () => ({ k: 0 })) })).toThrow(/node limit/i);
    expect(MAX_NODES).toBe(256);
  });

  it("enforces the canonical character limit", () => {
    expect(() => hashParams({ a: "x".repeat(MAX_CHARS - 8) })).not.toThrow();
    expect(() => hashParams({ a: "x".repeat(MAX_CHARS - 7) })).toThrow(/character limit/i);
  });

  it("enforces the UTF-8 byte limit independently", () => {
    const value = "😀".repeat(2050);
    expect(JSON.stringify({ value }).length).toBeLessThan(MAX_CHARS);
    expect(() => hashParams({ value })).toThrow(/UTF-8 byte limit/i);
    expect(MAX_BYTES).toBe(8192);
  });

  it("rejects property names exceeding the input character budget", () => {
    expect(() => hashParams({ ["k".repeat(MAX_CHARS + 1)]: 0 }))
      .toThrow(/character limit/i);
  });

  it("rejects strings that expand beyond the canonical character budget when escaped", () => {
    expect(() => hashParams({ a: "\u0001".repeat(1400) }))
      .toThrow(/character limit/i);
  });

  it("allows shared non-cyclic references", () => {
    const shared = { value: 1 };
    expect(() => hashParams({ first: shared, second: shared })).not.toThrow();
  });

  it("preserves the canonical Keccak-256 hash", () => {
    expect(hashParams({ a: 1, b: [true, null, "x"] }).hash).toBe(
      "0x339e8a1d3314cd7f250bf6a7a3cdf2eda788cf4e5314d1ba2b131b4b4d93daad",
    );
  });

});
