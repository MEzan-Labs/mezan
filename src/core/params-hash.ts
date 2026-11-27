import { keccak256, toUtf8Bytes } from "ethers";

export const MAX_DEPTH = 8;
export const MAX_NODES = 256;
export const MAX_CHARS = 8192;
export const MAX_BYTES = 8192;

export interface ParamsHashResult {
  hash: string;
  params: Readonly<Record<string, JsonValue>>;
}

export type JsonValue =
  | null
  | boolean
  | number
  | string
  | readonly JsonValue[]
  | { readonly [key: string]: JsonValue };

interface NormalizedValue {
  value: JsonValue;
  canonical: string;
}

function fail(message: string): never {
  throw new TypeError(`Invalid parameters: ${message}`);
}

function isPlainObject(
  value: unknown,
): value is Record<string, unknown> {
  if (value === null || typeof value !== "object") {
    return false;
  }

  const prototype = Object.getPrototypeOf(value);

  return (
    prototype === Object.prototype ||
    prototype === null
  );
}

export function hashParams(input: unknown): ParamsHashResult {
  if (!isPlainObject(input)) {
    fail("top-level value must be a plain object");
  }

  let nodeCount = 0;
  let inputCharCount = 0;

  const ancestors = new WeakSet<object>();

  function countInputChars(length: number): void {
    inputCharCount += length;

    if (inputCharCount > MAX_CHARS) {
      throw new RangeError(
        `Invalid parameters: character limit exceeded (${MAX_CHARS})`,
      );
    }
  }

  function countNode(): void {
    nodeCount += 1;

    if (nodeCount > MAX_NODES) {
      throw new RangeError(
        `Invalid parameters: node limit exceeded (${MAX_NODES})`,
      );
    }
  }

  function normalize(
    value: unknown,
    depth: number,
  ): NormalizedValue {
    if (depth > MAX_DEPTH) {
      throw new RangeError(
        `Invalid parameters: maximum depth exceeded (${MAX_DEPTH})`,
      );
    }

    countNode();

    if (value === null) {
      return { value: null, canonical: "null" };
    }

    if (typeof value === "boolean") {
      return {
        value,
        canonical: value ? "true" : "false",
      };
    }

    if (typeof value === "string") {
      countInputChars(value.length);

      return {
        value,
        canonical: JSON.stringify(value),
      };
    }

    if (typeof value === "number") {
      if (!Number.isSafeInteger(value)) {
        fail("numbers must be safe integers");
      }

      const normalized = Object.is(value, -0) ? 0 : value;

      return {
        value: normalized,
        canonical: String(normalized),
      };
    }

    if (typeof value !== "object" || value === undefined) {
      fail("unsupported value type");
    }

    if (ancestors.has(value)) {
      fail("cyclic references are not supported");
    }

    ancestors.add(value);

    try {
      if (Array.isArray(value)) {
        return normalizeArray(value, depth);
      }

      if (!isPlainObject(value)) {
        fail("only plain objects are supported");
      }

      return normalizeObject(value, depth);
    } finally {
      ancestors.delete(value);
    }
  }

  function normalizeArray(
    inputArray: unknown[],
    depth: number,
  ): NormalizedValue {
    if (inputArray.length > MAX_NODES - nodeCount) {
      throw new RangeError(
        `Invalid parameters: node limit exceeded (${MAX_NODES})`,
      );
    }

    const ownKeys = Reflect.ownKeys(inputArray);

    if (ownKeys.some((key) => typeof key === "symbol")) {
      fail("symbol keys are not supported in arrays");
    }

    if (
      ownKeys.length !== inputArray.length + 1 ||
      !ownKeys.includes("length")
    ) {
      fail("sparse arrays and additional array properties are not supported");
    }

    const normalized: JsonValue[] = [];
    const canonicalParts: string[] = [];

    for (let index = 0; index < inputArray.length; index += 1) {
      const key = String(index);

      if (!Object.prototype.hasOwnProperty.call(inputArray, key)) {
        fail("sparse arrays are not supported");
      }

      const descriptor = Object.getOwnPropertyDescriptor(
        inputArray,
        key,
      );

      if (
        !descriptor ||
        !descriptor.enumerable ||
        !Object.prototype.hasOwnProperty.call(descriptor, "value")
      ) {
        fail("array accessors and hidden properties are not supported");
      }

      const item = normalize(descriptor.value, depth + 1);

      normalized.push(item.value);
      canonicalParts.push(item.canonical);
    }

    Object.freeze(normalized);

    return {
      value: normalized,
      canonical: `[${canonicalParts.join(",")}]`,
    };
  }

  function normalizeObject(
    inputObject: Record<string, unknown>,
    depth: number,
  ): NormalizedValue {
    const ownKeys = Reflect.ownKeys(inputObject);

    if (ownKeys.length > MAX_NODES - nodeCount) {
      throw new RangeError(
        `Invalid parameters: node limit exceeded (${MAX_NODES})`,
      );
    }

    if (ownKeys.some((key) => typeof key === "symbol")) {
      fail("symbol keys are not supported");
    }

    const keys = ownKeys as string[];

    for (const key of keys) {
      if (key === "__proto__") {
        fail("__proto__ keys are not supported");
      }

      countInputChars(key.length);
    }

    keys.sort();

    const normalized: Record<string, JsonValue> = {};
    const canonicalParts: string[] = [];

    for (const key of keys) {
      countNode();

      const descriptor = Object.getOwnPropertyDescriptor(
        inputObject,
        key,
      );

      if (
        !descriptor ||
        !descriptor.enumerable ||
        !Object.prototype.hasOwnProperty.call(descriptor, "value")
      ) {
        fail("object accessors and hidden properties are not supported");
      }

      const item = normalize(descriptor.value, depth + 1);

      Object.defineProperty(normalized, key, {
        value: item.value,
        enumerable: true,
        writable: true,
        configurable: true,
      });

      canonicalParts.push(
        `${JSON.stringify(key)}:${item.canonical}`,
      );
    }

    Object.freeze(normalized);

    return {
      value: normalized,
      canonical: `{${canonicalParts.join(",")}}`,
    };
  }

  const result = normalize(input, 0);
  const canonical = result.canonical;

  if (canonical.length > MAX_CHARS) {
    throw new RangeError(
      `Invalid parameters: character limit exceeded (${MAX_CHARS})`,
    );
  }

  const bytes = toUtf8Bytes(canonical);

  if (bytes.length > MAX_BYTES) {
    throw new RangeError(
      `Invalid parameters: UTF-8 byte limit exceeded (${MAX_BYTES})`,
    );
  }

  return {
    hash: keccak256(bytes),
    params: result.value as Readonly<Record<string, JsonValue>>,
  };
}
