/** Options come from plain JavaScript too. A wrong name or type must stop the call, and not fall back to a default. */
import { X402BuyerError } from "./errors.ts";
import { isObject } from "./strict-json.ts";

export function bad(message: string): X402BuyerError {
  return new X402BuyerError("malformed_input", message);
}

/** Refuses a name that this package does not know: a misspelled cap or wallet pin would protect nobody. */
export function onlyNames(value: unknown, names: readonly string[], what: string): void {
  if (!isObject(value)) throw bad(`${what} must be an object`);
  for (const name in value) {
    if (!names.includes(name)) throw bad(`${what}: there is a name that is not known`);
  }
}

/**
 * A copy that has every known name, each read once. A spread would lose what an object inherits or computes, and a block
 * list that is lost blocks nobody.
 */
export function take<T extends object>(given: T, names: readonly string[]): T {
  const pairs = names.map((name) => [name, (given as Readonly<Record<string, unknown>>)[name]] as const);
  return Object.fromEntries(pairs.filter(([, value]) => value !== undefined)) as T;
}

/** Refuses a value that is neither missing nor true or false. */
export function checkFlags(...values: readonly unknown[]): void {
  if (!values.every((value) => value === undefined || typeof value === "boolean")) {
    throw bad("an option that is on or off has to be true or false");
  }
}

/** A copy of a list of texts. Missing is an empty list, and null is an error. */
export function textList(value: unknown, what: string): readonly string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || !value.every((entry) => typeof entry === "string")) throw bad(`${what} is a list of texts`);
  return [...(value as string[])];
}
