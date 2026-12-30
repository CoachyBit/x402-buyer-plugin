/** What a usable value looks like. The same rules as in the seller package. */
export const TEXT = /^[\x20-\x7e]{1,512}$/;
export const HEX64 = /^[0-9a-f]{64}$/;
export const ATOMIC = /^(0|[1-9][0-9]{0,38})$/;

/** True for a whole number that every JSON reader sees the same way. */
export function isWhole(value: unknown, low = 0): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= low;
}
