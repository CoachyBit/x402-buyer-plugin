/**
 * One spelling for each address, so that the same request cannot be paid twice under two names.
 *
 * What two programs could read differently is refused: spaces, characters that need encoding, dot segments, user names,
 * and numbers for a host that are not a plain IPv4 address. The Python package has the same rules and the same test file.
 */
import { isIP } from "node:net";
import { PaymentRefusedError } from "./errors.ts";

const PARTS =
  /^(https?):\/\/([a-z0-9._-]+|\[[0-9a-f:]+\])(?::([0-9]{1,5}))?(\/[^?#]*)?(?:\?([^#]*))?(?:#.*)?$/is;
const TEXT = /^(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*$/;

/** `url` is what is sent and what is locked. `origin` and `path` are what a receipt has to name. */
export interface Address {
  readonly url: string;
  readonly origin: string;
  readonly host: string;
  readonly path: string;
}

function refuse(): PaymentRefusedError {
  return new PaymentRefusedError("bad_url", "the address cannot be read in only one way");
}

/** The one spelling of a host. An entry of a domain list has to pass the same rule. */
export function readHost(text: string): string {
  const host = text.toLowerCase();
  if (host.startsWith("[")) {
    if (isIP(host.slice(1, -1)) !== 6) throw refuse();
    const { hostname } = new URL(`https://${host}/`);
    if (/^\[::ffff:[0-9a-f]+:[0-9a-f]+\]$/.test(hostname)) throw refuse();
    return hostname;
  }
  const name = host.replace(/\.$/, "");
  const labels = name.split(".");
  if (labels.includes("")) throw refuse();
  if (/^([0-9]+|0x[0-9a-f]*)$/.test(labels.at(-1) ?? "") && isIP(name) !== 4) throw refuse();
  return name;
}

/** Decodes what needs no encoding and writes the rest in upper case (RFC 3986, 6.2.2). */
function sameSpelling(text: string): string {
  return text.replace(/%([0-9A-Fa-f]{2})/g, (encoded, hex: string) => {
    const char = String.fromCharCode(Number.parseInt(hex, 16));
    return /[A-Za-z0-9._~-]/.test(char) ? char : encoded.toUpperCase();
  });
}

/** The one spelling of an http or https address. Throws PaymentRefusedError with the code `bad_url`. */
export function readAddress(url: string): Address {
  const parts = url.length <= 8192 ? PARTS.exec(url) : null;
  if (parts === null) throw refuse();
  const [, rawScheme = "", rawHost = "", rawPort, rawPath = "/", rawQuery = ""] = parts;
  if (!TEXT.test(rawPath) || !TEXT.test(rawQuery)) throw refuse();
  const path = sameSpelling(rawPath);
  const query = sameSpelling(rawQuery);
  if (path.split("/").some((part) => part === "." || part === "..")) throw refuse();
  const scheme = rawScheme.toLowerCase();
  const host = readHost(rawHost);
  const standard = scheme === "https" ? 443 : 80;
  const port = rawPort === undefined ? standard : Number(rawPort);
  if (port < 1 || port > 65_535) throw refuse();
  const origin = `${scheme}://${host}${port === standard ? "" : `:${port}`}`;
  return { url: origin + path + (query ? `?${query}` : ""), origin, host: host.replace(/^\[|\]$/g, ""), path };
}
