/** Validated presentation records. History belongs to the application, not the view. */
export type LogEntry = {
  id: string;
  level: string;
  message: string;
  fields: { time: string; [key: string]: string };
  /** Exact received bytes, including embedded NUL/invalid UTF-8 and final newline. */
  raw?: readonly Uint8Array<ArrayBuffer>[];
  kind?: "session";
};

export const LOG_LEVELS: Readonly<Record<string, readonly [number, string]>> = {
  trace: [-1, "TRC"],
  debug: [0, "DBG"],
  info: [1, "INF"],
  warn: [2, "WRN"],
  error: [3, "ERR"],
  fatal: [4, "FTL"],
  panic: [5, "PNC"],
};

export function logLevel(level: string): readonly [number, string] {
  return Object.hasOwn(LOG_LEVELS, level) ? LOG_LEVELS[level] : [6, "???"];
}

/** Display-only escaping; the .log export uses original bytes. */
export function logText(value: string): string {
  return value.replace(/[\\\r\n\t\u0000-\u001f\u007f\u2028\u2029]/g, (char) => {
    if (char === "\\") return "\\\\";
    if (char === "\r") return "\\r";
    if (char === "\n") return "\\n";
    if (char === "\t") return "\\t";
    return `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`;
  });
}

export type LogToken = { kind: "text" | "key" | "ip"; text: string };

function isMissingValue(value: string): boolean {
  let text = value.trim();
  const quote = text[0];
  if ((quote === '"' || quote === "'") && text.length > 1 && text.at(-1) === quote) {
    text = text.slice(1, -1).trim();
  }
  return text === "" || text === "unknown" || text === "undefined" || text === "null";
}

/** Only the rendered view omits absent values; search and export retain the source. */
export function visibleLogFields(fields: LogEntry["fields"]): [string, string][] {
  return Object.entries(fields).filter(([key, value]) => key !== "time" && !isMissingValue(value));
}

type MessageField = { separator: number; start: number; valueStart: number };

/** Spaces can belong to a value; quoted or escaped key-like text is never a boundary. */
function messageFields(value: string): MessageField[] {
  const fields: MessageField[] = [];
  const key = /[A-Za-z_][A-Za-z0-9_.-]*=/y;
  const whitespace = /\s/;
  let quote = "";
  let boundary = true;
  let separator = 0;
  for (let index = 0; index < value.length; index++) {
    const char = value[index];
    if (char === "\\") {
      index++;
      boundary = false;
      continue;
    }
    if (quote) {
      if (char === quote) quote = "";
      continue;
    }
    // Apostrophes inside names (O'Reilly) are not the start of a quoted value.
    if ((char === '"' || char === "'") && (boundary || value[index - 1] === "=")) {
      quote = char;
      boundary = false;
      continue;
    }
    if (whitespace.test(char)) {
      if (!boundary) separator = index;
      boundary = true;
      continue;
    }
    if (boundary) {
      key.lastIndex = index;
      if (key.exec(value)) {
        fields.push({ separator, start: index, valueStart: key.lastIndex });
        index = key.lastIndex - 1;
      }
    }
    boundary = false;
  }
  return fields;
}

function isAddress(value: string): boolean {
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(value)) {
    return value.split(".").every((part) => Number(part) <= 255);
  }
  if (!value.includes(":")) return false;
  const [address, zone, ...extra] = value.split("%");
  if (extra.length || (zone !== undefined && !/^[\w.-]+$/.test(zone))) return false;
  try {
    // The URL parser validates compressed and IPv4-mapped IPv6 addresses.
    return new URL(`http://[${address}]/`).hostname.startsWith("[");
  } catch {
    return false;
  }
}

/** Display-only tokens: omit absent fields and never interpret log text as HTML. */
export function logTokens(value: string, keys = true): LogToken[] {
  const tokens: LogToken[] = [];
  function append(text: string, kind: LogToken["kind"] = "text") {
    if (text) tokens.push({ kind, text: logText(text) });
  }
  function appendValue(text: string) {
    let cursor = 0;
    // Include adjacent letters so an address-like domain or version is not partly colored.
    for (const match of text.matchAll(/[A-Za-z0-9_.:%-]+/g)) {
      let address = match[0];
      if (!isAddress(address)) {
        const endpoint = /^(\d+(?:\.\d+){3}):\d*$/.exec(address);
        if (!endpoint || !isAddress(endpoint[1])) continue;
        address = endpoint[1];
      }
      append(text.slice(cursor, match.index));
      append(address, "ip");
      cursor = match.index + address.length;
    }
    append(text.slice(cursor));
  }
  const fields = keys ? messageFields(value) : [];
  if (!fields.length) {
    appendValue(value);
    return tokens;
  }
  appendValue(value.slice(0, fields[0].separator));
  let omittedSeparator: string | undefined;
  for (const [index, field] of fields.entries()) {
    // A value can contain spaces; only a whole absent value may be hidden.
    const fieldValue = value.slice(field.valueStart, fields[index + 1]?.separator ?? value.length);
    const separator = value.slice(field.separator, field.start);
    if (isMissingValue(fieldValue)) {
      omittedSeparator ??= separator;
      continue;
    }
    // Do not leave leading whitespace when the first field(s) were omitted.
    // Reuse their preceding separator so their blank value does not survive as whitespace.
    if (tokens.length || index === 0) appendValue(omittedSeparator ?? separator);
    omittedSeparator = undefined;
    append(value.slice(field.start, field.valueStart), "key");
    appendValue(fieldValue);
  }
  return tokens;
}

/** Capture severity is controlled by the service configuration, not a second UI threshold. */
export function matchesLog(entry: LogEntry, filter: string): boolean {
  const needle = filter.trim().toLocaleLowerCase();
  return (
    !needle ||
    entry.message.toLocaleLowerCase().includes(needle) ||
    Object.entries(entry.fields).some(([key, value]) =>
      `${key}=${value}`.toLocaleLowerCase().includes(needle),
    )
  );
}

/** Legacy presentation formatting, also useful for synthetic session markers. */
export function formatLogs(entries: readonly LogEntry[]): string {
  return entries
    .map(({ fields, level, message }) => {
      const extra = Object.entries(fields)
        .filter(([key]) => key !== "time")
        .map(([key, value]) => `${logText(key)}=${JSON.stringify(value)}`)
        .join(" ");
      return `${logText(fields.time)} ${logLevel(level)[1]} ${logText(message)}${extra ? ` ${extra}` : ""}`;
    })
    .join("\n");
}

/** No server request and no giant joined copy of the entire log. */
export function logExportParts(entries: readonly LogEntry[]): BlobPart[] {
  const parts: BlobPart[] = [];
  for (const entry of entries) {
    if (entry.kind === "session") {
      parts.push(`# Recording session ${entry.fields.session}\n`);
    } else if (entry.raw) {
      for (const bytes of entry.raw) parts.push(bytes);
    } else {
      parts.push(`${formatLogs([entry])}\n`);
    }
  }
  return parts;
}
