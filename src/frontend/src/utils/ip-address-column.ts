// Use the same width for editable and read-only Hosts tables. IPv4 needs
// up to 15 characters, IPv6 with an embedded IPv4 up to 45. Include room
// for proportional hex glyphs and cell padding; invalid drafts cannot grow
// the table beyond the longest legal address.
export function ipAddressColumnWidth<T>(
  rules: readonly T[],
  addressOf: (rule: T) => string,
): string {
  let characters = 15;
  for (const rule of rules) {
    characters = Math.min(45, Math.max(characters, addressOf(rule).length));
    if (characters === 45) break;
  }
  return `calc(${characters} * 1.1ch + 1rem)`;
}
