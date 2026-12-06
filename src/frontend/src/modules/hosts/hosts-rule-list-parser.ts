import {
  RULE_LIST_TEXT_LIMIT,
  type ParsedRuleLine,
  type ParsedRuleList,
  type RuleListType,
} from "../groups/rule-list-parser";
import { hostRuleKey, HostsDataError, isHostRuleType, parseHostImportLines } from "./hosts-data";

/** Hosts uses the routing editor/worker protocol, with its own DNS and PCRE
 * semantics. One malformed source line blocks Apply instead of losing data. */
export function parseHostRuleList(
  text: string,
  ruleType: RuleListType,
  previewLimit = 500,
): ParsedRuleList {
  const parsed: ParsedRuleList = { lines: [], totalLines: 0, stats: {}, entries: [] };
  const seen = new Set<string>();
  let previewLength = 0;
  const preview = (text: string, type: ParsedRuleLine["type"]) => {
    if (parsed.lines.length < previewLimit && previewLength < RULE_LIST_TEXT_LIMIT) {
      const remaining = RULE_LIST_TEXT_LIMIT - previewLength;
      const value = text.length <= remaining ? text : `${text.slice(0, remaining - 1)}…`;
      parsed.lines.push({ text: value, type, isValid: Boolean(type && type !== "INVALID") });
      previewLength += value.length;
    }
    if (type) parsed.stats[type] = (parsed.stats[type] || 0) + 1;
    parsed.totalLines++;
  };
  try {
    if (ruleType !== "auto" && !isHostRuleType(ruleType))
      throw new HostsDataError("Unsupported hosts rule type");
    for (const line of parseHostImportLines(text, ruleType)) {
      if (line.error) {
        parsed.error ??= { message: line.error.message, line: line.error.line };
        preview(line.text, "INVALID");
        continue;
      }
      const rule = line.rule;
      preview(line.text, rule?.type ?? null);
      if (!rule) continue;
      const key = hostRuleKey(rule);
      if (seen.has(key)) continue;
      seen.add(key);
      parsed.entries.push({
        rule: rule.rule,
        type: rule.type,
        name: rule.address,
        enable: rule.enable,
      });
    }
    if (!parsed.entries.length && !parsed.error)
      parsed.error = { message: "Enter at least one rule" };
  } catch (error) {
    parsed.error = {
      message: error instanceof HostsDataError ? error.message : "Failed to import rules",
    };
    preview(text, "INVALID");
  }
  return parsed;
}
