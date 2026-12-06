import { RuleListParserSession, type RuleListRequest } from "../groups/rule-list-parser";
import { parseHostRuleList } from "./hosts-rule-list-parser";

const session = new RuleListParserSession(undefined, parseHostRuleList);

self.onmessage = (event: MessageEvent<RuleListRequest>) => {
  self.postMessage(session.handle(event.data));
};
