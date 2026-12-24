import type { AnalyzeResponse } from './types';

export type StepStatus = 'warning' | 'clear' | 'notChecked';

/** What Live Analysis covered of the four phishing steps. Steps 3 and 4 need the browser extension. */
export function fourStepStatus(result: AnalyzeResponse): [StepStatus, StepStatus, StepStatus, StepStatus] {
  const asked = result.requested_details;
  const message: StepStatus = asked == null ? 'notChecked' : asked.length ? 'warning' : 'clear';
  const links = result.checked_links ?? [];
  const linkWarning = (result.supporting_signals ?? []).includes('url_model') || links.some(link =>
    !!link.blacklist?.match_type || !!link.brand?.decisive || (link.brand?.score ?? 0) > 0 || !!link.patterns?.length);
  const link: StepStatus = !links.length ? 'notChecked' : linkWarning ? 'warning'
    : links.every(item => item.analysis_complete) && !result.links_truncated ? 'clear' : 'notChecked';
  return [message, link, 'notChecked', 'notChecked'];
}
