// The fixed parts of a scan: what is checked and the rule for each area. From docs/sample-scan-report.json.
export const POLICY_VERSION = 'scan-rules-1'

const RULES = {
  Secrets: 'No passwords, keys or tokens in the code',
  Dependencies: 'No dependencies with published vulnerabilities',
  Code: 'No unsafe code patterns (OWASP Top 10 rules)',
  'AI agent': 'AI output and tools are checked before use'
}
const CHECKS = [
  ['SCAN-gitleaks', 'Secrets', 'Gitleaks: secrets in files'],
  ['SCAN-heimdall-secrets', 'Secrets', 'Heimdall: secrets in files'],
  ['SCAN-osv', 'Dependencies', 'OSV: known vulnerable packages'],
  ['SCAN-semgrep', 'Code', 'Semgrep: unsafe code patterns'],
  ['SCAN-bandit', 'Code', 'Bandit: unsafe Python'],
  ['SCAN-ai-rules', 'AI agent', 'Heimdall: unsafe AI agent code']
]

export const policy = {
  policy_version: POLICY_VERSION,
  roles: ['Repository'],
  actions: Object.keys(RULES),
  permissions: Object.entries(RULES).map(([action, rule]) => ({ role: 'Repository', action, rule })),
  active_rules: null
}

export const pendingChecks = () => CHECKS.map(([case_id, action, summary]) => ({
  case_id, role: 'Repository', action, summary, expected: RULES[action],
  observed: null, outcome: 'PENDING', attempts: 0, completed: 0, violations: 0
}))
