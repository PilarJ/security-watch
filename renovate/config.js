// Global configuration for self-hosted Renovate.
// The list of repositories comes from ../repos.json - the single place where repos are added or removed.
const fs = require('fs');

const { repos } = JSON.parse(fs.readFileSync('/config/repos.json', 'utf8'));

module.exports = {
  platform: 'github',
  // A repo with `renovate_config` becomes a repository object, so the extra config applies only to it.
  repositories: repos
    .filter((r) => r.renovate !== false)
    .map((r) => (r.renovate_config ? { repository: r.repo, ...r.renovate_config } : r.repo)),

  // Repositories don't need their own renovate.json - this config is enough.
  // If a repository has one, its settings take precedence.
  onboarding: false,
  requireConfig: 'optional',

  gitAuthor: process.env.RENOVATE_GIT_AUTHOR || 'security-watch <security-watch@users.noreply.github.com>',
  binarySource: 'install', // Renovate installs composer/node/python/... on demand
  timezone: process.env.RENOVATE_TIMEZONE || 'UTC',

  // --- defaults for all repositories ---
  extends: ['config:recommended', ':dependencyDashboard'],
  labels: ['dependencies'],
  prHourlyLimit: 4,
  prConcurrentLimit: 10,

  // Regular updates only at night on weekdays, grouped into a single PR per repo.
  schedule: ['before 7am every weekday'],
  packageRules: [
    {
      // Minor/patch: one grouped PR per repo, merged by Renovate only after every status check on it
      // has passed (ignoreTests stays false). Every PilarJ repo has at least the Security check.
      matchUpdateTypes: ['minor', 'patch', 'pin', 'digest'],
      groupName: 'non-major dependencies',
      groupSlug: 'non-major',
      automerge: true,
      automergeType: 'pr',
      // Supply-chain guard: a release must be 3 days old (time to get yanked) before Renovate
      // even proposes it, so nothing fresh is merged automatically.
      minimumReleaseAge: '3 days',
      internalChecksFilter: 'strict',
    },
    {
      // Major versions: one PR per dependency for a developer to review and merge; never automerged.
      matchUpdateTypes: ['major'],
      automerge: false,
      addLabels: ['major'],
    },
  ],

  // Security fixes: immediately, outside the schedule, each as a separate PR.
  osvVulnerabilityAlerts: true,
  vulnerabilityAlerts: {
    labels: ['security', 'dependencies'],
  },
};
