# airlock

[![CI](https://github.com/wyrd-company/airlock/actions/workflows/ci.yml/badge.svg)](https://github.com/wyrd-company/airlock/actions/workflows/ci.yml)

Audits a GitHub repository against compiled rules and reports gaps that would
block a release.

A rule states a requirement; a check is the compiled procedure that evaluates
it. A gap is an evaluated rule the repository does not meet. Configuration
sets parameters and severity through reasoned exceptions; it never selects
rules. A waiver is a rule with effective severity
`none`, from a reasoned exception or absent required configuration. The report
lists its reason and does not run its check. A fix closes a gap, and its fix
kind identifies Airlock, an agent, or an operator as the author. See the
[glossary](docs/terms/).

The audit runs checks through the GitHub API and prints a report. Its client
never writes, and every audit credential is verified read-only before first
use. The interactive session applies settings fixes and may author the initial
commit of a repository it is creating; it never modifies an existing
repository's files. The local `align-files`
command may author deterministic files in an explicit working tree, but never
stages, commits, pushes, or opens a pull request.

## Install

Not yet published to any registry. Build from source:

```sh
cargo install --git https://github.com/wyrd-company/airlock airlock-cli
```

## Install the `repository-standards` skill

Airlock carries the complete `repository-standards` agent skill, including its
platform references, topics vocabulary, and templates. Emit it directly into
your agent skill directory:

```bash
airlock skill ~/.agents/skills/repository-standards
```

The target must not exist. Use `--force` only to replace a tree previously
emitted by Airlock; the command verifies its `.airlock-skill` provenance marker
and refuses any other file or directory. Airlock never merges an emitted tree
with local changes. To adopt an older standalone copy that has no marker, move
it aside and emit a fresh tree. With no target, the command writes
`repository-standards` in the current directory.

The generated `references/conformance.md` quotes the compiled rules version
and digest. Its rule statements, severities, sections, and evaluation modes
come from those rules; the remaining guidance and reference material is
hand-written in Airlock. The rule-by-rule inspection guidance in
`references/check-guidance.md` is generated from the per-rule modules too.
Command output also reminds operators to cite a rule id and its statement
together, never the id alone.

The minimum supported Rust version is 1.88.

## Quickstart

Acquire a read-only credential, then audit a repository:

```sh
airlock auth login
airlock audit wyrd-company/airlock
```

## The console

Bare `airlock`, with no arguments, opens the interactive release-readiness
console:

```sh
airlock
```

The console is the only surface that carries out the closing moves a person
must make, and it has no subcommand and no flag. An agent holding this binary
therefore has nothing to invoke: the guarantee is that the code path does not
exist, not that a check declines to take it.

Creating a repository is align against the maximally unaligned case. The
operator chooses the owner, names the repository, and chooses its visibility
and declared capabilities in the console. Because an empty repository has no
branch against which Airlock can open a pull request, the console writes the
first commit directly: a single branch-creating commit carrying the
deterministic files the owner's policy requires. That commit is the sole direct
file-write exception; after it, Airlock audits the repository normally and
every later file change follows the ordinary pull-request path. Airlock ships
no policy and no built-in scaffold.

It requires an interactive terminal on both stdin and stdout. Under a pipe, a
redirect, or a scheduler it exits non-zero without rendering anything, and names
what to run instead. `airlock audit` is the complete unattended findings
surface, and `airlock agent-work` is its work-list projection for an executing
agent.

Two keys are live everywhere: `t` switches between the dark and light palettes,
and `ctrl-c` exits. `NO_COLOR` is honoured, and every distinction the interface
draws survives it. The terminal is restored on every exit path, including a
panic and a signal.

See [terminal interface design](docs/technical-designs/terminal-interface.yml) for what each
screen shows and why.

## GitHub Action

The Airlock action audits the repository running the workflow, in repository
mode, on the run's own token. It is a composite action that runs the engine
as WebAssembly from the committed `dist/`, on a pinned Node. No step installs
Rust.
It audits through the GitHub REST API, so the repository need not be checked
out, and it reads no secret. [The action](docs/action.md) documents its
inputs, outputs, report artifact and build.

```yaml
permissions:
  contents: read
  actions: read
  attestations: read

steps:
  - id: audit
    uses: wyrd-company/airlock@0123456789abcdef0123456789abcdef01234567 # 0.1.0
    with:
      mode: repository
      token: ${{ github.token }}
      policy: example-org/.github:.github/airlock.yml
```

Replace the example revision with the full commit SHA of the release your
repository has reviewed, and keep the release tag as the comment.

### Repository mode

GitHub offers no way to list an installation token's permissions, so Airlock
reads the run token's grant from where it is declared. It reads the running
job's `permissions` from the workflow file at `GITHUB_WORKFLOW_SHA`, through
the API, and uses the workflow's `permissions` when the job declares none. It
accepts the token only when all of these hold:

- Airlock runs inside GitHub Actions;
- the audited repository is the run's own, `GITHUB_REPOSITORY`;
- every declared permission is `read`, or the job declares `read-all`.

It refuses the token for any other level, `write` and `none` included. It also
refuses it when no permissions are declared, because the token then holds the
repository's defaults, and for a job that calls a reusable workflow.

Before reading the job, Airlock places the token as the run's own, by what a
caller cannot forge. The token must be in the form `ghs_15368_<JSON Web
Token>`, the GitHub Actions app's. As its first request,
`GET /installation/repositories` must answer with the run's repository alone,
by id and name. A token from another App, or for another repository, is
refused before anything is audited. Another `GITHUB_TOKEN` of the same
repository, and code the caller runs in the job, are outside what this
proves: see [what the action proves](docs/action.md#what-the-action-proves).

The audit step passes Node an allowlisted environment, so it ignores every
proxy variable and `NODE_EXTRA_CA_CERTS`, and needs direct TLS to
`GITHUB_API_URL`. It needs a Linux runner whose `/bin/sh` is dash (Debian or
Ubuntu), as GitHub's hosted Ubuntu runners have. A self-hosted runner behind
a TLS-inspecting proxy is not supported.

The job's permissions bound only the run's own token, so Airlock admits an
installation token only when it is that token. The action's own step sets
`AIRLOCK_RUN_TOKEN` to `github.token` in its `env`, which the caller cannot
override, and Airlock compares the credential with it, after trimming both.
It refuses any other installation token, and with no run token it refuses
every installation token. Nothing is ever sent with the run token.
A workflow that runs `airlock audit --mode repository` itself sets
`AIRLOCK_RUN_TOKEN` to `${{ github.token }}` for the same comparison.

`token` may hold a credential of your own instead, verified as
[the read path](#the-read-path) describes. `AIRLOCK_TOKEN` in the step's
environment still works for one. With such a credential, `repository` may name
another repository.

### Central mode has moved to the Airlock Worker

The action runs repository mode only. `mode: central` is refused, with a
message that names the Airlock Worker's scheduled central audit, which audits
every repository of the owner. The composite action's central inputs are
removed: `app-id`, `key-name`, `installation-repositories`, `vault-url`,
`azure-tenant-id` and `azure-client-id`. So is the `airlock-central-report`
artifact. The command line's `airlock audit --mode central` still works as
[below](#central-mode-on-the-command-line).

### Outcome and report

The step exposes `outcome` (`conformant`, `nonconformant` or `incomplete`),
`complete`, and `findings-location`, the absolute runner path of the findings
document. It also exports `AIRLOCK_FINDINGS`, `AIRLOCK_OUTCOME` and
`AIRLOCK_COMPLETE` to later steps. It uploads the document as the
**`airlock-findings-<job.check_run_id>`** artifact, which the Airlock Worker
reads. Remove any step of your own that uploads `airlock-findings`: the
action uploads the report itself, and its `artifact` output names it.

A conformant audit succeeds. A nonconformant one fails the step. An
incomplete one fails it too, unless `fail-on-incomplete: "false"` is set. The
outputs then still say `outcome: incomplete` and `complete: false`.

When Airlock does not audit, such as on a refused token, the findings
document is a stable incomplete one: `outcome: incomplete`, `complete: false`,
the mode, and the reason. An empty file is never published as a report.

Before making any audit request, the same verifier as the command-line
interface enumerates the credential's authority. It refuses the credential if
any permission is writable or cannot be proved read-only. Airlock has no
mutating GitHub client methods, so the action can report changes but can never
apply them. The action masks both tokens before it prints anything, and no
output, exported variable, document or artifact carries either one.

### Central mode on the command line

`airlock audit <owner> --mode central` audits every repository of the owner
in one run, signed in as Airlock Safe. It needs a GitHub Actions job's OpenID
Connect token, from a job that enters the `airlock-safe` environment and holds
only `id-token: write`. It takes these six values:

| Flag | Variable | Value |
| ---- | -------- | ----- |
| `--app-id` | `AIRLOCK_SAFE_APP_ID` | Airlock Safe's App id, `4409712`; any other is refused |
| `--key-name` | `AIRLOCK_SAFE_KEY_NAME` | The Key Vault key that holds Airlock Safe's private key |
| `--installation-repositories` | `AIRLOCK_SAFE_INSTALLED_ON` | `<owner>/*` |
| `--vault-url` | `AZURE_KEY_VAULT_URL` | The vault's `https://` address, with no path |
| `--azure-tenant-id` | `AZURE_TENANT_ID` | The Entra ID tenant |
| `--azure-client-id` | `AZURE_CLIENT_ID` | The client id of the identity whose federated credential trusts the job |

Central mode accepts no credential: `--token`, `--token-file`,
`--token-stdin` or `AIRLOCK_TOKEN` is refused, and so is `--ref`. It signs in
through these steps, and a failure names the step:

1. `inputs`: the six inputs are valid, and the App id is Airlock Safe's.
2. `azure-sign-in`: Airlock requests the job's OpenID Connect token for the
   audience `api://AzureADTokenExchange` and exchanges it at Entra ID for a
   Key Vault token.
3. `key-vault-sign`: Key Vault signs the SHA-256 digest of Airlock Safe's
   RS256 JSON Web Token with the key. The token's `iss` is the App id, `iat`
   is sixty seconds ago and `exp` is 540 seconds ahead. The identity needs
   only the data action `Microsoft.KeyVault/vaults/keys/sign/action` on the
   key.
4. `app-identity`: `GET /app` names id `4409712` and slug `airlock-safe`,
   with every permission `read`.
5. `installation-lookup`: Airlock finds the owner's installation of the App.
6. `installation-scope`: the installation's `repository_selection` is `all`,
   and `installation-repositories` is `<owner>/*`.
7. `token-request`: Airlock mints an installation token, and the minting
   response lists only `read` permissions. A token that lists anything else is
   revoked and refused.

Airlock then audits every repository the installation lists, in name order,
against the owner's policy. It writes one report: the verified credential,
each repository's findings document or the reason it could not be audited,
and counts. The report's outcome is the worst repository's: incomplete, then
nonconformant, then conformant. A listing Airlock could not walk to the end,
an empty listing, or a repository it could not audit makes the run
incomplete.

The installation token stays in memory and is revoked when the run ends.
Every input that can be refused is read before the token is minted, so no
refusal leaves it unrevoked. If revoking fails, Airlock warns and still
reports, because the read-only token expires on its own within the hour.

No message carries a token, an assertion, a signature or a request body, and
none repeats text a service chose. A sign-in failure names the step and the
HTTP status. It names the service's error code only when the code is one
Airlock knows: an OAuth error code or AADSTS number from Entra ID, or a Key
Vault error code. GitHub's messages are never repeated. The report's errors
carry the status, the cause and the endpoint. GitHub's permission and
request-id headers, and the `Date` a report records as when settings were
observed, are kept only when they have the shape GitHub gives them. Everything
central mode prints is redacted of its token last, so an echo that got past
every other guard prints as `[redacted]`.

With no `--policy`, airlock reads `{owner}/.github:.github/airlock.yml` for the
audited repository's owner. Airlock ships no built-in policy, so a repository
whose owner has none cannot be audited — that is an error, not an empty run.

Output is text on a terminal and JSON otherwise, so piping needs no extra flag:

```sh
airlock audit wyrd-company/airlock --policy ./policy.yml | jq '.summary'
```

At the end of an agent's work, `agent-work` re-runs the same audit and projects
its findings into the agent's file work:

```sh
airlock agent-work wyrd-company/airlock --working-tree .
```

Its `agent_work` contains Gaps classified as `airlock` or `agent`.
`operator_deferred` lists operator work. `run_errors` names missing inputs and
failed observations. `waived`, `routed`,
`unbuilt`, and `out_of_scope` list rules not evaluated here. These lists
carry counts, identities, evidence, reasons, and settling surfaces. `met` keeps
evaluated Met outcomes as handoff context. `maturity` retains the observed rung
and prospective assessments from that audit. The `observation`
block records whether files came from the API tree or the local working tree.

This check establishes whether the agent work list is clear. It is not an audit
substitute or a repository conformance claim. A clear list can coexist with
operator work, unbuilt checks, waivers, routed or out-of-scope rules, and other
repository gaps; run `airlock audit` for the complete findings authority.

`airlock audit --list-rules` prints the complete rules: every rule id,
its statement, its severity, its compiled check and declared gates, and what
closing its gap would take.
That last part is the fix catalogue — read it to know what airlock
would do to a repository before pointing it at one.

To see what it would change about a particular repository rather than in
general:

```sh
airlock audit owner/example --format text
```

To author only the Airlock fix kind in a checkout:

```sh
airlock align-files wyrd-company/airlock --working-tree .
```

## What the exit code means

| Code | Result | Meaning |
| ---- | ------ | ------- |
| `0` | `conformant` | No blocking Gaps and no run errors |
| `1` | `nonconformant` | At least one blocking Gap, with no run errors |
| `2` | `incomplete` | Airlock could not complete its job |

An evaluated rule has exactly one outcome: `met` or `gap`. Severity is
`none`, `advisory`, or `blocking`. A blocking Gap sets exit `1`; an advisory
Gap leaves the exit code unchanged. An agent assessment is advisory evidence;
only the compiled check decides Met or Gap.

The JSON document uses schema version `2`. Its `findings` list contains the
Met and Gap results. Separate lists identify work without an outcome:

- `waived`: effective severity `none`; the check does not run. Each entry names
  the rule and its authorization reason.
- `routed`: a compiled gate sends the rule to another run or surface.
  `needs-github-api` routes the whole rule to a credentialed API-tree audit
  or Action. A disclosure gate names the interactive session. An unobserved
  repository owner routes the Renovate preset comparison after file presence,
  valid JSON, typed `extends`, and a nonempty preset list have been checked. The
  built-binary regression `renovate_without_owner_preserves_json_and_extends_diagnostics`
  covers these independent diagnostics.
- `unbuilt`: this evaluation reaches a declared part of the check that Airlock
  has not built. It names the reason and needs a release with that check built.
  Other branches of the same check still decide Met or Gap.
- `out_of_scope`: observed maturity is below the rule's earliest rung, or a
  compiled check reached its declared boundary with no release units declared.
  Both use reason `out-of-scope`. Evidence code `maturity_out_of_scope` identifies
  the rung boundary; `no_release_units_declared` identifies the release-unit
  boundary. Neither has a Met or Gap outcome or changes the exit code. A known
  earlier rung is settled before later-rule inputs are read. Malformed or
  unreadable release-unit declarations remain run errors when that boundary is
  reached.
- `run_errors`: a failed read, exhausted budget, truncated input, or missing
  input with no declared gate. Every run error sets exit `2`, at any severity.
  A credentialed endpoint failure is a run error, never routing.
  Absent required topic reference data defaults to severity `none`, with waiver
  reason `no reference data configured` when the topic map is absent. A partial
  map names its missing required topic categories in alphabetical order.
  Configured malformed data remains a run error. The regressions
  `absent_topic_configuration_waives_checks_before_reading_repository_inputs` and
  `partial_topic_configuration_names_missing_categories_before_reading_repository_inputs`
  exercise both waiver reasons.

Waived, routed, unbuilt, and out-of-scope entries have no Met or Gap outcome and
do not change the exit code. A rule is evaluated whole or routed whole when
it requires an API-only fact. Other rules continue to run. A clean report
with waivers, routed, unbuilt, or out-of-scope work is distinguishable from one
where every rule was evaluated.

The tests `decided_outcomes_match_the_integration_base`,
`a_waived_rule_does_not_run_its_check`,
`the_api_gate_routes_a_whole_file_tree_rule`,
`disclosure_routing_and_a_missing_input_without_a_gate_are_distinct`, and
`unbuilt_branches_preserve_decided_outcomes` verify these contracts.

The binary's exit contract is unconditional. The action keeps
`fail-on-incomplete: "false"` as an override of its own: an incomplete audit
then succeeds while reporting `outcome: incomplete` and `complete: false`. The
override also covers a missing or refused credential. A mode other than
repository refuses it. `action/tests/action.test.mjs` verifies this.
Blocking Gaps still fail the action.

On Unix, a closed output pipe terminates silently on signal 13 (`SIGPIPE`),
commonly reported by shells as status 141.

`airlock agent-work` asks whether agent file work remains. Its codes are `0`
for `agent_work_clear`, `1` for `agent_work_remains`, and `2` for
`could_not_settle`. It retains waived, routed, unbuilt, out-of-scope, and
run-error lists.
Operator work does not turn a clear agent work list into a claim that the repository
meets every rule.

## Fix kinds

Every registered rule declares, as compiled-in data, what closing its gap
takes. Each finding carries that declaration in `fix_class`: a stable
code, what the change would be, whether it is reversible, and the fix kind it
travels in — or `none_reason` when airlock offers no fix. The
classification tells the consumer who can act and through which surface.

| Fix kind                 | What it means                                                                                              | Who does the work                                 |
| -------------------- | ---------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| `airlock` | The same gap resolves to the same file content in every repository                                         | Airlock authors locally; the caller delivers a PR |
| `agent`      | The fix is repository-specific file content — prose, or configuration wired to this repository's toolchain | An agent authors it; a human reviews              |
| `operator`   | The fix sits behind the administration API, and `administration: write` is indivisible                     | A human, behind the TUI                           |
| _(none)_             | A human attestation, a fix outside the repository, or history surgery airlock will not automate            | Nobody — the reason says why                      |

Fix kind is the only authorship gate. Mechanical evaluation is not enough:
README presence, task wiring, job permissions, and other mechanically observed
facts can still need repository judgment and therefore remain
`agent`.

The classification is not part of the rules digest. The digest attests what
every rule means and how it is evaluated — the compiled rule contract. Fix is
airlock's answer to a gap, and a better
answer must not invalidate policy compatibility.

## Reading fixes

`airlock audit` shows each observed gap's fix code, fix kind, change,
reversibility and contextual detail. It names rules with no fix and their reasons.
Waived, routed, unbuilt, out-of-scope and run-error entries remain visible.

```sh
airlock audit owner/example --format text
```

Fixes are derived without credentials from the fresh audit report. They are
for display. The JSON work list is the machine surface; there is no JSON plan
or stored plan to apply. Airlock re-observes each rule immediately before acting
and decides from that observation.

## Closing settings gaps

The interactive terminal session is the only surface that holds the
write-capable Airlock Admin credential. Opening a repository performs a fresh
full observation. Applying a settings fix then observes that rule
again immediately before the request and once more afterwards. The transcript
reports the request as one step, but derives pass or fail only from the final
observation. An accepted request that leaves the setting unchanged remains a
failure in the queue.

The confirmation names the rule, fix code, exact change, and
reversibility before any request is sent. Input-free settings of the same kind
can share one confirmation, but each retains its own pre-observation, request,
post-observation, and transcript. Transfers, repository names, and ruleset
choices are confirmed singly from values the session has freshly observed or
the operator has explicitly entered. Airlock never guesses a target.

GitHub does not reveal secret values. A credential rename that creates a new
secret therefore opens the shared value- and length-hidden entry surface; the
operator supplies the value immediately before confirming the named write.
The value never enters the queue, confirmation, transcript, or any rendered
frame, and airlock never claims it verified the value works. No settings flow
writes a repository file.

## Closing file gaps

`airlock align-files` is non-interactive and single-repository. It observes the
working tree, authors only failing `airlock` findings, and then
re-observes the affected rules through the working-tree source. It consumes the
same `worktree::read_facts` boundary as the audit; a path that boundary refuses
is refused here too.

Dirty trees are normal in agent loops. The command reports dirtiness before
and after, but does not reject it. A target path already modified relative to
HEAD is skipped with a reason, including a path made dirty only by checkout
line-ending normalization. Each successful path is written through a temporary
file and same-directory rename. A failure exits nonzero and includes every path
already written and the path not written.

When several findings claim the same file, one fix owns that path for
the run. The report tells the caller to commit that write and run the command
again; the next observation, not a remembered finding, decides what remains.

The JSON and text reports include path operations, rule ids, fix
codes, skipped reasons, post-write findings and their sources, agent-work
delegations, and read-only pull-request context. The well-known delivery branch
is `airlock/align`. `open`, `none`, and `unknown` are distinct; unknown never
means none. A second run re-observes the checkout and writes nothing when the
repository is unchanged.

Airlock stops before every git operation. The caller chooses commit
granularity, stages and commits the reported paths, pushes `airlock/align`, and
opens a draft pull request. Where `CODEOWNERS` exists, the caller derives and
requests the applicable reviewers from that file; where it does not, the
pull-request description says plainly that no CODEOWNERS reviewers were
available. The command's read-only observation reports an existing pull
request so the caller can suppress duplicates. Live caller-side duplicate
suppression remains an integration responsibility.

Agent fixes are not filled with boilerplate. The report hands their
rule, fix, evidence, and source to an agent. Emit task 82's embedded
guidance with:

```sh
airlock skill repository-standards
```

The agent authors the repository-specific content and sends it through the
same draft-pull-request review. Operator fixes never enter either
file path: they require a person in the terminal interface because GitHub's
`administration: write` permission is too broad to grant an agent.

The CLI release used here should be pinned with the same released-version
discipline documented under [GitHub Action](#github-action); the packaged
audit Action does not invoke `align-files`. A fleet workflow installs the CLI,
checks out one repository per matrix job, and invokes this single-repository
command. Airlock does not add a second multi-repository runner or aggregate
fleet results.

The post-write working-tree result says what is true locally. The default
branch remains unaligned until the pull request merges, so an API observation
of the default branch stays open in the meantime.

## Two observation sources

File-level rules can be observed two ways; platform rules only one.

- **API tree** (the default): every git-backed fact is read from GitHub at a
  single resolved commit. This is the source for scheduled audits, the
  Action, and any run without a checkout. Airlock never requires a clone.
- **Local working tree** (`--working-tree <path>`): file-level rules are read
  from a checkout on disk, **as it stands** — including uncommitted and
  untracked content, because that is what an agent that just wrote changes is
  asking about. Gitignored files are excluded: a rule satisfied only by an
  ignored file is not satisfied. Tracked files are still read even when an
  ignore rule matches them.

Platform rules — settings, rulesets, tags, history, secrets — have no local
equivalent and are never inferred from a working tree. With a repository and
a credential (`airlock audit owner/repo --working-tree .`) they still come
from the API and the run mixes sources; without a credential
(`airlock audit --working-tree . --policy ./policy.yml`) each rule with a
declared API gate is listed as `routed`, with reason `needs-github-api` and the
credentialed API-tree audit or Action as its settling surface. Routing leaves
the exit code unchanged.

Every finding carries a `source` field naming what decided it (`api` or
`working-tree`; null when nothing observed it), and the report carries an
`observation` block stating the run's terms: which source served each half,
the working tree's HEAD commit, and whether the tree was dirty. "Clear
against an unpushed working tree" and "clear against the default branch" are
different facts; the output never lets one wear the other's words. A local
result with `dirty: true` describes something not yet committed, and a
working-tree run that had to assume the default branch says so with
`default_branch_observed: false`.

## Configuration

Airlock reads `.github/airlock.yml` in the organization's reserved `.github`
repository and in the audited repository. The organization file governs
exceptions. The repository file holds declarations and exception requests.
Unknown keys, malformed parameters and exceptions without a reason are
configuration errors. Configuration never selects rules.

```yaml
# Organization .github repository: .github/airlock.yml
version: 0.6.0
exceptions:
  REPO-META-06:
    reason: Keep repository discovery concise
    min-topics: 3
    max-topics: 8
  REPO-META-07:
    reason: Shared topic vocabulary
    topics:
      artifact-type: [cli, library]
      ecosystem: [rust, node]
  REPO-META-09:
    reason: Shared topic vocabulary
    topics:
      artifact-type: [cli, library]
      ecosystem: [rust, node]
  REPO-DOCS-01:
    reason: Small utilities can document usage in their README
    repositories:
      example-org/sample:
        reason: Usage is complete in README.md
        severity: none
```

Every exception names a compiled rule. Parameters sit beside `reason` and
`severity`. A waiver is `severity: none`; the report keeps its reason visible.
A rule with absent required configuration is visibly not asked.

```yaml
# Audited repository: .github/airlock.yml
version: 0.6.0
description: A command line utility
topics: [cli, rust]
merge:
  squash: true
  rebase: true
  merge_commit: false
  delete_branch_on_merge: true
exceptions:
  REPO-DOCS-02:
    reason: One module requires no separate architecture guide
    severity: none
```

Each rule has a compiled `allow_override` permission. The organization can
set `allow-override: false` on its exception to refuse repository requests.
It cannot loosen a compiled prohibition. Refused requests remain visible in
`policy_observations` and do not change the rule. Repository requests cannot
set override authority. Working-tree audits read requests from the committed
file; uncommitted requests grant nothing.

`version` is the accepted Airlock generation. A repository may accept a later
generation than its organization but cannot accept an earlier one. Each rule's
compiled `since` release identifies its introduction. Rules newer than the
accepted generation are evaluated and reported with `new: true`; their gaps
do not fail the gate. Run errors still make the audit incomplete with exit 2.
`repository_generation_cannot_lag_organization` and
`organization_can_tighten_but_not_loosen_compiled_override_permission` pin these
configuration boundaries.

Template identity is organization-only configuration:

```yaml
exceptions:
  REPO-TPL-01:
    reason: Expected release process
    allow-override: false
    record-path: .toha.json
    templates:
      - source: gh:example-org/catalog#bundle
        ref: main
        minimum: release@2.0.0
        parts: [alpha, beta]
```

The existing structured template shape is validated at load. Each parent is
required at its `target` (default `.`); recorded commits must be reachable from
`ref` and descend from `minimum` when supplied. An empty list is visibly not
configured. A repository request cannot waive or replace these expectations.
`template_configuration_shape_and_compiled_prohibition_are_preserved` checks the
configuration contract. REST tests in `template_identity.rs` cover evaluation
and the absence of template repository requests outside scope or under a waiver.

A topic parameter can also name a local or remote vocabulary file, for example
`topics: example-org/.github:airlock/topics.yml`. Remote configuration cannot
read local files. Configuration sources are bounded and pinned by commit/blob
or content digest; their identities appear in `policy.sources` and contribute
to the bundle digest. `--policy owner/repo:path[@ref]` selects an explicit
organization source; `--policy ./path` reads one from disk.

Examples of both files are in [`docs/examples/`](docs/examples/). No file
migration runs. An existing configuration is validated as supplied.

## Credentials

Airlock has two credential paths. They share no code, no storage, and no
identity, and neither can reach the other's.

### The read path

Every subcommand runs on it. Airlock reads a token from `--token`,
`--token-file`, or `--token-stdin` first, then `AIRLOCK_TOKEN`, then the profile
written by `airlock auth login`. `audit --mode central` reads none of these and
refuses any that is set: it signs in as Airlock Safe, as
[central mode](#central-mode-on-the-command-line) describes.

It deliberately ignores `GH_TOKEN`, `GITHUB_TOKEN`, the `gh` credential store,
and git credential helpers. A tool that refuses write access should not quietly
pick up the write-capable credential already sitting in your environment. The
run's own token reaches Airlock only when a workflow hands it over explicitly,
as the Action's `token` input or on standard input.

`--token` puts a credential in your shell history and in process listings.
Prefer `--token-file` or `--token-stdin`.

Every token is verified before its first use, and the rule is positive
enumeration: airlock accepts a token only when it can list the token's whole
grant and every entry in that list is a read.

- **`ghu_`**, issued by the Airlock Safe app: every installation the token can
  reach is listed, across every page, and each must be attested to that app by
  **both** its numeric app id and its slug — an id survives a rename, a slug
  does not — and must carry only `read` permissions.
- **`ghp_` / `gho_`**: the exact scopes from `X-OAuth-Scopes` must all appear on
  a closed, reviewed list of scopes whose full authority is read-only. An
  unknown scope is refused rather than assumed safe, a missing header is an
  unread grant rather than an empty one, and a response carrying the header
  twice has no single answer and is refused too.
- **`ghs_`**, an installation token, is accepted only by
  `audit --mode repository`, as the run's own token. Its grant is the running
  job's declared permissions, as [repository mode](#repository-mode)
  describes. Every other surface refuses it: GitHub states an installation
  token's permissions only in the response that minted it.
- **`github_pat_`** and unknown prefixes are refused as unverifiable. GitHub
  offers no way to enumerate a fine-grained token's permissions, and probing
  for write access would break the read-only contract airlock exists to keep.

`airlock auth status` says which source would be used and what it grants.
`airlock auth login` runs the device flow and stores the result at
`$XDG_CONFIG_HOME/airlock/config.toml`, created `0600` before anything is
written to it, replaced atomically, and refused on later runs if it has become
a symlink or readable by anyone but you.
`airlock auth token --profile <name>` verifies a stored profile and writes only
its token to standard output; see
[A long-lived credential of your own](#a-long-lived-credential-of-your-own).

### Airlock's own CI

Airlock's workflows hold no Airlock credential and read no secret. `audit.yml`
runs the action from this checkout (`uses: ./`) in repository mode with
`token: ${{ github.token }}`. The CI
`dogfood` job pipes `github.token` to `task dogfood:ci`, which runs
`airlock audit --mode repository --token-stdin` on the binary it builds, with
the same token in `AIRLOCK_RUN_TOKEN`. Each job declares only `read`
permissions, which is what lets Airlock accept the run's token.

Both workflows read their policy from `.github/dogfood-policy.yml`.

### A long-lived credential of your own

A repository outside an organization's central audit can give the Action an
Airlock Safe user token of its own, stored as a secret. Repositories on the
delivery standard hold no repository secret and use repository mode instead.
The supported credential is a non-expiring `ghu_` user access token:

1. An operator disables **Expire user authorization tokens** in the Airlock
   Safe app's optional features.
2. The operator runs `airlock auth login --profile ci` and approves the device
   flow in the browser. With expiry disabled, the profile stores the access
   token without an expiry or refresh token.
3. The operator runs `airlock auth token --profile ci`. Airlock verifies the
   stored token is Airlock-Safe-issued and wholly read-only before writing only
   the token to standard output.
4. The operator pipes that value into an Actions secret of the repository,
   and the workflow gives it to the Action as `token`:

   ```bash
   airlock auth token --profile ci |
     gh secret set AIRLOCK_TOKEN --repo example-org/example
   ```

   If the receiving command exits before reading the token, Airlock follows
   normal Unix pipe semantics: it exits silently on `SIGPIPE` (signal 13,
   commonly reported by shells as status 141) rather than printing a panic.

Treat the output of `airlock auth token` as a secret: keep it out of shell
history, logs, and shared terminals.

This chooses a long-lived credential to avoid giving CI any write authority.
GitHub rotates refresh tokens on every exchange, so refreshing in a job would
either require forbidden `secrets: write` access to persist the successor or
leave later and concurrent jobs with a stale token. The accepted trade-off is
a long-lived token whose permissions are read-only by app registration and are
verified again by Airlock before every audit. To rotate it, repeat the device
flow and replace the repository secret.

### The write path

The interactive console runs on it, and reads with it too, so a session never
acquires a second token.

It has exactly one source: the GitHub App device flow, approved by you in a
browser. There is no config file entry, no environment variable, and no
command-line flag, because the type that holds the credential can be built from
nothing else. Everything below is a property of the code rather than a policy
it follows:

- **It is never stored.** Not in a file, not in the environment, not in a child
  process, and not after the session ends. Its bytes are overwritten when it
  goes — wherever it is dropped, including on the way out of a session that has
  already closed. A session leaves its home directory and its working directory
  exactly as it found them; the suite runs one and watches both.
- **No refresh token is kept.** GitHub sends one alongside the access token; it
  is overwritten on arrival and never reaches the session.
- **No child process is started**, so there is nothing to export it to. The
  console does not open your browser for you, for exactly that reason.
- **Its value is never displayed.** The sign-in screen shows the credential's
  source and its grant, and nothing else. The interface is not given the
  credential at all: it is told that one exists, and the type that draws names
  nothing that could carry it.
- **Nothing a server says is executed by your terminal.** Codes, addresses, and
  error text are sanitized where they leave the network worker: control
  characters, escape sequences, and bidirectional overrides are replaced, and
  lengths are bounded.
- **A scan code never points anywhere the response chose.** A scan code is
  followed without being read, so one is drawn only for an address at the origin
  airlock sent its own request to. Any other address is printed as the text it
  is, and the screen says why it was not encoded.
- **There is no subcommand and no flag** that acquires it, and none that
  mutates. `--yes` exists on nothing.

The grant is write-capable because applying a repository or organisation
setting requires `administration: write`, which GitHub does not subdivide. That
grant belongs to the interactive session alone. `airlock audit` refuses any
token carrying write access, and does so before its first request.

The accepted app is bound at compile time, by both its numeric id and its slug —
an id survives a rename and a slug does not, so neither alone is sufficient. A
runtime override would be a way to point airlock at an app of someone's
choosing, which is the whole thing the binding prevents.

| App           |    App id | Slug            | Client id              | Build                      |
| ------------- | --------: | --------------- | ---------------------- | -------------------------- |
| Airlock Admin | `4409767` | `airlock-admin` | `Iv23li6LeVszqbchI9Ah` | shipped                    |
| Airlock Test  | `4419504` | `airlock-test`  | `Iv23liTl9KRNwxjFhrfA` | `--features test-identity` |

**Airlock Test is a development affordance**, not a supported configuration. It
is installed on `mmenm` only, and that bound is the point of it: while the
aligning code is least trustworthy, a wrong repository selection cannot reach a
production account, because the console's organization list is the set of
reachable installations and no production account is on it. A shipped binary is
built without the feature and contains no code, and no string, that could accept
it; the test suite asserts that against the built artifact rather than against a
setting.

Airlock Admin's registered grant is:

| Permission                       | Level |
| -------------------------------- | ----- |
| `metadata`                       | read  |
| `actions`                        | read  |
| `administration`                 | write |
| `contents`                       | write |
| `environments`                   | write |
| `secrets`                        | write |
| `variables`                      | write |
| `organization_administration`    | write |
| `organization_secrets`           | write |
| `organization_custom_properties` | admin |
