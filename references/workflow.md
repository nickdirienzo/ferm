# Running the bundled helpers

Use Python 3.9 or later on macOS or Linux. Run the existing module from the **parent of the installed `ferm` folder**, passing absolute paths for product inputs, state and output. The commands below use `run_review` as shorthand for that invocation.

```sh
run_review() (
  cd "$skill_parent" || exit 1
  python3 -E -s -B -m ferm --state "$project_state" "$@"
)
```

Choose a durable project-specific state directory outside the frozen source tree. Keep it and generated HTML out of investigator packets. Freeze a clean export of the exact product revision. The snapshot includes untracked files in the selected directory and skips only Git metadata and Python caches. Supply all inputs needed to reason about affected criteria. Record omitted dependencies or environment assumptions as limits.

## Start or resume a review

For an existing project, reopen its journal. For a new project, prepare an empty register with the project's subject and initialize once with `run_review init "$register"`.

```json
{"version":1,"subject":"Product under review","intents":{},"requirements":{},"origins":{},"ratifications":[],"lineage":{}}
```

Prepare a proposed register by adding intent and requirement ID-to-text entries and mapping each requirement ID to its intent in `origins`. Use `propose FILE EXPLANATION`, present its actual diff, and record `ratify PROPOSAL HUMAN` only after the owner's explicit reply. Keep the reply and its reference. Record uncovered intent with `gap INTENT TEXT`. Use `bind REQUIREMENT FIRST HUMAN RATIONALE` for the ratified scope. FIRST is `merge`, `release`, `inapplicable`, or `unknown`.

For an approved artifact-identity check, register `check NAME digest RELATIVE_FILE EXPECTED_SHA512` using the independently established expected bytes. Record independent `check-review`, then human `check-approval`, each with name, actor and rationale. Bind the check with `--check NAME`. A digest demonstrates file identity. For behavioral claims, investigators exercise the product's own checks under its authorized execution policy and preserve the observations and reproduction steps. The bundled executable probes are specific to the synthetic settings example. Report a missing required mechanical procedure as a gap.

## Investigate and present

1. Run `freeze SOURCE BRANCH` and retain its candidate ID. Run `packet CANDIDATE REQUIREMENT NEW_DIRECTORY` before dispatch. Give investigators the packet and relevant authorized test environment. The packet contains the exact frozen bytes. In this local prototype the operator verifies model identity and context separation.
2. Each original submission contains the packet's `candidate`, `requirement`, and `revision`, plus `investigator`, `model`, unique `run`, `initial: true`, `parent: null`, and an `assessment` of `met`, `unmet`, `undetermined`, or `inapplicable`. Supply text for `mechanism`, `observations`, `argument`, `assumptions`, `limitations`, `challenge`, and `controls`. Each `doubts` entry has `id`, `target`, `concern`, and a boolean `material`. Use `submit FILE` to retain each original. A follow-up sets `initial` to false and names its parent digest.
3. Use `replay CANDIDATE REQUIREMENT CHECK` for each approved procedure. Generate `report CANDIDATE release OUTPUT.html` (or `merge`). Link the file to the owner. For readable default reports, ask investigators to open each observation with the experiment, expected result, and actual result, then give the reproduction detail.
4. Use `inspect CANDIDATE REQUIREMENT` to obtain the exact evidence digest and concern IDs. Record an authorized decision with `decide CANDIDATE REQUIREMENT EVIDENCE_DIGEST ASSESSMENT HUMAN RATIONALE`. For acceptance, record the owner's reasons for resolving material concerns with `--answers FILE`. Generate the report again after recording the decision. `gate CANDIDATE ACTION` returns 0 for eligible and 1 for blocked. Invalid input returns 2.

The local operator can write the journal and supply identities. Binding CI or release enforcement requires protected verification inputs, authenticated approvals, and isolation independent of candidate code. An upgrade can change the verifier identity. Re-evaluate freshness with the bundled helper.
