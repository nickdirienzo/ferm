---
name: ferm
description: Turn product intent into human-ratified acceptance criteria and review a frozen change using independent investigations from different models. Use when a product owner asks to develop or review a feature with the assurance workflow.
metadata:
  version: "0.1.0"
---

# ferm

Start with what the owner wants to be true. For a new feature, propose short, independently falsifiable criteria with stable IDs. Connect each to the owner's intent. Surface ambiguities that change the outcome, failure conditions, uncovered intent, and when each criterion starts to bind. Discuss the exact wording and obtain explicit ratification before implementing. For an existing feature, start from the ratified text and identify affected obligations across the project.

Use the bundled [agent operating notes](references/workflow.md) to create or reopen the project's records. Handle file formats, evidence collection, and report generation yourself. Keep product intent and history with the adopting project. The first release supports local advisory review on macOS and Linux.

1. **Build against the agreement.** Additions, revisions, and retirements go back to the owner before taking effect. A future release obligation can still be in progress during development. Once accepted on a branch, preserve it on later merges until the owner ratifies a change.
2. **Freeze the work.** Capture the exact inputs and approved policy. Give at least two investigators using distinct underlying models the same packet in separate contexts. Each investigates before seeing the others' submissions. If a second model is unavailable, show the missing investigation in the review. Preserve the original findings and link any follow-up to its parent.
3. **Try to defeat each claim.** Have each investigator demonstrate the expected and observed behavior, look for counterexamples, and explain controls, assumptions, and limits. Start with a concrete observation the owner can understand. Report missing evidence as such. Authoritative automated checks require independent review and approval from the owner or their designated human.
4. **Return the HTML.** Lead with the owner's request, what was built, what happened in the experiments, each investigator's interpretation, and what remains unproven. Keep disagreement visible and originals inspectable. Distinguish an approved test result, an agent assessment, and a human decision. Surface the specific product question. Assign reproducible failures and stale verification to the agents.
5. **Record the owner's judgment.** A copied reply is a draft. Only transcribe an explicit judgment for the reviewed candidate and evidence. The owner can disagree with investigators and must address material objections when accepting. A confirmed in-scope violation remains blocking. Fresh investigation requires a fresh human decision. This version has no carry-forward cache.
