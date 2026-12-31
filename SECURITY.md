# Security

WITNESS makes one promise: a bundle that verifies with exit 0 against a pinned key contains only receipts the boundary signed, in the order it signed them, with nothing removed.

Anything that breaks that promise is a vulnerability. So is a way to get the boundary to run an action without a receipt, to sign an action it did not run, or to let a delegated envelope do more than its parent.

## Reporting

Use GitHub's private vulnerability reporting: the "Report a vulnerability" button under the Security tab of this repository. Please don't open a public issue for something that breaks the promise above.

Include the smallest bundle or intent that shows the problem, and the output of `python verify.py` on it. You will get an answer within a week.

Findings that only work outside the threat model in the README (the agent can read the boundary key, the boundary host is compromised) are still welcome, but as regular issues.

## Scope

In scope: `src/runtime_witness/`, `verify.py`, the bundle and receipt formats.

Out of scope: the example keys in `examples/`, which are public on purpose.

## Supported versions

Only the latest release gets fixes until 1.0.

## Past audits

Before the first release the code went through three rounds of review, 23 findings in total. 22 are fixed and covered by regression tests (`test_sec_*`, `test_r2_*`, `test_r3_*`). The open one is documented under Limits in the README: an allowed command that can create symlinks lets an agent block bash calls until an operator removes the link.

Before 0.5.4 we audited the code again, ourselves: 13 findings, one of them high. 12 are fixed and listed in the changelog. The open one is informational: the versions of our dependencies are not pinned by hash. No one outside the project has audited WITNESS.
