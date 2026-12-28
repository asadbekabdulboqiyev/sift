# Flaky-test policy

A test that fails intermittently is a defect, not noise. It teaches the team
to ignore red, and a red that is ignored is how a real failure ships. This
policy makes every flake visible and temporary.

## Rules

1. **Report, do not retry away.** A flake is reported with the failing run
   (log, OS, Go version, and the seed for fuzz/randomized tests). Re-running
   until green is not a fix.
2. **Quarantine within 24 hours** if the flake is not fixed immediately. A
   quarantined test is:
   - listed in `test-quarantine.txt` with an owner, an expiry and an issue,
   - skipped in code with the marker `t.Skip("quarantined: <reason>")` at the
     top of the test, so it neither runs nor masquerades as passing.
3. **The expiry is hard.** An entry may live at most 30 days ahead and the CI
   check fails the day it expires. There is no renewal by editing the date
   without fixing the test: the owner must either fix it, delete it, or
   justify a new entry in review.
4. **Unquarantine only with evidence**: 20 consecutive green runs of the test
   (or of its package under the same conditions that used to flake), linked
   from the issue.
5. **Never quarantine a security test quietly.** A quarantined test that
   verifies signatures, trust anchors, authorization or evidence integrity is
   escalated to the security owner.

## The list

`test-quarantine.txt` is checked by `scripts/check-quarantine.sh`
(`make quarantine-check`, also part of `make verify`):

- every entry has the six pipe-separated fields,
- the expiry is today or later, and no more than 30 days ahead,
- the named test exists in the named package,
- the test actually contains the `quarantined:` skip marker.

An empty list is valid and is the desired state.
