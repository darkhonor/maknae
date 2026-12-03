"""The darwin-cross job holds the real-repo oracle check (#788).

negative-control used to re-run the whole darwin cross-check on the real
repository to compare its counts with the metadata oracle; the darwin-cross job
already runs that check, so the comparison reads that run's log instead. These
tests keep the wiring from being dropped or made mute.
"""

import pathlib
import re
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
CI = ROOT / ".github" / "workflows" / "ci.yml"
GATE = "ci/gates/darwin-cross-check.sh"
ORACLE = "ci/gates/darwin-cross-oracle.py"
LOG = '"$RUNNER_TEMP/darwin-cross-check.log"'


GATE_RUN = f"bash {GATE} 2>&1 | tee {LOG}"
ORACLE_RUN = f"python3 {ORACLE} . {LOG}"
JOB_NEEDS = "affected"
JOB_IF = "${{ always() && (needs.affected.result != 'success' || needs.affected.outputs.build == 'true') }}"


def wiring_violations(doc):
    job = ((doc or {}).get("jobs") or {}).get("darwin-cross") or {}
    steps = job.get("steps") or []
    runs = [(i, s) for i, s in enumerate(steps) if isinstance(s, dict) and "run" in s]
    gate = [(i, s) for i, s in runs if GATE in s["run"]]
    oracle = [(i, s) for i, s in runs if ORACLE in s["run"]]
    if len(gate) != 1:
        return [f"darwin-cross runs the gate in {len(gate)} steps, not exactly one"]
    if len(oracle) != 1:
        return [f"darwin-cross runs the oracle in {len(oracle)} steps, not exactly one"]
    (gi, gs), (oi, os_) = gate[0], oracle[0]
    found = []
    if job.get("continue-on-error"):
        found.append("the darwin-cross job must not set continue-on-error")
    if job.get("needs") != JOB_NEEDS or job.get("if") != JOB_IF:
        found.append(f"the darwin-cross job must keep `needs: {JOB_NEEDS}` and `if: {JOB_IF}` exactly")
    for what, step in (("gate", gs), ("oracle", os_)):
        if step.get("shell") != "bash":
            found.append(f"the {what} step must set exactly `shell: bash`, which also overrides any inherited defaults.run.shell")
        for key in ("if", "continue-on-error"):
            if key in step:
                found.append(f"the {what} step must not set `{key}`")
    if gs["run"].strip() != GATE_RUN:
        found.append(f"the gate step must run exactly `{GATE_RUN}`")
    if oi <= gi:
        found.append("the oracle step does not come after the gate step")
    if os_["run"].strip() != ORACLE_RUN:
        found.append(f"the oracle step must run exactly `{ORACLE_RUN}`")
    return found


def job(steps, **extra):
    return {"jobs": {"darwin-cross": dict({"needs": JOB_NEEDS, "if": JOB_IF, "steps": steps}, **extra)}}


GATE_STEP = {"shell": "bash", "run": GATE_RUN}
ORACLE_STEP = {"shell": "bash", "run": ORACLE_RUN}


class DarwinCrossOracleWiring(unittest.TestCase):
    def test_repository_ci_is_wired(self):
        self.assertEqual(wiring_violations(yaml.safe_load(CI.read_text())), [])

    def test_wired_fixture_passes(self):
        self.assertEqual(wiring_violations(job([GATE_STEP, ORACLE_STEP])), [])

    def test_missing_oracle_step_fails(self):
        self.assertTrue(wiring_violations(job([GATE_STEP])))

    def test_oracle_before_gate_fails(self):
        self.assertTrue(any("after" in v for v in wiring_violations(job([ORACLE_STEP, GATE_STEP]))))

    def test_gate_without_pipefail_shell_fails(self):
        step = {"run": GATE_STEP["run"]}
        self.assertTrue(any("shell: bash" in v for v in wiring_violations(job([step, ORACLE_STEP]))))

    def test_gate_not_teed_fails(self):
        step = {"shell": "bash", "run": f"bash {GATE}"}
        self.assertTrue(any("gate step must run exactly" in v for v in wiring_violations(job([step, ORACLE_STEP]))))

    def test_oracle_reading_another_log_fails(self):
        step = {"run": f"python3 {ORACLE} . /tmp/other.log"}
        self.assertTrue(any("must run exactly" in v for v in wiring_violations(job([GATE_STEP, step]))))

    def test_conditional_or_soft_oracle_fails(self):
        for extra in ({"if": "false"}, {"continue-on-error": True}):
            step = dict(ORACLE_STEP, **extra)
            self.assertTrue(any("oracle step must not set" in v for v in wiring_violations(job([GATE_STEP, step]))), extra)

    def test_muted_oracle_runs_fail(self):
        for run in (
            f"{ORACLE_RUN} || true",
            f"{ORACLE_RUN} | tee x",
            f"echo {ORACLE_RUN}",
            f"# {ORACLE_RUN}\ntrue",
        ):
            got = wiring_violations(job([GATE_STEP, {"run": run}]))
            self.assertTrue(any("must run exactly" in v for v in got), run)

    def test_oracle_with_own_shell_fails(self):
        step = dict(ORACLE_STEP, shell="bash {0} || true")
        self.assertTrue(any("oracle step must set exactly `shell: bash`" in v for v in wiring_violations(job([GATE_STEP, step]))))

    def test_job_level_continue_on_error_fails(self):
        got = wiring_violations(job([GATE_STEP, ORACLE_STEP], **{"continue-on-error": True}))
        self.assertTrue(any("continue-on-error" in v for v in got))

    def test_muted_gate_run_fails(self):
        step = dict(GATE_STEP, run=f"{GATE_RUN} || true")
        self.assertTrue(any("gate step must run exactly" in v for v in wiring_violations(job([step, ORACLE_STEP]))))

    def test_inherited_shell_fails(self):
        shell = {"run": {"shell": 'bash -c "source {0}; true"'}}
        bare = {"run": ORACLE_RUN}
        for doc in (
            job([GATE_STEP, bare], defaults=shell),
            dict(job([GATE_STEP, bare]), defaults=shell),
        ):
            self.assertTrue(any("oracle step must set exactly `shell: bash`" in v for v in wiring_violations(doc)))

    def test_disabled_or_narrowed_job_fails(self):
        for cond in ("false", "${{ false }}", "${{ needs.affected.outputs.build == 'true' }}"):
            got = wiring_violations(job([GATE_STEP, ORACLE_STEP], **{"if": cond}))
            self.assertTrue(any("must keep `needs" in v for v in got), cond)
        got = wiring_violations(job([GATE_STEP, ORACLE_STEP], needs=["affected", "gates"]))
        self.assertTrue(any("must keep `needs" in v for v in got))

    def test_oracle_allowlist_is_the_gates(self):
        gate = (ROOT / GATE).read_text()
        m = re.search(r'^for v in ([A-Z_ ]+); do\n\s*\[ -z "\$\{!v:-\}" \] \|\| BASE_ENV\+=', gate, re.M)
        self.assertIsNotNone(m, "the gate's BASE_ENV allowlist loop moved")
        oracle = (ROOT / ORACLE).read_text()
        o = re.search(r"^PASS_ENV = \(([^)]*)\)", oracle, re.M)
        self.assertIsNotNone(o, "the oracle's PASS_ENV moved")
        self.assertEqual(tuple(m.group(1).split()), tuple(re.findall(r'"([A-Z_]+)"', o.group(1))))


if __name__ == "__main__":
    unittest.main()
