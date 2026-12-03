"""The darwin-cross job holds the real-repo oracle check (#788).

negative-control used to re-run the whole darwin cross-check on the real
repository to compare its counts with the metadata oracle; the darwin-cross job
already runs that check, so the comparison reads that run's log instead. These
tests keep the wiring from being dropped or made mute.
"""

import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
CI = ROOT / ".github" / "workflows" / "ci.yml"
GATE = "ci/gates/darwin-cross-check.sh"
ORACLE = "ci/gates/darwin-cross-oracle.py"
LOG = '"$RUNNER_TEMP/darwin-cross-check.log"'


def wiring_violations(doc):
    steps = (((doc or {}).get("jobs") or {}).get("darwin-cross") or {}).get("steps") or []
    runs = [(i, s) for i, s in enumerate(steps) if isinstance(s, dict) and "run" in s]
    gate = [(i, s) for i, s in runs if GATE in s["run"]]
    oracle = [(i, s) for i, s in runs if ORACLE in s["run"]]
    found = []
    if len(gate) != 1:
        return [f"darwin-cross runs the gate in {len(gate)} steps, not exactly one"]
    if len(oracle) != 1:
        return [f"darwin-cross runs the oracle in {len(oracle)} steps, not exactly one"]
    (gi, gs), (oi, os_) = gate[0], oracle[0]
    if gs.get("shell") != "bash":
        found.append("the gate step must set `shell: bash` so pipefail carries the gate's status through tee")
    if f"| tee {LOG}" not in gs["run"]:
        found.append(f"the gate step does not tee its output to {LOG}")
    if oi <= gi:
        found.append("the oracle step does not come after the gate step")
    if LOG not in os_["run"]:
        found.append(f"the oracle step does not read {LOG}")
    if "if" in os_ or os_.get("continue-on-error"):
        found.append("the oracle step must run unconditionally after the gate and fail the job")
    return found


def job(steps):
    return {"jobs": {"darwin-cross": {"steps": steps}}}


GATE_STEP = {"shell": "bash", "run": f"bash {GATE} 2>&1 | tee {LOG}"}
ORACLE_STEP = {"run": f"python3 {ORACLE} . {LOG}"}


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
        self.assertTrue(any("tee" in v for v in wiring_violations(job([step, ORACLE_STEP]))))

    def test_oracle_reading_another_log_fails(self):
        step = {"run": f"python3 {ORACLE} . /tmp/other.log"}
        self.assertTrue(any("does not read" in v for v in wiring_violations(job([GATE_STEP, step]))))

    def test_conditional_or_soft_oracle_fails(self):
        for extra in ({"if": "false"}, {"continue-on-error": True}):
            step = dict(ORACLE_STEP, **extra)
            self.assertTrue(any("unconditionally" in v for v in wiring_violations(job([GATE_STEP, step]))), extra)


if __name__ == "__main__":
    unittest.main()
