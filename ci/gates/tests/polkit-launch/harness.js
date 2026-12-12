"use strict";
const fs = require("fs");
const vm = require("vm");

const file = process.argv[2];
const source = fs.readFileSync(file, "utf8");
const UIDS = { alice: "1000\n", bob: "1001\n", root: "0\n" };
const RESULT = { YES: "yes", NO: "no", NOT_HANDLED: "not_handled" };

function decide({ id = "org.freedesktop.systemd1.manage-units", unit, verb, user = "alice", member = true, spawn }) {
  const rules = [];
  const polkit = {
    Result: RESULT,
    addRule: (f) => rules.push(f),
    spawn: spawn || ((argv) => {
      if (argv.length !== 4 || argv[0] !== "/usr/bin/id" || argv[1] !== "-u" || argv[2] !== "--" || !(argv[3] in UIDS)) {
        throw new Error("unexpected argv " + JSON.stringify(argv));
      }
      return UIDS[argv[3]];
    }),
  };
  vm.runInNewContext(source, { polkit }, { filename: file });
  if (rules.length !== 1) {
    return "rules:" + rules.length;
  }
  const details = { unit, verb };
  const action = { id, lookup: (k) => details[k] };
  const subject = { user, isInGroup: (g) => member && g === "maknae" };
  const got = rules[0](action, subject);
  return got === undefined ? "undefined" : got;
}

let failed = 0;
function expect(label, want, input) {
  let got;
  try {
    got = decide(input);
  } catch (e) {
    got = "threw: " + e.message;
  }
  if (got === want) {
    console.log("fixture-ok: " + label);
  } else {
    console.log("FIXTURE-FAIL: " + label + " -> " + got + ", want " + want);
    failed++;
  }
}

const own = "maknae-launch@1000.service";
expect("own uid start is YES", RESULT.YES, { unit: own, verb: "start" });
expect("another uid's start is NO", RESULT.NO, { unit: "maknae-launch@1001.service", verb: "start" });
expect("uid 0's start is NO", RESULT.NO, { unit: "maknae-launch@0.service", verb: "start" });
expect("a uid that begins with the own uid is NO", RESULT.NO, { unit: "maknae-launch@10000.service", verb: "start" });
expect("a zero-padded own uid is NO", RESULT.NO, { unit: "maknae-launch@01000.service", verb: "start" });
for (const verb of ["stop", "restart", "try-restart", "reload", "kill", "set-property", "reset-failed"]) {
  expect("own uid " + verb + " is NO", RESULT.NO, { unit: own, verb });
}
expect("a non-member's stop is NO", RESULT.NO, { unit: own, verb: "stop", member: false });
expect("a non-member's own start is NOT_HANDLED", RESULT.NOT_HANDLED, { unit: own, verb: "start", member: false });
expect("an id lookup that throws is NO", RESULT.NO, {
  unit: own,
  verb: "start",
  spawn: () => {
    throw new Error("id: exit 1");
  },
});
expect("maknae-launch-runtime@ is NOT_HANDLED", RESULT.NOT_HANDLED, { unit: "maknae-launch-runtime@1000.service", verb: "start" });
expect("another unit is NOT_HANDLED", RESULT.NOT_HANDLED, { unit: "maknaed.service", verb: "start" });
expect("no unit is NOT_HANDLED", RESULT.NOT_HANDLED, { unit: undefined, verb: "start" });
expect("another action is NOT_HANDLED", RESULT.NOT_HANDLED, { id: "org.freedesktop.login1.reboot", unit: own, verb: "start" });

process.exit(failed === 0 ? 0 : 1);
