// Exercises the real pttSpam.js against the rule as the task states it:
// "5 activations within 3 seconds, each transmission lasting less than 0.5s".
const s = require("../pttSpam");

let failed = 0;
function check(label, got, want) {
    const ok = JSON.stringify(got) === JSON.stringify(want);
    if (!ok) failed++;
    console.log(
        `${ok ? "PASS" : "FAIL"}  ${label}` +
            (ok ? "" : `  (got ${JSON.stringify(got)}, want ${JSON.stringify(want)})`),
    );
}

/** Taps the key: down at `at`, up `heldMs` later. Returns the release result. */
function tap(state, at, heldMs) {
    s.notePttPressed(state, at);
    return s.notePttReleased(state, at + heldMs);
}

console.log("-- the rule, exactly as written --");
{
    const st = s.createSpamState();
    const results = [];
    // Five taps of 100ms at 500ms intervals: 5 keyings inside 2.1s, all short.
    for (let i = 0; i < 5; i++) results.push(tap(st, 1000 + i * 500, 100).spam);
    check("the fifth short tap inside 3s is spam", results, [false, false, false, false, true]);
}

{
    const st = s.createSpamState();
    const results = [];
    // Four is not five.
    for (let i = 0; i < 4; i++) results.push(tap(st, 1000 + i * 500, 100).spam);
    check("four taps are not spam", results, [false, false, false, false]);
}

{
    const st = s.createSpamState();
    const results = [];
    // Five taps spread over 4 seconds: never five inside any 3s window.
    for (let i = 0; i < 5; i++) results.push(tap(st, 1000 + i * 1000, 100).spam);
    check("five taps spread over 4s are not spam", results, [false, false, false, false, false]);
}

{
    const st = s.createSpamState();
    const results = [];
    // Five keyings in quick succession, but each one long enough to say something.
    for (let i = 0; i < 5; i++) results.push(tap(st, 1000 + i * 550, 500).spam);
    check("five keyings of 500ms are not spam", results, [false, false, false, false, false]);
    check("a 500ms keying is not counted short", tap(st, 9000, 500).short, false);
    check("a 499ms keying is counted short", tap(st, 9600, 499).short, true);
}

{
    const st = s.createSpamState();
    // A real conversation in among the taps must not be laundered into a pass:
    // long keyings neither count nor clear the record.
    tap(st, 0, 100);
    tap(st, 200, 100);
    tap(st, 400, 2000); // a real transmission
    tap(st, 2500, 100);
    tap(st, 2600, 100);
    check("a long keying does not clear the short ones", tap(st, 2700, 100).spam, true);
}

console.log("-- the window is measured between activations --");
{
    // "Activates PTT 5 times within 3 seconds": the span that matters is press
    // to press. Anchoring on releases instead shifts it by the difference
    // between the first and last hold, which is enough to let a real burst
    // through -- this is the case that used to escape.
    const presses = [0, 100, 200, 300, 2600];
    const run = (holds) => {
        const st = s.createSpamState();
        let last = null;
        presses.forEach((p, i) => {
            s.notePttPressed(st, p);
            last = s.notePttReleased(st, p + holds[i]);
        });
        return last.spam;
    };
    check("five activations in 2.6s is spam", run([50, 50, 50, 50, 50]), true);
    check(
        "still spam when the last is held 490ms and the first 1ms",
        run([1, 50, 50, 50, 490]),
        true,
    );
}

{
    // And the boundary is real in the other direction: presses 3.1s apart are
    // not five activations within three seconds, whatever the holds.
    const st = s.createSpamState();
    let last = null;
    [0, 100, 200, 300, 3100].forEach((p) => {
        s.notePttPressed(st, p);
        last = s.notePttReleased(st, p + 50);
    });
    check("five activations spanning 3.1s is not spam", last.spam, false);
}

console.log("-- the window really slides --");
{
    const st = s.createSpamState();
    tap(st, 0, 100);
    tap(st, 100, 100);
    tap(st, 200, 100);
    tap(st, 300, 100);
    // The first four are now more than 3s old, so this is the first in its window.
    check("taps that aged out do not count", tap(st, 5000, 100).spam, false);
    tap(st, 5100, 100);
    tap(st, 5200, 100);
    tap(st, 5300, 100);
    check("but five fresh ones do", tap(st, 5400, 100).spam, true);
}

console.log("-- tripping it clears the record --");
{
    const st = s.createSpamState();
    for (let i = 0; i < 4; i++) tap(st, i * 100, 50);
    check("fifth trips", tap(st, 400, 50).spam, true);
    check("the very next tap does not trip again", tap(st, 500, 50).spam, false);
    for (let i = 0; i < 3; i++) tap(st, 600 + i * 100, 50);
    check("it takes another five to trip again", tap(st, 900, 50).spam, true);
}

console.log("-- a release with no press is not a strike --");
{
    const st = s.createSpamState();
    for (let i = 0; i < 4; i++) tap(st, i * 100, 50);
    // A duplicate release, or one arriving after a reconnect ate the press.
    check("an unpaired release counts for nothing", s.notePttReleased(st, 450), {
        heldMs: 0,
        short: false,
        spam: false,
    });
    check("and the real fifth tap still trips", tap(st, 500, 50).spam, true);
}

console.log("-- the cooldown --");
{
    const st = s.createSpamState();
    s.startCooldown(st, 10000, 10);
    check("remaining is the full length at the start", s.cooldownRemainingSeconds(st, 10000), 10);
    check("counts down", s.cooldownRemainingSeconds(st, 15000), 5);
    check("rounds up rather than saying 0 too early", s.cooldownRemainingSeconds(st, 19800), 1);
    check("is over at the deadline", s.cooldownRemainingMs(st, 20000), 0);
    check("and stays over", s.cooldownRemainingMs(st, 99000), 0);
}

{
    const st = s.createSpamState();
    check("a zero cooldown is no cooldown", s.startCooldown(st, 1000, 0), 0);
    check("and leaves nothing to wait out", s.cooldownRemainingMs(st, 1000), 0);
}

console.log("-- the dispatcher's setting --");
check("an unset room takes the deployment default", s.resolveCooldownSeconds(undefined, 10), 10);
check("null is also unset", s.resolveCooldownSeconds(null, 25), 25);
check("0 is a setting, not an absence", s.resolveCooldownSeconds(0, 10), 0);
check("a set value wins over the default", s.resolveCooldownSeconds(45, 10), 45);
check("five minutes is allowed", s.resolveCooldownSeconds(300, 10), 300);
check("more than five minutes is clamped", s.resolveCooldownSeconds(600, 10), 300);
check("negative is treated as off", s.resolveCooldownSeconds(-5, 10), 0);
check("nonsense falls back to the default", s.resolveCooldownSeconds("abc", 10), 10);
check("fractions are rounded", s.clampCooldownSeconds(10.6), 11);

console.log("-- the stated thresholds are the stated thresholds --");
check("short keying threshold", s.SHORT_KEYING_MS, 500);
check("keyings needed", s.SPAM_KEYINGS, 5);
check("window", s.SPAM_WINDOW_MS, 3000);
check("default cooldown", s.DEFAULT_COOLDOWN_SECONDS, 10);
check("maximum cooldown is five minutes", s.MAX_COOLDOWN_SECONDS, 300);

console.log(failed === 0 ? "\nall checks passed" : `\n${failed} FAILED`);
process.exit(failed === 0 ? 0 : 1);
