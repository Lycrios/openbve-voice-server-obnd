// End-to-end check of PTT spam protection against a real running server.
//
// Unlike test/pttSpam.test.js, which exercises the rule on its own, this drives
// actual WebSocket clients: it proves the cooldown is applied where it matters,
// that the refusal stops anything reaching the room, and that a dispatcher -- and
// only a dispatcher -- owns how long it lasts.
//
// Needs a server of its own, because it changes a room setting and spams a key:
//
//   PORT=8099 ALLOW_ANONYMOUS_WS=true node server.js
//   VS_PORT=8099 node test/spam.e2e.js
//
// It is re-runnable: it sets the room's cooldown to the default itself rather
// than assuming a freshly started server.
const WebSocket = require("ws");

const PORT = Number(process.env.VS_PORT || 8099);
const URL = `ws://127.0.0.1:${PORT}`;

let failed = 0;
function check(label, got, want) {
    const ok = JSON.stringify(got) === JSON.stringify(want);
    if (!ok) failed++;
    console.log(
        `${ok ? "PASS" : "FAIL"}  ${label}` +
            (ok ? "" : `  (got ${JSON.stringify(got)}, want ${JSON.stringify(want)})`),
    );
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// A cooldown outlives the socket, by design -- so a re-run inside the last
// run's cooldown would find these identities still serving one. Each run gets
// its own names, which is also the only way the reconnect check below can mean
// what it says: the SAME name coming back, not a name that never left.
const RUN = Date.now().toString(36).slice(-5);
const who = (base) => `${base}-${RUN}`;

function connect(name, extra = {}) {
    return new Promise((resolve, reject) => {
        const ws = new WebSocket(URL);
        const client = { name, ws, messages: [], joined: null };
        ws.on("message", (raw) => {
            let msg;
            try {
                msg = JSON.parse(raw.toString());
            } catch {
                return; // binary audio relay frames
            }
            client.messages.push(msg);
            if (msg.type === "joined") client.joined = msg.payload;
        });
        ws.on("error", reject);
        ws.on("open", () => {
            ws.send(
                JSON.stringify({
                    type: "join",
                    payload: { userName: name, roomId: "mta-main", role: "operator", ...extra },
                }),
            );
            const started = Date.now();
            const wait = setInterval(() => {
                if (client.joined) {
                    clearInterval(wait);
                    resolve(client);
                } else if (Date.now() - started > 5000) {
                    clearInterval(wait);
                    reject(new Error(`${name} never joined: ` + JSON.stringify(client.messages)));
                }
            }, 25);
        });
    });
}

const send = (c, type, payload = {}) => c.ws.send(JSON.stringify({ type, payload }));
const since = (c, at, type) => c.messages.slice(at).filter((m) => m.type === type);
const mark = (c) => c.messages.length;

/** One tap of the key: down, held `heldMs`, up. */
async function tap(c, heldMs) {
    send(c, "ptt-request", {});
    await sleep(heldMs);
    send(c, "ptt-release", {});
    await sleep(40);
}

(async () => {
    const dispatcher = await connect(who("Desk"), { client: "board" });
    check("the desk is a dispatcher", dispatcher.joined.isRadioAdmin, true);

    // Put the room at the default first, so a re-run does not inherit whatever
    // the last one left behind.
    send(dispatcher, "set-ptt-cooldown-seconds", { seconds: 10 });
    await sleep(150);

    const operator = await connect(who("SpammyOperator"));
    const listener = await connect(who("Listener"));

    console.log("-- the setting reaches a joining client --");
    check("operator is told the room's cooldown", operator.joined.pttCooldownSeconds, 10);

    console.log("-- five taps inside three seconds is spam --");
    let m = mark(operator);
    let lm = mark(listener);
    for (let i = 0; i < 5; i++) await tap(operator, 60);

    const cooldowns = since(operator, m, "ptt-cooldown");
    check("the operator is put on cooldown", cooldowns.length, 1);
    check("for the room's ten seconds", cooldowns[0]?.payload.seconds, 10);
    check("and told why", cooldowns[0]?.payload.reason, "spam");

    // Five taps had to happen for the rule to count five; the point is what
    // happens after the fifth.
    const heard = since(listener, lm, "tx-state").filter((x) => x.payload.active).length;
    check("the five taps were heard (the rule counts five)", heard, 5);

    console.log("-- and the sixth goes nowhere --");
    m = mark(operator);
    lm = mark(listener);
    await tap(operator, 60);
    const denied = since(operator, m, "ptt-denied");
    check("the key is refused", denied[0]?.payload.reason, "spam-cooldown");
    check("with the time left", denied[0]?.payload.seconds > 0, true);
    check("no grant went out", since(operator, m, "ptt-granted").length, 0);
    check(
        "and nobody else heard a thing",
        since(listener, lm, "tx-state").filter((x) => x.payload.active).length,
        0,
    );

    console.log("-- the dispatcher is told it fired --");
    const notices = dispatcher.messages.filter((x) => x.type === "ptt-spam-detected");
    check("the desk sees who was cooled down", notices[0]?.payload.name, who("SpammyOperator"));
    check(
        "an operator is not told about other people's",
        listener.messages.filter((x) => x.type === "ptt-spam-detected").length,
        0,
    );

    console.log("-- the dispatcher owns the length --");
    m = mark(operator);
    send(dispatcher, "set-ptt-cooldown-seconds", { seconds: 45 });
    await sleep(150);
    check(
        "the change reaches everyone",
        since(operator, m, "ptt-cooldown-seconds")[0]?.payload.seconds,
        45,
    );

    send(dispatcher, "set-ptt-cooldown-seconds", { seconds: 600 });
    await sleep(150);
    check(
        "more than five minutes is refused",
        since(dispatcher, 0, "error").slice(-1)[0]?.payload.message.includes("5 minutes"),
        true,
    );

    m = mark(listener);
    send(listener, "set-ptt-cooldown-seconds", { seconds: 30 });
    await sleep(150);
    check(
        "an operator cannot set it",
        since(listener, m, "error")[0]?.payload.message,
        "Only dispatchers can set the spam cooldown.",
    );

    console.log("-- real conversation is not spam --");
    const talker = await connect(who("Chatty"));
    m = mark(talker);
    for (let i = 0; i < 6; i++) await tap(talker, 550);
    check("six proper transmissions are left alone", since(talker, m, "ptt-cooldown").length, 0);
    check("and none were refused", since(talker, m, "ptt-denied").length, 0);

    console.log("-- switched off means switched off --");
    send(dispatcher, "set-ptt-cooldown-seconds", { seconds: 0 });
    await sleep(150);
    const free = await connect(who("Unbothered"));
    m = mark(free);
    for (let i = 0; i < 8; i++) await tap(free, 50);
    check("no cooldown is applied at 0", since(free, m, "ptt-cooldown").length, 0);
    check("and the key keeps working", since(free, m, "ptt-denied").length, 0);

    console.log("-- the cooldown expires on its own --");
    send(dispatcher, "set-ptt-cooldown-seconds", { seconds: 1 });
    await sleep(150);
    const brief = await connect(who("Brief"));
    for (let i = 0; i < 5; i++) await tap(brief, 50);
    check("cooled down", brief.messages.filter((x) => x.type === "ptt-cooldown").length, 1);
    m = mark(brief);
    await tap(brief, 50);
    check("still refused while it runs", since(brief, m, "ptt-denied").length, 1);
    await sleep(1200);
    m = mark(brief);
    send(brief, "ptt-request", {});
    await sleep(200);
    check("granted again once it lapses", since(brief, m, "ptt-granted").length, 1);
    send(brief, "ptt-release", {});

    console.log("-- a private call is not a way around it --");
    send(dispatcher, "set-ptt-cooldown-seconds", { seconds: 30 });
    await sleep(150);
    const caller = await connect(who("Caller"), { trainId: "4242" });
    const callee = await connect(who("Callee"), { trainId: "4243" });
    await sleep(150);
    for (let i = 0; i < 5; i++) await tap(caller, 50);
    check("cooled down on the channel", caller.messages.filter((x) => x.type === "ptt-cooldown").length, 1);

    send(caller, "private-call-request", { trainId: "4243" });
    await sleep(200);
    send(callee, "private-call-accept", {});
    await sleep(300);
    m = mark(caller);
    const cm = mark(callee);
    await tap(caller, 50);
    check(
        "keying the call is refused too",
        since(caller, m, "ptt-denied")[0]?.payload.reason,
        "spam-cooldown",
    );
    check("no grant on the call", since(caller, m, "ptt-granted").length, 0);
    check(
        "and the other party hears nothing",
        since(callee, cm, "tx-state").filter((x) => x.payload.active).length,
        0,
    );
    caller.ws.close();
    callee.ws.close();
    await sleep(200);

    console.log("-- reconnecting does not shed it --");
    send(dispatcher, "set-ptt-cooldown-seconds", { seconds: 30 });
    await sleep(150);
    const evader = await connect(who("Evader"));
    for (let i = 0; i < 5; i++) await tap(evader, 50);
    check("cooled down for 30s", evader.messages.filter((x) => x.type === "ptt-cooldown")[0]?.payload.seconds, 30);
    evader.ws.close();
    await sleep(300);

    // The same identity coming back, which is the whole point.
    const returned = await connect(who("Evader"));
    check(
        "the rejoin is told the cooldown is still running",
        returned.messages.filter((x) => x.type === "ptt-cooldown").length,
        1,
    );
    m = mark(returned);
    await tap(returned, 50);
    check(
        "and the key is still refused",
        since(returned, m, "ptt-denied")[0]?.payload.reason,
        "spam-cooldown",
    );
    check("with no grant", since(returned, m, "ptt-granted").length, 0);
    returned.ws.close();

    // Leave the room as it was found.
    send(dispatcher, "set-ptt-cooldown-seconds", { seconds: 10 });
    await sleep(150);
    for (const c of [operator, listener, dispatcher, talker, free, brief]) c.ws.close();
    await sleep(150);

    console.log(failed === 0 ? "\nall checks passed" : `\n${failed} FAILED`);
    process.exit(failed === 0 ? 0 : 1);
})().catch((e) => {
    console.error("harness error:", e);
    process.exit(1);
});
