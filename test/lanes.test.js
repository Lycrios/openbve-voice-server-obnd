// OBND lanes, radio tap and TX source against a real server of its own.
//
// Starts server.js as a child process on a dev port with a scratch database,
// so it never touches a real data.db:
//
//   LANES_TEST_DIR=<scratch folder> VS_PORT=65113 node test/lanes.test.js
//
// The child's working folder is LANES_TEST_DIR (default: a folder in the OS
// temp dir). dotenv reads .env from the working folder, so the test refuses to
// run if one is there. DB_PATH is <LANES_TEST_DIR>/data.db.
const path = require("path");
const fs = require("fs");
const os = require("os");
const { spawn } = require("child_process");
const WebSocket = require("ws");

const PORT = Number(process.env.VS_PORT || 65113);
const URL = `ws://127.0.0.1:${PORT}`;
const DIR = process.env.LANES_TEST_DIR || path.join(os.tmpdir(), "obnd-lanes-test");
fs.mkdirSync(DIR, { recursive: true });
if (fs.existsSync(path.join(DIR, ".env"))) {
    console.error(`Refusing to run: ${path.join(DIR, ".env")} exists (dotenv would read it).`);
    process.exit(2);
}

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
const RUN = Date.now().toString(36).slice(-5);
const who = (base) => `${base}-${RUN}`;

function startServer() {
    const env = { ...process.env, PORT: String(PORT), DB_PATH: path.join(DIR, "data.db"), ALLOW_ANONYMOUS_WS: "true" };
    delete env.HTTPS;
    const child = spawn(process.execPath, [path.join(__dirname, "..", "server.js")], {
        cwd: DIR,
        env,
        stdio: ["ignore", "pipe", "pipe"],
    });
    return new Promise((resolve, reject) => {
        let out = "";
        const timer = setTimeout(() => reject(new Error("server did not start: " + out)), 15000);
        const onData = (d) => {
            out += d.toString();
            if (out.includes("listening on")) {
                clearTimeout(timer);
                resolve(child);
            }
        };
        child.stdout.on("data", onData);
        child.stderr.on("data", onData);
        child.on("exit", (code) => {
            clearTimeout(timer);
            reject(new Error(`server exited ${code}: ${out}`));
        });
    });
}

function connect(name, extra = {}) {
    return new Promise((resolve, reject) => {
        const ws = new WebSocket(URL);
        const client = { name, ws, messages: [], binary: [], joined: null };
        ws.on("message", (raw, isBinary) => {
            if (isBinary) {
                client.binary.push(Buffer.from(raw));
                return;
            }
            let msg;
            try {
                msg = JSON.parse(raw.toString());
            } catch {
                return;
            }
            client.messages.push(msg);
            if (msg.type === "joined") client.joined = msg.payload;
        });
        ws.on("error", reject);
        ws.on("open", () => {
            ws.send(
                JSON.stringify({
                    type: "join",
                    payload: { userName: name, roomId: "mta-main", role: "operator", transport: "relay", ...extra },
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

function laneFrame(streamId, body) {
    const head = Buffer.alloc(8);
    head.write("OBL1", 0, "ascii");
    head.writeInt32LE(streamId, 4);
    return Buffer.concat([head, body]);
}

async function waitFor(fn, ms = 2000) {
    const started = Date.now();
    while (Date.now() - started < ms) {
        if (fn()) return true;
        await sleep(20);
    }
    return false;
}

(async () => {
    const server = await startServer();
    const clients = [];
    try {
        const talker = await connect(who("PaTalker"));
        const sub = await connect(who("Subscriber"));
        const other = await connect(who("Bystander"));
        clients.push(talker, sub, other);

        console.log("-- features --");
        check("joined lists the features", talker.joined.features, ["lanes", "tx-source", "radio-tap"]);

        console.log("-- lane relay goes to subscribers only --");
        send(talker, "lane-open", { streamId: 7, lane: "pa", laneKey: "abcd/7" });
        send(sub, "lane-subscribe", { keys: ["abcd/7"] });
        await waitFor(() => since(talker, 0, "lane-opened").length > 0);
        check("lane-open is confirmed", since(talker, 0, "lane-opened")[0]?.payload.streamId, 7);
        const pcm = Buffer.alloc(640, 3);
        const frame = laneFrame(7, pcm);
        talker.ws.send(frame, { binary: true });
        await waitFor(() => sub.binary.length > 0);
        await sleep(100);
        check("the subscriber gets the frame byte for byte", sub.binary.length === 1 && sub.binary[0].equals(frame), true);
        check("the unsubscribed radio client gets nothing", other.binary.length, 0);
        check("the sender never hears itself", talker.binary.length, 0);

        console.log("-- frames that are dropped --");
        talker.ws.send(laneFrame(8, pcm), { binary: true });
        talker.ws.send(laneFrame(7, Buffer.alloc(8200)), { binary: true });
        other.ws.send(laneFrame(7, pcm), { binary: true });
        await sleep(200);
        check("a stream it does not own, an oversized frame and a stranger's frame are dropped", sub.binary.length, 1);

        console.log("-- at most two open streams --");
        send(talker, "lane-open", { streamId: 9, lane: "ics", laneKey: "abcd/9" });
        let at = mark(talker);
        send(talker, "lane-open", { streamId: 10, lane: "ics", laneKey: "abcd/10" });
        await waitFor(() => since(talker, at, "lane-error").length > 0);
        check("a third stream is refused", since(talker, at, "lane-error")[0]?.payload.message, "Too many open lanes.");
        at = mark(talker);
        send(talker, "lane-open", { streamId: 11, lane: "music", laneKey: "abcd/11" });
        await waitFor(() => since(talker, at, "lane-error").length > 0);
        check("an unknown lane kind is refused", since(talker, at, "lane-error").length, 1);

        console.log("-- subscriptions are capped at 32 --");
        const many = [];
        for (let i = 0; i < 40; i++) many.push(`cap/${i}`);
        const capper = await connect(who("Capper"));
        clients.push(capper);
        send(capper, "lane-subscribe", { keys: many });
        send(talker, "lane-close", { streamId: 9 });
        send(other, "lane-open", { streamId: 33, lane: "pa", laneKey: "cap/31" });
        send(other, "lane-open", { streamId: 34, lane: "pa", laneKey: "cap/32" });
        await sleep(150);
        other.ws.send(laneFrame(33, pcm), { binary: true });
        other.ws.send(laneFrame(34, pcm), { binary: true });
        await sleep(200);
        check("key 32 is taken, key 33 is not", capper.binary.length, 1);
        send(other, "lane-close", { streamId: 33 });
        send(other, "lane-close", { streamId: 34 });
        await sleep(100);

        console.log("-- magic-less frames still take the radio path --");
        const radioTalker = await connect(who("RadioTalker"));
        clients.push(radioTalker);
        const binBefore = other.binary.length;
        const subBefore = sub.binary.length;
        // Not holding the channel: dropped, as before.
        radioTalker.ws.send(Buffer.alloc(640, 5), { binary: true });
        await sleep(150);
        check("a non-holder's radio frame goes nowhere", other.binary.length - binBefore, 0);
        at = mark(radioTalker);
        send(radioTalker, "ptt-request", {});
        await waitFor(() => since(radioTalker, at, "ptt-granted").length > 0);
        const radioPcm = Buffer.alloc(640, 9);
        radioTalker.ws.send(radioPcm, { binary: true });
        await waitFor(() => other.binary.length > binBefore);
        await sleep(100);
        check("the holder's radio frame reaches the channel", other.binary.length - binBefore, 1);
        check("unchanged bytes", other.binary[other.binary.length - 1].equals(radioPcm), true);
        check("the lane subscriber is on the channel too and hears the radio once", sub.binary.length - subBefore, 1);

        console.log("-- tx-source --");
        at = mark(sub);
        send(radioTalker, "set-tx-source", {
            source: { kind: "ccp", car: "Car 6", cab: "Rear", panelId: "4097/OperatorCcp", run: "0401", trainType: "R142A", role: "Train Operator", where: "x".repeat(100), junk: "dropped" },
        });
        await waitFor(() => since(sub, at, "peer-updated").some((m) => m.payload.txSource));
        const upd = since(sub, at, "peer-updated").find((m) => m.payload.txSource);
        check("the member summary carries it", upd?.payload.txSource.kind, "ccp");
        check("strings are capped at 64", upd?.payload.txSource.where.length, 64);
        check("unknown fields are dropped", upd?.payload.txSource.junk, undefined);
        send(radioTalker, "ptt-release", {});
        await sleep(100);
        at = mark(other);
        send(radioTalker, "ptt-request", {});
        await waitFor(() => since(other, at, "tx-state").some((m) => m.payload.active));
        const tx = since(other, at, "tx-state").find((m) => m.payload.active);
        check("tx-state carries the source", tx?.payload.txSource?.panelId, "4097/OperatorCcp");
        at = mark(radioTalker);
        send(radioTalker, "set-tx-source", { source: { kind: "walkie" } });
        await waitFor(() => since(radioTalker, at, "error").length > 0);
        check("an invalid kind is refused", since(radioTalker, at, "error").length, 1);
        send(radioTalker, "set-tx-source", { source: { kind: "handheld", where: "Passenger Compartment" } });
        await sleep(100);
        const late = await connect(who("LateJoiner"));
        clients.push(late);
        const seen = (late.joined.peers || []).find((p) => p.name === who("RadioTalker"));
        check("a late joiner's peer list carries it", seen?.txSource?.kind, "handheld");

        console.log("-- radio tap --");
        const tapper = await connect(who("Tapper"));
        clients.push(tapper);
        at = mark(tapper);
        send(tapper, "radio-tap", { tapId: 99, channel: "a1-irt", laneKey: "abcd/tap", on: true });
        await waitFor(() => since(tapper, at, "lane-error").length > 0);
        check("a tap on a channel it may not listen to is refused", since(tapper, at, "lane-error").length, 1);
        send(tapper, "radio-tap", { tapId: 99, channel: "operators", laneKey: "abcd/tap", on: true });
        send(sub, "lane-subscribe", { keys: ["abcd/7", "abcd/tap"] });
        await sleep(150);
        const subAt = sub.binary.length;
        radioTalker.ws.send(radioPcm, { binary: true });
        await waitFor(() => sub.binary.length >= subAt + 2);
        await sleep(100);
        const tapped = sub.binary.slice(subAt).filter((b) => b.length === radioPcm.length + 8);
        check("the tap forwards the channel frame wrapped with magic + tapId", tapped.length === 1 && tapped[0].readInt32LE(4) === 99 && tapped[0].slice(8).equals(radioPcm), true);
        tapper.ws.close();
        await sleep(200);
        const subAt2 = sub.binary.length;
        radioTalker.ws.send(radioPcm, { binary: true });
        await sleep(200);
        const tapped2 = sub.binary.slice(subAt2).filter((b) => b.length === radioPcm.length + 8);
        check("the tap is removed with its client", tapped2.length, 0);
        send(radioTalker, "ptt-release", {});

        console.log("-- lane frames before the private-call branch --");
        const callerA = await connect(who("CallerA"));
        const callerB = await connect(who("CallerB"));
        clients.push(callerA, callerB);
        send(callerA, "private-call-request", { trainId: callerB.joined.self.trainId });
        await waitFor(() => since(callerB, 0, "private-call-incoming").length > 0);
        send(callerB, "private-call-accept", {});
        await waitFor(() => since(callerA, 0, "private-call-started").length > 0);
        check("the private call is up", since(callerA, 0, "private-call-started").length, 1);
        send(callerA, "lane-open", { streamId: 501, lane: "ics", laneKey: "abcd/501" });
        send(sub, "lane-subscribe", { keys: ["abcd/7", "abcd/501"] });
        await sleep(150);
        const subAt3 = sub.binary.length;
        const icsFrame = laneFrame(501, pcm);
        callerA.ws.send(icsFrame, { binary: true });
        await waitFor(() => sub.binary.length > subAt3);
        check("a player on a private call still reaches the lane", sub.binary.length - subAt3, 1);
        check("and the call peer does not get the lane frame", callerB.binary.length, 0);

        console.log("-- close on disconnect --");
        at = mark(sub);
        talker.ws.close();
        await waitFor(() => since(sub, at, "lane-closed").length > 0);
        check("subscribers are told the stream closed", since(sub, at, "lane-closed").map((m) => m.payload.streamId), [7]);
        at = mark(sub);
        send(callerA, "lane-close", { streamId: 501 });
        await waitFor(() => since(sub, at, "lane-closed").length > 0);
        check("lane-close tells them too", since(sub, at, "lane-closed")[0]?.payload.laneKey, "abcd/501");
    } catch (err) {
        failed++;
        console.log("FAIL  " + (err && err.stack ? err.stack : err));
    } finally {
        for (const c of clients) {
            try {
                c.ws.close();
            } catch {
                /* already gone */
            }
        }
        server.removeAllListeners("exit");
        server.kill();
    }
    console.log(failed === 0 ? "\nall lanes checks passed" : `\n${failed} lanes check(s) FAILED`);
    process.exit(failed === 0 ? 0 : 1);
})();
