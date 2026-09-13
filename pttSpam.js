/**
 * PTT spam detection and the cooldown that follows it.
 *
 * Keying the radio plays a sound on every set tuned to the channel — a key-up
 * tone, a click, static, whatever that listener has configured. Somebody tapping
 * the key does not transmit anything, but everybody else hears the sound, and the
 * cost of making that noise is borne entirely by the people it is made at. That
 * is what this stops.
 *
 * Only *short* keyings count. A conversation is short transmissions too, so the
 * length of one is not the tell — the tell is a run of keyings none of which
 * carried any speech at all. Anything held long enough to say a word resets
 * nothing but also counts for nothing.
 *
 * Kept apart from server.js, and free of sockets, rooms and clocks, so the rule
 * can be exercised directly rather than by trying to spam a live server at a
 * precise tempo.
 */

/**
 * A keying shorter than this carried no speech. Half a second is not enough to
 * say "yard control" — it is a tap.
 */
const SHORT_KEYING_MS = 500;

/** How many short keyings inside the window make it spam. */
const SPAM_KEYINGS = 5;

/**
 * The window they have to land in, measured between the presses themselves --
 * the rule counts activations, and when the key came up again is not what it
 * asks about.
 */
const SPAM_WINDOW_MS = 3000;

/** Cooldown a room gets when a dispatcher has not set one. */
const DEFAULT_COOLDOWN_SECONDS = 10;

/** A dispatcher may go up to five minutes, and no further. */
const MAX_COOLDOWN_SECONDS = 300;

/** Fresh per-client state. Lives on the client object, dies with the socket. */
function createSpamState() {
    return {
        /** When the key went down, or null when it is up. */
        keyedAt: null,
        /** Release times of the recent short keyings, oldest first. */
        shortKeyings: [],
        /** Epoch ms the cooldown ends, or 0. */
        cooldownUntil: 0,
    };
}

/** Records the key going down. */
function notePttPressed(state, now) {
    state.keyedAt = now;
}

/**
 * Records the key coming up, and says whether that release completed a run of
 * spam.
 *
 * Returns `{ heldMs, short, spam }`. `spam` is true exactly once per run: the
 * record is cleared when it trips, so holding the key down through a cooldown and
 * tapping once more does not trip it again immediately.
 *
 * A release with no matching press (a reconnect mid-keying, a duplicate release)
 * is not counted at all rather than being counted as instantaneous — a dropped
 * press must not be able to manufacture a strike against somebody.
 */
function notePttReleased(state, now) {
    const keyedAt = state.keyedAt;
    // null, not 0: a press is a timestamp, and on a clock whose origin is 0 a
    // falsy check would throw away a real one.
    state.keyedAt = null;

    if (keyedAt === null || !Number.isFinite(keyedAt)) {
        return { heldMs: 0, short: false, spam: false };
    }

    const heldMs = Math.max(0, now - keyedAt);
    if (heldMs >= SHORT_KEYING_MS) {
        return { heldMs, short: false, spam: false };
    }

    // The press, not the release. The rule counts *activations* within the
    // window, and anchoring on releases shifts the span by the difference between
    // the first and last hold -- up to half a second, which is enough to let a
    // real burst through: five taps 2.6s apart end to end, but with the first
    // held 1ms and the last 490ms, span 3089ms between releases and were missed.
    state.shortKeyings.push(keyedAt);
    // Anchored on this activation for the same reason, so the window is exactly
    // "the last three seconds of pressing", not "of letting go".
    const cutoff = keyedAt - SPAM_WINDOW_MS;
    while (state.shortKeyings.length > 0 && state.shortKeyings[0] < cutoff) {
        state.shortKeyings.shift();
    }

    if (state.shortKeyings.length < SPAM_KEYINGS) {
        return { heldMs, short: true, spam: false };
    }

    state.shortKeyings.length = 0;
    return { heldMs, short: true, spam: true };
}

/** Puts the client on cooldown for `seconds`. Zero or less leaves them alone. */
function startCooldown(state, now, seconds) {
    if (!Number.isFinite(seconds) || seconds <= 0) {
        state.cooldownUntil = 0;
        return 0;
    }
    state.cooldownUntil = now + seconds * 1000;
    return state.cooldownUntil;
}

/** Milliseconds left on the cooldown; 0 when they may key again. */
function cooldownRemainingMs(state, now) {
    if (!state || !state.cooldownUntil) return 0;
    const left = state.cooldownUntil - now;
    return left > 0 ? left : 0;
}

/**
 * Whole seconds left, rounded up, so a cooldown with 200ms to run still reads
 * "1" rather than "0" — telling somebody they may key when they may not is worse
 * than a second of slack.
 */
function cooldownRemainingSeconds(state, now) {
    return Math.ceil(cooldownRemainingMs(state, now) / 1000);
}

/**
 * The cooldown a room applies, in seconds.
 *
 * `0` is a real setting and means the protection is switched off, so "unset" has
 * to be told apart from "set to zero" — an unset room takes the deployment
 * default, a room set to 0 takes 0.
 */
function resolveCooldownSeconds(roomValue, deploymentDefault) {
    const fallback = Number.isFinite(deploymentDefault)
        ? clampCooldownSeconds(deploymentDefault)
        : DEFAULT_COOLDOWN_SECONDS;
    if (roomValue === null || roomValue === undefined) return fallback;
    const raw = Number(roomValue);
    if (!Number.isFinite(raw)) return fallback;
    return clampCooldownSeconds(raw);
}

function clampCooldownSeconds(value) {
    const raw = Number(value);
    if (!Number.isFinite(raw) || raw <= 0) return 0;
    if (raw > MAX_COOLDOWN_SECONDS) return MAX_COOLDOWN_SECONDS;
    return Math.round(raw);
}

module.exports = {
    SHORT_KEYING_MS,
    SPAM_KEYINGS,
    SPAM_WINDOW_MS,
    DEFAULT_COOLDOWN_SECONDS,
    MAX_COOLDOWN_SECONDS,
    createSpamState,
    notePttPressed,
    notePttReleased,
    startCooldown,
    cooldownRemainingMs,
    cooldownRemainingSeconds,
    resolveCooldownSeconds,
    clampCooldownSeconds,
};
