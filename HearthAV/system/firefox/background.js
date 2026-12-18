// SPDX-License-Identifier: GPL-2.0-only
"use strict";

// The native host gets the same constant message on a timer, never a request,
// address, digest, tab ID or result. No decisions are persisted in the profile.
let feed = null;
let generation = 0;
let pending = null;

function badge(text, title) {
    browser.browserAction.setBadgeText({text});
    browser.browserAction.setTitle({title: "HearthAV · " + title});
}

function offline() {
    feed = null;
    badge("?", "Site checks unavailable. Ask your administrator to refresh the local list.");
}

async function refresh() {
    let timer;
    try {
        const message = await Promise.race([
            browser.runtime.sendNativeMessage("hearthav.web", "snapshot"),
            new Promise((_, reject) => { timer = setTimeout(reject, 2000); })
        ]);
        const now = Date.now();
        if (!message || message.state !== "ready" ||
            !Number.isSafeInteger(message.generation) || message.generation < Math.max(1, generation) ||
            !Number.isSafeInteger(message.issued) || !Number.isSafeInteger(message.expires) ||
            message.expires - message.issued > 86400 ||
            !(message.issued * 1000 <= now && now < message.expires * 1000) ||
            !Array.isArray(message.entries) || message.entries.length > 12000 ||
            !message.entries.every((e, i, all) => typeof e === "string" &&
                /^[a-f0-9]{64}$/.test(e) && (!i || e > all[i - 1]))) {
            offline();
            return;
        }
        generation = message.generation;
        feed = {
            entries: new Set(message.entries), at: now, expires: message.expires * 1000,
            deadline: performance.now() + (message.expires * 1000 - now)
        };
        if (feed.entries.size) {
            badge("", "Checking listed page addresses locally. Unlisted sites can still be unsafe.");
        } else {
            badge("?", "The local warning list is empty.");
        }
    } catch (_) {
        offline();
    } finally {
        clearTimeout(timer);
    }
}

async function digest(text) {
    const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
    return Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, "0")).join("");
}

function normalizeEscape(sequence) {
    const ch = String.fromCharCode(parseInt(sequence.slice(1), 16));
    return /^[a-zA-Z0-9._~-]$/.test(ch) ? ch : sequence.toUpperCase();
}

function available() {
    if (!feed) return false;
    const now = Date.now();
    if (now < feed.at || now >= feed.expires || performance.now() >= feed.deadline) {
        offline();
        return false;
    }
    return true;
}

// Firefox calls the listener again for observable redirect targets, even
// when the request ID is reused. Never cache an allow decision by request ID.
async function check(request) {
    if (pending) await pending;
    if (!available()) return {};
    try {
        const uri = new URL(request.url);
        const host = uri.hostname.replace(/\.$/, "");
        if (!host || !["https:", "http:"].includes(uri.protocol)) throw new Error();
        const address = uri.protocol + "//" + host + (uri.port ? ":" + uri.port : "");
        const keys = [digest("host " + host)];
        if (uri.pathname.length <= 8192) {
            keys.push(digest("url " + address + uri.pathname.replace(/%[a-f0-9]{2}/gi, normalizeEscape)));
        }
        const hashes = await Promise.all(keys);
        if (!available()) return {};
        if (hashes.some(key => feed.entries.has(key))) {
            try {
                badge("!", "Blocked a listed address. Use a trusted device to review earlier sign-ins.");
                // Never redirect a form body or load the warning in an untrusted frame.
                if (request.method === "GET" && request.type === "main_frame") {
                    return {redirectUrl: browser.runtime.getURL("blocked.html")};
                }
            } catch (_) {
                // A warning UI failure must not overturn a match.
            }
            return {cancel: true};
        }
        if (keys.length === 2) return {};
    } catch (_) {
        // Do not log a request or an exception that could include a URL.
    }
    badge("?", "An address could not be checked completely.");
    return {};
}

function reload() {
    if (!pending) pending = refresh().finally(() => { pending = null; });
}
browser.webRequest.onBeforeRequest.addListener(
    check, {urls: ["http://*/*", "https://*/*"], types: ["main_frame", "sub_frame"]}, ["blocking"]
);
reload();
setInterval(reload, 30000);
