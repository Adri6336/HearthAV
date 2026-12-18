// SPDX-License-Identifier: GPL-2.0-only
// Exercise the packaged WebExtension listener in a browser API test double.
// Python feeds it the output of the real signature verifier and native host.
"use strict";
const assert = require("assert");
const fs = require("fs");
const crypto = require("crypto");
const vm = require("vm");
const records = JSON.parse(fs.readFileSync(0, "utf8"));
let reply = records;
let now = records.issued * 1000;
let elapsed = 0;
let listener, refresh, badge;
let calls = [];
const browser = {
    runtime: {
        sendNativeMessage: (app, query) => {
            calls.push([app, query]);
            return reply === null ? Promise.reject() : Promise.resolve(reply);
        },
        getURL: name => "moz-extension://guest/" + name
    },
    browserAction: {setBadgeText: data => {badge = data.text;}, setTitle() {}},
    webRequest: {onBeforeRequest: {addListener: (fn, filter, options) => {
        assert.deepStrictEqual(Array.from(filter.urls), ["http://*/*", "https://*/*"]);
        assert.deepStrictEqual(Array.from(filter.types), ["main_frame", "sub_frame"]);
        assert.deepStrictEqual(Array.from(options), ["blocking"]);
        listener = fn;
    }}}
};
vm.runInNewContext(fs.readFileSync(__dirname + "/background.js", "utf8"), {
    browser, URL, TextEncoder, setTimeout, clearTimeout,
    Date: {now: () => now}, performance: {now: () => elapsed},
    setInterval: fn => {refresh = fn;},
    crypto: crypto.webcrypto || {subtle: {digest: async (algorithm, text) => {
        assert.strictEqual(algorithm, "SHA-256");
        return crypto.createHash("sha256").update(text).digest();
    }}}
});

async function visit(url, method = "GET", type = "main_frame") {
    // Follow-up requests reuse an ID, as they can on a redirect.
    const result = await listener({url, method, type, requestId: "same"});
    return JSON.parse(JSON.stringify(result));
}

async function run() {
    const warning = {redirectUrl: "moz-extension://guest/blocked.html"};
    assert.deepStrictEqual(await visit("https://innocent.invalid/"), {});
    assert.deepStrictEqual(await visit("https://user:secret@BAD.invalid.:9443/?token=x#session"), warning);
    assert.deepStrictEqual(await visit("http://bad.invalid", "POST"), {cancel: true});
    assert.deepStrictEqual(await visit("https://bad.invalid", "GET", "sub_frame"), {cancel: true});
    assert.deepStrictEqual(await visit("https://BAD.invalid.innocent.invalid"), {});
    assert.deepStrictEqual(await visit("https://bad.invalid@innocent.invalid"), {});
    assert.deepStrictEqual(await visit("https://bücher.invalid/"), warning);
    assert.deepStrictEqual(await visit("https://shared.invalid:443/x/../%6cogin?user=me"), warning);
    assert.deepStrictEqual(await visit("https://shared.invalid/login/"), {});
    assert.deepStrictEqual(await visit("https://shared.invalid:9999/login"), {});
    assert.deepStrictEqual(await visit("https://shared.invalid/other#login"), {});
    assert.deepStrictEqual(await visit("https://shared.invalid/a%2fb"), warning);
    assert.deepStrictEqual(await visit("https://shared.invalid/a/b"), {});
    assert.deepStrictEqual(await visit("http://shared.invalid/login"), {});
    assert.deepStrictEqual(await visit("https://bad.invalid/" + "x".repeat(8193)), warning);
    assert.deepStrictEqual(await visit("https://other.invalid/" + "x".repeat(8193)), {});
    assert.strictEqual(badge, "?");
    assert.deepStrictEqual(calls, [["hearthav.web", "snapshot"]]);

    now = records.expires * 1000;
    assert.deepStrictEqual(await visit("https://bad.invalid/"), {});
    assert.strictEqual(badge, "?");
    now = records.issued * 1000;
    for (const invalid of [null, {state: "expired"}, {state: "offline"}, {state: "invalid"},
                           {...records, entries: ["invalid"]}, {...records, generation: records.generation-1}]) {
        reply = invalid;
        refresh();
        assert.deepStrictEqual(await visit("https://bad.invalid/"), {});
        assert.strictEqual(badge, "?");
    }
    reply = records;
    refresh();
    assert.deepStrictEqual(await visit("https://bad.invalid/"), warning);
    elapsed += (records.expires - records.issued) * 1000;
    assert.deepStrictEqual(await visit("https://bad.invalid/"), {});
    assert.strictEqual(badge, "?");
    reply = {...records, generation: records.generation + 1, entries: []};
    refresh();
    assert.deepStrictEqual(await visit("https://bad.invalid/"), {});
    assert.strictEqual(badge, "?");
    for (const call of calls) assert.deepStrictEqual(call, ["hearthav.web", "snapshot"]);
}

run().catch(error => { console.error(error); process.exitCode = 1; });
