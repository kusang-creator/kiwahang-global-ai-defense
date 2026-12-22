const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

function deferred() {
    let resolve;
    let reject;

    const promise = new Promise((res, rej) => {
        resolve = res;
        reject = rej;
    });

    return { promise, resolve, reject };
}

function createElement() {
    return {
        hidden: false,
        textContent: "",
        value: "",
        children: [],
        appendChild(child) {
            this.children.push(child);
        },
        append(...children) {
            this.children.push(...children);
        },
        replaceChildren() {
            this.children = [];
        },
        scrollIntoView() {},
    };
}

function loadInvestigationFunctions(fetchMock) {
    const html = fs.readFileSync(
        "app/dashboard/dashboard.js",
        "utf8"
    );

    const match = html.match(
        /let currentInvestigationId = null;([\s\S]*?)function renderLocalThreatFeed/
    );

    assert.ok(match, "Investigation functions must exist");

    const elements = new Map();

    const document = {
        getElementById(id) {
            if (!elements.has(id)) {
                elements.set(id, createElement());
            }
            return elements.get(id);
        },
        createElement() {
            return createElement();
        },
    };

    const context = {
        document,
        fetch: fetchMock,
        encodeURIComponent,
        Error,
        String,
    };

    vm.createContext(context);
    vm.runInContext(
        "let currentInvestigationId = null;" +
        match[1],
        context
    );

    return { context, elements };
}

test(
    "older investigation response must not overwrite newer selection",
    async () => {
        const requestA = deferred();
        const requestB = deferred();

        const fetchMock = (url) => {
            if (url.includes("/events/A/")) {
                return requestA.promise;
            }

            if (url.includes("/events/B/")) {
                return requestB.promise;
            }

            throw new Error("Unexpected URL: " + url);
        };

        const { context, elements } =
            loadInvestigationFunctions(fetchMock);

        const oldRequest = context.openInvestigation("A");
        const newRequest = context.openInvestigation("B");

        requestB.resolve({
            ok: true,
            json: async () => ({
                investigation: {
                    id: "B",
                    event_type: "New Event",
                    severity: "high",
                    description: "New event description",
                    status: "New",
                    assigned_to: "",
                    summary: "",
                    history: [],
                },
            }),
        });

        await newRequest;

        requestA.resolve({
            ok: true,
            json: async () => ({
                investigation: {
                    id: "A",
                    event_type: "Old Event",
                    severity: "low",
                    description: "Old event description",
                    status: "New",
                    assigned_to: "",
                    summary: "",
                    history: [],
                },
            }),
        });

        await oldRequest;

        assert.equal(
            elements.get("investigationEventId").textContent,
            "B",
            "Old response must not replace the selected event"
        );
    }
);

test(
    "closing investigation must invalidate its pending response",
    async () => {
        const requestA = deferred();

        const fetchMock = (url) => {
            if (url.includes("/events/A/")) {
                return requestA.promise;
            }
            throw new Error("Unexpected URL: " + url);
        };

        const { context, elements } =
            loadInvestigationFunctions(fetchMock);

        const pendingRequest = context.openInvestigation("A");
        context.closeInvestigation();

        requestA.resolve({
            ok: true,
            json: async () => ({
                investigation: {
                    id: "A",
                    event_type: "Old Event",
                    severity: "low",
                    description: "Old event description",
                    status: "New",
                    assigned_to: "",
                    summary: "",
                    history: [],
                },
            }),
        });

        await pendingRequest;

        assert.equal(elements.get("investigationPanel").hidden, true);
        assert.equal(
        elements.has("investigationEventId"),
        false,
        "Response after close must not access or update the event ID element"
    );
    }
);

test(
    "saving an older event must not refresh a newer selection",
    async () => {
        const saveRequest = deferred();
        let eventBLoads = 0;

        const responseFor = (id) => ({
            ok: true,
            json: async () => ({
                investigation: {
                    id,
                    event_type: "Test Event",
                    severity: "low",
                    description: "Test description",
                    status: "New",
                    assigned_to: "",
                    summary: "",
                    history: [],
                },
            }),
        });

        const fetchMock = (url, options = {}) => {
            if (options.method === "PATCH") {
                assert.ok(url.includes("/events/A/"));
                return saveRequest.promise;
            }

            if (url.includes("/events/A/")) {
                return Promise.resolve(responseFor("A"));
            }

            if (url.includes("/events/B/")) {
                eventBLoads++;
                return Promise.resolve(responseFor("B"));
            }

            throw new Error("Unexpected URL: " + url);
        };

        const { context, elements } =
            loadInvestigationFunctions(fetchMock);

        context.csrfToken = "test-csrf";

        await context.openInvestigation("A");

        elements.get("investigationStatus").value = "New";
        elements.get("investigationAssigned").value = "";
        elements.get("investigationSummary").value = "";
        elements.get("investigationNote").value = "";

        const pendingSave = context.saveInvestigation();

        await context.openInvestigation("B");

        assert.equal(eventBLoads, 1);

        saveRequest.resolve({
            ok: true,
            json: async () => ({}),
        });

        await pendingSave;

        assert.equal(
            eventBLoads,
            1,
            "Saving A must not trigger a refresh of selected event B"
        );
        assert.equal(
            elements.get("investigationEventId").textContent,
            "B"
        );
    }
);

test(
    "showLogin must close investigation and reset session UI",
    () => {
        const source = fs.readFileSync(
            "app/dashboard/dashboard.js",
            "utf8"
        );

        const match = source.match(
            /function showLogin\(\) \{[\s\S]*?\n\}/
        );

        assert.ok(match, "showLogin function must exist");

        let closeCalls = 0;
        let clearedTimer = null;

        const elements = new Map();

        const document = {
            getElementById(id) {
                if (!elements.has(id)) {
                    elements.set(id, createElement());
                }
                return elements.get(id);
            },
        };

        const context = {
            csrfToken: "old-token",
            requestVersion: 0,
            authRequestVersion: 0,
            refreshTimer: 123,
            document,
            clearDashboardData() {},
            closeInvestigation() {
                closeCalls++;
            },
            clearInterval(id) {
                clearedTimer = id;
            },
        };

        vm.createContext(context);
        vm.runInContext(match[0], context);

        context.showLogin();

        assert.equal(closeCalls, 1);
        assert.equal(context.csrfToken, null);
        assert.equal(context.requestVersion, 1);
        assert.equal(context.refreshTimer, null);
        assert.equal(clearedTimer, 123);
        assert.equal(elements.get("authOverlay").hidden, false);
        assert.equal(elements.get("logoutButton").hidden, true);
    }
);


test("stale session-check response must not undo a successful login", async () => {
    const pending = deferred();
    const source = fs.readFileSync("app/dashboard/dashboard.js", "utf8");
    const match = source.match(
        /let csrfToken = null;[\s\S]*?(?=document\.getElementById\("loginForm"\)\.addEventListener)/
    );
    assert.ok(match, "Authentication functions must exist");

    const elements = new Map();
    const document = {
        getElementById(id) {
            if (!elements.has(id)) elements.set(id, createElement());
            return elements.get(id);
        },
    };
    let loads = 0;
    const context = {
        document,
        fetch: () => pending.promise,
        clearDashboardData() {},
        closeInvestigation() {},
        clearInterval() {},
        setInterval() { return 456; },
        loadEvents() { loads++; },
    };
    vm.createContext(context);
    vm.runInContext(match[0], context);

    const check = context.checkAuthSession();
    context.startDashboard("fresh-login-csrf");
    pending.resolve({ ok: false });
    await check;

    assert.equal(vm.runInContext("csrfToken", context), "fresh-login-csrf");
    assert.equal(elements.get("authOverlay").hidden, true);
    assert.equal(elements.get("logoutButton").hidden, false);
    assert.equal(loads, 1);
});

test("stale session JSON must not replace a newer login", async () => {
    const pendingJson = deferred();
    const source = fs.readFileSync("app/dashboard/dashboard.js", "utf8");
    const match = source.match(
        /let csrfToken = null;[\s\S]*?(?=document\.getElementById\("loginForm"\)\.addEventListener)/
    );
    assert.ok(match, "Authentication functions must exist");

    const elements = new Map();
    const document = {
        getElementById(id) {
            if (!elements.has(id)) elements.set(id, createElement());
            return elements.get(id);
        },
    };
    const context = {
        document,
        fetch: async () => ({ ok: true, json: () => pendingJson.promise }),
        clearDashboardData() {},
        closeInvestigation() {},
        clearInterval() {},
        setInterval() { return 789; },
        loadEvents() {},
    };
    vm.createContext(context);
    vm.runInContext(match[0], context);

    const check = context.checkAuthSession();
    await Promise.resolve();
    context.startDashboard("new-login-csrf");
    pendingJson.resolve({ csrf_token: "stale-session-csrf" });
    await check;

    assert.equal(vm.runInContext("csrfToken", context), "new-login-csrf");
    assert.equal(elements.get("authOverlay").hidden, true);
    assert.equal(elements.get("logoutButton").hidden, false);
});
