let csrfToken = null;
let refreshTimer = null;
let requestVersion = 0;
let authRequestVersion = 0;

function showLogin() {
    authRequestVersion++;
    csrfToken = null;
    requestVersion++;
    clearDashboardData();
    closeInvestigation();
    if (refreshTimer !== null) {
        clearInterval(refreshTimer);
        refreshTimer = null;
    }
    document.getElementById("authOverlay").hidden = false;
    document.getElementById("logoutButton").hidden = true;
}

function startDashboard(token) {
    authRequestVersion++;
    requestVersion++;
    csrfToken = token;
    document.getElementById("authOverlay").hidden = true;
    document.getElementById("logoutButton").hidden = false;

    if (refreshTimer !== null) clearInterval(refreshTimer);
    loadEvents();
    refreshTimer = setInterval(loadEvents, 10000);
}

async function checkAuthSession() {
    const currentAuthRequest = ++authRequestVersion;
    try {
        const response = await fetch("/auth/session", {
            credentials: "same-origin"
        });
        if (currentAuthRequest !== authRequestVersion) return;
        if (!response.ok) {
            showLogin();
            return;
        }
        const data = await response.json();
        if (currentAuthRequest !== authRequestVersion) return;
        startDashboard(data.csrf_token);
    } catch (error) {
        if (currentAuthRequest !== authRequestVersion) return;
        showLogin();
        document.getElementById("loginMessage").textContent =
            "Could not verify session. Check the server.";
    }
}

document.getElementById("loginForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const message = document.getElementById("loginMessage");
    const username = document.getElementById("loginUsername").value;
    const passwordInput = document.getElementById("loginPassword");
    const password = passwordInput.value;

    message.textContent = "Signing in...";

    try {
        const response = await fetch("/auth/login", {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, password })
        });
        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Login failed.");
        }

        passwordInput.value = "";
        message.textContent = "";
        startDashboard(data.csrf_token);
    } catch (error) {
        passwordInput.value = "";
        message.textContent = error.message;
    }
});

document.getElementById("logoutButton").addEventListener("click", async () => {
    try {
        const response = await fetch("/auth/logout", {
            method: "POST",
            credentials: "same-origin",
            headers: { "X-CSRF-Token": csrfToken || "" }
        });
        if (!response.ok) throw new Error("Logout failed.");
        showLogin();
        document.getElementById("loginMessage").textContent = "You have logged out.";
    } catch (error) {
        document.getElementById("message").textContent = error.message;
    }
});

let securityEvents = [];

function clearDashboardData() {
    securityEvents = [];

    const values = {
        total: "0", average: "0",
        analyticsTotal: "0", analyticsRisk: "0/100",
        analyticsDanger: "0",
        critical: "0", high: "0", medium: "0", low: "0",
        criticalPercent: "0%", highPercent: "0%",
        mediumPercent: "0%", lowPercent: "0%"
    };

    Object.entries(values).forEach(([id, value]) => {
        const el = document.getElementById(id);
        if (el) el.textContent = value;
    });

    ["critical", "high", "medium", "low"].forEach(level => {
        const bar = document.getElementById(level + "Bar");
        if (bar) bar.dataset.percent = "0";
    });

    ["events", "alerts", "trendChart", "localThreatFeed"].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.replaceChildren();
    });

    document.getElementById("events").textContent =
        "No security data displayed.";
    document.getElementById("alerts").textContent =
        "No security alerts displayed.";
    document.getElementById("localThreatFeed").textContent =
        "No local security events displayed.";

    const search = document.getElementById("eventSearch");
    if (search) search.value = "";

    const filter = document.getElementById("severityFilter");
    if (filter) filter.value = "all";
}



function renderEventList() {
    const list = document.getElementById("events");
    const severityFilter = document.getElementById("severityFilter");
    const searchInput = document.getElementById("eventSearch");

    const selectedSeverity = severityFilter.value;
    const searchTerm = searchInput.value.trim().toLowerCase();

    const filteredEvents = securityEvents.filter(event => {
        const severity = String(event.severity || "low").toLowerCase();

        const matchesSeverity =
            selectedSeverity === "all" || severity === selectedSeverity;

        const searchableText = [
            event.event_type,
            event.description,
            event.source,
            event.id,
            event.risk_score,
            event.severity,
            event.created_at
        ].join(" ").toLowerCase();

        return matchesSeverity && searchableText.includes(searchTerm);
    });

    list.replaceChildren();

    if (!filteredEvents.length) {
        if (!securityEvents.length) {
            list.textContent = "No security events recorded.";
        } else if (searchTerm) {
            list.textContent = "No events match your search and severity filter.";
        } else {
            list.textContent = "No " + selectedSeverity.toUpperCase() + " events found.";
        }
        return;
    }

    filteredEvents.forEach(event => {
        const card = document.createElement("div");
        card.className = "event";

        const heading = document.createElement("strong");
        heading.textContent = event.event_type || "Unknown event";

        const severity = document.createElement("p");
        severity.className = String(event.severity || "low").toLowerCase();
        severity.textContent =
            "Severity: " + String(event.severity || "low").toUpperCase();

        const score = document.createElement("p");
        score.textContent =
            "Risk Score: " + (event.risk_score ?? 0) + "/100";

        const description = document.createElement("p");
        description.textContent = event.description || "";

        const details = document.createElement("small");
        details.textContent =
            "Source: " + (event.source || "unknown") +
            " · ID: " + event.id +
            " · " + (event.created_at || "");

        const investigateButton = document.createElement("button");
        investigateButton.type = "button";
        investigateButton.className = "investigate-button";
        investigateButton.textContent = "Investigate";
        investigateButton.addEventListener("click", () => {
            openInvestigation(event.id);
        });

        card.append(
            heading, severity, score, description, details,
            investigateButton
        );
        list.appendChild(card);
    });
}


let currentInvestigationId = null;
let investigationRequestVersion = 0;

async function openInvestigation(eventId) {
    const requestId = ++investigationRequestVersion;
    const panel = document.getElementById("investigationPanel");
    const message = document.getElementById("investigationMessage");
    const historyBox = document.getElementById("investigationHistory");

    currentInvestigationId = eventId;
    panel.hidden = false;
    message.textContent = "Loading investigation...";
    historyBox.textContent = "Loading history...";

    const isCurrentRequest = () =>
        requestId === investigationRequestVersion &&
        currentInvestigationId === eventId &&
        !panel.hidden;

    try {
        const response = await fetch(
            "/events/" + encodeURIComponent(eventId) + "/investigation"
        );

        if (!isCurrentRequest()) return;

        if (!response.ok) {
            throw new Error("Could not load investigation details.");
        }

        const data = await response.json();

        if (!isCurrentRequest()) return;

        const item = data.investigation;

        document.getElementById("investigationEventId").textContent =
            item.id ?? "—";
        document.getElementById("investigationEventType").textContent =
            item.event_type || "Unknown";
        document.getElementById("investigationSeverity").textContent =
            String(item.severity || "unknown").toUpperCase();
        document.getElementById("investigationDescription").textContent =
            item.description || "No description available.";
        document.getElementById("investigationStatus").value =
            item.status || "New";
        document.getElementById("investigationAssigned").value =
            item.assigned_to || "";
        document.getElementById("investigationSummary").value =
            item.summary || "";
        document.getElementById("investigationNote").value = "";

        historyBox.replaceChildren();

        if (!item.history || item.history.length === 0) {
            historyBox.textContent = "No investigation history recorded.";
        } else {
            item.history.forEach(entry => {
                const row = document.createElement("div");
                row.className = "history-item";

                const transition = document.createElement("strong");
                const fieldLabels = {
                    assigned_to: "Assigned Analyst",
                    summary: "Investigation Summary"
                };

                if (
                    entry.field_name === "assigned_to" ||
                    entry.field_name === "summary"
                ) {
                    transition.textContent =
                        fieldLabels[entry.field_name] + " Updated";

                    const details = document.createElement("p");
                    details.textContent =
                        "Previous: " + (entry.old_value || "Not set") +
                        " | New: " + (entry.new_value || "Not set");

                    row.append(transition, details);
                } else {
                    transition.textContent =
                        (entry.old_status || "Initial") + " → " +
                        entry.new_status;

                    const note = document.createElement("p");
                    note.textContent = entry.note || "No note provided.";
                    row.append(transition, note);
                }

                const time = document.createElement("small");
                time.textContent = entry.changed_at || "";
                row.appendChild(time);
                historyBox.appendChild(row);
            });
        }

        message.textContent = "Investigation details loaded.";
        panel.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (error) {
        if (!isCurrentRequest()) return;

        message.textContent = error.message;
        historyBox.textContent = "History could not be loaded.";
    }
}

function closeInvestigation() {
    ++investigationRequestVersion;
    document.getElementById("investigationPanel").hidden = true;
    currentInvestigationId = null;
}

async function saveInvestigation() {
    const message = document.getElementById("investigationMessage");

    if (currentInvestigationId === null) {
        message.textContent = "Open an event before saving.";
        return;
    }

    const eventId = currentInvestigationId;
    const selectionVersion = investigationRequestVersion;

    const isSameSelection = () =>
        selectionVersion === investigationRequestVersion &&
        currentInvestigationId === eventId;

    const noteField = document.getElementById("investigationNote");
    const note = noteField.value.trim();

    if (note.length > 500) {
        message.textContent =
            "Investigation note must be 500 characters or fewer.";
        return;
    }

    const payload = {
        status: document.getElementById("investigationStatus").value,
        assigned_to:
            document.getElementById("investigationAssigned").value.trim() || null,
        note: note || null
    };

    const summaryValue =
        document.getElementById("investigationSummary").value.trim();

    if (summaryValue) {
        payload.summary = summaryValue;
    }

    message.textContent = "Saving investigation...";

    try {
        const response = await fetch(
            "/events/" + encodeURIComponent(eventId) + "/investigation",
            {
                method: "PATCH",
                headers: {
                    "Content-Type": "application/json",
                    "X-CSRF-Token": csrfToken || ""
                },
                body: JSON.stringify(payload)
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Investigation update failed.");
        }

        if (!isSameSelection()) return;

        message.textContent = "Investigation saved successfully.";
        await openInvestigation(eventId);
    } catch (error) {
        if (!isSameSelection()) return;
        message.textContent = error.message;
    }
}

async function clearInvestigationSummary() {
    const message = document.getElementById("investigationMessage");

    if (currentInvestigationId === null) {
        message.textContent = "Open an event before clearing its summary.";
        return;
    }

    if (!confirm("Are you sure you want to clear this investigation summary?")) {
        return;
    }

    const eventId = currentInvestigationId;
    const selectionVersion = investigationRequestVersion;

    const isSameSelection = () =>
        selectionVersion === investigationRequestVersion &&
        currentInvestigationId === eventId;

    const payload = {
        status: document.getElementById("investigationStatus").value,
        summary: null
    };

    message.textContent = "Clearing investigation summary...";

    try {
        const response = await fetch(
            "/events/" + encodeURIComponent(eventId) + "/investigation",
            {
                method: "PATCH",
                headers: {
                    "Content-Type": "application/json",
                    "X-CSRF-Token": csrfToken || ""
                },
                body: JSON.stringify(payload)
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Could not clear investigation summary.");
        }

        if (!isSameSelection()) return;

        message.textContent = "Investigation summary cleared successfully.";
        await openInvestigation(eventId);
    } catch (error) {
        if (!isSameSelection()) return;
        message.textContent = error.message;
    }
}

function renderLocalThreatFeed(events) {
    const feed = document.getElementById("localThreatFeed");
    if (!feed) return;

    feed.replaceChildren();

    const latest = events.slice(0, 8);

    if (!latest.length) {
        const empty = document.createElement("p");
        empty.textContent = "No local security events recorded.";
        feed.appendChild(empty);
        return;
    }

    latest.forEach(event => {
        const level = String(event.severity || "low").toLowerCase();

        const item = document.createElement("div");
        item.classList.add("local-threat-item");

        if (["critical", "high", "medium", "low"].includes(level)) {
            item.classList.add("local-threat-item--" + level);
        }

        const heading = document.createElement("strong");
        heading.textContent =
            level.toUpperCase() + " · " +
            (event.event_type || "Unknown event");

        const detail = document.createElement("p");
        detail.textContent =
            "Source: " + (event.source || "Unknown") +
            " · Risk: " + Number(event.risk_score || 0) + "/100";

        const time = document.createElement("small");
        time.textContent = "Recorded: " + (event.created_at || "Unknown");

        item.append(heading, detail, time);
        feed.appendChild(item);
    });
}

async function loadEvents() {
    const list = document.getElementById("events");
    const alerts = document.getElementById("alerts");
    const message = document.getElementById("message");
    const currentRequest = ++requestVersion;

    if (!csrfToken) {
        clearDashboardData();
    closeInvestigation();
        return;
    }

    message.textContent = "Loading security data...";

    try {
        const response = await fetch("/events");
        if (currentRequest !== requestVersion) return;

        if (response.status === 401) {
            showLogin();
            return;
        }

        if (!response.ok) throw new Error("API request failed");

        const data = await response.json();
        if (currentRequest !== requestVersion) return;
        securityEvents = data.events || [];
        const events = securityEvents;
        renderLocalThreatFeed(events);
const trendChart = document.getElementById("trendChart");
trendChart.replaceChildren();

const today = new Date();
today.setHours(0, 0, 0, 0);

const days = [];

for (let i = 6; i >= 0; i--) {
    const date = new Date(today);
    date.setDate(today.getDate() - i);

    const key =
        date.getFullYear() + "-" +
        String(date.getMonth() + 1).padStart(2, "0") + "-" +
        String(date.getDate()).padStart(2, "0");

    const count = events.filter(event =>
        String(event.created_at || "").slice(0, 10) === key
    ).length;

    days.push({
        label: date.toLocaleDateString("en", { weekday: "short" }),
        count: count
    });
}

const maxCount = Math.max(1, ...days.map(day => day.count));

days.forEach(day => {
    const column = document.createElement("div");
    column.classList.add("trend-column");

    const value = document.createElement("small");
    value.textContent = day.count;

    const track = document.createElement("div");
    track.classList.add("trend-track");

    const bar = document.createElement("div");
    bar.classList.add("trend-bar");

    if (day.count > 0) {
        const height = Math.min(100, Math.max(5, Math.ceil(day.count / maxCount * 20) * 5));
        bar.classList.add("trend-bar--" + height);
    } else {
        bar.classList.add("trend-bar--zero");
    }

    const label = document.createElement("small");
    label.textContent = day.label;

    track.appendChild(bar);
    column.append(value, track, label);
    trendChart.appendChild(column);
});
        const counts = {
            critical: 0,
            high: 0,
            medium: 0,
            low: 0
        };

        let totalRisk = 0;

        events.forEach(event => {
            const level = String(event.severity || "low").toLowerCase();
            if (Object.prototype.hasOwnProperty.call(counts, level)) {
                counts[level]++;
            }

            totalRisk += Number(event.risk_score || 0);
        });

        const total = events.length;

        document.getElementById("total").textContent = total;
        document.getElementById("average").textContent =
            total ? Math.round(totalRisk / total) + "/100" : "0";
document.getElementById("analyticsTotal").textContent = total;

document.getElementById("analyticsRisk").textContent =
    total ? Math.round(totalRisk / total) + "/100" : "0/100";

document.getElementById("analyticsDanger").textContent =
    counts.critical + counts.high;
        Object.keys(counts).forEach(level => {
            document.getElementById(level).textContent = counts[level];

            const percent = total
                ? Math.round(counts[level] / total * 100)
                : 0;

            document.getElementById(level + "Bar").dataset.percent = String(percent);
            document.getElementById(level + "Percent").textContent = percent + "%";
        });

        alerts.replaceChildren();

        const dangerous = events.filter(event =>
            ["critical", "high"].includes(
                String(event.severity || "").toLowerCase()
            )
        );

        if (!dangerous.length) {
            alerts.textContent = "No critical or high threats detected.";
        } else {
            const groups = new Map();

            dangerous.forEach(event => {
                const key = JSON.stringify([
                    String(event.severity || "").toLowerCase(),
                    String(event.event_type || ""),
                    String(event.source || ""),
                    Number(event.risk_score || 0),
                    String(event.description || ""),
                    String(event.created_at || "")
                ]);

                if (!groups.has(key)) groups.set(key, []);
                groups.get(key).push(event);
            });

            groups.forEach(group => {
                const event = group[0];
                const card = document.createElement("div");
                card.className = "event alert-group";

                const heading = document.createElement("strong");
                heading.className = String(event.severity || "").toLowerCase();
                heading.textContent =
                    String(event.severity || "UNKNOWN").toUpperCase() + " ALERT";

                const detail = document.createElement("p");
                detail.textContent =
                    (event.event_type || "Unknown event") +
                    " · Risk Score: " + Number(event.risk_score || 0) + "/100";

                const occurrences = document.createElement("small");
                occurrences.textContent =
                    "Matching events: " + group.length +
                    " · Event IDs: " +
                    group.map(item => "#" + String(item.id ?? "unknown")).join(", ");

                const time = document.createElement("small");
                time.textContent = "Time: " + (event.created_at || "Unknown");

                card.append(heading, detail, occurrences, time);
                alerts.appendChild(card);
            });
        }

        renderEventList();

        message.textContent = "Security data updated successfully.";

    } catch (error) {
        if (currentRequest !== requestVersion) return;
        clearDashboardData();
    closeInvestigation();
        list.textContent = "Could not load events. Check API server.";
        message.textContent = error.message;
    }
}


document.getElementById("refreshButton").addEventListener("click", loadEvents);
document.getElementById("eventSearch").addEventListener("input", renderEventList);
document.getElementById("severityFilter").addEventListener("change", renderEventList);
document.getElementById("closeInvestigationButton").addEventListener("click", closeInvestigation);
document.getElementById("saveInvestigationButton").addEventListener("click", saveInvestigation);
document.getElementById("clearInvestigationButton").addEventListener("click", clearInvestigationSummary);

checkAuthSession();
