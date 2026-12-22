let events = [];
let alerts = [];
let timeline = [];
let processes = [];
let brain = null;

const $ = id => document.getElementById(id);
const tokenKey = "evavx_session_token";

function safe(value) {
    return String(value ?? "-").replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[char]);
}

function severity(value) {
    const name = String(value ?? "informational").toLowerCase();
    return `<span class="severity ${safe(name)}">${safe(name.toUpperCase())}</span>`;
}

async function fetchData(endpoint) {
    const token = sessionStorage.getItem(tokenKey);
    const headers = token ? { Authorization: `Bearer ${token}` } : {};
    const response = await fetch(endpoint, { headers });

    if (!response.ok) {
        if (response.status === 401) {
            sessionStorage.removeItem(tokenKey);
        }
        throw new Error(`${endpoint}: HTTP ${response.status}`);
    }

    return response.json();
}


function showAuthPanel(name) {
    for (const panel of ["signin", "register", "forgot", "reset"]) {
        const element = $(`${panel}Panel`);
        if (element) element.hidden = panel !== name;
    }
    $("authMessage").textContent = "";
}

function authMessage(message, kind = "info") {
    const element = $("authMessage");
    element.textContent = message;
    element.dataset.kind = kind;
}

function dashboardMessage(message, kind = "info") {
    const element = $("dashboardMessage");
    if (!element) return;
    element.textContent = message;
    element.dataset.kind = kind;
}

function showVerificationLink(url) {
    const link = $("devVerificationLink");
    if (!link) return;
    if (!url) {
        link.hidden = true;
        link.removeAttribute("href");
        link.textContent = "";
        return;
    }
    link.href = url;
    link.textContent = "Open local email verification link ↗";
    link.hidden = false;
}

async function register() {
    const username = $("registerUser").value.trim();
    const email = $("registerEmail").value.trim();
    const password = $("registerPassword").value;
    const confirm = $("registerConfirm").value;

    if (!username || !email || !password || !confirm) {
        authMessage("Complete all registration fields.");
        return;
    }
    if (password.length < 14) {
        authMessage("Password must contain at least 14 characters.");
        return;
    }
    if (password !== confirm) {
        authMessage("Passwords do not match.");
        return;
    }

    const button = $("registerBtn");
    button.disabled = true;

    try {
        const response = await fetch("/api/register", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, email, password })
        });
        const result = await response.json();

        if (!response.ok && !result.verification_url) {
            throw new Error(result.error || "Registration failed.");
        }

        $("registerPassword").value = "";
        $("registerConfirm").value = "";

        if (result.verification_url) {
            authMessage("Account created. Verify your email using the local development link below.");
            showVerificationLink(result.verification_url);
        } else {
            authMessage("Account created. Check your email for the verification link.");
            showVerificationLink("");
        }
    } catch (error) {
        authMessage(`Registration failed: ${error.message}`);
    } finally {
        button.disabled = false;
    }
}

async function resendVerification() {
    const email = $("registerEmail").value.trim();
    if (!email) {
        authMessage("Enter your registered email address in the email field above.");
        $("registerEmail").focus();
        return;
    }

    const button = $("resendVerificationBtn");
    button.disabled = true;
    try {
        const response = await fetch("/api/resend-verification", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email })
        });
        const result = await response.json();
        if (!response.ok) throw new Error(result.error || "Could not resend verification.");

        authMessage(result.message || "Verification request accepted.");
        showVerificationLink(result.verification_url || "");
    } catch (error) {
        authMessage(`Resend failed: ${error.message}`);
    } finally {
        button.disabled = false;
    }
}

async function forgotPassword() {
    const email = $("forgotEmail").value.trim();

    if (!email) {
        authMessage("Enter your email address.");
        return;
    }

    const button = $("forgotBtn");
    button.disabled = true;

    try {
        const response = await fetch("/api/password/forgot", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email })
        });

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.error || "Password reset request failed.");
        }

        const link = $("devVerificationLink");
        link.hidden = true;
        link.removeAttribute("href");
        link.textContent = "";

        authMessage(
            result.message ||
            "If the verified account exists, a password reset email will be sent."
        );
    } catch (error) {
        authMessage(error.message);
    } finally {
        button.disabled = false;
    }
}

async function resetPassword() {
    const password = $("newPassword").value;
    const confirm = $("confirmNewPassword").value;
    const token = new URLSearchParams(location.search).get("token");

    if (!token) {
        authMessage("Reset token is missing. Request a new password reset link.");
        return;
    }

    if (password.length < 14) {
        authMessage("Password must contain at least 14 characters.");
        return;
    }

    if (password !== confirm) {
        authMessage("Passwords do not match.");
        return;
    }

    const button = $("resetBtn");
    button.disabled = true;

    try {
        const response = await fetch("/api/password/reset", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ token, new_password: password })
        });

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.error || "Password reset failed.");
        }

        $("newPassword").value = "";
        $("confirmNewPassword").value = "";
        history.replaceState({}, "", location.pathname);
        showAuthPanel("signin");
        authMessage("Password updated successfully. Sign in with your new password.");
    } catch (error) {
        authMessage(`Password reset failed: ${error.message}`);
    } finally {
        button.disabled = false;
    }
}

async function initializeAuth() {
    const params = new URLSearchParams(location.search);
    const verificationToken = params.get("token");
    const resetToken = params.get("token");

    if (location.pathname.endsWith("/verify") || params.has("verify")) {
        if (!verificationToken) {
            authMessage("Verification token is missing.");
            return;
        }

        try {
            const response = await fetch(
                `/api/verify?token=${encodeURIComponent(verificationToken)}`
            );
            const result = await response.json();

            if (!response.ok) {
                throw new Error(result.error || "Email verification failed.");
            }

            history.replaceState({}, "", location.pathname);
            authMessage("Email verified successfully. You can now sign in.");
        } catch (error) {
            authMessage(`Email verification failed: ${error.message}`);
        }
        return;
    }

    if (location.pathname.endsWith("/reset-password") && resetToken) {
        showAuthPanel("reset");
        authMessage("Enter your new password.");
        return;
    }

    if (sessionStorage.getItem(tokenKey)) {
        await refreshDashboard();
    }
}

async function login() {
    const username = $("loginUser").value.trim();
    const password = $("loginPassword").value;

    if (!username || !password) {
        authMessage("Enter your evaVx username and password.", "error");
        return;
    }

    const button = $("loginBtn");
    button.disabled = true;
    button.textContent = "Authenticating...";

    try {
        const response = await fetch("/api/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, password })
        });

        const result = await response.json();

        if (!response.ok || !result.token) {
            throw new Error(result.error || "Login failed.");
        }

        sessionStorage.setItem(tokenKey, result.token);
        $("loginPassword").value = "";
        $("operatorIdentity").textContent =
            (result.username || username) +
            (result.role ? " / " + result.role : "");

        document.body.classList.add("authenticated");

        const loaded = await refreshDashboard();
        if (loaded) {
            authMessage("Authentication successful.", "success");
        }
    } catch (error) {
        sessionStorage.removeItem(tokenKey);
        document.body.classList.remove("authenticated");
        authMessage("Login failed: " + error.message, "error");
    } finally {
        button.disabled = false;
        button.innerHTML = 'Sign in <span>↗</span>';
    }
}

async function logout() {
    const token = sessionStorage.getItem(tokenKey);

    try {
        if (token) {
            await fetch("/api/logout", {
                method: "POST",
                headers: { Authorization: `Bearer ${token}` }
            });
        }
    } finally {
        sessionStorage.removeItem(tokenKey);
        document.body.classList.remove("authenticated");
        showAuthPanel("signin");
        events = [];
        alerts = [];
        timeline = [];
        processes = [];
        brain = null;
        render();
        $("message").textContent = "Logged out.";
    }
}

async function refreshDashboard() {
    if (!sessionStorage.getItem(tokenKey)) {
        document.body.classList.remove("authenticated");
        dashboardMessage("Sign in to load protected data.");
        return false;
    }

    try {
        const results = await Promise.allSettled([
            fetchData("/api/events"),
            fetchData("/api/alerts"),
            fetchData("/api/timeline"),
            fetchData("/api/brain"),
            fetchData("/api/processes")
        ]);

        const [eventResult, alertResult, timelineResult, brainResult, processResult] = results;

        if (eventResult.status !== "fulfilled") {
            throw eventResult.reason;
        }

        document.body.classList.add("authenticated");

        const eventData = eventResult.value;
        events = Array.isArray(eventData) ? eventData : eventData.events || [];
        alerts = alertResult.status === "fulfilled"
            ? (Array.isArray(alertResult.value) ? alertResult.value : [])
            : [];
        timeline = timelineResult.status === "fulfilled"
            ? (Array.isArray(timelineResult.value)
                ? timelineResult.value
                : timelineResult.value.entries || [])
            : [];
        brain = brainResult.status === "fulfilled" ? brainResult.value : null;
        processes = processResult.status === "fulfilled" &&
            Array.isArray(processResult.value.processes)
                ? processResult.value.processes
                : [];

        const restricted =
            timelineResult.status === "rejected" ||
            brainResult.status === "rejected";

        dashboardMessage(restricted
            ? "Dashboard connected. Analyst or Admin permissions are required for BRAIN and forensic timeline."
            : "Connected. Security data refreshed.", "success");

        render();
        return true;
    } catch (error) {
        if (!sessionStorage.getItem(tokenKey)) {
            document.body.classList.remove("authenticated");
        }
        dashboardMessage("Dashboard connection failed: " + error.message, "error");
        return false;
    }
}

function render() {
    $("totalEvents").textContent = events.length;
    $("totalAlerts").textContent = alerts.length;

    $("highAlerts").textContent = alerts.filter(a =>
        ["high", "critical"].includes(String(a.severity).toLowerCase())
    ).length;

    $("timelineCount").textContent = timeline.length;

    updateCategories();
    renderAlerts();
    renderEvents();
    renderTimeline();
    renderBrain();
    renderProcesses();
}

function renderBrain() {
    if (!brain) {
        $("brainEvents").textContent = "0";
        $("brainAlerts").textContent = "0";
        $("brainCritical").textContent = "0";
        $("brainIocs").textContent = "0";
        $("brainFindings").innerHTML = "<li>Analyst or Admin permissions required.</li>";
        $("brainRecommendations").innerHTML = "<li>Sign in with an authorized role to access analysis.</li>";
        return;
    }

    $("brainEvents").textContent = brain.total_events ?? 0;
    $("brainAlerts").textContent = brain.total_alerts ?? 0;
    $("brainCritical").textContent = brain.critical_alerts ?? 0;
    $("brainIocs").textContent = brain.ioc_matches ?? 0;

    $("brainFindings").innerHTML = (brain.findings || []).length
        ? brain.findings.map(item => `<li>${safe(item)}</li>`).join("")
        : "<li>No findings.</li>";

    $("brainRecommendations").innerHTML = (brain.recommendations || []).length
        ? brain.recommendations.map(item => `<li>${safe(item)}</li>`).join("")
        : "<li>No recommendations.</li>";
}

function updateCategories() {
    const select = $("eventCategory");
    const selected = select.value;

    const categories = [...new Set(
        events.map(e => e.category).filter(Boolean)
    )].sort();

    select.innerHTML =
        '<option value="all">All categories</option>' +
        categories.map(category =>
            `<option value="${safe(category)}">${safe(category)}</option>`
        ).join("");

    if (categories.includes(selected)) select.value = selected;
}

function renderAlerts() {
    const filter = $("alertSeverity").value;

    const filtered = alerts.filter(a =>
        filter === "all" || String(a.severity).toLowerCase() === filter
    );

    $("alertRows").innerHTML = filtered.length
        ? filtered.slice().reverse().slice(0, 100).map(a => `
            <tr>
                <td>${safe(a.timestamp)}</td>
                <td>${safe(a.rule_name || a.rule_id)}</td>
                <td>${safe(a.hostname)}</td>
                <td>${severity(a.severity)}</td>
                <td>${safe(a.description)}</td>
            </tr>
        `).join("")
        : '<tr><td colspan="5">No matching alerts.</td></tr>';
}

function renderEvents() {
    const search = $("eventSearch").value.toLowerCase();
    const severityFilter = $("eventSeverity").value;
    const categoryFilter = $("eventCategory").value;

    const filtered = events.filter(e => {
        const matchesSearch = JSON.stringify(e).toLowerCase().includes(search);
        const matchesSeverity = severityFilter === "all" ||
            String(e.severity).toLowerCase() === severityFilter;
        const matchesCategory = categoryFilter === "all" ||
            e.category === categoryFilter;

        return matchesSearch && matchesSeverity && matchesCategory;
    });

    $("eventRows").innerHTML = filtered.length
        ? filtered.slice().reverse().slice(0, 100).map(e => `
            <tr>
                <td>${safe(e.timestamp)}</td>
                <td>${safe(e.hostname)}</td>
                <td>${safe(e.category)}</td>
                <td>${safe(e.event_type)}</td>
                <td>${severity(e.severity)}</td>
            </tr>
        `).join("")
        : '<tr><td colspan="5">No matching events.</td></tr>';
}

function renderTimeline() {
    $("timelineRows").innerHTML = timeline.length
        ? timeline.slice(0, 150).map(item => `
            <div class="timeline-entry">
                <strong>${safe(item.timestamp)} · ${safe(item.record_type)}</strong>
                <p>${safe(item.description)}</p>
                <small>${safe(item.hostname)} · ${severity(item.severity)}</small>
            </div>
        `).join("")
        : "No timeline loaded.";
}


const collapsedProcesses = new Set();

function renderProcesses() {
    const search = $("processSearch").value.trim().toLowerCase();

    const running = processes.filter(p => !p.terminated).length;
    const terminated = processes.length - running;

    $("processCount").textContent = processes.length;
    $("runningCount").textContent = running;
    $("terminatedCount").textContent = terminated;

    const nodes = processes.map((process, index) => ({
        ...process,
        key: `process-${index}`,
        parentKey: null,
        children: []
    }));

    const byHostPid = new Map();

    for (const node of nodes) {
        const key = `${node.hostname}:${node.pid}`;
        if (!byHostPid.has(key)) byHostPid.set(key, []);
        byHostPid.get(key).push(node);
    }

    for (const node of nodes) {
        const candidates = byHostPid.get(
            `${node.hostname}:${node.parent_pid}`
        ) || [];

        const validParents = candidates.filter(candidate =>
            candidate.key !== node.key &&
            candidate.process_start_ticks != null &&
            node.process_start_ticks != null &&
            Number(candidate.process_start_ticks) <= Number(node.process_start_ticks)
        );

        const parent = validParents.sort((a, b) =>
            Number(b.process_start_ticks) - Number(a.process_start_ticks)
        )[0] || candidates.find(candidate => candidate.key !== node.key);

        if (parent) {
            node.parentKey = parent.key;
            parent.children.push(node);
        }
    }

    const sortNodes = list => list.sort((a, b) =>
        String(a.executable).localeCompare(String(b.executable)) ||
        Number(a.pid) - Number(b.pid)
    );

    nodes.forEach(node => sortNodes(node.children));

    const matching = new Set();

    if (search) {
        for (const node of nodes) {
            if (JSON.stringify(node).toLowerCase().includes(search)) {
                let current = node;
                const seen = new Set();

                while (current && !seen.has(current.key)) {
                    seen.add(current.key);
                    matching.add(current.key);
                    current = nodes.find(n => n.key === current.parentKey);
                }
            }
        }
    }

    const roots = nodes.filter(node => !node.parentKey);
    sortNodes(roots);

    const visited = new Set();
    const rows = [];

    function draw(node, depth = 0) {
        if (visited.has(node.key)) return;
        if (search && !matching.has(node.key)) return;

        visited.add(node.key);

        const hasChildren = node.children.length > 0;
        const collapsed = collapsedProcesses.has(node.key);
        const indent = Math.min(depth, 12) * 19;

        rows.push(`
            <tr>
                <td>${safe(node.hostname)}</td>
                <td class="mono">${safe(node.pid)}</td>
                <td class="mono">${safe(node.parent_pid)}</td>
                <td class="tree-executable">
                    <div class="tree-node" style="padding-left:${indent}px">
                        ${hasChildren
                            ? `<button type="button" class="tree-toggle"
                                data-tree-toggle="${node.key}"
                                aria-expanded="${!collapsed}">
                                ${collapsed ? "+" : "−"}
                               </button>`
                            : '<span class="tree-spacer"></span>'}
                        <span class="tree-branch">${depth ? "└" : "◆"}</span>
                        <span class="process-path">${safe(node.executable)}</span>
                    </div>
                </td>
                <td class="hash">${safe(node.sha256)}</td>
                <td>
                    <span class="process-status ${node.terminated ? "stopped" : "active"}">
                        ${node.terminated ? "TERMINATED" : "RUNNING"}
                    </span>
                </td>
            </tr>
        `);

        if (!collapsed) {
            for (const child of node.children) {
                draw(child, depth + 1);
            }
        }
    }

    for (const root of roots) draw(root);

    // Include orphaned/cyclic nodes without silently hiding them.
    for (const node of nodes) {
        if (!visited.has(node.key) && (!search || matching.has(node.key))) {
            draw(node);
        }
    }

    $("processRows").innerHTML = rows.length
        ? rows.join("")
        : '<tr><td colspan="6">No matching process instances.</td></tr>';
}

$("loginBtn").addEventListener("click", login);
$("logoutBtn").addEventListener("click", logout);

$("loginUser").addEventListener("keydown", e => {
    if (e.key === "Enter") $("loginPassword").focus();
});
$("registerBtn").addEventListener("click", register);
$("resendVerificationBtn").addEventListener("click", resendVerification);
$("forgotBtn").addEventListener("click", forgotPassword);
$("resetBtn").addEventListener("click", resetPassword);

$("showRegister").addEventListener("click", () => showAuthPanel("register"));
$("showSignin").addEventListener("click", () => showAuthPanel("signin"));
$("forgotLink").addEventListener("click", () => showAuthPanel("forgot"));
$("forgotBack").addEventListener("click", () => showAuthPanel("signin"));
$("resetBack").addEventListener("click", () => showAuthPanel("signin"));

$("loginPassword").addEventListener("keydown", e => {
    if (e.key === "Enter") login();
});
$("registerConfirm").addEventListener("keydown", e => {
    if (e.key === "Enter") register();
});
$("confirmNewPassword").addEventListener("keydown", e => {
    if (e.key === "Enter") resetPassword();
});

$("eventSearch").addEventListener("input", renderEvents);
$("eventSeverity").addEventListener("change", renderEvents);
$("eventCategory").addEventListener("change", renderEvents);
$("alertSeverity").addEventListener("change", renderAlerts);
$("processSearch").addEventListener("input", renderProcesses);

$("processRows").addEventListener("click", event => {
    const button = event.target.closest("[data-tree-toggle]");
    if (!button) return;

    const key = button.dataset.treeToggle;

    if (collapsedProcesses.has(key)) {
        collapsedProcesses.delete(key);
    } else {
        collapsedProcesses.add(key);
    }

    renderProcesses();
});


initializeAuth();
setInterval(() => {
    if (sessionStorage.getItem(tokenKey)) refreshDashboard();
}, 15000);
