
const form = document.getElementById("scan-form");
const urlInput = document.getElementById("url-input");
const scanButton = document.getElementById("scan-button");
const buttonLabel = document.getElementById("button-label");
const errorBox = document.getElementById("scan-error");
const progress = document.getElementById("scan-progress");
const results = document.getElementById("results");

// --------------------------------------------------
// GENERAL HELPERS
// --------------------------------------------------

function showError(message) {
    errorBox.textContent = message;
    errorBox.classList.remove("hidden");
}

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#039;"
    })[char]);
}

function formatDate(value) {
    if (!value) return "N/A";

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return escapeHTML(value);
    }

    return escapeHTML(date.toLocaleString());
}

// --------------------------------------------------
// SECURITY FINDINGS
// --------------------------------------------------

function renderFindings(findings) {
    const list = document.getElementById("findings-list");
    const total = document.getElementById("finding-total");

    total.textContent =
        `${findings.length} finding${findings.length === 1 ? "" : "s"}`;

    if (!findings.length) {
        list.innerHTML =
            '<div class="empty-findings">No findings were returned for this assessment.</div>';
        return;
    }

    list.innerHTML = findings.map(item => {
        const severity = String(
            item.severity || "Informational"
        ).toLowerCase();

        const safeSeverity = [
            "critical", "high", "medium", "low", "informational", "info"
        ].includes(severity) ? severity : "informational";

        return `
            <article class="finding">
                <div class="finding-top">
                    <h4>${escapeHTML(item.title || "Security observation")}</h4>
                    <span class="severity ${safeSeverity}">
                        ${escapeHTML(item.severity || "Informational")}
                    </span>
                </div>

                <div class="finding-category">
                    ${escapeHTML(item.category || "General")}
                </div>

                <p>${escapeHTML(item.description || "No description provided.")}</p>

                ${item.evidence ? `
                    <div class="finding-detail">
                        <strong>TECHNICAL EVIDENCE</strong>
                        <p>${escapeHTML(item.evidence)}</p>
                    </div>` : ""}

                ${item.impact ? `
                    <div class="finding-detail">
                        <strong>IMPACT</strong>
                        <p>${escapeHTML(item.impact)}</p>
                    </div>` : ""}

                ${item.recommendation ? `
                    <div class="finding-detail">
                        <strong>RECOMMENDATION</strong>
                        <p>${escapeHTML(item.recommendation)}</p>
                    </div>` : ""}
            </article>
        `;
    }).join("");
}

// --------------------------------------------------
// VIRUSTOTAL
// --------------------------------------------------



function renderVirusTotal(data) {
    let vtPanel = document.getElementById("virustotal-panel");

    if (!vtPanel) {
        vtPanel = document.createElement("section");
        vtPanel.id = "virustotal-panel";
        vtPanel.className = "finding";

        const findingsList = document.getElementById("findings-list");

        findingsList.parentElement.insertBefore(
            vtPanel,
            findingsList
        );
    }

    const vtStatus = data.virustotal_status || "Unavailable";
    const vtMessage = data.virustotal_message ||
        "No reputation statistics are currently available.";
    const vtStats = data.virustotal_stats;

    if (vtStats && typeof vtStats === "object") {
        vtPanel.innerHTML = `
            <h3>VirusTotal URL Reputation</h3>
            <p>Status: <strong>${escapeHTML(vtStatus)}</strong></p>
            <p>${escapeHTML(vtMessage)}</p>

            <div class="vt-stats">
                <div>Harmless: <strong>${escapeHTML(vtStats.harmless ?? 0)}</strong></div>
                <div>Malicious: <strong>${escapeHTML(vtStats.malicious ?? 0)}</strong></div>
                <div>Suspicious: <strong>${escapeHTML(vtStats.suspicious ?? 0)}</strong></div>
                <div>Undetected: <strong>${escapeHTML(vtStats.undetected ?? 0)}</strong></div>
                <div>Timeout: <strong>${escapeHTML(vtStats.timeout ?? 0)}</strong></div>
            </div>
        `;
    } else {
        vtPanel.innerHTML = `
            <h3>VirusTotal URL Reputation</h3>
            <p>Status: <strong>${escapeHTML(vtStatus)}</strong></p>
            <p>${escapeHTML(vtMessage)}</p>
        `;
    }
}


// --------------------------------------------------
// MAIN SCAN RESULTS
// --------------------------------------------------

function renderResults(data) {
    const score = Number(data.security_score);

    const validScore = Number.isFinite(score)
        ? Math.max(0, Math.min(100, score))
        : null;

    const findings = Array.isArray(data.findings)
        ? data.findings
        : [];

    document.getElementById("score-value").textContent =
        validScore === null ? "--" : validScore;

    document.getElementById("score-caption").textContent =
        validScore === null ? "Score unavailable" : "Security assessment";

    document.getElementById("score-circle").style.background =
        validScore === null
            ? "#24364a"
            : `conic-gradient(var(--accent) ${validScore * 3.6}deg, #24364a 0deg)`;

    document.getElementById("verdict-value").textContent =
        data.verdict || "Unavailable";

    document.getElementById("findings-value").textContent =
        data.findings_count ?? findings.length;

    document.getElementById("status-value").textContent =
        data.status || "Unknown";

    document.getElementById("scan-status").textContent =
        String(data.status || "COMPLETED").toUpperCase();

    document.getElementById("result-meta").textContent =
        `Website: ${data.url || "Unknown"} · Scan ID: ${data.scan_id ?? "N/A"}`;

    // Incomplete scan information.
    let incompletePanel = document.getElementById("incomplete-panel");

    if (incompletePanel) {
        incompletePanel.remove();
    }

    if (data.status === "Incomplete") {
        incompletePanel = document.createElement("section");
        incompletePanel.id = "incomplete-panel";
        incompletePanel.className = "incomplete-panel";

        const heading = document.createElement("h3");
        heading.textContent = "Assessment Incomplete";

        const message = document.createElement("p");
        message.textContent = data.error ||
            "The scanner could not complete all webpage checks.";

        const warning = document.createElement("p");
        warning.textContent =
            "The security score is unavailable. These results are not a complete security assessment.";

        incompletePanel.appendChild(heading);
        incompletePanel.appendChild(message);
        incompletePanel.appendChild(warning);

        document.getElementById("result-meta")
            .insertAdjacentElement("afterend", incompletePanel);
    }

    renderVirusTotal(data);
    renderFindings(findings);

    // Screenshot preview.
    let screenshotPanel = document.getElementById("screenshot-panel");

    if (screenshotPanel) {
        screenshotPanel.remove();
    }

    if (data.screenshot_available && Number.isInteger(Number(data.scan_id))) {
        screenshotPanel = document.createElement("section");
        screenshotPanel.id = "screenshot-panel";
        screenshotPanel.className = "screenshot-panel";

        const screenshotHeading = document.createElement("h3");
        screenshotHeading.textContent = "Website Screenshot";

        const screenshotImage = document.createElement("img");
        screenshotImage.src =
            `/api/scans/${Number(data.scan_id)}/screenshot`;
        screenshotImage.alt = "Captured website screenshot";
        screenshotImage.loading = "lazy";
        screenshotImage.style.width = "100%";
        screenshotImage.style.maxWidth = "100%";
        screenshotImage.style.height = "auto";
        screenshotImage.style.borderRadius = "10px";

        const screenshotError = document.createElement("p");
        screenshotError.textContent = "Screenshot could not be displayed.";
        screenshotError.hidden = true;

        screenshotImage.addEventListener("error", () => {
            screenshotImage.hidden = true;
            screenshotError.hidden = false;
        });

        screenshotPanel.appendChild(screenshotHeading);
        screenshotPanel.appendChild(screenshotImage);
        screenshotPanel.appendChild(screenshotError);

        const resultMeta = document.getElementById("result-meta");

        if (resultMeta) {
            resultMeta.insertAdjacentElement("afterend", screenshotPanel);
        } else {
            results.appendChild(screenshotPanel);
        }
    }

    results.classList.remove("hidden");

    results.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}

// --------------------------------------------------
// SCAN FORM
// --------------------------------------------------

form.addEventListener("submit", async event => {
    event.preventDefault();

    errorBox.classList.add("hidden");
    results.classList.add("hidden");

    const url = urlInput.value.trim();

    if (!url) {
        showError("Please enter a website URL.");
        return;
    }

    scanButton.disabled = true;
    buttonLabel.textContent = "Scanning…";
    progress.classList.remove("hidden");

    try {
        const response = await fetch("/api/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.error || "The scan could not be completed."
            );
        }

        renderResults(data);

    } catch (error) {
        console.error("Scan error:", error);

        showError(
            error.message ||
            "Unable to connect to the scanner. Please try again."
        );

    } finally {
        scanButton.disabled = false;
        buttonLabel.textContent = "Run Scan";
        progress.classList.add("hidden");
    }
});

// --------------------------------------------------
// ADMIN NAVIGATION
// --------------------------------------------------

const adminSection = document.getElementById("admin");
const adminLoginPanel = document.getElementById("admin-login-panel");
const adminDashboard = document.getElementById("admin-dashboard");

document.querySelectorAll(".nav-item").forEach(link => {
    link.addEventListener("click", event => {
        const target = link.getAttribute("href");

        if (target === "#admin") {
            event.preventDefault();

            adminSection.classList.remove("hidden");

            document.querySelectorAll(".nav-item").forEach(item => {
                item.classList.remove("active");
            });

            link.classList.add("active");

            adminSection.scrollIntoView({
                behavior: "smooth",
                block: "start"
            });
        } else if (target) {
            adminSection.classList.add("hidden");

            document.querySelectorAll(".nav-item").forEach(item => {
                item.classList.remove("active");
            });

            link.classList.add("active");
        }
    });
});

// --------------------------------------------------
// ADMIN LOGIN
// --------------------------------------------------

const adminLoginForm = document.getElementById("admin-login-form");
const adminLoginError = document.getElementById("admin-login-error");
const adminLoginButton = document.getElementById("admin-login-button");

adminLoginForm.addEventListener("submit", async event => {
    event.preventDefault();

    adminLoginError.classList.add("hidden");
    adminLoginButton.disabled = true;
    adminLoginButton.textContent = "Signing in…";

    const username = document.getElementById("admin-username").value.trim();
    const password = document.getElementById("admin-password").value;

    try {
        const response = await fetch("/api/admin/login", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                username,
                password
            })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.error || "Administrator login failed."
            );
        }

        adminLoginForm.reset();
        adminLoginPanel.classList.add("hidden");
        adminDashboard.classList.remove("hidden");

        await loadAdminHistory();

    } catch (error) {
        adminLoginError.textContent =
            error.message || "Unable to sign in.";

        adminLoginError.classList.remove("hidden");

    } finally {
        adminLoginButton.disabled = false;
        adminLoginButton.textContent = "Sign In";
    }
});

// --------------------------------------------------
// ADMIN REPORT HISTORY
// --------------------------------------------------

async function loadAdminHistory() {
    const historyBody = document.getElementById("admin-history-body");
    const historyError = document.getElementById("admin-history-error");
    const historyLoading = document.getElementById("admin-history-loading");
    const historyEmpty = document.getElementById("admin-history-empty");

    historyError.classList.add("hidden");
    historyEmpty.classList.add("hidden");
    historyLoading.classList.remove("hidden");
    historyBody.innerHTML = "";

    try {
        const response = await fetch("/api/scans");
        const data = await response.json();

        if (response.status === 401) {
            adminDashboard.classList.add("hidden");
            adminLoginPanel.classList.remove("hidden");
            throw new Error("Your administrator session has expired. Please sign in again.");
        }

        if (!response.ok) {
            throw new Error(
                data.error || "Unable to load saved reports."
            );
        }

        const reports = Array.isArray(data)
            ? data
            : Array.isArray(data.scans)
                ? data.scans
                : [];

        if (!reports.length) {
            historyEmpty.classList.remove("hidden");
            return;
        }

        historyBody.innerHTML = reports.map(report => `
            <tr>
                <td>${escapeHTML(report.id)}</td>
                <td>${escapeHTML(report.url)}</td>
                <td>${formatDate(report.scanned_at)}</td>
                <td>${escapeHTML(report.security_score ?? "N/A")}</td>
                <td>${escapeHTML(report.verdict || "N/A")}</td>
                <td>${escapeHTML(report.status || "Unknown")}</td>
                <td>${escapeHTML(report.findings_count ?? 0)}</td>
                <td>
                    <button type="button"
                        data-action="view"
                        data-id="${escapeHTML(report.id)}">
                        View
                    </button>

                    <a href="/api/scans/${encodeURIComponent(report.id)}/pdf"
                        target="_blank"
                        rel="noopener noreferrer">
                        PDF
                    </a>

                    <button type="button"
                        data-action="delete"
                        data-id="${escapeHTML(report.id)}">
                        Delete
                    </button>
                </td>
            </tr>
        `).join("");

    } catch (error) {
        historyError.textContent = error.message;
        historyError.classList.remove("hidden");

    } finally {
        historyLoading.classList.add("hidden");
    }
}

// --------------------------------------------------
// VIEW INDIVIDUAL REPORT
// --------------------------------------------------

async function viewAdminReport(scanId) {
    const detailsPanel = document.getElementById("admin-report-details");
    const detailsContent = document.getElementById("admin-report-content");

    detailsPanel.classList.remove("hidden");
    detailsContent.textContent = "Loading report details…";

    try {
        const response = await fetch(`/api/scans/${encodeURIComponent(scanId)}`);
        const data = await response.json();

        if (response.status === 401) {
            adminDashboard.classList.add("hidden");
            adminLoginPanel.classList.remove("hidden");
            throw new Error("Your administrator session has expired. Please sign in again.");
        }

        if (!response.ok) {
            throw new Error(
                data.error || "Unable to retrieve report details."
            );
        }

        const report = data.scan || data;
        const findings = Array.isArray(report.findings)
            ? report.findings
            : [];

        detailsContent.innerHTML = `
            <p><strong>Scan ID:</strong> ${escapeHTML(report.id ?? scanId)}</p>
            <p><strong>Website:</strong> ${escapeHTML(report.url || "N/A")}</p>
            <p><strong>Scan date:</strong> ${formatDate(report.scanned_at)}</p>
            <p><strong>Status:</strong> ${escapeHTML(report.status || "Unknown")}</p>
            <p><strong>Verdict:</strong> ${escapeHTML(report.verdict || "N/A")}</p>
            <p><strong>Security score:</strong> ${escapeHTML(report.security_score ?? "N/A")}</p>

            <h4>Security Findings (${findings.length})</h4>

            ${findings.length ? findings.map(item => `
                <article class="finding">
                    <h4>${escapeHTML(item.title || "Security observation")}</h4>
                    <p><strong>Severity:</strong> ${escapeHTML(item.severity || "Informational")}</p>
                    <p><strong>Category:</strong> ${escapeHTML(item.category || "General")}</p>
                    <p>${escapeHTML(item.description || "No description provided.")}</p>
                    ${item.evidence ? `<p><strong>Evidence:</strong> ${escapeHTML(item.evidence)}</p>` : ""}
                    ${item.recommendation ? `<p><strong>Recommendation:</strong> ${escapeHTML(item.recommendation)}</p>` : ""}
                </article>
            `).join("") : "<p>No findings are available for this report.</p>"}
        `;

        detailsPanel.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });

    } catch (error) {
        detailsContent.textContent = error.message;
    }
}

// --------------------------------------------------
// DELETE SAVED REPORT
// --------------------------------------------------

async function deleteAdminReport(scanId) {
    const confirmed = window.confirm(
        `Are you sure you want to delete report #${scanId}? This action cannot be undone.`
    );

    if (!confirmed) return;

    try {
        const response = await fetch(`/api/scans/${encodeURIComponent(scanId)}`, {
            method: "DELETE"
        });

        const data = await response.json();

        if (response.status === 401) {
            adminDashboard.classList.add("hidden");
            adminLoginPanel.classList.remove("hidden");
            throw new Error("Your administrator session has expired. Please sign in again.");
        }

        if (!response.ok) {
            throw new Error(
                data.error || "Unable to delete this report."
            );
        }

        document.getElementById("admin-report-details")
            .classList.add("hidden");

        await loadAdminHistory();

    } catch (error) {
        const historyError = document.getElementById("admin-history-error");
        historyError.textContent = error.message;
        historyError.classList.remove("hidden");
    }
}

// --------------------------------------------------
// ADMIN HISTORY ACTIONS
// --------------------------------------------------

document.getElementById("admin-history-body")
    .addEventListener("click", event => {
        const button = event.target.closest("button[data-action]");

        if (!button) return;

        const scanId = button.dataset.id;
        const action = button.dataset.action;

        if (action === "view") {
            viewAdminReport(scanId);
        } else if (action === "delete") {
            deleteAdminReport(scanId);
        }
    });

// --------------------------------------------------
// ADMIN LOGOUT
// --------------------------------------------------

document.getElementById("admin-logout-button")
    .addEventListener("click", async () => {
        try {
            const response = await fetch("/api/admin/logout", {
                method: "POST"
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(
                    data.error || "Unable to log out."
                );
            }

            adminDashboard.classList.add("hidden");
            adminLoginPanel.classList.remove("hidden");

            document.getElementById("admin-report-details")
                .classList.add("hidden");

            document.getElementById("admin-history-body").innerHTML = "";

            adminLoginError.classList.add("hidden");

        } catch (error) {
            alert(error.message || "Logout failed.");
        }
    });

// --------------------------------------------------
// CLOSE REPORT DETAILS
// --------------------------------------------------

document.getElementById("close-report-details")
    .addEventListener("click", () => {
        document.getElementById("admin-report-details")
            .classList.add("hidden");
    });
