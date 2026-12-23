
const form = document.getElementById("scan-form");
const urlInput = document.getElementById("url-input");
const scanButton = document.getElementById("scan-button");
const buttonLabel = document.getElementById("button-label");
const errorBox = document.getElementById("scan-error");
const progress = document.getElementById("scan-progress");
const results = document.getElementById("results");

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

function renderFindings(findings) {
    const list = document.getElementById("findings-list");
    const total = document.getElementById("finding-total");

    total.textContent = `${findings.length} finding${findings.length === 1 ? "" : "s"}`;

    if (!findings.length) {
        list.innerHTML = '<div class="empty-findings">No findings were returned for this assessment.</div>';
        return;
    }

    list.innerHTML = findings.map(item => {
        const severity = String(item.severity || "Informational").toLowerCase();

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
                    </article>` : ""}
        `;
    }).join("");
}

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

    renderFindings(findings);

    results.classList.remove("hidden");

    results.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}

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