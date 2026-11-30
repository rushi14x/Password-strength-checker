
const passwordInput = document.getElementById("password");
const checkBtn = document.getElementById("checkBtn");
const results = document.getElementById("results");
const message = document.getElementById("message");

document.getElementById("togglePassword").addEventListener("click", function () {
    const hidden = passwordInput.type === "password";

    passwordInput.type = hidden ? "text" : "password";
    this.textContent = hidden ? "Hide" : "Show";
});

checkBtn.addEventListener("click", checkPassword);

passwordInput.addEventListener("keydown", function (event) {
    if (event.key === "Enter") {
        checkPassword();
    }
});

async function checkPassword() {
    const password = passwordInput.value;

    if (!password) {
        message.textContent = "Please enter a password first!";
        results.hidden = true;
        return;
    }

    message.textContent = "Analyzing password security...";
    checkBtn.disabled = true;
    checkBtn.textContent = "ANALYZING...";

    try {
        const response = await fetch("/api/check", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ password })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Analysis failed");
        }

        displayResults(data);
        message.textContent = "Security analysis completed.";

    } catch (error) {
        message.textContent = error.message;
    } finally {
        checkBtn.disabled = false;
        checkBtn.textContent = "ANALYZE PASSWORD";
    }
}

function displayResults(data) {
    results.hidden = false;

    document.getElementById("strength").textContent = data.strength;

    const percentage = (data.score / 5) * 100;

    const bar = document.getElementById("progressBar");
    bar.style.width = percentage + "%";

    const colors = {
        "Very Weak": "#ef4444",
        "Weak": "#f97316",
        "Medium": "#facc15",
        "Strong": "#22c55e",
        "Very Strong": "#06b6d4"
    };

    bar.style.background = colors[data.strength];
    document.getElementById("strength").style.color =
        colors[data.strength];

    document.getElementById("scoreText").textContent =
        `${data.score}/5 security checks passed`;

    const checkNames = {
        length: "At least 12 characters",
        uppercase: "Uppercase letters",
        lowercase: "Lowercase letters",
        number: "Numbers",
        special: "Special characters"
    };

    for (const [key, label] of Object.entries(checkNames)) {
        const element = document.getElementById(key);

        element.textContent =
            (data.checks[key] ? "✓ " : "✗ ") + label;

        element.className = data.checks[key] ? "pass" : "fail";
    }

    const commonResult = document.getElementById("commonResult");

    commonResult.textContent = data.isCommon
        ? "⚠ Common password detected"
        : "✓ Not in local common list";

    commonResult.style.color = data.isCommon
        ? "#fb7185"
        : "#4ade80";

    const breachResult = document.getElementById("breachResult");

    if (data.breachStatus !== "checked") {
        breachResult.textContent = "⚠ Check unavailable";
        breachResult.style.color = "#fbbf24";
    } else if (data.breachCount > 0) {
        breachResult.textContent =
            `⚠ Found ${data.breachCount.toLocaleString()} times`;

        breachResult.style.color = "#fb7185";
    } else {
        breachResult.textContent = "✓ No match found";
        breachResult.style.color = "#4ade80";
    }

    const recommendation =
        document.getElementById("recommendation");

    let advice = [];

    if (data.isCommon) {
        advice.push("Avoid commonly used passwords.");
    }

    if (data.breachStatus === "checked" && data.breachCount > 0) {
        advice.push("Change this password immediately.");
    }

    if (data.breachStatus !== "checked") {
        advice.push("Breach verification was unavailable. Try again later.");
    }

    if (data.score < 5) {
        advice.push("Use a longer password with mixed character types.");
    }

    if (data.score === 5 && data.breachCount === 0 &&
        !data.isCommon && data.breachStatus === "checked") {
        advice.push("Good result! Continue using unique passwords for every account.");
    }

    recommendation.textContent = "💡 Recommendation: " + advice.join(" ");
}
