
const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = 3000;

app.use(express.json({ limit: "10kb" }));
app.use(express.static(path.join(__dirname, "public")));

const commonPasswords = new Set(
    fs.readFileSync(
        path.join(__dirname, "common-passwords.txt"),
        "utf8"
    )
    .split(/\r?\n/)
    .map(p => p.trim().toLowerCase())
    .filter(Boolean)
);

app.post("/api/check", async (req, res) => {
    try {
        const password = req.body.password;

        if (typeof password !== "string" || password.length === 0 || password.length > 256) {
            return res.status(400).json({
                error: "Enter a password between 1 and 256 characters."
            });
        }

        // Password strength analysis
        const checks = {
            length: password.length >= 12,
            uppercase: /[A-Z]/.test(password),
            lowercase: /[a-z]/.test(password),
            number: /[0-9]/.test(password),
            special: /[^A-Za-z0-9]/.test(password)
        };

        const score = Object.values(checks).filter(Boolean).length;

        let strength = "Very Weak";

        if (score === 5 && password.length >= 16) {
            strength = "Very Strong";
        } else if (score >= 4) {
            strength = "Strong";
        } else if (score >= 3) {
            strength = "Medium";
        } else if (score >= 2) {
            strength = "Weak";
        }

        // Common password detection
        const isCommon = commonPasswords.has(password.toLowerCase());

        // SHA-1 hash is calculated locally
        const hash = crypto
            .createHash("sha1")
            .update(password, "utf8")
            .digest("hex")
            .toUpperCase();

        // Only first five hash characters are sent to HIBP
        const prefix = hash.slice(0, 5);
        const suffix = hash.slice(5);

        let breachCount = null;
        let breachStatus = "unavailable";

        try {
            const response = await fetch(
                `https://api.pwnedpasswords.com/range/${prefix}`,
                {
                    headers: {
                        "Add-Padding": "true",
                        "User-Agent": "PasswordSecurityChecker"
                    },
                    signal: AbortSignal.timeout(10000)
                }
            );

            if (!response.ok) {
                throw new Error("Breach API unavailable");
            }

            const data = await response.text();

            for (const line of data.split(/\r?\n/)) {
                const [returnedSuffix, count] = line.trim().split(":");

                if (
                    returnedSuffix &&
                    returnedSuffix.toUpperCase() === suffix
                ) {
                    breachCount = Number(count);
                    break;
                }
            }

            if (breachCount === null) {
                breachCount = 0;
            }

            breachStatus = "checked";

        } catch (error) {
            console.error("Breach check error:", error.message);
        }

        res.json({
            checks,
            score,
            strength,
            isCommon,
            breachCount,
            breachStatus
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            error: "Something went wrong. Please try again."
        });
    }
});

app.listen(PORT, () => {
    console.log(`Password Security Checker running at http://localhost:${PORT}`);
});
