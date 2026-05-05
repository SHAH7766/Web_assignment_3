import express from "express";
import cors from "cors";
import loginLogs from "./SecurityLogs.js";

const app = express();
app.use(cors());
app.use(express.json());

function analyzeLoginLogs(logs) {
  const analysis = {
    totalSuccessfulLogins: 0,
    totalFailedLogins: 0,
    loginAttemptsPerUser: {},
  };

  logs.forEach(({ username, status }) => {
    if (status === "success") {
      analysis.totalSuccessfulLogins++;
    } else if (status === "failed") {
      analysis.totalFailedLogins++;
    }
    analysis.loginAttemptsPerUser[username] =
      (analysis.loginAttemptsPerUser[username] || 0) + 1;
  });

  return analysis;
}

const detectSuspiciousBehavior = (logs) => {
  const userStats = {};

  logs.forEach(({ username, ip, status }) => {
    if (!userStats[username]) {
      userStats[username] = { failedAttempts: 0, ips: new Set() };
    }
    if (status === "failed") userStats[username].failedAttempts++;
    userStats[username].ips.add(ip);
  });

  const suspiciousUsers = {};
  Object.entries(userStats).forEach(([username, stats]) => {
    const threats = [];
    if (stats.failedAttempts >= 3) threats.push("Brute Force Suspect");
    if (stats.ips.size > 1) threats.push("IP Hopping Suspect");
    if (threats.length > 0) suspiciousUsers[username] = threats.join(" | ");
  });

  return suspiciousUsers;
};

function calculateRiskScores(logs) {
  const riskScores = {};

  logs.forEach(({ username, ip, status }) => {
    if (!riskScores[username]) {
      riskScores[username] = { score: 0, ips: new Set() };
    }
    if (status === "failed") riskScores[username].score += 2;
    else if (status === "success") riskScores[username].score += 1;

    if (!riskScores[username].ips.has(ip)) {
      riskScores[username].ips.add(ip);
      if (riskScores[username].ips.size > 1) riskScores[username].score += 3;
    }
  });

  const result = {};
  Object.entries(riskScores)
    .sort(([, a], [, b]) => b.score - a.score)
    .forEach(([username, data]) => {
      result[username] = data.score;
    });

  return result;
}

function generateReport(logs) {
  const logAnalysis = analyzeLoginLogs(logs);
  const suspiciousBehavior = detectSuspiciousBehavior(logs);
  const riskScores = calculateRiskScores(logs);

  const topRiskUsers = Object.entries(riskScores)
    .slice(0, 2)
    .map(([username]) => username);

  return {
    highRiskUsers: topRiskUsers,
    userRiskScores: riskScores,
    suspiciousUsersDetected: suspiciousBehavior,
    loginAttemptsPerUser: logAnalysis.loginAttemptsPerUser,
    totalSuccessfulLogins: logAnalysis.totalSuccessfulLogins,
    totalFailedLogins: logAnalysis.totalFailedLogins,
    recommendations: [
      "Lock accounts after 3 failed attempts",
      "Implement Multi-Factor Authentication (MFA)",
      "Monitor suspicious IP addresses",
    ],
  };
}

app.get("/api/report", (req, res) => {
  const report = generateReport(loginLogs);
  res.json(report);
});

const PORT = 5000;
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});

