
require("dotenv").config();

const express = require("express");
const Database = require("better-sqlite3");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

// =====================================================
// CONFIGURATION
// =====================================================

const app = express();

const PORT = Number(process.env.PORT || 5000);
const NODE_ENV = process.env.NODE_ENV || "development";
const IS_PRODUCTION = NODE_ENV === "production";

const JWT_SECRET = process.env.JWT_SECRET;
const FRONTEND_URL = process.env.FRONTEND_URL || "http://localhost:3000";
const ADMIN_NAME = process.env.ADMIN_NAME || "OLLEBE Admin";
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "admin@ollebe.com").toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error("JWT_SECRET must be at least 32 characters.");
}

if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 12) {
  throw new Error("Set an ADMIN_PASSWORD with at least 12 characters.");
}

if (IS_PRODUCTION && !FRONTEND_URL.startsWith("https://")) {
  throw new Error("Production FRONTEND_URL must use HTTPS.");
}

app.set("trust proxy", IS_PRODUCTION ? 1 : false);

app.use(helmet());

app.use(cors({
  origin: FRONTEND_URL,
  credentials: true,
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "X-CSRF-Token"]
}));

app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false, limit: "1mb" }));
app.use(cookieParser());

// =====================================================
// DATABASE
// =====================================================

const DB_PATH = process.env.DB_PATH || "./database/ollebe.db";
const absoluteDbPath = path.resolve(DB_PATH);

fs.mkdirSync(path.dirname(absoluteDbPath), { recursive: true });

const db = new Database(absoluteDbPath);

db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.pragma("busy_timeout = 5000");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member'
      CHECK(role IN ('admin', 'member')),
    phone TEXT DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS monthly_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    month TEXT NOT NULL,
    targets TEXT NOT NULL,
    primary_metric TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, month),
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS daily_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    report_date TEXT NOT NULL,

    whatsapp_leads INTEGER NOT NULL DEFAULT 0,
    whatsapp_conversations INTEGER NOT NULL DEFAULT 0,
    whatsapp_missed_calls INTEGER NOT NULL DEFAULT 0,
    whatsapp_consultations INTEGER NOT NULL DEFAULT 0,

    messenger_leads INTEGER NOT NULL DEFAULT 0,
    messenger_conversations INTEGER NOT NULL DEFAULT 0,
    messenger_missed_calls INTEGER NOT NULL DEFAULT 0,
    messenger_consultations INTEGER NOT NULL DEFAULT 0,

    repeat_calls_made INTEGER NOT NULL DEFAULT 0,
    repeat_calls_answered INTEGER NOT NULL DEFAULT 0,
    repeat_calls_no_answer INTEGER NOT NULL DEFAULT 0,
    repeat_confirmed_orders INTEGER NOT NULL DEFAULT 0,

    new_orders INTEGER NOT NULL DEFAULT 0,
    confirmed_orders INTEGER NOT NULL DEFAULT 0,

    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    UNIQUE(user_id, report_date),
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER,
    action TEXT NOT NULL,
    details TEXT DEFAULT '',
    ip_address TEXT DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(actor_id) REFERENCES users(id) ON DELETE SET NULL
  );

  CREATE INDEX IF NOT EXISTS idx_reports_user_date
    ON daily_reports(user_id, report_date);

  CREATE INDEX IF NOT EXISTS idx_targets_user_month
    ON monthly_targets(user_id, month);

  CREATE INDEX IF NOT EXISTS idx_users_role
    ON users(role);
`);

// =====================================================
// DATABASE HELPERS
// =====================================================

const getUserById = db.prepare(`
  SELECT id, name, email, role, phone, is_active, created_at
  FROM users WHERE id = ?
`);

const getTarget = db.prepare(`
  SELECT * FROM monthly_targets
  WHERE user_id = ? AND month = ?
`);

const getReportsForMonth = db.prepare(`
  SELECT * FROM daily_reports
  WHERE user_id = ? AND report_date >= ? AND report_date < ?
  ORDER BY report_date ASC
`);

const auditInsert = db.prepare(`
  INSERT INTO audit_logs (actor_id, action, details, ip_address)
  VALUES (?, ?, ?, ?)
`);

function audit(actorId, action, details, req) {
  auditInsert.run(
    actorId || null,
    action,
    details || "",
    req.ip || ""
  );
}

function currentMonth() {
  const now = new Date();
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}`;
}

function validMonth(value) {
  return typeof value === "string" &&
    /^\d{4}-(0[1-9]|1[0-2])$/.test(value);
}

function monthRange(month) {
  const [year, mon] = month.split("-").map(Number);
  const start = `${month}-01`;
  const next = new Date(Date.UTC(year, mon, 1));
  const end = `${next.getUTCFullYear()}-${String(next.getUTCMonth() + 1).padStart(2, "0")}-01`;
  return { start, end };
}

function validDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    return false;
  }

  const date = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(date.getTime()) &&
    date.toISOString().slice(0, 10) === value;
}

function parseJson(value, fallback = {}) {
  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

function safeUser(user) {
  if (!user) return null;

  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    phone: user.phone,
    isActive: Boolean(user.is_active),
    createdAt: user.created_at
  };
}

// =====================================================
// AUTHENTICATION & CSRF
// =====================================================

const COOKIE_NAME = "ollebe_token";
const CSRF_COOKIE = "ollebe_csrf";

const cookieOptions = {
  httpOnly: true,
  secure: IS_PRODUCTION,
  sameSite: IS_PRODUCTION ? "none" : "lax",
  path: "/"
};

function signCsrfToken() {
  const random = crypto.randomBytes(32).toString("hex");
  const signature = crypto
    .createHmac("sha256", JWT_SECRET)
    .update(random)
    .digest("hex");

  return `${random}.${signature}`;
}

function verifyCsrfToken(token) {
  if (typeof token !== "string") return false;

  const parts = token.split(".");
  if (parts.length !== 2) return false;

  const [random, signature] = parts;

  if (!/^[a-f0-9]{64}$/.test(random) || !/^[a-f0-9]{64}$/.test(signature)) {
    return false;
  }

  const expected = crypto
    .createHmac("sha256", JWT_SECRET)
    .update(random)
    .digest("hex");

  return crypto.timingSafeEqual(
    Buffer.from(signature, "hex"),
    Buffer.from(expected, "hex")
  );
}

function issueCsrfCookie(res) {
  const token = signCsrfToken();

  res.cookie(CSRF_COOKIE, token, {
    httpOnly: false,
    secure: IS_PRODUCTION,
    sameSite: IS_PRODUCTION ? "none" : "lax",
    path: "/"
  });
}

function clearAuthCookies(res) {
  res.clearCookie(COOKIE_NAME, cookieOptions);

  res.clearCookie(CSRF_COOKIE, {
    httpOnly: false,
    secure: IS_PRODUCTION,
    sameSite: IS_PRODUCTION ? "none" : "lax",
    path: "/"
  });
}

function authenticate(req, res, next) {
  const token = req.cookies[COOKIE_NAME];

  if (!token) {
    return res.status(401).json({ message: "Please login first." });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    const user = db.prepare(`
      SELECT id, name, email, role, phone, is_active, created_at
      FROM users WHERE id = ?
    `).get(decoded.id);

    if (!user || !user.is_active) {
      clearAuthCookies(res);
      return res.status(401).json({ message: "Account is unavailable." });
    }

    req.user = user;
    next();
  } catch {
    clearAuthCookies(res);
    return res.status(401).json({ message: "Session expired. Please login again." });
  }
}

function csrfProtection(req, res, next) {
  const allowedOrigin = req.get("origin");

  if (allowedOrigin && allowedOrigin !== FRONTEND_URL) {
    return res.status(403).json({ message: "Invalid request origin." });
  }

  const cookieToken = req.cookies[CSRF_COOKIE];
  const headerToken = req.get("X-CSRF-Token");

  if (
    !cookieToken ||
    !headerToken ||
    cookieToken !== headerToken ||
    !verifyCsrfToken(cookieToken)
  ) {
    return res.status(403).json({ message: "CSRF validation failed. Refresh and try again." });
  }

  next();
}

function adminOnly(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({ message: "Admin access required." });
  }

  next();
}

function requireMember(req, res, next) {
  if (!req.user || req.user.role !== "member") {
    return res.status(403).json({
      success: false,
      message: "Member access only."
    });
  }

  next();
}

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { message: "Too many login attempts. Try again later." }
});

// =====================================================
// ADMIN SEED
// =====================================================

const seedAdmin = db.transaction(() => {
  const existing = db.prepare(`
    SELECT id FROM users WHERE email = ?
  `).get(ADMIN_EMAIL);

  if (!existing) {
    const passwordHash = bcrypt.hashSync(ADMIN_PASSWORD, 12);

    db.prepare(`
      INSERT INTO users (name, email, password, role)
      VALUES (?, ?, ?, 'admin')
    `).run(ADMIN_NAME, ADMIN_EMAIL, passwordHash);

    console.log("Initial admin account created.");
  }
});

seedAdmin();

// =====================================================
// HEALTH CHECK
// =====================================================

app.get("/", (req, res) => {
  res.json({
    success: true,
    name: "OLLEBE Agency API",
    status: "running",
    environment: NODE_ENV
  });
});

app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    status: "healthy",
    timestamp: new Date().toISOString()
  });
});

// =====================================================
// AUTH ROUTES
// =====================================================

app.post("/api/auth/login", loginLimiter, async (req, res, next) => {
  try {
    const { email, password } = req.body || {};

    if (
      typeof email !== "string" ||
      typeof password !== "string" ||
      email.length > 254 ||
      password.length > 200
    ) {
      return res.status(400).json({ message: "Valid email and password are required." });
    }

    const user = db.prepare(`
      SELECT * FROM users WHERE email = ? COLLATE NOCASE
    `).get(email.trim().toLowerCase());

    if (!user || !user.is_active) {
      return res.status(401).json({ message: "Invalid email or password." });
    }

    const matched = await bcrypt.compare(password, user.password);

    if (!matched) {
      return res.status(401).json({ message: "Invalid email or password." });
    }

    const token = jwt.sign(
      { id: user.id },
      JWT_SECRET,
      { expiresIn: "1d", issuer: "ollebe-api", audience: "ollebe-web" }
    );

    res.cookie(COOKIE_NAME, token, {
      ...cookieOptions,
      maxAge: 24 * 60 * 60 * 1000
    });

    issueCsrfCookie(res);

    audit(user.id, "LOGIN", "User logged in", req);

    res.json({
      success: true,
      message: "Login successful.",
      user: safeUser(user)
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/auth/logout", authenticate, csrfProtection, (req, res) => {
  audit(req.user.id, "LOGOUT", "User logged out", req);
  clearAuthCookies(res);

  res.json({ success: true, message: "Logged out successfully." });
});

app.get("/api/auth/me", authenticate, (req, res) => {
  issueCsrfCookie(res);

  res.json({
    success: true,
    user: safeUser(req.user)
  });
});

// =====================================================
// MEMBER MANAGEMENT - ADMIN
// =====================================================

app.get("/api/admin/members", authenticate, adminOnly, (req, res) => {
  const members = db.prepare(`
    SELECT id, name, email, role, phone, is_active, created_at
    FROM users
    WHERE role = 'member'
    ORDER BY created_at DESC
  `).all();

  res.json({ success: true, members: members.map(safeUser) });
});

app.post("/api/admin/members", authenticate, csrfProtection, adminOnly, async (req, res, next) => {
  try {
    const { name, email, password, phone = "" } = req.body || {};

    if (
      typeof name !== "string" ||
      name.trim().length < 2 ||
      name.length > 100 ||
      typeof email !== "string" ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      typeof password !== "string" ||
      password.length < 12 ||
      password.length > 200 ||
      typeof phone !== "string" ||
      phone.length > 30
    ) {
      return res.status(400).json({
        message: "Provide a valid name, email, phone and password (minimum 12 characters)."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = db.prepare(`
      INSERT INTO users (name, email, password, role, phone)
      VALUES (?, ?, ?, 'member', ?)
    `).run(name.trim(), email.trim().toLowerCase(), passwordHash, phone.trim());

    const member = getUserById.get(result.lastInsertRowid);

    audit(req.user.id, "MEMBER_CREATED", `Created member ${member.email}`, req);

    res.status(201).json({
      success: true,
      member: safeUser(member)
    });
  } catch (error) {
    if (error.code === "SQLITE_CONSTRAINT_UNIQUE") {
      return res.status(409).json({ message: "This email is already registered." });
    }
    next(error);
  }
});

app.patch("/api/admin/members/:id", authenticate, csrfProtection, adminOnly, (req, res) => {
  const id = Number(req.params.id);
  const { name, phone, isActive } = req.body || {};

  if (!Number.isInteger(id) || id < 1) {
    return res.status(400).json({ message: "Invalid member ID." });
  }

  const member = db.prepare(`
    SELECT * FROM users WHERE id = ? AND role = 'member'
  `).get(id);

  if (!member) {
    return res.status(404).json({ message: "Member not found." });
  }

  if (name !== undefined && (
    typeof name !== "string" || name.trim().length < 2 || name.length > 100
  )) {
    return res.status(400).json({ message: "Invalid member name." });
  }

  if (phone !== undefined && (
    typeof phone !== "string" || phone.length > 30
  )) {
    return res.status(400).json({ message: "Invalid phone number." });
  }

  if (isActive !== undefined && typeof isActive !== "boolean") {
    return res.status(400).json({ message: "isActive must be true or false." });
  }

  db.prepare(`
    UPDATE users
    SET name = ?, phone = ?, is_active = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(
    name === undefined ? member.name : name.trim(),
    phone === undefined ? member.phone : phone.trim(),
    isActive === undefined ? member.is_active : Number(isActive),
    id
  );

  audit(req.user.id, "MEMBER_UPDATED", `Updated member ${id}`, req);

  res.json({
    success: true,
    member: safeUser(getUserById.get(id))
  });
});

// =====================================================
// MONTHLY TARGETS - ADMIN
// =====================================================

const TARGET_METRICS = [
  "whatsapp_leads",
  "messenger_leads",
  "repeat_confirmed_orders",
  "confirmed_orders",
  "new_orders",
  "repeat_calls_made",
  "whatsapp_conversations",
  "messenger_conversations",
  "whatsapp_consultations",
  "messenger_consultations"
];

app.put("/api/admin/targets/:userId/:month", authenticate, csrfProtection, adminOnly, (req, res) => {
  const userId = Number(req.params.userId);
  const month = req.params.month;
  const { targets, primaryMetric } = req.body || {};

  if (!Number.isInteger(userId) || userId < 1 || !validMonth(month)) {
    return res.status(400).json({ message: "Invalid member or month." });
  }

  const member = db.prepare(`
    SELECT id FROM users WHERE id = ? AND role = 'member'
  `).get(userId);

  if (!member) {
    return res.status(404).json({ message: "Member not found." });
  }

  if (
    !targets ||
    typeof targets !== "object" ||
    Array.isArray(targets) ||
    !TARGET_METRICS.includes(primaryMetric)
  ) {
    return res.status(400).json({ message: "Invalid target configuration." });
  }

  const cleanTargets = {};

  for (const metric of TARGET_METRICS) {
    const value = targets[metric] ?? 0;

    if (!Number.isSafeInteger(value) || value < 0 || value > 100000000) {
      return res.status(400).json({ message: `Invalid target: ${metric}` });
    }

    cleanTargets[metric] = value;
  }

  if (cleanTargets[primaryMetric] <= 0) {
    return res.status(400).json({ message: "Primary target must be greater than zero." });
  }

  db.prepare(`
    INSERT INTO monthly_targets (user_id, month, targets, primary_metric)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(user_id, month)
    DO UPDATE SET
      targets = excluded.targets,
      primary_metric = excluded.primary_metric,
      updated_at = CURRENT_TIMESTAMP
  `).run(userId, month, JSON.stringify(cleanTargets), primaryMetric);

  audit(req.user.id, "TARGET_UPDATED", `Target for member ${userId}, ${month}`, req);

  res.json({
    success: true,
    target: {
      userId,
      month,
      targets: cleanTargets,
      primaryMetric
    }
  });
});

app.get("/api/admin/targets/:month", authenticate, adminOnly, (req, res) => {
  const month = req.params.month;

  if (!validMonth(month)) {
    return res.status(400).json({ message: "Invalid month." });
  }

  const targets = db.prepare(`
    SELECT t.*, u.name AS member_name, u.email AS member_email
    FROM monthly_targets t
    JOIN users u ON u.id = t.user_id
    WHERE t.month = ?
    ORDER BY u.name
  `).all(month).map(row => ({
    userId: row.user_id,
    memberName: row.member_name,
    memberEmail: row.member_email,
    month: row.month,
    targets: parseJson(row.targets),
    primaryMetric: row.primary_metric
  }));

  res.json({ success: true, targets });
});

// =====================================================
// DAILY REPORTS
// =====================================================

const REPORT_METRICS = [
  "whatsapp_leads",
  "whatsapp_conversations",
  "whatsapp_missed_calls",
  "whatsapp_consultations",
  "messenger_leads",
  "messenger_conversations",
  "messenger_missed_calls",
  "messenger_consultations",
  "repeat_calls_made",
  "repeat_calls_answered",
  "repeat_calls_no_answer",
  "repeat_confirmed_orders",
  "new_orders",
  "confirmed_orders"
];

app.post("/api/reports", authenticate, requireMember, csrfProtection, (req, res) => {
  const { reportDate, notes = "" } = req.body || {};

  const date = reportDate || new Date().toISOString().slice(0, 10);

  if (!validDate(date) || typeof notes !== "string" || notes.length > 2000) {
    return res.status(400).json({ message: "Invalid report date or notes." });
  }

  const reportMonth = date.slice(0, 7);
  const target = getTarget.get(req.user.id, reportMonth);

  if (!target) {
    return res.status(400).json({
      message: "No monthly target has been assigned by admin for this month."
    });
  }

  const values = {};

  for (const metric of REPORT_METRICS) {
    const value = req.body[metric] ?? 0;

    if (!Number.isSafeInteger(value) || value < 0 || value > 1000000) {
      return res.status(400).json({ message: `Invalid report value: ${metric}` });
    }

    values[metric] = value;
  }

  if (
    values.repeat_calls_answered + values.repeat_calls_no_answer >
    values.repeat_calls_made
  ) {
    return res.status(400).json({
      message: "Answered calls + no-answer calls cannot exceed calls made."
    });
  }

  const columns = ["user_id", "report_date", ...REPORT_METRICS, "notes"];
  const placeholders = columns.map(() => "?").join(", ");

  const updates = [
    ...REPORT_METRICS.map(metric => `${metric} = excluded.${metric}`),
    "notes = excluded.notes",
    "updated_at = CURRENT_TIMESTAMP"
  ].join(", ");

  const statement = `
    INSERT INTO daily_reports (${columns.join(", ")})
    VALUES (${placeholders})
    ON CONFLICT(user_id, report_date)
    DO UPDATE SET ${updates}
  `;

  db.prepare(statement).run(
    req.user.id,
    date,
    ...REPORT_METRICS.map(metric => values[metric]),
    notes.trim()
  );

  audit(req.user.id, "DAILY_REPORT_SAVED", `Report for ${date}`, req);

  const saved = db.prepare(`
    SELECT * FROM daily_reports
    WHERE user_id = ? AND report_date = ?
  `).get(req.user.id, date);

  res.status(200).json({ success: true, report: saved });
});

app.get("/api/reports", authenticate, requireMember, (req, res) => {
  const month = req.query.month || currentMonth();

  if (!validMonth(month)) {
    return res.status(400).json({ message: "Invalid month." });
  }

  const { start, end } = monthRange(month);

  const reports = getReportsForMonth
    .all(req.user.id, start, end);

  res.json({ success: true, reports });
});

// =====================================================
// REPORT AGGREGATION & ACHIEVEMENT
// =====================================================

function calculateTotals(reports) {
  const totals = {};

  for (const metric of REPORT_METRICS) {
    totals[metric] = 0;
  }

  for (const report of reports) {
    for (const metric of REPORT_METRICS) {
      totals[metric] += Number(report[metric] || 0);
    }
  }

  return totals;
}

function calculateAchievement(progress) {
  if (progress < 80) return "STARTER";
  if (progress < 100) return "PRO";
  if (progress < 120) return "PROMAX";
  return "ULTRA";
}

function getMemberAnalytics(userId, month) {
  const { start, end } = monthRange(month);

  const reports = getReportsForMonth.all(userId, start, end);
  const totals = calculateTotals(reports);
  const targetRow = getTarget.get(userId, month);

  const target = targetRow
    ? parseJson(targetRow.targets)
    : {};

  const primaryMetric = targetRow?.primary_metric || null;
  const primaryTarget = primaryMetric ? Number(target[primaryMetric] || 0) : 0;
  const achieved = primaryMetric ? Number(totals[primaryMetric] || 0) : 0;

  const progress = primaryTarget > 0
    ? Number(((achieved / primaryTarget) * 100).toFixed(2))
    : 0;

  const daily = reports.map(report => ({
    date: report.report_date,
    ...Object.fromEntries(
      REPORT_METRICS.map(metric => [metric, report[metric]])
    )
  }));

  return {
    month,
    totalReportDays: reports.length,
    totals,
    target,
    primaryMetric,
    primaryTarget,
    achieved,
    progress,
    achievement: primaryTarget > 0 ? calculateAchievement(progress) : null,
    daily
  };
}

app.get("/api/analytics/me", authenticate, requireMember, (req, res) => {
  const month = req.query.month || currentMonth();

  if (!validMonth(month)) {
    return res.status(400).json({ message: "Invalid month." });
  }

  res.json({
    success: true,
    analytics: getMemberAnalytics(req.user.id, month)
  });
});

app.get("/api/admin/analytics", authenticate, adminOnly, (req, res) => {
  const month = req.query.month || currentMonth();

  if (!validMonth(month)) {
    return res.status(400).json({ message: "Invalid month." });
  }

  const members = db.prepare(`
    SELECT id, name, email
    FROM users
    WHERE role = 'member' AND is_active = 1
    ORDER BY name
  `).all();

  const analytics = members.map(member => ({
    member: {
      id: member.id,
      name: member.name,
      email: member.email
    },
    ...getMemberAnalytics(member.id, month)
  }));

  const leaderboard = [...analytics].sort(
    (a, b) => b.progress - a.progress
  );

  res.json({
    success: true,
    month,
    analytics,
    leaderboard
  });
});

app.get("/api/leaderboard", authenticate, adminOnly, (req, res) => {
  const month = req.query.month || currentMonth();

  if (!validMonth(month)) {
    return res.status(400).json({ message: "Invalid month." });
  }

  const members = db.prepare(`
    SELECT id, name
    FROM users
    WHERE role = 'member' AND is_active = 1
  `).all();

  const leaderboard = members
    .map(member => {
      const analytics = getMemberAnalytics(member.id, month);

      return {
        memberId: member.id,
        memberName: member.name,
        progress: analytics.progress,
        achievement: analytics.achievement,
        achieved: analytics.achieved,
        target: analytics.primaryTarget,
        primaryMetric: analytics.primaryMetric
      };
    })
    .filter(item => item.primaryMetric)
    .sort((a, b) => b.progress - a.progress);

  res.json({ success: true, month, leaderboard });
});

// =====================================================
// ADMIN: ALL REPORTS
// =====================================================

app.get("/api/admin/reports", authenticate, adminOnly, (req, res) => {
  const month = req.query.month || currentMonth();

  if (!validMonth(month)) {
    return res.status(400).json({ message: "Invalid month." });
  }

  const { start, end } = monthRange(month);

  const reports = db.prepare(`
    SELECT r.*, u.name AS member_name, u.email AS member_email
    FROM daily_reports r
    JOIN users u ON u.id = r.user_id
    WHERE r.report_date >= ? AND r.report_date < ?
    ORDER BY r.report_date DESC, u.name ASC
  `).all(start, end);

  res.json({ success: true, reports });
});

// =====================================================
// ADMIN: AUDIT LOGS
// =====================================================

app.get("/api/admin/audit-logs", authenticate, adminOnly, (req, res) => {
  const limit = Math.min(
    Math.max(Number(req.query.limit) || 50, 1),
    200
  );

  const logs = db.prepare(`
    SELECT a.*, u.name AS actor_name, u.email AS actor_email
    FROM audit_logs a
    LEFT JOIN users u ON u.id = a.actor_id
    ORDER BY a.id DESC
    LIMIT ?
  `).all(limit);

  res.json({ success: true, logs });
});

// =====================================================
// PASSWORD CHANGE
// =====================================================

app.post("/api/auth/change-password", authenticate, csrfProtection, async (req, res, next) => {
  try {
    const { currentPassword, newPassword } = req.body || {};

    if (
      typeof currentPassword !== "string" ||
      typeof newPassword !== "string" ||
      newPassword.length < 12 ||
      newPassword.length > 200
    ) {
      return res.status(400).json({
        message: "New password must contain at least 12 characters."
      });
    }

    const user = db.prepare(`
      SELECT password FROM users WHERE id = ?
    `).get(req.user.id);

    const matched = await bcrypt.compare(currentPassword, user.password);

    if (!matched) {
      return res.status(400).json({ message: "Current password is incorrect." });
    }

    const hash = await bcrypt.hash(newPassword, 12);

    db.prepare(`
      UPDATE users
      SET password = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(hash, req.user.id);

    audit(req.user.id, "PASSWORD_CHANGED", "Password changed", req);

    clearAuthCookies(res);

    res.json({
      success: true,
      message: "Password changed. Please login again."
    });
  } catch (error) {
    next(error);
  }
});

// =====================================================
// 404 & ERROR HANDLING
// =====================================================

app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "API endpoint not found."
  });
});

app.use((error, req, res, next) => {
  console.error("API Error:", error);

  if (res.headersSent) return next(error);

  res.status(500).json({
    success: false,
    message: IS_PRODUCTION
      ? "Internal server error."
      : error.message
  });
});

// =====================================================
// SERVER START & GRACEFUL SHUTDOWN
// =====================================================

const server = app.listen(PORT, () => {
  console.log(`OLLEBE API running on port ${PORT}`);
  console.log(`Environment: ${NODE_ENV}`);
  console.log(`Database: ${absoluteDbPath}`);
});

function shutdown(signal) {
  console.log(`${signal} received. Shutting down...`);

  server.close(() => {
    try {
      db.pragma("wal_checkpoint(TRUNCATE)");
      db.close();
      console.log("Database connection closed.");
      process.exit(0);
    } catch (error) {
      console.error("Shutdown error:", error);
      process.exit(1);
    }
  });

  setTimeout(() => process.exit(1), 10000).unref();
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
