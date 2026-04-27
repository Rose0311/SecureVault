/**
 * SecureVault - Secure Web Application
 * Course: 23CSE313 Foundations of Cyber Security
 * 
 * SECURITY FEATURES IMPLEMENTED:
 * 1. Authentication & Authorization (JWT + bcrypt + RBAC)
 * 2. Input Validation & Attack Prevention (SQLi, XSS, CSRF, File Upload)
 * 3. Data Protection (bcrypt hashing, HTTPS headers, secure cookies)
 * 4. Rate Limiting, Security Headers (Helmet)
 * 5. OWASP Top 10 mitigations
 */

const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const { body, validationResult } = require('express-validator');
const { v4: uuidv4 } = require('uuid');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const app = express();

// ============================================================
// SECURITY LAYER 1: Security Headers (Helmet - OWASP)
// Prevents: Clickjacking, XSS via browser, MIME sniffing, etc.
// ============================================================
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      "default-src": ["'self'"],
        "script-src": ["'self'", "'unsafe-inline'"],
        "script-src-attr": ["'unsafe-inline'"], // Add this line specifically
        "style-src": ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
        "img-src": ["'self'", "data:"],
        "font-src": ["'self'", "https://fonts.gstatic.com"],
        "connect-src": ["'self'"],
    },
  },
  hsts: { maxAge: 31536000, includeSubDomains: true }, // Force HTTPS
  frameguard: { action: 'deny' },                       // Prevent clickjacking
  xssFilter: true,                                       // XSS filter
  noSniff: true,                                         // No MIME sniffing
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
}));

// ============================================================
// SECURITY LAYER 2: Rate Limiting (Brute Force Protection)
// ============================================================
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10, // 10 attempts per window
  message: { error: 'Too many login attempts. Try again in 15 minutes.' },
  standardHeaders: true,
  legacyHeaders: false,
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,
  message: { error: 'Rate limit exceeded.' },
});

app.use('/api/', apiLimiter);

// ============================================================
// Body parsing & cookies
// ============================================================
app.use(express.json({ limit: '10kb' })); // Prevent large payload DoS
app.use(express.urlencoded({ extended: true, limit: '10kb' }));
app.use(cookieParser());

// ============================================================
// In-Memory Database (simulates secure DB layer)
// In production: use parameterized queries (prevents SQLi)
// ============================================================
const db = {
  users: new Map(),
  notes: new Map(),
  sessions: new Map(),
  auditLog: [],
};

// Seed admin user
(async () => {
  const adminId = uuidv4();
  const hash = await bcrypt.hash('Admin@Secure123', 12); // bcrypt with cost 12
  db.users.set('admin', {
    id: adminId,
    username: 'admin',
    email: 'admin@securevault.local',
    passwordHash: hash,
    role: 'admin',        // RBAC: admin role
    createdAt: new Date(),
    loginAttempts: 0,
    lockedUntil: null,
  });
})();

// ============================================================
// JWT Configuration
// ============================================================
const JWT_SECRET = crypto.randomBytes(64).toString('hex'); // Random per run
const JWT_EXPIRY = '1h';

function generateToken(user) {
  return jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRY, algorithm: 'HS256' }
  );
}

// ============================================================
// MIDDLEWARE: Auth Guard
// ============================================================
function requireAuth(req, res, next) {
  const token = req.cookies?.authToken || req.headers?.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Authentication required.' });

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (err) {
    res.clearCookie('authToken');
    return res.status(401).json({ error: 'Invalid or expired session.' });
  }
}

// RBAC: Role-based access guard
function requireRole(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user?.role)) {
      auditLog(req, 'UNAUTHORIZED_ACCESS', `Role ${req.user?.role} tried accessing ${req.path}`);
      return res.status(403).json({ error: 'Insufficient permissions.' });
    }
    next();
  };
}

// ============================================================
// CSRF Token generation & validation
// ============================================================
const csrfTokens = new Map();

function generateCSRF(sessionId) {
  const token = crypto.randomBytes(32).toString('hex');
  csrfTokens.set(sessionId, { token, expires: Date.now() + 3600000 });
  return token;
}

function validateCSRF(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const sessionId = req.cookies?.sessionId;
  const csrfHeader = req.headers['x-csrf-token'];
  const stored = csrfTokens.get(sessionId);

  if (!stored || stored.token !== csrfHeader || Date.now() > stored.expires) {
    auditLog(req, 'CSRF_REJECTED', `CSRF validation failed`);
    return res.status(403).json({ error: 'CSRF validation failed.' });
  }
  next();
}

// ============================================================
// Audit Logging
// ============================================================
function auditLog(req, event, detail = '') {
  db.auditLog.push({
    timestamp: new Date().toISOString(),
    ip: req.ip,
    user: req.user?.username || 'anonymous',
    event,
    detail,
    path: req.path,
  });
  if (db.auditLog.length > 500) db.auditLog.shift(); // rolling window
}

// ============================================================
// XSS Sanitization utility
// ============================================================
function sanitizeHtml(str) {
  if (typeof str !== 'string') return '';
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;')
    .replace(/\//g, '&#x2F;');
}

// ============================================================
// ROUTES
// ============================================================

// ---- CSRF token endpoint ----
app.get('/api/csrf-token', (req, res) => {
  let sessionId = req.cookies?.sessionId;
  if (!sessionId) {
    sessionId = uuidv4();
    res.cookie('sessionId', sessionId, {
      httpOnly: true, sameSite: 'Strict', secure: false // set true in HTTPS
    });
  }
  const token = generateCSRF(sessionId);
  res.json({ csrfToken: token });
});

// ---- Register ----
app.post('/api/register',
  authLimiter,
  [
    // Input validation (prevents injection, malformed data)
    body('username')
      .trim()
      .isLength({ min: 3, max: 30 })
      .matches(/^[a-zA-Z0-9_]+$/)
      .withMessage('Username: 3-30 chars, alphanumeric/underscore only'),
    body('password')
      .isLength({ min: 8 })
      .matches(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])/)
      .withMessage('Password must be 8+ chars with upper, lower, number, special char'),
    body('email')
      .isEmail().normalizeEmail()
      .withMessage('Valid email required'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.status(400).json({ errors: errors.array() });
    }

    const { username, password, email } = req.body;

    // Check duplicate
    if (db.users.has(username)) {
      return res.status(409).json({ error: 'Username already taken.' });
    }

    // bcrypt hash - cost factor 12 (prevents rainbow table attacks)
    const passwordHash = await bcrypt.hash(password, 12);

    const user = {
      id: uuidv4(),
      username: sanitizeHtml(username),
      email,
      passwordHash,
      role: 'user',       // Default role
      createdAt: new Date(),
      loginAttempts: 0,
      lockedUntil: null,
    };

    db.users.set(username, user);
    auditLog(req, 'REGISTER', `New user: ${username}`);
    res.status(201).json({ message: 'Account created successfully.' });
  }
);

// ---- Login ----
app.post('/api/login',
  authLimiter,
  [
    body('username').trim().escape(),
    body('password').notEmpty(),
  ],
  async (req, res) => {
    const { username, password } = req.body;
    const user = db.users.get(username);

    // Account lockout after 5 failed attempts
    if (user?.lockedUntil && Date.now() < user.lockedUntil) {
      auditLog(req, 'LOGIN_LOCKED', `Locked account access: ${username}`);
      return res.status(423).json({ error: 'Account locked. Try again later.' });
    }

    // Timing-safe comparison (prevents timing attacks)
    const dummyHash = '$2a$12$invalidhashinvalidhashinvalidhash.invalid';
    const hashToCompare = user ? user.passwordHash : dummyHash;
    const valid = await bcrypt.compare(password, hashToCompare);

    if (!user || !valid) {
      if (user) {
        user.loginAttempts = (user.loginAttempts || 0) + 1;
        if (user.loginAttempts >= 5) {
          user.lockedUntil = Date.now() + 15 * 60 * 1000; // 15 min lockout
        }
      }
      auditLog(req, 'LOGIN_FAIL', `Failed login: ${username}`);
      // Generic error (no username enumeration)
      return res.status(401).json({ error: 'Invalid credentials.' });
    }

    // Reset attempts on success
    user.loginAttempts = 0;
    user.lockedUntil = null;

    const token = generateToken(user);

    // Secure HTTP-only cookie (prevents JS access / XSS token theft)
    res.cookie('authToken', token, {
      httpOnly: true,
      sameSite: 'Strict',
      secure: false,       // Set true in production HTTPS
      maxAge: 3600000,     // 1 hour
    });

    auditLog(req, 'LOGIN_SUCCESS', `User logged in: ${username}`);
    res.json({
      message: 'Login successful',
      user: { username: user.username, role: user.role }
    });
  }
);

// ---- Logout ----
app.post('/api/logout', requireAuth, (req, res) => {
  auditLog(req, 'LOGOUT', req.user.username);
  res.clearCookie('authToken');
  res.clearCookie('sessionId');
  res.json({ message: 'Logged out.' });
});

// ---- Get Notes (own notes only - Authorization check) ----
app.get('/api/notes', requireAuth, (req, res) => {
  const userNotes = [];
  for (const note of db.notes.values()) {
    // Authorization: users can only see their own notes (RBAC)
    if (note.ownerId === req.user.id || req.user.role === 'admin') {
      userNotes.push({
        id: note.id,
        title: note.title,       // Already sanitized on save
        content: note.content,
        createdAt: note.createdAt,
        updatedAt: note.updatedAt,
      });
    }
  }
  res.json({ notes: userNotes });
});

// ---- Create Note ----
app.post('/api/notes',
  requireAuth,
  validateCSRF,
  [
    body('title').trim().isLength({ min: 1, max: 100 }).escape(),
    body('content').trim().isLength({ min: 1, max: 5000 }),
  ],
  (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    const note = {
      id: uuidv4(),
      ownerId: req.user.id,
      ownerName: req.user.username,
      title: sanitizeHtml(req.body.title),
      content: sanitizeHtml(req.body.content),  // XSS prevention
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };

    db.notes.set(note.id, note);
    auditLog(req, 'NOTE_CREATED', `Note: ${note.id}`);
    res.status(201).json({ message: 'Note saved.', note });
  }
);

// ---- Delete Note ----
app.delete('/api/notes/:id',
  requireAuth,
  validateCSRF,
  (req, res) => {
    // Validate UUID format (prevents path traversal / injection)
    const id = req.params.id;
    if (!/^[0-9a-f-]{36}$/.test(id)) {
      return res.status(400).json({ error: 'Invalid note ID.' });
    }

    const note = db.notes.get(id);
    if (!note) return res.status(404).json({ error: 'Note not found.' });

    // Authorization: only owner or admin can delete
    if (note.ownerId !== req.user.id && req.user.role !== 'admin') {
      auditLog(req, 'UNAUTHORIZED_DELETE', `User ${req.user.username} tried to delete note ${id}`);
      return res.status(403).json({ error: 'Not authorized.' });
    }

    db.notes.delete(id);
    auditLog(req, 'NOTE_DELETED', `Note ${id}`);
    res.json({ message: 'Note deleted.' });
  }
);

// ---- Admin: View all users (RBAC protected) ----
app.get('/api/admin/users', requireAuth, requireRole('admin'), (req, res) => {
  const users = [];
  for (const u of db.users.values()) {
    users.push({
      id: u.id,
      username: u.username,
      email: u.email,
      role: u.role,
      createdAt: u.createdAt,
    }); // Never expose passwordHash!
  }
  auditLog(req, 'ADMIN_VIEW_USERS', '');
  res.json({ users });
});

// ---- Admin: View audit log ----
app.get('/api/admin/audit', requireAuth, requireRole('admin'), (req, res) => {
  res.json({ log: db.auditLog.slice(-100) });
});

// ---- File Upload with validation ----
app.post('/api/upload',
  requireAuth,
  validateCSRF,
  (req, res) => {
    // File upload security checks (without multer for demo clarity)
    const contentType = req.headers['content-type'] || '';
    const allowedMimeTypes = ['image/jpeg', 'image/png', 'image/gif', 'text/plain'];

    // Check MIME type
    const mime = contentType.split(';')[0].trim();
    if (!allowedMimeTypes.includes(mime)) {
      auditLog(req, 'UPLOAD_REJECTED', `Blocked mime: ${mime}`);
      return res.status(400).json({
        error: 'File type not allowed. Only JPEG, PNG, GIF, TXT.',
        allowed: allowedMimeTypes
      });
    }

    // Check Content-Length header (max 2MB)
    const size = parseInt(req.headers['content-length'] || '0');
    if (size > 2 * 1024 * 1024) {
      return res.status(413).json({ error: 'File too large. Max 2MB.' });
    }

    auditLog(req, 'UPLOAD_ALLOWED', `MIME: ${mime}, Size: ${size}`);
    res.json({ message: 'File validation passed. (Upload simulation successful)', mime, size });
  }
);

// ---- Security demo: SQL Injection simulation ----
app.get('/api/demo/sqli', requireAuth, (req, res) => {
  const query = req.query.search || '';

  // VULNERABLE (what NOT to do):
  const vulnerable = `SELECT * FROM users WHERE username = '${query}'`;

  // SAFE (parameterized query pattern):
  const safe = `SELECT * FROM users WHERE username = ?`;
  const params = [query];

  res.json({
    demo: 'SQL Injection Prevention',
    vulnerable_query: vulnerable,
    safe_query: safe,
    parameters: params,
    explanation: 'Parameterized queries separate code from data, preventing injection.',
  });
});

// ---- Health / Info endpoint ----
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    security: {
      helmet: true,
      rateLimit: true,
      csrf: true,
      bcrypt: true,
      jwt: true,
      rbac: true,
      inputValidation: true,
      xssPrevention: true,
    }
  });
});

// ---- Serve frontend ----
app.get('/{*path}', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ============================================================
// Global Error Handler (no stack trace leakage)
// ============================================================
app.use((err, req, res, next) => {
  console.error(err.stack); // log internally only
  auditLog(req, 'SERVER_ERROR', err.message);
  res.status(500).json({ error: 'Internal server error.' }); // No details to client
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`SecureVault running on http://localhost:${PORT}`);
  console.log('Security layers active: Helmet, Rate Limiting, CSRF, bcrypt, JWT, RBAC, Input Validation');
});

module.exports = app;