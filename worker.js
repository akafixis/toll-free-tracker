const DELETE_PASSWORD = "admin";

function json(data, status) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: { "Content-Type": "application/json" },
  });
}

function corsHeaders(request) {
  var origin = (request.headers.get("Origin") || "");
  var allowed = [
    "https://akafixis.github.io",
    "https://toll-free-tracker-b37fit.freebuff.site",
    "http://localhost",
    "http://127.0.0.1",
    "http://localhost:8000",
    "http://127.0.0.1:8000"
  ];
  var headers = {
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400"
  };
  if (allowed.indexOf(origin) !== -1) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Vary"] = "Origin";
  }
  return headers;
}

function withCors(resp, request) {
  var h = new Headers(resp.headers);
  var c = corsHeaders(request);
  for (var k in c) h.set(k, c[k]);
  return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers: h });
}

function cleanText(v, max) {
  if (v === null || v === undefined) return "";
  var s = String(v).trim();
  if (max && s.length > max) s = s.slice(0, max);
  return s;
}

function cleanDate(v) {
  if (!v) return "";
  var s = String(v).trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return "";
  return s;
}

function cleanProducts(v) {
  if (!Array.isArray(v)) return [];
  var out = [];
  v.forEach(function (x) {
    if (typeof x === "string" && x.trim()) {
      var s = x.trim();
      if (out.indexOf(s) === -1) out.push(s);
    }
  });
  return out;
}

function rowToEntry(row) {
  var products = [];
  try {
    if (typeof row.products === "string") products = JSON.parse(row.products || "[]");
    else if (Array.isArray(row.products)) products = row.products;
  } catch (e) {
    products = [];
  }
  if (!Array.isArray(products)) products = [];
  return {
    id: row.id,
    entry_date: row.entry_date || "",
    facility: row.facility || "",
    district: row.district || "",
    issue_type: row.issue_type || "",
    products: products,
    proposed_solution: row.proposed_solution || "",
    resolved_date: row.resolved_date || "",
    handled_by: row.handled_by || "",
    reporter: row.reporter || "",
    contact: row.contact || "",
    source: row.source || "",
    created_at: row.created_at || "",
    updated_at: row.updated_at || "",
    issue_type_other: row.issue_type_other || "",
    additional_notes: row.additional_notes || "",
    status: row.status || "",
    created_by: row.created_by || null,
    updated_by: row.updated_by || null,
    created_by_name: row.created_by_name || "",
    updated_by_name: row.updated_by_name || "",
  };
}

// ---------- crypto helpers ----------
async function hashPassword(password, salt) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(password), { name: "PBKDF2" }, false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(salt), iterations: 100000, hash: "SHA-256" },
    key, 256
  );
  const bytes = new Uint8Array(bits);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function genSalt() { return crypto.randomUUID(); }
function genToken() { return crypto.randomUUID() + "-" + crypto.randomUUID(); }

// ---------- schema ----------
let schemaReady = null;
async function ensureSchema(env) {
  if (schemaReady) return schemaReady;
  schemaReady = (async function () {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS entries (id INTEGER PRIMARY KEY, entry_date TEXT, facility TEXT, district TEXT, issue_type TEXT, products TEXT, proposed_solution TEXT, resolved_date TEXT, handled_by TEXT, reporter TEXT, contact TEXT, source TEXT, created_at TEXT, updated_at TEXT, issue_type_other TEXT, additional_notes TEXT, status TEXT)").run();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)").run();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'viewer', approved INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)").run();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL)").run();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, username TEXT, action TEXT, entity TEXT, entity_id TEXT, details TEXT, created_at TEXT NOT NULL)").run();
    // additive columns on entries
    var alters = [
      "ALTER TABLE entries ADD COLUMN created_by INTEGER",
      "ALTER TABLE entries ADD COLUMN updated_by INTEGER",
      "ALTER TABLE entries ADD COLUMN created_by_name TEXT",
      "ALTER TABLE entries ADD COLUMN updated_by_name TEXT",
      "ALTER TABLE entries ADD COLUMN deleted_at TEXT",
      "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'viewer'",
      "ALTER TABLE users ADD COLUMN approved INTEGER NOT NULL DEFAULT 0",
    ];
    for (var i = 0; i < alters.length; i++) {
      try { await env.DB.prepare(alters[i]).run(); } catch (e) { /* already exists */ }
    }
    try { await env.DB.prepare("UPDATE users SET role = 'viewer' WHERE role = 'user'").run(); } catch (e) {}
    try {
      const mig = await env.DB.prepare("SELECT value FROM meta WHERE key = ?").bind("approval_migration_done").first();
      if (!mig) {
        await env.DB.prepare("UPDATE users SET approved = 1").run();
        await env.DB.prepare("INSERT INTO meta (key, value) VALUES (?, ?)").bind("approval_migration_done", "1").run();
      }
    } catch (e) {}

    // Seed default admin accounts (only those that do not already exist).
    var defaultAdmins = ["PAX MKUPANI", "MATHIAS MTHIKO", "TISUNGENI KACHERE", "JONES MPHONGOLO", "SEMU BANGELO", "DENNIS KACHECHE", "SARAH MAYUNI", "STELLA NAKAGGWA"];
    var now = new Date().toISOString();
    for (var ai = 0; ai < defaultAdmins.length; ai++) {
      var uname = defaultAdmins[ai];
      var exists = await env.DB.prepare("SELECT id FROM users WHERE LOWER(username) = LOWER(?)").bind(uname).first();
      if (!exists) {
        var salt = genSalt();
        var hash = await hashPassword("admin", salt);
        await env.DB.prepare(
          "INSERT INTO users (username, salt, password_hash, role, approved, created_at) VALUES (?,?,?,?,?,?)"
        ).bind(uname, salt, hash, "admin", 1, now).run();
      } else {
        // ensure default admins stay approved admins (repair older rows, any casing)
        await env.DB.prepare("UPDATE users SET role = 'admin', approved = 1 WHERE LOWER(username) = LOWER(?)").bind(uname).run();
      }
    }
  })();
  return schemaReady;
}

// ---------- auth ----------
async function getAuthUser(request, env) {
  var auth = request.headers.get("Authorization") || "";
  var token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!token) return null;
  try {
    var row = await env.DB.prepare(
      "SELECT s.user_id as uid, u.username, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND s.expires_at > ?"
    ).bind(token, new Date().toISOString()).first();
    if (!row) return null;
    return { id: row.uid, username: row.username, role: row.role || "user", token: token };
  } catch (e) {
    return null;
  }
}

async function requireAuth(request, env) {
  var u = await getAuthUser(request, env);
  if (!u) return null;
  // attach role
  try {
    var r = await env.DB.prepare("SELECT role FROM users WHERE id = ?").bind(u.id).first();
    u.role = (r && r.role) ? r.role : "user";
  } catch (e) { u.role = "user"; }
  return u;
}

async function requireAdmin(request, env) {
  var u = await requireAuth(request, env);
  if (!u) return null;
  if (u.role !== "admin") return null;
  return u;
}

async function logAudit(env, user, action, entity, entityId, details) {
  try {
    await env.DB.prepare(
      "INSERT INTO audit_log (user_id, username, action, entity, entity_id, details, created_at) VALUES (?,?,?,?,?,?,?)"
    ).bind(
      user ? user.id : null,
      user ? user.username : "",
      action, entity, String(entityId || ""), cleanText(details || "", 4000),
      new Date().toISOString()
    ).run();
  } catch (e) {}
}

// ---------- entries ----------
async function handleEntries(request, env, url) {
  // GET /api/entries
  if (request.method === "GET" && url.pathname === "/api/entries") {
    const res = await env.DB.prepare(
      "SELECT e.*, uc.username as created_by_name, uu.username as updated_by_name FROM entries e LEFT JOIN users uc ON uc.id=e.created_by LEFT JOIN users uu ON uu.id=e.updated_by WHERE e.deleted_at IS NULL ORDER BY e.id ASC"
    ).all();
    const entries = (res.results || []).map(rowToEntry);
    return json({ entries: entries });
  }

  // POST /api/entries
  if (request.method === "POST" && url.pathname === "/api/entries") {
    const user = await requireAdmin(request, env);
    if (!user) return json({ error: "Only an admin can add entries." }, 403);
    let body = {};
    try { body = await request.json(); } catch (e) { body = {}; }
    const facility = cleanText(body.facility, 1000);
    if (!facility) return json({ error: "Facility is required." }, 400);
    if (body.contact && !/^\d{8,10}$/.test(String(body.contact))) {
      return json({ error: "Phone number must be 8 to 10 digits." }, 400);
    }
    const maxRow = await env.DB.prepare("SELECT MAX(id) as m FROM entries").first();
    const maxId = (maxRow && maxRow.m) ? Number(maxRow.m) : 0;
    const now = new Date().toISOString();
    const row = {
      id: maxId + 1,
      entry_date: cleanDate(body.entry_date),
      facility: facility,
      district: cleanText(body.district, 300),
      issue_type: cleanText(body.issue_type, 60),
      products: JSON.stringify(cleanProducts(body.products)),
      proposed_solution: cleanText(body.proposed_solution, 4000),
      resolved_date: cleanDate(body.resolved_date),
      handled_by: cleanText(body.handled_by, 200),
      reporter: cleanText(body.reporter, 200),
      contact: cleanText(body.contact, 40),
      source: cleanText(body.source, 200),
      created_at: now,
      updated_at: now,
      issue_type_other: "",
      additional_notes: cleanText(body.additional_notes, 4000),
      status: cleanText(body.status, 40),
      created_by: user.id,
      updated_by: user.id,
    };
    await env.DB.prepare(
      "INSERT INTO entries (id, entry_date, facility, district, issue_type, products, proposed_solution, resolved_date, handled_by, reporter, contact, source, created_at, updated_at, issue_type_other, additional_notes, status, created_by, updated_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
    ).bind(
      row.id, row.entry_date, row.facility, row.district, row.issue_type, row.products,
      row.proposed_solution, row.resolved_date, row.handled_by, row.reporter, row.contact,
      row.source, row.created_at, row.updated_at, row.issue_type_other, row.additional_notes, row.status,
      row.created_by, row.updated_by
    ).run();
    await logAudit(env, user, "create", "entry", row.id, row.facility);
    const fresh = await env.DB.prepare("SELECT e.*, uc.username as created_by_name, uu.username as updated_by_name FROM entries e LEFT JOIN users uc ON uc.id=e.created_by LEFT JOIN users uu ON uu.id=e.updated_by WHERE e.id = ?").bind(row.id).first();
    return json({ entry: rowToEntry(fresh) });
  }

  // /api/entries/:id
  const m = url.pathname.match(/^\/api\/entries\/(\d+)$/);
  if (m) {
    const id = Number(m[1]);
    const existing = await env.DB.prepare("SELECT * FROM entries WHERE id = ?").bind(id).first();
    if (!existing) return json({ error: "Entry not found." }, 404);

    if (request.method === "PUT") {
      const user = await requireAdmin(request, env);
      if (!user) return json({ error: "Only an admin can edit entries." }, 403);
      let body = {};
      try { body = await request.json(); } catch (e) { body = {}; }
      const facility = cleanText(body.facility, 1000);
      if (!facility) return json({ error: "Facility is required." }, 400);
      if (body.contact && !/^\d{8,10}$/.test(String(body.contact))) {
        return json({ error: "Phone number must be 8 to 10 digits." }, 400);
      }
      // optimistic concurrency: reject if the record changed since it was loaded
      if (body.expected_updated_at && existing.updated_at && body.expected_updated_at !== existing.updated_at) {
        return json({ error: "This record was changed by someone else. Reload and try again.", conflict: true }, 409);
      }
      const now = new Date().toISOString();
      const updated = {
        entry_date: cleanDate(body.entry_date),
        facility: facility,
        district: cleanText(body.district, 300),
        issue_type: cleanText(body.issue_type, 60),
        products: JSON.stringify(cleanProducts(body.products)),
        proposed_solution: cleanText(body.proposed_solution, 4000),
        resolved_date: cleanDate(body.resolved_date),
        handled_by: cleanText(body.handled_by, 200),
        reporter: cleanText(body.reporter, 200),
        contact: cleanText(body.contact, 40),
        additional_notes: cleanText(body.additional_notes, 4000),
        status: cleanText(body.status, 40),
        updated_at: now,
      };
      await env.DB.prepare(
        "UPDATE entries SET entry_date=?, facility=?, district=?, issue_type=?, products=?, proposed_solution=?, resolved_date=?, handled_by=?, reporter=?, contact=?, additional_notes=?, status=?, updated_at=?, updated_by=? WHERE id=?"
      ).bind(
        updated.entry_date, updated.facility, updated.district, updated.issue_type, updated.products,
        updated.proposed_solution, updated.resolved_date, updated.handled_by, updated.reporter,
        updated.contact, updated.additional_notes, updated.status, updated.updated_at, user.id, id
      ).run();
      await logAudit(env, user, "update", "entry", id, updated.facility);
      const fresh = await env.DB.prepare("SELECT e.*, uc.username as created_by_name, uu.username as updated_by_name FROM entries e LEFT JOIN users uc ON uc.id=e.created_by LEFT JOIN users uu ON uu.id=e.updated_by WHERE e.id = ?").bind(id).first();
      return json({ entry: rowToEntry(fresh) });
    }

    if (request.method === "DELETE") {
      const user = await requireAdmin(request, env);
      if (!user) return json({ error: "Only an admin can delete entries." }, 403);
      // keep legacy password check for compatibility
      let body = {};
      try { body = await request.json(); } catch (e) { body = {}; }
      if (!body || String(body.password || "") !== DELETE_PASSWORD) {
        return json({ error: "Wrong password. Entry was not deleted." }, 403);
      }
      const now = new Date().toISOString();
      await env.DB.prepare("UPDATE entries SET deleted_at = ?, updated_at = ?, updated_by = ? WHERE id = ?").bind(now, now, user.id, id).run();
      await logAudit(env, user, "delete", "entry", id, "soft delete");
      return json({ ok: true });
    }
  }

  // POST /api/entries/:id/restore
  const rm = url.pathname.match(/^\/api\/entries\/(\d+)\/restore$/);
  if (rm && request.method === "POST") {
    const user = await requireAdmin(request, env);
    if (!user) return json({ error: "Only an admin can restore entries." }, 403);
    const rid = Number(rm[1]);
    const now = new Date().toISOString();
    await env.DB.prepare("UPDATE entries SET deleted_at = NULL, updated_at = ?, updated_by = ? WHERE id = ?").bind(now, user.id, rid).run();
    await logAudit(env, user, "restore", "entry", rid, "");
    const fresh = await env.DB.prepare("SELECT e.*, uc.username as created_by_name, uu.username as updated_by_name FROM entries e LEFT JOIN users uc ON uc.id=e.created_by LEFT JOIN users uu ON uu.id=e.updated_by WHERE e.id = ?").bind(rid).first();
    return json({ entry: rowToEntry(fresh) });
  }

  // GET /api/export
  if (request.method === "GET" && url.pathname === "/api/export") {
    const user = await requireAdmin(request, env);
    if (!user) return json({ error: "Only an admin can export data." }, 403);
    const res = await env.DB.prepare("SELECT * FROM entries").all();
    const drow = await env.DB.prepare("SELECT value FROM meta WHERE key = ?").bind("dhamis").first();
    let dhamis = null;
    try { dhamis = drow ? JSON.parse(drow.value) : null; } catch (e) { dhamis = null; }
    return json({ exported_at: new Date().toISOString(), entries: res.results || [], dhamis: dhamis });
  }

  return null;
}

async function handleDhamis(request, env) {
  if (request.method === "GET" && urlPath(request) === "/api/dhamis") {
    const row = await env.DB.prepare("SELECT value FROM meta WHERE key = ?").bind("dhamis").first();
    if (!row) return json({ files: [] });
    try {
      const parsed = JSON.parse(row.value);
      if (parsed && Array.isArray(parsed.files)) return json(parsed);
      if (Array.isArray(parsed)) return json({ files: parsed });
      return json({ files: [] });
    } catch (e) {
      return json({ files: [] });
    }
  }
  if (request.method === "PUT" && urlPath(request) === "/api/dhamis") {
    const user = await requireAdmin(request, env);
    if (!user) return json({ error: "Only an admin can import DHAMIS data." }, 403);
    let body = {};
    try { body = await request.json(); } catch (e) { body = {}; }
    if (!body || String(body.password || "") !== DELETE_PASSWORD) {
      return json({ error: "Wrong master admin password. DHAMIS data was not saved." }, 403);
    }
    const files = Array.isArray(body.files) ? body.files : (Array.isArray(body) ? body : []);
    const savedAt = body.savedAt || new Date().toISOString();
    const payload = JSON.stringify({ savedAt: savedAt, files: files });
    const exists = await env.DB.prepare("SELECT key FROM meta WHERE key = ?").bind("dhamis").first();
    if (exists) {
      await env.DB.prepare("UPDATE meta SET value = ? WHERE key = ?").bind(payload, "dhamis").run();
    } else {
      await env.DB.prepare("INSERT INTO meta (key, value) VALUES (?, ?)").bind("dhamis", payload).run();
    }
    await logAudit(env, user, "import", "dhamis", "all", "files=" + files.length);
    return json({ ok: true });
  }
  if (request.method === "DELETE" && urlPath(request) === "/api/dhamis") {
    const user = await requireAdmin(request, env);
    if (!user) return json({ error: "Only an admin can delete DHAMIS data." }, 403);
    let body = {};
    try { body = await request.json(); } catch (e) { body = {}; }
    if (!body || String(body.password || "") !== DELETE_PASSWORD) {
      return json({ error: "Wrong master admin password. DHAMIS data was not deleted." }, 403);
    }
    await env.DB.prepare("DELETE FROM meta WHERE key = ?").bind("dhamis").run();
    await logAudit(env, user, "delete", "dhamis", "all", "");
    return json({ ok: true });
  }
  return null;
}

// ---------- auth endpoints ----------
async function handleAuth(request, env, url) {
  // POST /api/register
  if (request.method === "POST" && url.pathname === "/api/register") {
    let body = {};
    try { body = await request.json(); } catch (e) { body = {}; }
    const username = cleanText(body.username, 60);
    const password = String(body.password || "");
    if (!username || password.length < 6) {
      return json({ error: "Username required and password must be at least 6 characters." }, 400);
    }
    // bootstrap: allow first user without auth; otherwise require admin
    const countRow = await env.DB.prepare("SELECT COUNT(*) as c FROM users").first();
    const count = (countRow && countRow.c) ? Number(countRow.c) : 0;
    var newRole = "viewer";
    var newApproved = 0;
    if (count === 0) {
      newRole = "admin";
      newApproved = 1;
    } else {
      const user = await requireAdmin(request, env);
      if (!user) return json({ error: "Only an admin can create new users." }, 403);
      // allow admin to choose role
      if (body.role === "admin" || body.role === "viewer") newRole = body.role;
    }
    const existing = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(username).first();
    if (existing) return json({ error: "That username is already taken." }, 409);
    const salt = genSalt();
    const hash = await hashPassword(password, salt);
    const now = new Date().toISOString();
    await env.DB.prepare(
      "INSERT INTO users (username, salt, password_hash, role, approved, created_at) VALUES (?,?,?,?,?,?)"
    ).bind(username, salt, hash, newRole, newApproved, now).run();
    await logAudit(env, count > 0 ? await getAuthUser(request, env) : null, "register", "user", username, "");
    return json({ ok: true, message: "Account created. It will be usable after an admin approves it." });
  }

  // POST /api/login
  if (request.method === "POST" && url.pathname === "/api/login") {
    let body = {};
    try { body = await request.json(); } catch (e) { body = {}; }
    const username = cleanText(body.username, 60);
    const password = String(body.password || "");
    const needle = username.toLowerCase();
    const all = await env.DB.prepare("SELECT id, username, salt, password_hash, role, approved FROM users").all();
    const rows = (all.results || []);
    var row = null;
    for (var i = 0; i < rows.length; i++) {
      var r = rows[i];
      var stored = String(r.username || "").toLowerCase();
      if (stored === needle) { row = r; break; }
      var parts = stored.split(/\s+/);
      if (parts.length >= 2 && (parts[0] === needle || parts[parts.length - 1] === needle)) { row = r; break; }
    }
    if (!row) return json({ error: "Invalid username or password." }, 401);
    const hash = await hashPassword(password, row.salt);
    if (hash !== row.password_hash) return json({ error: "Invalid username or password." }, 401);
    if (!row.approved) return json({ error: "Your account is waiting for admin approval." }, 403);
    const token = genToken();
    const now = new Date().toISOString();
    const expires = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
    await env.DB.prepare(
      "INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?,?,?,?)"
    ).bind(token, row.id, expires, now).run();
    await logAudit(env, { id: row.id, username: username }, "login", "session", token.slice(0, 8), "");
    return json({ token: token, user: { id: row.id, username: row.username, role: row.role || "user" }, expires_at: expires });
  }

  // POST /api/logout
  if (request.method === "POST" && url.pathname === "/api/logout") {
    const user = await getAuthUser(request, env);
    const auth = request.headers.get("Authorization") || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (token) {
      try { await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(token).run(); } catch (e) {}
    }
    return json({ ok: true });
  }

  // GET /api/me
  if (request.method === "GET" && url.pathname === "/api/me") {
    const user = await getAuthUser(request, env);
    if (!user) return json({ user: null });
    return json({ user: { id: user.id, username: user.username, role: user.role || "user" } });
  }

  // GET /api/audit
  if (request.method === "GET" && url.pathname === "/api/audit") {
    const user = await requireAuth(request, env);
    if (!user) return json({ error: "Please log in." }, 401);
    const res = await env.DB.prepare("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200").all();
    return json({ entries: res.results || [] });
  }

  return null;
}

async function handleUsers(request, env, url) {
  // GET /api/users
  if (request.method === "GET" && url.pathname === "/api/users") {
    const user = await requireAdmin(request, env);
    if (!user) return json({ error: "Only an admin can list users." }, 403);
    const res = await env.DB.prepare("SELECT id, username, created_at FROM users ORDER BY id ASC").all();
    return json({ users: res.results || [] });
  }
  // GET /api/users/pending
  if (request.method === "GET" && url.pathname === "/api/users/pending") {
    const user = await requireAdmin(request, env);
    if (!user) return json({ error: "Only an admin can view pending users." }, 403);
    const res = await env.DB.prepare("SELECT id, username, created_at FROM users WHERE approved = 0 ORDER BY id ASC").all();
    return json({ users: res.results || [] });
  }
  // POST /api/users/approve
  if (request.method === "POST" && url.pathname === "/api/users/approve") {
    const user = await requireAdmin(request, env);
    if (!user) return json({ error: "Only an admin can approve users." }, 403);
    let body = {};
    try { body = await request.json(); } catch (e) { body = {}; }
    const username = cleanText(body.username, 60);
    if (!username) return json({ error: "Username required." }, 400);
    await env.DB.prepare("UPDATE users SET approved = 1 WHERE username = ?").bind(username).run();
    await logAudit(env, user, "approve", "user", username, "");
    return json({ ok: true, message: "User approved." });
  }
  // POST /api/users/reject
  if (request.method === "POST" && url.pathname === "/api/users/reject") {
    const user = await requireAdmin(request, env);
    if (!user) return json({ error: "Only an admin can reject users." }, 403);
    let body = {};
    try { body = await request.json(); } catch (e) { body = {}; }
    const username = cleanText(body.username, 60);
    if (!username) return json({ error: "Username required." }, 400);
    const row = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(username).first();
    if (row) {
      await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(row.id).run();
      await env.DB.prepare("DELETE FROM users WHERE username = ?").bind(username).run();
    }
    await logAudit(env, user, "reject", "user", username, "");
    return json({ ok: true, message: "User rejected and removed." });
  }
  // POST /api/users/reset-password
  if (request.method === "POST" && url.pathname === "/api/users/reset-password") {
    const user = await requireAdmin(request, env);
    if (!user) return json({ error: "Only an admin can reset passwords." }, 403);
    let body = {};
    try { body = await request.json(); } catch (e) { body = {}; }
    const username = cleanText(body.username, 60);
    const newPassword = String(body.new_password || "");
    if (!username || newPassword.length < 6) {
      return json({ error: "Username required and new password must be at least 6 characters." }, 400);
    }
    const row = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(username).first();
    if (!row) return json({ error: "User not found." }, 404);
    const salt = genSalt();
    const hash = await hashPassword(newPassword, salt);
    await env.DB.prepare("UPDATE users SET salt = ?, password_hash = ? WHERE id = ?").bind(salt, hash, row.id).run();
    // invalidate sessions for that user
    await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(row.id).run();
    await logAudit(env, user, "reset_password", "user", username, "");
    return json({ ok: true, message: "Password reset. The user must log in again." });
  }
  return null;
}

function urlPath(request) {
  return new URL(request.url).pathname;
}

export default {
  async fetch(request, env) {
    await ensureSchema(env);
    const url = new URL(request.url);
    if (request.method === "OPTIONS" && url.pathname.startsWith("/api/")) {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }
    if (url.pathname.startsWith("/api/")) {
      try {
        let resp = await handleAuth(request, env, url);
        if (resp) return withCors(resp, request);
        resp = await handleUsers(request, env, url);
        if (resp) return withCors(resp, request);
        resp = await handleEntries(request, env, url);
        if (resp) return withCors(resp, request);
        resp = await handleDhamis(request, env);
        if (resp) return withCors(resp, request);
        return withCors(json({ error: "Not found." }, 404), request);
      } catch (e) {
        return withCors(json({ error: String(e && e.message || e) }, 500), request);
      }
    }
    // static assets
    try {
      const res = await env.ASSETS.fetch(request);
      if (res && res.status !== 404) return res;
    } catch (e) {}
    // SPA fallback
    try {
      return await env.ASSETS.fetch(new Request(new URL("/index.html", url.origin), request));
    } catch (e) {
      return new Response("Not found", { status: 404 });
    }
  }
};
