// Orivoclass server for Render. Serves public/ and the API. Data lives in Firestore.
// Needs env var FIREBASE_SERVICE_ACCOUNT (the full JSON key from Firebase).

const path = require("path");
const crypto = require("crypto");
const express = require("express");
const cookieParser = require("cookie-parser");
const admin = require("firebase-admin");

const sa = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT || "{}");
admin.initializeApp({ credential: admin.credential.cert(sa) });
const db = admin.firestore();

const app = express();
app.set("trust proxy", true);
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));

const randomHex = (n) => crypto.randomBytes(n).toString("hex");
const sha256Hex = (t) => crypto.createHash("sha256").update(t).digest("hex");
const hashPassword = (pw, salt) => crypto.pbkdf2Sync(pw, salt, 100000, 32, "sha256").toString("hex");

async function nextId(name) {
  const ref = db.collection("counters").doc(name);
  return db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const next = snap.exists ? snap.data().next : 1;
    tx.set(ref, { next: next + 1 });
    return next;
  });
}

async function currentUser(req) {
  const token = req.cookies.orv_session;
  if (!token) return null;
  const s = await db.collection("sessions").doc(token).get();
  if (!s.exists || s.data().expires_at <= new Date().toISOString()) return null;
  const u = await db.collection("users").doc(String(s.data().user_id)).get();
  return u.exists ? u.data() : null;
}

async function requireAdmin(req, res, next) {
  const user = await currentUser(req);
  if (!user || !user.is_admin) return res.status(403).json({ error: "Admins only." });
  next();
}

// ---------- Accounts ----------

app.post("/api/signup", async (req, res) => {
  const { name, email, password } = req.body || {};
  if (!name || !email || !password || password.length < 8) {
    return res.status(400).json({ error: "Please fill in all fields. Password needs 8+ characters." });
  }
  const e = email.trim().toLowerCase();
  const dup = await db.collection("users").where("email", "==", e).limit(1).get();
  if (!dup.empty) return res.status(409).json({ error: "This email is already registered." });
  const salt = randomHex(8);
  const id = await nextId("users");
  await db.collection("users").doc(String(id)).set({
    id, name: name.trim(), email: e,
    password_hash: `${salt}:${hashPassword(password, salt)}`,
    is_admin: false, created_at: new Date().toISOString(),
  });
  res.json({ ok: true });
});

app.post("/api/login", async (req, res) => {
  const { email, password } = req.body || {};
  const q = await db.collection("users").where("email", "==", (email || "").trim().toLowerCase()).limit(1).get();
  if (q.empty) return res.status(401).json({ error: "Wrong email or password." });
  const user = q.docs[0].data();
  const [salt, stored] = user.password_hash.split(":");
  if (hashPassword(password || "", salt) !== stored) return res.status(401).json({ error: "Wrong email or password." });
  const token = randomHex(24);
  await db.collection("sessions").doc(token).set({
    user_id: user.id,
    expires_at: new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString(),
  });
  res.cookie("orv_session", token, { httpOnly: true, secure: true, sameSite: "lax", maxAge: 604800000 });
  res.json({ ok: true, redirect: "/dashboard" });
});

app.post("/api/logout", async (req, res) => {
  if (req.cookies.orv_session) await db.collection("sessions").doc(req.cookies.orv_session).delete();
  res.clearCookie("orv_session");
  res.json({ ok: true, redirect: "/" });
});

// ---------- Certificate ----------

function pdfEscape(s) {
  return s.replace(/[^\x20-\x7e]/g, "").replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

// Circle as four Bezier curves, for the verified stamp.
function circlePath(cx, cy, r) {
  const k = 0.5523 * r;
  return [
    `${cx + r} ${cy} m`,
    `${cx + r} ${cy + k} ${cx + k} ${cy + r} ${cx} ${cy + r} c`,
    `${cx - k} ${cy + r} ${cx - r} ${cy + k} ${cx - r} ${cy} c`,
    `${cx - r} ${cy - k} ${cx - k} ${cy - r} ${cx} ${cy - r} c`,
    `${cx + k} ${cy - r} ${cx + r} ${cy - k} ${cx + r} ${cy} c h S`,
  ].join("\n");
}

function buildCertificatePdf({ holder, company, country, number, date }) {
  const stream = [
    // Border
    "0.8 0.9 0 RG 5 w 28 28 786 539 re S",
    "0.1 0.1 0.1 RG 1 w 40 40 762 515 re S",
    // Logo (text until a logo file is added)
    "BT /F2 20 Tf 60 515 Td (ORIVOCLASS) Tj ET",
    // Title and holder
    "BT /F2 34 Tf 180 455 Td (Certificate of Verification) Tj ET",
    "BT /F1 16 Tf 330 415 Td (This certifies that) Tj ET",
    `BT /F2 28 Tf 330 375 Td (${pdfEscape(holder).slice(0, 50)}) Tj ET`,
    `BT /F1 15 Tf 330 345 Td (from ${pdfEscape(country || "Kenya")}) Tj ET`,
    `BT /F1 16 Tf 200 310 Td (is a verified advertiser: ${pdfEscape(company).slice(0, 50)}) Tj ET`,
    `BT /F1 14 Tf 200 240 Td (Certificate number: ${pdfEscape(number)}) Tj ET`,
    `BT /F1 14 Tf 200 215 Td (Issued: ${pdfEscape(date)}) Tj ET`,
    // Signature line
    "0.1 0.1 0.1 RG 1 w 200 150 m 420 150 l S",
    "BT /F1 11 Tf 240 135 Td (Orivoclass Administrator) Tj ET",
    // Stamp
    "0.8 0.9 0 RG 3 w",
    circlePath(700, 175, 62),
    "BT /F2 15 Tf 655 180 Td (VERIFIED) Tj ET",
    `BT /F1 10 Tf 668 160 Td (${pdfEscape(date)}) Tj ET`,
    "BT /F1 11 Tf 200 100 Td (Verify this certificate at the Orivoclass website using the number above.) Tj ET",
  ].join("\n");
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 842 595] /Contents 6 0 R /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> >>",
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
    `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`,
  ];
  let out = "%PDF-1.4\n";
  const offsets = [];
  objects.forEach((body, i) => { offsets.push(out.length); out += `${i + 1} 0 obj\n${body}\nendobj\n`; });
  const xref = out.length;
  out += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  offsets.forEach((o) => { out += `${String(o).padStart(10, "0")} 00000 n \n`; });
  out += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF`;
  return out;
}

app.get("/api/me/certificate.pdf", async (req, res) => {
  const user = await currentUser(req);
  if (!user) return res.status(401).json({ error: "Please log in." });
  const q = await db.collection("advertisers").where("user_id", "==", user.id).where("status", "==", "approved").get();
  if (q.empty) return res.status(404).json({ error: "No approved certificate yet." });
  const adv = q.docs.map((d) => d.data()).sort((a, b) => (b.approved_at > a.approved_at ? 1 : -1))[0];
  res.setHeader("Content-Type", "application/pdf");
  res.setHeader("Content-Disposition", `attachment; filename="${adv.certificate_number}.pdf"`);
  res.send(buildCertificatePdf({
    holder: user.name,
    company: adv.company_name,
    country: adv.country,
    number: adv.certificate_number,
    date: adv.approved_at.slice(0, 10),
  }));
});

app.get("/api/verify/:number", async (req, res) => {
  const q = await db.collection("advertisers").where("certificate_number", "==", req.params.number).where("status", "==", "approved").limit(1).get();
  if (q.empty) return res.status(404).json({ valid: false });
  const adv = q.docs[0].data();
  res.json({ valid: true, name: adv.company_name, issued_on: adv.approved_at.slice(0, 10) });
});

// ---------- Advertisers and links (admin) ----------

app.get("/api/admin/advertisers", requireAdmin, async (req, res) => {
  const snap = await db.collection("advertisers").orderBy("created_at", "desc").get();
  res.json({ advertisers: snap.docs.map((d) => d.data()) });
});

app.post("/api/admin/advertisers", requireAdmin, async (req, res) => {
  const { company_name, destination_url, user_id, rate_per_visitor, country } = req.body || {};
  if (!company_name || !destination_url) return res.status(400).json({ error: "Company name and destination URL are required." });
  try { new URL(destination_url); } catch { return res.status(400).json({ error: "Destination URL is not valid (include https://)." }); }
  const id = await nextId("advertisers");
  await db.collection("advertisers").doc(String(id)).set({
    id, company_name: company_name.trim(), destination_url: destination_url.trim(),
    country: (country || "Kenya").trim(),
    user_id: user_id || null, status: "pending", certificate_number: null,
    approved_at: null, rate_per_visitor: Number(rate_per_visitor) || 0,
    created_at: new Date().toISOString(),
  });
  res.json({ ok: true, id });
});

// Set the KES paid per unique visitor for an advertiser.
app.post("/api/admin/advertisers/:id/rate", requireAdmin, async (req, res) => {
  const rate = Number(req.body?.rate_per_visitor);
  if (!(rate >= 0)) return res.status(400).json({ error: "Rate must be a number." });
  await db.collection("advertisers").doc(req.params.id).update({ rate_per_visitor: rate });
  res.json({ ok: true });
});

// Record a payout to a user (you pay manually, then log it here).
app.post("/api/admin/payouts", requireAdmin, async (req, res) => {
  const { user_id, amount } = req.body || {};
  const amt = Number(amount);
  if (!user_id || !(amt > 0)) return res.status(400).json({ error: "User ID and a positive amount are required." });
  await db.collection("users").doc(String(user_id)).update({
    paid_total: admin.firestore.FieldValue.increment(amt),
  });
  await db.collection("payouts").add({ user_id: Number(user_id), amount: amt, paid_at: new Date().toISOString() });
  res.json({ ok: true });
});

app.post("/api/admin/advertisers/:id/approve", requireAdmin, async (req, res) => {
  const ref = db.collection("advertisers").doc(req.params.id);
  const snap = await ref.get();
  if (!snap.exists) return res.status(404).json({ error: "Advertiser not found." });
  if (snap.data().status === "approved") return res.status(409).json({ error: "Already approved." });
  const n = await nextId("certificates");
  const number = `ORV-${new Date().getUTCFullYear()}-${String(n).padStart(6, "0")}`;
  await ref.update({ status: "approved", certificate_number: number, approved_at: new Date().toISOString() });
  res.json({ ok: true, certificate_number: number });
});

app.post("/api/admin/links", requireAdmin, async (req, res) => {
  const { advertiser_id, owner_user_id } = req.body || {};
  const adv = await db.collection("advertisers").doc(String(advertiser_id)).get();
  if (!adv.exists || adv.data().status !== "approved") return res.status(400).json({ error: "Approve the advertiser first." });
  if (!owner_user_id) return res.status(400).json({ error: "Owner user ID is required so earnings can be tracked." });
  // The person who shares the link must hold an approved certificate.
  const cert = await db.collection("advertisers")
    .where("user_id", "==", Number(owner_user_id)).where("status", "==", "approved").limit(1).get();
  if (cert.empty) return res.status(400).json({ error: "That user has no approved certificate, so they cannot earn." });
  const id = await nextId("links");
  const code = randomHex(4);
  await db.collection("tracked_links").doc(String(id)).set({
    id, advertiser_id: Number(advertiser_id), code,
    owner_user_id: owner_user_id || null, created_at: new Date().toISOString(),
  });
  res.json({ ok: true, code, url: `/t/${code}` });
});

// ---------- Tracked redirect ----------

app.get("/t/:code", async (req, res) => {
  const q = await db.collection("tracked_links").where("code", "==", req.params.code).limit(1).get();
  if (q.empty) return res.status(404).send("Link not found");
  const link = q.docs[0].data();
  const adv = await db.collection("advertisers").doc(String(link.advertiser_id)).get();
  if (!adv.exists || adv.data().status !== "approved") return res.status(404).send("Link not found");

  const ip = req.ip || "";
  const ua = req.headers["user-agent"] || "";
  const country = req.headers["cf-ipcountry"] || req.headers["x-country-code"] || "unknown";
  const day = new Date().toISOString().slice(0, 10);
  const visitorHash = sha256Hex(`${ip}|${ua}|${day}`);

  try {
    await db.collection("visits").doc(`${link.id}_${visitorHash}`).create({
      link_id: link.id, country, visited_at: new Date().toISOString(),
    });
  } catch (e) {
    if (e.code !== 6) throw e; // 6 = already counted for this visitor today
  }

  const dest = adv.data().destination_url.replace(/"/g, "&quot;");
  res.type("html").send(`<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="1;url=${dest}">
<title>Redirecting…</title>
<style>body{font-family:system-ui;background:#ffffff;color:#0a0a0a;display:grid;place-items:center;height:100vh;margin:0}
p{color:#555555}</style></head>
<body><div><h2>Redirecting…</h2><p>You are being sent to the advertiser's page.</p></div></body></html>`);
});

// ---------- Stats ----------

async function linkRows(docs) {
  const rows = [];
  for (const d of docs) {
    const l = d.data();
    const adv = await db.collection("advertisers").doc(String(l.advertiser_id)).get();
    const c = await db.collection("visits").where("link_id", "==", l.id).count().get();
    const rate = adv.exists ? Number(adv.data().rate_per_visitor || 0) : 0;
    const visitors = c.data().count;
    rows.push({
      id: l.id, code: l.code, owner_user_id: l.owner_user_id || null,
      advertiser: adv.exists ? adv.data().company_name : "",
      rate_per_visitor: rate, unique_visitors: visitors, earned: visitors * rate,
    });
  }
  return rows.sort((a, b) => b.unique_visitors - a.unique_visitors);
}

app.get("/api/admin/stats", requireAdmin, async (req, res) => {
  res.json({ links: await linkRows((await db.collection("tracked_links").get()).docs) });
});

// Balance = earned from visitors − paid out − withdrawals still pending.
async function balanceSummary(user) {
  const snap = await db.collection("tracked_links").where("owner_user_id", "==", user.id).get();
  const links = await linkRows(snap.docs);
  const earned = links.reduce((n, l) => n + l.earned, 0);
  const paid = Number(user.paid_total || 0);
  const pendingSnap = await db.collection("withdrawals").where("user_id", "==", user.id).where("status", "==", "pending").get();
  const pending = pendingSnap.docs.reduce((n, d) => n + Number(d.data().amount), 0);
  return { links, earned_total: earned, paid_total: paid, pending_withdrawals: pending, balance: earned - paid - pending };
}

app.get("/api/me/stats", async (req, res) => {
  const user = await currentUser(req);
  if (!user) return res.status(401).json({ error: "Please log in." });
  const apps = (await db.collection("advertisers").where("user_id", "==", user.id).get()).docs.map((d) => d.data());
  const approved = apps.find((a) => a.status === "approved");
  const pending = apps.find((a) => a.status === "pending");
  const wd = (await db.collection("withdrawals").where("user_id", "==", user.id).get()).docs.map((d) => d.data());
  wd.sort((a, b) => (b.created_at > a.created_at ? 1 : -1));
  res.json({
    name: user.name,
    certificate: approved ? "approved" : pending ? "pending" : "none",
    company: (approved || pending || {}).company_name || null,
    ...(await balanceSummary(user)),
    withdrawals: wd,
  });
});

// Member applies for a certificate. Admin approves it.
app.post("/api/me/apply", async (req, res) => {
  const user = await currentUser(req);
  if (!user) return res.status(401).json({ error: "Please log in." });
  const { company_name, destination_url, country } = req.body || {};
  if (!company_name || !destination_url) return res.status(400).json({ error: "Company name and destination URL are required." });
  try { new URL(destination_url); } catch { return res.status(400).json({ error: "Destination URL is not valid (include https://)." }); }
  const existing = await db.collection("advertisers").where("user_id", "==", user.id).get();
  if (existing.docs.some((d) => ["pending", "approved"].includes(d.data().status))) {
    return res.status(409).json({ error: "You already have an application or a certificate." });
  }
  const id = await nextId("advertisers");
  await db.collection("advertisers").doc(String(id)).set({
    id, company_name: company_name.trim(), destination_url: destination_url.trim(),
    country: (country || "Kenya").trim(), user_id: user.id, status: "pending",
    certificate_number: null, approved_at: null, rate_per_visitor: 0,
    created_at: new Date().toISOString(),
  });
  res.json({ ok: true });
});

// Member asks to withdraw. Amount is held from the balance until admin decides.
app.post("/api/me/withdraw", async (req, res) => {
  const user = await currentUser(req);
  if (!user) return res.status(401).json({ error: "Please log in." });
  const phone = String(req.body?.phone || "").replace(/\s/g, "");
  const amt = Number(req.body?.amount);
  if (!/^(\+?254|0)[17]\d{8}$/.test(phone)) return res.status(400).json({ error: "Enter a valid Kenyan phone number, e.g. 0712345678." });
  if (!(amt > 0)) return res.status(400).json({ error: "Enter an amount greater than 0." });
  const s = await balanceSummary(user);
  if (amt > s.balance) return res.status(400).json({ error: `You only have KES ${s.balance} available.` });
  await db.collection("withdrawals").add({
    user_id: user.id, phone, amount: amt, status: "pending", created_at: new Date().toISOString(),
  });
  res.json({ ok: true });
});

// ---------- Admin: users and withdrawals ----------

app.get("/api/admin/users", requireAdmin, async (req, res) => {
  const snap = await db.collection("users").get();
  const rows = [];
  for (const d of snap.docs) {
    const u = d.data();
    const apps = (await db.collection("advertisers").where("user_id", "==", u.id).get()).docs.map((x) => x.data());
    const approved = apps.find((a) => a.status === "approved");
    const pending = apps.find((a) => a.status === "pending");
    const s = await balanceSummary(u);
    rows.push({
      id: u.id, name: u.name, email: u.email,
      certificate: approved ? "approved" : pending ? "pending" : "none",
      balance: s.balance,
      pending_id: pending ? pending.id : null,
    });
  }
  res.json({ users: rows });
});

app.get("/api/admin/withdrawals", requireAdmin, async (req, res) => {
  const snap = await db.collection("withdrawals").get();
  const rows = [];
  for (const d of snap.docs) {
    const w = d.data();
    const u = await db.collection("users").doc(String(w.user_id)).get();
    rows.push({ ...w, id: d.id, user_name: u.exists ? u.data().name : "" });
  }
  rows.sort((a, b) => (b.created_at > a.created_at ? 1 : -1));
  res.json({ withdrawals: rows });
});

app.post("/api/admin/withdrawals/:id/approve", requireAdmin, async (req, res) => {
  const ref = db.collection("withdrawals").doc(req.params.id);
  const snap = await ref.get();
  if (!snap.exists || snap.data().status !== "pending") return res.status(400).json({ error: "This withdrawal is not pending." });
  const w = snap.data();
  await db.runTransaction(async (tx) => {
    tx.update(ref, { status: "approved", paid_at: new Date().toISOString() });
    tx.update(db.collection("users").doc(String(w.user_id)), {
      paid_total: admin.firestore.FieldValue.increment(Number(w.amount)),
    });
  });
  res.json({ ok: true });
});

app.post("/api/admin/withdrawals/:id/reject", requireAdmin, async (req, res) => {
  const ref = db.collection("withdrawals").doc(req.params.id);
  const snap = await ref.get();
  if (!snap.exists || snap.data().status !== "pending") return res.status(400).json({ error: "This withdrawal is not pending." });
  await ref.update({ status: "rejected" });
  res.json({ ok: true });
});

app.get("/api/admin/links/:id/countries", requireAdmin, async (req, res) => {
  const snap = await db.collection("visits").where("link_id", "==", Number(req.params.id)).get();
  const byCountry = {};
  snap.docs.forEach((d) => { const c = d.data().country || "unknown"; byCountry[c] = (byCountry[c] || 0) + 1; });
  const countries = Object.entries(byCountry).map(([country, visitors]) => ({ country, visitors })).sort((a, b) => b.visitors - a.visitors);
  res.json({ countries });
});

app.use((req, res) => res.status(404).json({ error: "Not found" }));

app.listen(process.env.PORT || 10000, () => console.log("Orivoclass running"));
