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

function buildCertificatePdf({ name, number, date }) {
  const stream = [
    "0.1 0.2 0.45 RG 4 w 30 30 782 535 re S",
    "0.49 0.36 1 RG 1.5 w 40 40 762 515 re S",
    "BT /F2 36 Tf 150 455 Td (Certificate of Verification) Tj ET",
    "BT /F1 16 Tf 300 410 Td (This certifies that) Tj ET",
    `BT /F2 30 Tf 300 360 Td (${pdfEscape(name).slice(0, 60)}) Tj ET`,
    "BT /F1 16 Tf 220 315 Td (is a verified advertiser on Orivoclass.) Tj ET",
    `BT /F1 14 Tf 220 200 Td (Certificate number: ${pdfEscape(number)}) Tj ET`,
    `BT /F1 14 Tf 220 175 Td (Issued: ${pdfEscape(date)}) Tj ET`,
    "BT /F1 11 Tf 220 120 Td (Verify this certificate at the Orivoclass website using the number above.) Tj ET",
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
  res.send(buildCertificatePdf({ name: adv.company_name, number: adv.certificate_number, date: adv.approved_at.slice(0, 10) }));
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
  const { company_name, destination_url, user_id } = req.body || {};
  if (!company_name || !destination_url) return res.status(400).json({ error: "Company name and destination URL are required." });
  try { new URL(destination_url); } catch { return res.status(400).json({ error: "Destination URL is not valid (include https://)." }); }
  const id = await nextId("advertisers");
  await db.collection("advertisers").doc(String(id)).set({
    id, company_name: company_name.trim(), destination_url: destination_url.trim(),
    user_id: user_id || null, status: "pending", certificate_number: null,
    approved_at: null, created_at: new Date().toISOString(),
  });
  res.json({ ok: true, id });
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
<style>body{font-family:system-ui;background:#170a22;color:#eef2ff;display:grid;place-items:center;height:100vh;margin:0}
p{color:#f5c6dc}</style></head>
<body><div><h2>Redirecting…</h2><p>You are being sent to the advertiser's page.</p></div></body></html>`);
});

// ---------- Stats ----------

async function linkRows(docs) {
  const rows = [];
  for (const d of docs) {
    const l = d.data();
    const adv = await db.collection("advertisers").doc(String(l.advertiser_id)).get();
    const c = await db.collection("visits").where("link_id", "==", l.id).count().get();
    rows.push({ id: l.id, code: l.code, advertiser: adv.exists ? adv.data().company_name : "", unique_visitors: c.data().count });
  }
  return rows.sort((a, b) => b.unique_visitors - a.unique_visitors);
}

app.get("/api/admin/stats", requireAdmin, async (req, res) => {
  res.json({ links: await linkRows((await db.collection("tracked_links").get()).docs) });
});

app.get("/api/me/stats", async (req, res) => {
  const user = await currentUser(req);
  if (!user) return res.status(401).json({ error: "Please log in." });
  const snap = await db.collection("tracked_links").where("owner_user_id", "==", user.id).get();
  res.json({ links: await linkRows(snap.docs) });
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
