// Orivoclass API on Firebase Cloud Functions. Data lives in Firestore (your Firebase project).
// Hosting rewrites /api/** and /t/** to this function. Pages come from public/.

const crypto = require("crypto");
const { onRequest } = require("firebase-functions/v2/https");
const admin = require("firebase-admin");

admin.initializeApp();
const db = admin.firestore();

const send = (res, data, status = 200) => res.status(status).json(data);

function hashPassword(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 100000, 32, "sha256").toString("hex");
}
const randomHex = (n) => crypto.randomBytes(n).toString("hex");
const sha256Hex = (t) => crypto.createHash("sha256").update(t).digest("hex");

// Sequential numeric IDs, so admin pages can keep using numbers.
async function nextId(name) {
  const ref = db.collection("counters").doc(name);
  return db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const next = snap.exists ? snap.data().next : 1;
    tx.set(ref, { next: next + 1 });
    return next;
  });
}

function tokenFrom(req) {
  const m = (req.headers.cookie || "").match(/orv_session=([a-f0-9]+)/);
  return m ? m[1] : null;
}

async function currentUser(req) {
  const token = tokenFrom(req);
  if (!token) return null;
  const s = await db.collection("sessions").doc(token).get();
  if (!s.exists || s.data().expires_at <= new Date().toISOString()) return null;
  const u = await db.collection("users").doc(String(s.data().user_id)).get();
  return u.exists ? { ...u.data(), id: u.data().id } : null;
}

async function requireAdmin(req, res) {
  const user = await currentUser(req);
  if (!user || !user.is_admin) {
    send(res, { error: "Admins only." }, 403);
    return null;
  }
  return user;
}

// ---------- Accounts ----------

async function signup(req, res) {
  const { name, email, password } = req.body || {};
  if (!name || !email || !password || password.length < 8) {
    return send(res, { error: "Please fill in all fields. Password needs 8+ characters." }, 400);
  }
  const e = email.trim().toLowerCase();
  const dup = await db.collection("users").where("email", "==", e).limit(1).get();
  if (!dup.empty) return send(res, { error: "This email is already registered." }, 409);

  const salt = randomHex(8);
  const id = await nextId("users");
  await db.collection("users").doc(String(id)).set({
    id,
    name: name.trim(),
    email: e,
    password_hash: `${salt}:${hashPassword(password, salt)}`,
    is_admin: false,
    created_at: new Date().toISOString(),
  });
  return send(res, { ok: true });
}

async function login(req, res) {
  const { email, password } = req.body || {};
  const q = await db.collection("users").where("email", "==", (email || "").trim().toLowerCase()).limit(1).get();
  if (q.empty) return send(res, { error: "Wrong email or password." }, 401);
  const user = q.docs[0].data();
  const [salt, stored] = user.password_hash.split(":");
  if (hashPassword(password || "", salt) !== stored) {
    return send(res, { error: "Wrong email or password." }, 401);
  }
  const token = randomHex(24);
  await db.collection("sessions").doc(token).set({
    user_id: user.id,
    expires_at: new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString(),
  });
  res.setHeader("Set-Cookie", `orv_session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`);
  return send(res, { ok: true, redirect: "/dashboard" });
}

async function logout(req, res) {
  const token = tokenFrom(req);
  if (token) await db.collection("sessions").doc(token).delete();
  res.setHeader("Set-Cookie", "orv_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0");
  return send(res, { ok: true, redirect: "/" });
}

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
  objects.forEach((body, i) => {
    offsets.push(out.length);
    out += `${i + 1} 0 obj\n${body}\nendobj\n`;
  });
  const xref = out.length;
  out += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  offsets.forEach((o) => {
    out += `${String(o).padStart(10, "0")} 00000 n \n`;
  });
  out += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF`;
  return out;
}

async function myCertificate(req, res) {
  const user = await currentUser(req);
  if (!user) return send(res, { error: "Please log in." }, 401);
  const q = await db.collection("advertisers").where("user_id", "==", user.id).where("status", "==", "approved").get();
  if (q.empty) return send(res, { error: "No approved certificate yet." }, 404);
  const adv = q.docs.map((d) => d.data()).sort((a, b) => (b.approved_at > a.approved_at ? 1 : -1))[0];
  const pdf = buildCertificatePdf({
    name: adv.company_name,
    number: adv.certificate_number,
    date: adv.approved_at.slice(0, 10),
  });
  res.setHeader("Content-Type", "application/pdf");
  res.setHeader("Content-Disposition", `attachment; filename="${adv.certificate_number}.pdf"`);
  return res.status(200).send(pdf);
}

async function verify(number, res) {
  const q = await db.collection("advertisers").where("certificate_number", "==", number).where("status", "==", "approved").limit(1).get();
  if (q.empty) return send(res, { valid: false }, 404);
  const adv = q.docs[0].data();
  return send(res, { valid: true, name: adv.company_name, issued_on: adv.approved_at.slice(0, 10) });
}

// ---------- Advertisers and links (admin) ----------

async function listAdvertisers(res) {
  const snap = await db.collection("advertisers").orderBy("created_at", "desc").get();
  return send(res, { advertisers: snap.docs.map((d) => d.data()) });
}

async function addAdvertiser(req, res) {
  const { company_name, destination_url, user_id } = req.body || {};
  if (!company_name || !destination_url) return send(res, { error: "Company name and destination URL are required." }, 400);
  try {
    new URL(destination_url);
  } catch {
    return send(res, { error: "Destination URL is not valid (include https://)." }, 400);
  }
  const id = await nextId("advertisers");
  await db.collection("advertisers").doc(String(id)).set({
    id,
    company_name: company_name.trim(),
    destination_url: destination_url.trim(),
    user_id: user_id || null,
    status: "pending",
    certificate_number: null,
    approved_at: null,
    created_at: new Date().toISOString(),
  });
  return send(res, { ok: true, id });
}

async function approveAdvertiser(id, res) {
  const ref = db.collection("advertisers").doc(String(id));
  const snap = await ref.get();
  if (!snap.exists) return send(res, { error: "Advertiser not found." }, 404);
  if (snap.data().status === "approved") return send(res, { error: "Already approved." }, 409);

  const n = await nextId("certificates");
  const number = `ORV-${new Date().getUTCFullYear()}-${String(n).padStart(6, "0")}`;
  await ref.update({ status: "approved", certificate_number: number, approved_at: new Date().toISOString() });
  return send(res, { ok: true, certificate_number: number });
}

async function createLink(req, res) {
  const { advertiser_id, owner_user_id } = req.body || {};
  const adv = await db.collection("advertisers").doc(String(advertiser_id)).get();
  if (!adv.exists || adv.data().status !== "approved") return send(res, { error: "Approve the advertiser first." }, 400);
  const id = await nextId("links");
  const code = randomHex(4);
  await db.collection("tracked_links").doc(String(id)).set({
    id,
    advertiser_id: Number(advertiser_id),
    code,
    owner_user_id: owner_user_id || null,
    created_at: new Date().toISOString(),
  });
  return send(res, { ok: true, code, url: `/t/${code}` });
}

// ---------- Tracked redirect ----------

async function trackRedirect(code, req, res) {
  const q = await db.collection("tracked_links").where("code", "==", code).limit(1).get();
  if (q.empty) return res.status(404).send("Link not found");
  const link = q.docs[0].data();
  const adv = await db.collection("advertisers").doc(String(link.advertiser_id)).get();
  if (!adv.exists || adv.data().status !== "approved") return res.status(404).send("Link not found");

  const ip = (req.headers["x-forwarded-for"] || "").split(",")[0].trim();
  const ua = req.headers["user-agent"] || "";
  const country = req.headers["x-country-code"] || req.headers["x-appengine-country"] || "unknown";
  const day = new Date().toISOString().slice(0, 10);
  const visitorHash = sha256Hex(`${ip}|${ua}|${day}`);

  // Doc ID is link + visitor, so a repeat visit can't create a second row (each visitor counts once per link).
  try {
    await db.collection("visits").doc(`${link.id}_${visitorHash}`).create({
      link_id: link.id,
      country,
      visited_at: new Date().toISOString(),
    });
  } catch (e) {
    if (e.code !== 6) throw e; // 6 = already exists, which is fine
  }

  const dest = adv.data().destination_url.replace(/"/g, "&quot;");
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  return res.status(200).send(`<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="1;url=${dest}">
<title>Redirecting…</title>
<style>body{font-family:system-ui;background:#170a22;color:#eef2ff;display:grid;place-items:center;height:100vh;margin:0}
p{color:#f5c6dc}</style></head>
<body><div><h2>Redirecting…</h2><p>You are being sent to the advertiser's page.</p></div></body></html>`);
}

// ---------- Stats ----------

async function countVisits(linkId) {
  const c = await db.collection("visits").where("link_id", "==", linkId).count().get();
  return c.data().count;
}

async function linkRows(linkDocs) {
  const rows = [];
  for (const d of linkDocs) {
    const l = d.data();
    const adv = await db.collection("advertisers").doc(String(l.advertiser_id)).get();
    rows.push({
      id: l.id,
      code: l.code,
      advertiser: adv.exists ? adv.data().company_name : "",
      unique_visitors: await countVisits(l.id),
    });
  }
  return rows.sort((a, b) => b.unique_visitors - a.unique_visitors);
}

async function statsAll(res) {
  const snap = await db.collection("tracked_links").get();
  return send(res, { links: await linkRows(snap.docs) });
}

async function statsMine(req, res) {
  const user = await currentUser(req);
  if (!user) return send(res, { error: "Please log in." }, 401);
  const snap = await db.collection("tracked_links").where("owner_user_id", "==", user.id).get();
  return send(res, { links: await linkRows(snap.docs) });
}

async function statsByCountry(linkId, res) {
  const snap = await db.collection("visits").where("link_id", "==", Number(linkId)).get();
  const byCountry = {};
  snap.docs.forEach((d) => {
    const c = d.data().country || "unknown";
    byCountry[c] = (byCountry[c] || 0) + 1;
  });
  const countries = Object.entries(byCountry)
    .map(([country, visitors]) => ({ country, visitors }))
    .sort((a, b) => b.visitors - a.visitors);
  return send(res, { countries });
}

// ---------- Router ----------

exports.api = onRequest(async (req, res) => {
  const p = req.path;
  const m = req.method;
  try {
    // Public
    if (m === "POST" && p === "/api/signup") return signup(req, res);
    if (m === "POST" && p === "/api/login") return login(req, res);
    if (m === "POST" && p === "/api/logout") return logout(req, res);
    if (m === "GET" && p.startsWith("/api/verify/")) return verify(decodeURIComponent(p.slice("/api/verify/".length)), res);
    if (m === "GET" && p === "/api/me/certificate.pdf") return myCertificate(req, res);
    if (m === "GET" && p === "/api/me/stats") return statsMine(req, res);
    if (m === "GET" && p.startsWith("/t/")) return trackRedirect(p.slice(3), req, res);

    // Admin (admin account only)
    if (p.startsWith("/api/admin/")) {
      if (!(await requireAdmin(req, res))) return;
      if (m === "GET" && p === "/api/admin/advertisers") return listAdvertisers(res);
      if (m === "POST" && p === "/api/admin/advertisers") return addAdvertiser(req, res);
      if (m === "POST" && /^\/api\/admin\/advertisers\/\d+\/approve$/.test(p)) {
        return approveAdvertiser(p.split("/")[4], res);
      }
      if (m === "POST" && p === "/api/admin/links") return createLink(req, res);
      if (m === "GET" && p === "/api/admin/stats") return statsAll(res);
      if (m === "GET" && /^\/api\/admin\/links\/\d+\/countries$/.test(p)) {
        return statsByCountry(p.split("/")[4], res);
      }
    }

    return send(res, { error: "Not found" }, 404);
  } catch (err) {
    console.error(err);
    return send(res, { error: "Server error. Please try again." }, 500);
  }
});
