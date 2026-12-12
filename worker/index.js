// Orivoclass Worker: auth, advertisers, approval, certificate PDF, verification,
// tracked redirects, stats. Bindings: env.DB (D1).
// Cloudflare Access must protect /admin* and /api/admin/* (see README notes).

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });

const enc = new TextEncoder();

function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomHex(bytes = 16) {
  return hex(crypto.getRandomValues(new Uint8Array(bytes)));
}

async function sha256Hex(text) {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(salt), iterations: 100000, hash: "SHA-256" },
    key,
    256
  );
  return hex(bits);
}

// ---------- Accounts ----------

async function signup(request, env) {
  const { name, email, password } = await request.json();
  if (!name || !email || !password || password.length < 8) {
    return json({ error: "Please fill in all fields. Password needs 8+ characters." }, 400);
  }
  const salt = randomHex(8);
  const hash = await hashPassword(password, salt);
  try {
    await env.DB.prepare("INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)")
      .bind(name.trim(), email.trim().toLowerCase(), `${salt}:${hash}`)
      .run();
  } catch (e) {
    return json({ error: "This email is already registered." }, 409);
  }
  return json({ ok: true });
}

async function login(request, env) {
  const { email, password } = await request.json();
  const user = await env.DB.prepare("SELECT id, password_hash FROM users WHERE email = ?")
    .bind((email || "").trim().toLowerCase())
    .first();
  if (!user) return json({ error: "Wrong email or password." }, 401);
  const [salt, stored] = user.password_hash.split(":");
  if ((await hashPassword(password || "", salt)) !== stored) {
    return json({ error: "Wrong email or password." }, 401);
  }
  const token = randomHex(24);
  const expires = new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString();
  await env.DB.prepare("INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)")
    .bind(token, user.id, expires)
    .run();
  return new Response(JSON.stringify({ ok: true, redirect: "/dashboard" }), {
    headers: {
      "Content-Type": "application/json",
      "Set-Cookie": `orv_session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`,
    },
  });
}

async function currentUser(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const m = cookie.match(/orv_session=([a-f0-9]+)/);
  if (!m) return null;
  return env.DB.prepare(
    `SELECT u.id, u.name FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token = ? AND s.expires_at > datetime('now')`
  ).bind(m[1]).first();
}

// ---------- Advertisers (admin) ----------

async function listAdvertisers(env) {
  const rows = await env.DB.prepare(
    `SELECT id, company_name, destination_url, status, certificate_number, approved_at
     FROM advertisers ORDER BY created_at DESC`
  ).all();
  return json({ advertisers: rows.results });
}

async function addAdvertiser(request, env) {
  const { company_name, destination_url, user_id } = await request.json();
  if (!company_name || !destination_url) return json({ error: "Company name and destination URL are required." }, 400);
  try {
    new URL(destination_url);
  } catch {
    return json({ error: "Destination URL is not valid (include https://)." }, 400);
  }
  const res = await env.DB.prepare(
    "INSERT INTO advertisers (company_name, destination_url, user_id) VALUES (?, ?, ?)"
  ).bind(company_name.trim(), destination_url.trim(), user_id || null).run();
  return json({ ok: true, id: res.meta.last_row_id });
}

async function approveAdvertiser(id, env) {
  const adv = await env.DB.prepare("SELECT id, status FROM advertisers WHERE id = ?").bind(id).first();
  if (!adv) return json({ error: "Advertiser not found." }, 404);
  if (adv.status === "approved") return json({ error: "Already approved." }, 409);

  const year = new Date().getUTCFullYear();
  const countRow = await env.DB.prepare("SELECT COUNT(*) AS n FROM advertisers WHERE status = 'approved'").first();
  const number = `ORV-${year}-${String(countRow.n + 1).padStart(6, "0")}`;

  await env.DB.prepare(
    "UPDATE advertisers SET status = 'approved', certificate_number = ?, approved_at = datetime('now') WHERE id = ?"
  ).bind(number, id).run();
  return json({ ok: true, certificate_number: number });
}

async function createLink(request, env) {
  const { advertiser_id, owner_user_id } = await request.json();
  const adv = await env.DB.prepare("SELECT status FROM advertisers WHERE id = ?").bind(advertiser_id).first();
  if (!adv || adv.status !== "approved") return json({ error: "Approve the advertiser first." }, 400);
  const code = randomHex(4);
  await env.DB.prepare("INSERT INTO tracked_links (advertiser_id, code, owner_user_id) VALUES (?, ?, ?)")
    .bind(advertiser_id, code, owner_user_id || null)
    .run();
  return json({ ok: true, code, url: `/t/${code}` });
}

// ---------- Certificate PDF ----------

function pdfEscape(s) {
  return s.replace(/[^\x20-\x7e]/g, "").replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

// Minimal one-page landscape PDF with Helvetica text and a border.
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

function pdfResponse(pdf, filename) {
  return new Response(pdf, {
    headers: {
      "Content-Type": "application/pdf",
      "Content-Disposition": `attachment; filename="${filename}"`,
    },
  });
}

// Logged-in advertiser downloads their own approved certificate.
async function myCertificate(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: "Please log in." }, 401);
  const adv = await env.DB.prepare(
    `SELECT company_name, certificate_number, approved_at FROM advertisers
     WHERE user_id = ? AND status = 'approved' ORDER BY approved_at DESC LIMIT 1`
  ).bind(user.id).first();
  if (!adv) return json({ error: "No approved certificate yet." }, 404);
  const pdf = buildCertificatePdf({
    name: adv.company_name,
    number: adv.certificate_number,
    date: adv.approved_at.slice(0, 10),
  });
  return pdfResponse(pdf, `${adv.certificate_number}.pdf`);
}

// Public verify.
async function verify(number, env) {
  const row = await env.DB.prepare(
    `SELECT company_name AS name, approved_at FROM advertisers
     WHERE certificate_number = ? AND status = 'approved'`
  ).bind(number).first();
  if (!row) return json({ valid: false }, 404);
  return json({ valid: true, name: row.name, issued_on: row.approved_at.slice(0, 10) });
}

// ---------- Tracked redirect ----------

async function trackRedirect(code, request, env) {
  const link = await env.DB.prepare(
    `SELECT l.id, a.destination_url FROM tracked_links l
     JOIN advertisers a ON a.id = l.advertiser_id
     WHERE l.code = ? AND a.status = 'approved'`
  ).bind(code).first();
  if (!link) return new Response("Link not found", { status: 404 });

  const ip = request.headers.get("CF-Connecting-IP") || "";
  const ua = request.headers.get("User-Agent") || "";
  const country = request.cf?.country || "unknown";
  const day = new Date().toISOString().slice(0, 10);
  const visitorHash = await sha256Hex(`${ip}|${ua}|${day}`);

  // PRIMARY KEY (link_id, visitor_hash) means each visitor is counted once per link.
  await env.DB.prepare(
    "INSERT OR IGNORE INTO unique_visits (link_id, visitor_hash, country) VALUES (?, ?, ?)"
  ).bind(link.id, visitorHash, country).run();

  const dest = link.destination_url.replace(/"/g, "&quot;");
  const html = `<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="1;url=${dest}">
<title>Redirecting…</title>
<style>body{font-family:system-ui;background:#0b1020;color:#eef2ff;display:grid;place-items:center;height:100vh;margin:0}
p{color:#a5b4d6}</style></head>
<body><div><h2>Redirecting…</h2><p>You are being sent to the advertiser's page.</p></div></body></html>`;
  return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8" } });
}

// ---------- Stats ----------

async function statsAll(env) {
  const rows = await env.DB.prepare(
    `SELECT l.id, l.code, a.company_name AS advertiser, COUNT(v.visitor_hash) AS unique_visitors
     FROM tracked_links l
     JOIN advertisers a ON a.id = l.advertiser_id
     LEFT JOIN unique_visits v ON v.link_id = l.id
     GROUP BY l.id ORDER BY unique_visitors DESC`
  ).all();
  return json({ links: rows.results });
}

async function statsMine(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: "Please log in." }, 401);
  const rows = await env.DB.prepare(
    `SELECT l.code, a.company_name AS advertiser, COUNT(v.visitor_hash) AS unique_visitors
     FROM tracked_links l
     JOIN advertisers a ON a.id = l.advertiser_id
     LEFT JOIN unique_visits v ON v.link_id = l.id
     WHERE l.owner_user_id = ?
     GROUP BY l.id ORDER BY unique_visitors DESC`
  ).bind(user.id).all();
  return json({ links: rows.results });
}

async function statsByCountry(linkId, env) {
  const rows = await env.DB.prepare(
    `SELECT country, COUNT(*) AS visitors FROM unique_visits
     WHERE link_id = ? GROUP BY country ORDER BY visitors DESC`
  ).bind(linkId).all();
  return json({ countries: rows.results });
}

// Logout: delete the session row and clear the cookie.
async function logout(request, env) {
  const m = (request.headers.get("Cookie") || "").match(/orv_session=([a-f0-9]+)/);
  if (m) {
    await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(m[1]).run();
  }
  return new Response(JSON.stringify({ ok: true, redirect: "/" }), {
    headers: {
      "Content-Type": "application/json",
      "Set-Cookie": "orv_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
    },
  });
}

// ---------- Router ----------

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    try {
      // Public
      if (method === "POST" && path === "/api/signup") return signup(request, env);
      if (method === "POST" && path === "/api/login") return login(request, env);
      if (method === "POST" && path === "/api/logout") return logout(request, env);
      if (method === "GET" && path.startsWith("/api/verify/")) {
        return verify(decodeURIComponent(path.slice("/api/verify/".length)), env);
      }
      if (method === "GET" && path === "/api/me/certificate.pdf") return myCertificate(request, env);
      if (method === "GET" && path === "/api/me/stats") return statsMine(request, env);
      if (method === "GET" && path.startsWith("/t/")) return trackRedirect(path.slice(3), request, env);

      // Admin (Cloudflare Access in front)
      if (method === "GET" && path === "/api/admin/advertisers") return listAdvertisers(env);
      if (method === "POST" && path === "/api/admin/advertisers") return addAdvertiser(request, env);
      if (method === "POST" && /^\/api\/admin\/advertisers\/\d+\/approve$/.test(path)) {
        return approveAdvertiser(path.split("/")[4], env);
      }
      if (method === "POST" && path === "/api/admin/links") return createLink(request, env);
      if (method === "GET" && path === "/api/admin/stats") return statsAll(env);
      if (method === "GET" && /^\/api\/admin\/links\/\d+\/countries$/.test(path)) {
        return statsByCountry(path.split("/")[4], env);
      }

      return json({ error: "Not found" }, 404);
    } catch (err) {
      return json({ error: "Server error. Please try again." }, 500);
    }
  },
};
