const MAX_FILE_SIZE = 50 * 1024 * 1024; // 50 MB
const JWKS_CACHE_TTL_MS = 10 * 60 * 1000;

let jwksCache = {
  issuer: "",
  fetchedAt: 0,
  keys: [],
};

// --- Helpers ---

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders,
    },
  });
}

function logEvent(level, event, details = {}) {
  console[level === "error" ? "error" : "log"](
    JSON.stringify({ level, event, ts: new Date().toISOString(), ...details })
  );
}

function bytesToHex(buffer) {
  const arr = new Uint8Array(buffer);
  let out = "";
  for (let i = 0; i < arr.length; i++) {
    out += arr[i].toString(16).padStart(2, "0");
  }
  return out;
}

function base64UrlToUint8Array(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

async function timingSafeStringEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  return crypto.subtle.timingSafeEqual(ha, hb);
}

// --- Cloudflare Access JWT + Bearer Token Auth ---

async function getAccessJwks(teamDomain, forceRefresh = false) {
  const issuer = teamDomain.replace(/\/+$/, "");
  const now = Date.now();
  if (!forceRefresh && jwksCache.issuer === issuer && now - jwksCache.fetchedAt < JWKS_CACHE_TTL_MS && jwksCache.keys.length > 0) {
    return jwksCache.keys;
  }
  const res = await fetch(`${issuer}/cdn-cgi/access/certs`, {
    cf: { cacheTtl: 300, cacheEverything: true },
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch Access certs: ${res.status}`);
  }
  const data = await res.json();
  const keys = Array.isArray(data.keys) ? data.keys : [];
  jwksCache = { issuer, fetchedAt: now, keys };
  return keys;
}

function extractAccessJwt(request) {
  const headerJwt = request.headers.get("Cf-Access-Jwt-Assertion");
  if (headerJwt) return headerJwt.trim();
  const cookie = request.headers.get("Cookie");
  if (!cookie) return null;
  const match = cookie.match(/(?:^|;\s*)CF_Authorization=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : null;
}

async function verifyAccessJwt(token, env) {
  if (!token || !env.ACCESS_TEAM_DOMAIN || !env.ACCESS_AUD) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(new TextDecoder().decode(base64UrlToUint8Array(parts[0])));
    const payload = JSON.parse(new TextDecoder().decode(base64UrlToUint8Array(parts[1])));
    const issuer = env.ACCESS_TEAM_DOMAIN.replace(/\/+$/, "");

    if (payload.iss !== issuer) return null;
    const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!audList.includes(env.ACCESS_AUD)) return null;

    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== "number" || payload.exp < nowSec - 30) return null;
    if (typeof payload.nbf === "number" && payload.nbf > nowSec + 30) return null;

    let keys = await getAccessJwks(issuer, false);
    let jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk) {
      keys = await getAccessJwks(issuer, true);
      jwk = keys.find((k) => k.kid === header.kid);
    }
    if (!jwk) return null;

    const key = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );
    const data = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const sig = base64UrlToUint8Array(parts[2]);
    const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig, data);
    if (!valid) return null;

    return {
      method: "access",
      email: payload.email || payload.sub || "owner",
    };
  } catch (err) {
    logEvent("error", "access_jwt_verify_error", { message: String(err) });
    return null;
  }
}

function extractBearerToken(request) {
  const auth = request.headers.get("Authorization");
  if (auth) {
    const m = auth.match(/^Bearer\s+(.+)$/i);
    if (m) return m[1].trim();
  }
  const apiKey = request.headers.get("X-API-Key");
  if (apiKey) return apiKey.trim();
  return null;
}

async function authenticateRequest(request, env) {
  // 1. Check Bearer / X-API-Key token
  const token = extractBearerToken(request);
  if (token && env.API_TOKEN) {
    if (await timingSafeStringEqual(token, env.API_TOKEN)) {
      return { method: "token", email: "api-token" };
    }
  }

  // 2. Check Cloudflare Access JWT
  const jwt = extractAccessJwt(request);
  if (jwt) {
    const verified = await verifyAccessJwt(jwt, env);
    if (verified) return verified;
  }

  return null;
}

// --- Image Magic Bytes & Header Dimensions (Zero-modification, Original Preserved) ---

function readUint16BE(u8, off) {
  return (u8[off] << 8) | u8[off + 1];
}
function readUint16LE(u8, off) {
  return u8[off] | (u8[off + 1] << 8);
}
function readUint32BE(u8, off) {
  return ((u8[off] << 24) >>> 0) | (u8[off + 1] << 16) | (u8[off + 2] << 8) | u8[off + 3];
}
function readUint32LE(u8, off) {
  return (u8[off] | (u8[off + 1] << 8) | (u8[off + 2] << 16) | ((u8[off + 3] << 24) >>> 0)) >>> 0;
}
function readAscii(u8, off, len) {
  let s = "";
  for (let i = 0; i < len && off + i < u8.length; i++) {
    s += String.fromCharCode(u8[off + i]);
  }
  return s;
}

function parseJpegSize(u8) {
  let i = 2;
  while (i + 9 < u8.length) {
    if (u8[i] !== 0xff) {
      i++;
      continue;
    }
    while (i < u8.length && u8[i] === 0xff) i++;
    if (i >= u8.length) break;
    const marker = u8[i++];
    if (marker === 0xd8 || marker === 0xd9 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      continue;
    }
    if (i + 2 > u8.length) break;
    const segLen = readUint16BE(u8, i);
    if (segLen < 2) break;
    const isSof =
      (marker >= 0xc0 && marker <= 0xc3) ||
      (marker >= 0xc5 && marker <= 0xc7) ||
      (marker >= 0xc9 && marker <= 0xcb) ||
      (marker >= 0xcd && marker <= 0xcf);
    if (isSof && i + 7 <= u8.length) {
      return { height: readUint16BE(u8, i + 3), width: readUint16BE(u8, i + 5) };
    }
    i += segLen;
  }
  return { width: null, height: null };
}

function parseWebpSize(u8) {
  if (u8.length < 30) return { width: null, height: null };
  const chunk = readAscii(u8, 12, 4);
  if (chunk === "VP8 " && u8.length >= 30 && u8[23] === 0x9d && u8[24] === 0x01 && u8[25] === 0x2a) {
    return { width: readUint16LE(u8, 26) & 0x3fff, height: readUint16LE(u8, 28) & 0x3fff };
  }
  if (chunk === "VP8L" && u8.length >= 25 && u8[20] === 0x2f) {
    const bits = readUint32LE(u8, 21);
    return { width: (bits & 0x3fff) + 1, height: ((bits >> 14) & 0x3fff) + 1 };
  }
  if (chunk === "VP8X" && u8.length >= 30) {
    const w = 1 + (u8[24] | (u8[25] << 8) | (u8[26] << 16));
    const h = 1 + (u8[27] | (u8[28] << 8) | (u8[29] << 16));
    return { width: w, height: h };
  }
  return { width: null, height: null };
}

function parseAvifSize(u8) {
  // Scan first 16 KB for 'ispe' box (4-byte size + 'ispe' + 4-byte version/flags + 4-byte width + 4-byte height)
  const limit = Math.min(u8.length - 16, 16384);
  for (let i = 4; i < limit; i++) {
    if (u8[i] === 0x69 && u8[i + 1] === 0x73 && u8[i + 2] === 0x70 && u8[i + 3] === 0x65) {
      const boxSize = readUint32BE(u8, i - 4);
      if (boxSize === 20) {
        const w = readUint32BE(u8, i + 8);
        const h = readUint32BE(u8, i + 12);
        if (w > 0 && w < 65536 && h > 0 && h < 65536) {
          return { width: w, height: h };
        }
      }
    }
  }
  return { width: null, height: null };
}

function parseSvgSize(text) {
  const svgTag = text.match(/<svg\b[^>]*>/i);
  if (!svgTag) return { width: null, height: null };
  const tag = svgTag[0];
  const wMatch = tag.match(/\bwidth\s*=\s*["']\s*([0-9.]+)(?:px)?\s*["']/i);
  const hMatch = tag.match(/\bheight\s*=\s*["']\s*([0-9.]+)(?:px)?\s*["']/i);
  if (wMatch && hMatch) {
    return { width: Math.round(Number(wMatch[1])), height: Math.round(Number(hMatch[1])) };
  }
  const vbMatch = tag.match(/\bviewBox\s*=\s*["']\s*[0-9.+-]+[\s,]+[0-9.+-]+[\s,]+([0-9.]+)[\s,]+([0-9.]+)\s*["']/i);
  if (vbMatch) {
    return { width: Math.round(Number(vbMatch[1])), height: Math.round(Number(vbMatch[2])) };
  }
  return { width: null, height: null };
}

function detectImage(u8) {
  if (u8.length < 4) return null;

  // PNG
  if (
    u8.length >= 24 &&
    u8[0] === 0x89 && u8[1] === 0x50 && u8[2] === 0x4e && u8[3] === 0x47 &&
    u8[4] === 0x0d && u8[5] === 0x0a && u8[6] === 0x1a && u8[7] === 0x0a
  ) {
    return {
      ext: "png",
      mime: "image/png",
      width: readUint32BE(u8, 16),
      height: readUint32BE(u8, 20),
    };
  }

  // JPEG
  if (u8[0] === 0xff && u8[1] === 0xd8 && u8[2] === 0xff) {
    const { width, height } = parseJpegSize(u8);
    return { ext: "jpg", mime: "image/jpeg", width, height };
  }

  // GIF
  if (u8.length >= 10) {
    const sig = readAscii(u8, 0, 6);
    if (sig === "GIF87a" || sig === "GIF89a") {
      return {
        ext: "gif",
        mime: "image/gif",
        width: readUint16LE(u8, 6),
        height: readUint16LE(u8, 8),
      };
    }
  }

  // WebP
  if (u8.length >= 12 && readAscii(u8, 0, 4) === "RIFF" && readAscii(u8, 8, 4) === "WEBP") {
    const { width, height } = parseWebpSize(u8);
    return { ext: "webp", mime: "image/webp", width, height };
  }

  // AVIF (ISO BMFF)
  if (u8.length >= 12 && readAscii(u8, 4, 4) === "ftyp") {
    const ftypLen = Math.min(readUint32BE(u8, 0), 64, u8.length);
    const brands = readAscii(u8, 8, Math.max(0, ftypLen - 8));
    if (brands.includes("avif") || brands.includes("avis")) {
      const { width, height } = parseAvifSize(u8);
      return { ext: "avif", mime: "image/avif", width, height };
    }
  }

  // BMP
  if (u8.length >= 26 && u8[0] === 0x42 && u8[1] === 0x4d) {
    const width = readUint32LE(u8, 18);
    const rawH = readUint32LE(u8, 22);
    const height = rawH > 0x7fffffff ? 0x100000000 - rawH : rawH;
    return { ext: "bmp", mime: "image/bmp", width, height };
  }

  // ICO
  if (u8.length >= 8 && u8[0] === 0x00 && u8[1] === 0x00 && u8[2] === 0x01 && u8[3] === 0x00) {
    return {
      ext: "ico",
      mime: "image/x-icon",
      width: u8[6] === 0 ? 256 : u8[6],
      height: u8[7] === 0 ? 256 : u8[7],
    };
  }

  // SVG (UTF-8 text check on prefix)
  const sample = new TextDecoder("utf-8", { fatal: false }).decode(u8.subarray(0, Math.min(u8.length, 4096))).trimStart();
  if (
    (sample.startsWith("<svg") || (sample.startsWith("<?xml") && /<svg[\s>]/i.test(sample)) || (sample.startsWith("<!--") && /<svg[\s>]/i.test(sample))) &&
    !/<html[\s>]/i.test(sample)
  ) {
    const { width, height } = parseSvgSize(sample);
    return { ext: "svg", mime: "image/svg+xml", width, height };
  }

  return null;
}

// --- Tag & Image Formatting Helpers ---

function normalizeTags(input) {
  if (!input) return [];
  const raw = Array.isArray(input)
    ? input
    : typeof input === "string"
      ? input.split(/[,，\n]/)
      : [];
  const seen = new Set();
  const out = [];
  for (const item of raw) {
    const cleaned = String(item).trim().replace(/\s+/g, " ").slice(0, 32);
    if (!cleaned) continue;
    const key = cleaned.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(cleaned);
    }
    if (out.length >= 20) break;
  }
  return out;
}

function buildImageResponse(row, tags, cdnBase) {
  const base = cdnBase.replace(/\/+$/, "");
  const url = `${base}/${row.r2_key}`;
  const alt = (row.note || row.original_name || row.r2_key).replace(/[\[\]]/g, "");
  return {
    md5: row.md5,
    key: row.r2_key,
    ext: row.ext,
    url,
    original_name: row.original_name,
    mime_type: row.mime_type,
    size: row.size,
    width: row.width,
    height: row.height,
    note: row.note,
    tags: tags || [],
    created_at: row.created_at,
    formats: {
      url,
      markdown: `![${alt}](${url})`,
      html: `<img src="${url}" alt="${alt.replace(/"/g, "&quot;")}" />`,
      bbcode: `[img]${url}[/img]`,
    },
  };
}

async function fetchTagsForMd5s(db, md5List) {
  const map = new Map();
  if (!md5List.length) return map;
  const placeholders = md5List.map(() => "?").join(",");
  const { results } = await db
    .prepare(
      `SELECT it.image_md5, t.name
       FROM image_tags it
       JOIN tags t ON t.id = it.tag_id
       WHERE it.image_md5 IN (${placeholders})
       ORDER BY t.name ASC`
    )
    .bind(...md5List)
    .all();

  for (const r of results || []) {
    if (!map.has(r.image_md5)) map.set(r.image_md5, []);
    map.get(r.image_md5).push(r.name);
  }
  return map;
}

async function attachTags(db, md5, tagNames, replace = false) {
  const now = Date.now();
  if (replace) {
    await db.prepare(`DELETE FROM image_tags WHERE image_md5 = ?`).bind(md5).run();
  }
  for (const name of tagNames) {
    await db.prepare(`INSERT OR IGNORE INTO tags (name, created_at) VALUES (?, ?)`).bind(name, now).run();
    const tagRow = await db.prepare(`SELECT id FROM tags WHERE name = ? COLLATE NOCASE`).bind(name).first();
    if (tagRow) {
      await db.prepare(`INSERT OR IGNORE INTO image_tags (image_md5, tag_id) VALUES (?, ?)`).bind(md5, tagRow.id).run();
    }
  }
  if (replace) {
    await db.prepare(`DELETE FROM tags WHERE id NOT IN (SELECT DISTINCT tag_id FROM image_tags)`).run();
  }
}

// --- Route Handlers ---

async function handleUpload(request, env) {
  const urlObj = new URL(request.url);
  const contentType = (request.headers.get("Content-Type") || "").toLowerCase();
  const files = [];
  let tags = normalizeTags(urlObj.searchParams.get("tags") || "");
  let note = (urlObj.searchParams.get("note") || "").trim().slice(0, 500);

  if (contentType.includes("multipart/form-data")) {
    let formData;
    try {
      formData = await request.formData();
    } catch {
      return json({ ok: false, error: "Invalid multipart/form-data payload" }, 400);
    }
    const formTags = formData.get("tags");
    if (typeof formTags === "string" && formTags.trim()) {
      tags = normalizeTags(formTags);
    }
    const formNote = formData.get("note");
    if (typeof formNote === "string" && formNote.trim()) {
      note = formNote.trim().slice(0, 500);
    }
    for (const [, value] of formData.entries()) {
      if (value instanceof File && value.size > 0) {
        files.push({
          name: value.name || "image",
          buffer: await value.arrayBuffer(),
        });
      }
    }
  } else {
    const buffer = await request.arrayBuffer();
    if (buffer.byteLength > 0) {
      const filename =
        urlObj.searchParams.get("filename") ||
        request.headers.get("X-Filename") ||
        "upload";
      files.push({ name: filename, buffer });
    }
  }

  if (files.length === 0) {
    return json({ ok: false, error: "未检测到上传文件（请使用 multipart/form-data 或二进制图片体）" }, 400);
  }
  if (files.length > 20) {
    return json({ ok: false, error: "单次最多上传 20 张图片" }, 400);
  }

  const cdnBase = env.CDN_BASE_URL || "https://i.example.com";
  const items = [];
  const errors = [];

  for (const file of files) {
    const safeName = String(file.name || "image").slice(0, 200);
    if (file.buffer.byteLength > MAX_FILE_SIZE) {
      errors.push({ name: safeName, error: "文件超过 50 MB 限制" });
      continue;
    }

    const u8 = new Uint8Array(file.buffer);
    const detected = detectImage(u8);
    if (!detected) {
      errors.push({ name: safeName, error: "不支持的文件格式（仅允许常见图片类型）" });
      continue;
    }

    const md5Hex = bytesToHex(await crypto.subtle.digest("MD5", file.buffer));
    const r2Key = `${md5Hex}.${detected.ext}`;

    // Check D1 for existing MD5 (instant deduplication)
    const existing = await env.DB.prepare(`SELECT * FROM images WHERE md5 = ?`).bind(md5Hex).first();
    if (existing) {
      if (tags.length > 0) {
        await attachTags(env.DB, md5Hex, tags, false);
      }
      const tagMap = await fetchTagsForMd5s(env.DB, [md5Hex]);
      const formatted = buildImageResponse(existing, tagMap.get(md5Hex) || [], cdnBase);
      items.push({ ...formatted, duplicated: true });
      logEvent("info", "image_upload_deduplicated", { md5: md5Hex, key: existing.r2_key });
      continue;
    }

    // Write original bytes untouched to R2
    await env.BUCKET.put(r2Key, file.buffer, {
      md5: md5Hex,
      httpMetadata: {
        contentType: detected.mime,
        cacheControl: "public, max-age=31536000, immutable",
      },
      customMetadata: {
        originalName: safeName,
      },
    });

    const createdAt = Date.now();
    try {
      await env.DB.prepare(
        `INSERT INTO images (md5, r2_key, ext, original_name, mime_type, size, width, height, note, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
        .bind(
          md5Hex,
          r2Key,
          detected.ext,
          safeName,
          detected.mime,
          file.buffer.byteLength,
          detected.width,
          detected.height,
          note,
          createdAt
        )
        .run();

      if (tags.length > 0) {
        await attachTags(env.DB, md5Hex, tags, false);
      }
    } catch (dbErr) {
      // Roll back R2 object if D1 insert failed (unless raced on unique md5)
      const raceExisting = await env.DB.prepare(`SELECT * FROM images WHERE md5 = ?`).bind(md5Hex).first();
      if (raceExisting) {
        const tagMap = await fetchTagsForMd5s(env.DB, [md5Hex]);
        items.push({ ...buildImageResponse(raceExisting, tagMap.get(md5Hex) || [], cdnBase), duplicated: true });
        continue;
      }
      await env.BUCKET.delete(r2Key).catch(() => {});
      logEvent("error", "image_db_insert_failed", { md5: md5Hex, message: String(dbErr) });
      errors.push({ name: safeName, error: "元数据写入失败，请重试" });
      continue;
    }

    const row = {
      md5: md5Hex,
      r2_key: r2Key,
      ext: detected.ext,
      original_name: safeName,
      mime_type: detected.mime,
      size: file.buffer.byteLength,
      width: detected.width,
      height: detected.height,
      note,
      created_at: createdAt,
    };
    items.push({ ...buildImageResponse(row, tags, cdnBase), duplicated: false });
    logEvent("info", "image_uploaded", { md5: md5Hex, key: r2Key, size: file.buffer.byteLength });
  }

  if (items.length === 0) {
    return json({ ok: false, error: errors[0]?.error || "上传失败", errors }, 400);
  }

  const first = items[0];
  return json(
    {
      ok: true,
      url: first.url,
      md5: first.md5,
      key: first.key,
      duplicated: first.duplicated,
      formats: first.formats,
      image: first,
      items,
      errors,
    },
    200
  );
}

async function handleListImages(request, env) {
  const url = new URL(request.url);
  const q = (url.searchParams.get("q") || "").trim();
  const tag = (url.searchParams.get("tag") || "").trim();
  const ext = (url.searchParams.get("ext") || "").trim().toLowerCase();
  const page = Math.max(1, parseInt(url.searchParams.get("page") || "1", 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(url.searchParams.get("limit") || "36", 10) || 36));
  const offset = (page - 1) * limit;

  const where = [];
  const binds = [];

  if (q) {
    where.push(`(i.original_name LIKE ? OR i.note LIKE ? OR i.md5 LIKE ? OR i.r2_key LIKE ?)`);
    const like = `%${q}%`;
    binds.push(like, like, like, like);
  }
  if (ext) {
    where.push(`i.ext = ?`);
    binds.push(ext);
  }
  if (tag) {
    where.push(`EXISTS (
      SELECT 1 FROM image_tags it
      JOIN tags t ON t.id = it.tag_id
      WHERE it.image_md5 = i.md5 AND t.name = ? COLLATE NOCASE
    )`);
    binds.push(tag);
  }

  const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";

  const [countRow, listRes, statsRow] = await Promise.all([
    env.DB.prepare(`SELECT COUNT(*) AS total FROM images i ${whereSql}`).bind(...binds).first(),
    env.DB.prepare(`SELECT i.* FROM images i ${whereSql} ORDER BY i.created_at DESC LIMIT ? OFFSET ?`)
      .bind(...binds, limit, offset)
      .all(),
    env.DB.prepare(`SELECT COUNT(*) AS totalCount, COALESCE(SUM(size), 0) AS totalBytes FROM images`).first(),
  ]);

  const rows = listRes.results || [];
  const tagMap = await fetchTagsForMd5s(
    env.DB,
    rows.map((r) => r.md5)
  );
  const cdnBase = env.CDN_BASE_URL || "https://i.example.com";
  const items = rows.map((r) => buildImageResponse(r, tagMap.get(r.md5) || [], cdnBase));
  const total = Number(countRow?.total || 0);

  return json({
    ok: true,
    items,
    total,
    page,
    limit,
    hasMore: offset + items.length < total,
    stats: {
      totalCount: Number(statsRow?.totalCount || 0),
      totalBytes: Number(statsRow?.totalBytes || 0),
    },
  });
}

async function handleGetTags(env) {
  const [tagsRes, extRes] = await Promise.all([
    env.DB.prepare(
      `SELECT t.name, COUNT(it.image_md5) AS count
       FROM tags t
       JOIN image_tags it ON it.tag_id = t.id
       GROUP BY t.id
       HAVING count > 0
       ORDER BY count DESC, t.name ASC`
    ).all(),
    env.DB.prepare(
      `SELECT ext, COUNT(*) AS count
       FROM images
       GROUP BY ext
       ORDER BY count DESC, ext ASC`
    ).all(),
  ]);

  return json({
    ok: true,
    tags: tagsRes.results || [],
    exts: extRes.results || [],
  });
}

async function handlePatchImage(md5, request, env) {
  const existing = await env.DB.prepare(`SELECT * FROM images WHERE md5 = ?`).bind(md5).first();
  if (!existing) {
    return json({ ok: false, error: "图片不存在" }, 404);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return json({ ok: false, error: "Invalid JSON body" }, 400);
  }

  if (typeof body.note === "string") {
    const note = body.note.trim().slice(0, 500);
    await env.DB.prepare(`UPDATE images SET note = ? WHERE md5 = ?`).bind(note, md5).run();
    existing.note = note;
  }

  if (body.tags !== undefined) {
    const nextTags = normalizeTags(body.tags);
    await attachTags(env.DB, md5, nextTags, true);
  }

  const tagMap = await fetchTagsForMd5s(env.DB, [md5]);
  const cdnBase = env.CDN_BASE_URL || "https://i.example.com";
  return json({
    ok: true,
    image: buildImageResponse(existing, tagMap.get(md5) || [], cdnBase),
  });
}

async function deleteImagesByMd5(md5List, env) {
  const cleanList = [...new Set(md5List.filter((m) => typeof m === "string" && /^[a-f0-9]{32}$/.test(m)))];
  if (!cleanList.length) return { deleted: 0, keys: [] };

  const placeholders = cleanList.map(() => "?").join(",");
  const { results } = await env.DB.prepare(`SELECT md5, r2_key FROM images WHERE md5 IN (${placeholders})`)
    .bind(...cleanList)
    .all();

  const rows = results || [];
  if (!rows.length) return { deleted: 0, keys: [] };

  const r2Keys = rows.map((r) => r.r2_key);
  const foundMd5s = rows.map((r) => r.md5);

  // Delete from R2 first
  await env.BUCKET.delete(r2Keys);

  // Delete from D1 and clean orphan tags
  const delPlaceholders = foundMd5s.map(() => "?").join(",");
  await env.DB.batch([
    env.DB.prepare(`DELETE FROM image_tags WHERE image_md5 IN (${delPlaceholders})`).bind(...foundMd5s),
    env.DB.prepare(`DELETE FROM images WHERE md5 IN (${delPlaceholders})`).bind(...foundMd5s),
    env.DB.prepare(`DELETE FROM tags WHERE id NOT IN (SELECT DISTINCT tag_id FROM image_tags)`),
  ]);

  logEvent("info", "images_deleted", { count: foundMd5s.length, keys: r2Keys });
  return { deleted: foundMd5s.length, keys: r2Keys };
}

// --- Main Worker Export ---

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Handle API routes
    if (url.pathname.startsWith("/api/")) {
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204 });
      }

      const auth = await authenticateRequest(request, env);
      if (!auth) {
        return json({ ok: false, error: "Unauthorized" }, 401);
      }

      try {
        if (url.pathname === "/api/me" && request.method === "GET") {
          let assetTypes;
          if (url.searchParams.get("check_assets") === "1" && env.ASSETS) {
            assetTypes = {};
            for (const p of ["/index.html", "/styles.css", "/app.js", "/favicon.svg"]) {
              const r = await env.ASSETS.fetch(new Request(new URL(p, url.origin)));
              assetTypes[p] = { status: r.status, contentType: r.headers.get("content-type") };
            }
          }
          return json({
            ok: true,
            user: auth.email,
            authMethod: auth.method,
            cdnBaseUrl: env.CDN_BASE_URL || "https://i.example.com",
            ...(assetTypes ? { assetTypes } : {}),
          });
        }

        if (url.pathname === "/api/upload" && request.method === "POST") {
          return await handleUpload(request, env);
        }

        if (url.pathname === "/api/images" && request.method === "GET") {
          return await handleListImages(request, env);
        }

        if (url.pathname === "/api/tags" && request.method === "GET") {
          return await handleGetTags(env);
        }

        if (url.pathname === "/api/images/batch-delete" && request.method === "POST") {
          const body = await request.json().catch(() => null);
          if (!body || !Array.isArray(body.md5s) || body.md5s.length === 0) {
            return json({ ok: false, error: "请提供需要删除的 md5 列表" }, 400);
          }
          const result = await deleteImagesByMd5(body.md5s.slice(0, 100), env);
          return json({ ok: true, ...result });
        }

        const singleMatch = url.pathname.match(/^\/api\/images\/([a-f0-9]{32})$/);
        if (singleMatch) {
          const md5 = singleMatch[1];
          if (request.method === "PATCH") {
            return await handlePatchImage(md5, request, env);
          }
          if (request.method === "DELETE") {
            const result = await deleteImagesByMd5([md5], env);
            if (result.deleted === 0) {
              return json({ ok: false, error: "图片不存在" }, 404);
            }
            return json({ ok: true, ...result });
          }
        }

        return json({ ok: false, error: "Not Found" }, 404);
      } catch (err) {
        logEvent("error", "api_unhandled_error", {
          path: url.pathname,
          method: request.method,
          message: String(err),
        });
        return json({ ok: false, error: "服务器内部错误" }, 500);
      }
    }

    // Serve static assets for the Web UI
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return new Response("Not Found", { status: 404 });
  },
};
