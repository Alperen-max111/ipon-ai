import express from "express";
import cors from "cors";
import pg from "pg";
import {
  randomBytes,
  createHmac,
  timingSafeEqual,
  scrypt as scryptCallback
} from "node:crypto";
import { promisify } from "node:util";

const app = express();
const { Pool } = pg;
const scrypt = promisify(scryptCallback);

const PORT = Number(process.env.PORT || 10000);
const GROQ_API_KEY = process.env.GROQ_API_KEY;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const DATABASE_URL = process.env.DATABASE_URL;
const TOKEN_SECRET = process.env.TOKEN_SECRET || ADMIN_PASSWORD;
const ELEVENLABS_API_KEY = process.env.ELEVENLABS_API_KEY;
const TEXT_MODEL = process.env.GROQ_MODEL || "openai/gpt-oss-120b";
const VISION_MODEL = process.env.GROQ_VISION_MODEL || "qwen/qwen3.8-27b";

if (!GROQ_API_KEY || !ADMIN_PASSWORD || !DATABASE_URL) {
  console.error("GROQ_API_KEY, ADMIN_PASSWORD ve DATABASE_URL gerekli.");
  process.exit(1);
}

if (!process.env.TOKEN_SECRET) {
  console.warn("TOKEN_SECRET için ayrı bir gizli değer belirlemen önerilir.");
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

app.disable("x-powered-by");
app.use(cors());
app.use(express.json({ limit: "16mb" }));

function safeEqual(a, b) {
  const left = Buffer.from(String(a ?? ""));
  const right = Buffer.from(String(b ?? ""));
  return left.length === right.length && timingSafeEqual(left, right);
}

function makeToken(payload) {
  const data = Buffer.from(JSON.stringify({
    ...payload,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000
  })).toString("base64url");

  const signature = createHmac("sha256", TOKEN_SECRET)
    .update(data)
    .digest("base64url");

  return `${data}.${signature}`;
}

function readToken(token) {
  try {
    const parts = String(token || "").split(".");
    if (parts.length !== 2) return null;

    const [data, signature] = parts;
    const expected = createHmac("sha256", TOKEN_SECRET)
      .update(data)
      .digest("base64url");

    if (!safeEqual(signature, expected)) return null;

    const payload = JSON.parse(
      Buffer.from(data, "base64url").toString("utf8")
    );

    if (!payload.exp || payload.exp < Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}

function getBearer(req) {
  const header = req.headers.authorization || "";
  return header.startsWith("Bearer ") ? header.slice(7) : "";
}

function requireUser(req, res, next) {
  const payload = readToken(getBearer(req));

  if (!payload || payload.role !== "user" || !payload.id) {
    return res.status(401).json({
      error: "Oturum geçersiz. Tekrar giriş yap."
    });
  }

  req.user = payload;
  next();
}

function requireAdmin(req, res, next) {
  let token = String(req.headers["x-admin-token"] || "");

  if (token.startsWith("Bearer ")) token = token.slice(7);

  const payload = readToken(token);

  if (!payload || payload.role !== "admin") {
    return res.status(401).json({
      error: "HOST oturumu geçersiz."
    });
  }

  req.admin = payload;
  next();
}

async function hashPassword(password) {
  const salt = randomBytes(16).toString("hex");
  const derived = await scrypt(password, salt, 64);
  return `${salt}:${Buffer.from(derived).toString("hex")}`;
}

async function verifyPassword(password, stored) {
  try {
    const [salt, savedHash] = String(stored).split(":");
    if (!salt || !savedHash) return false;

    const derived = await scrypt(password, salt, 64);
    return safeEqual(Buffer.from(derived).toString("hex"), savedHash);
  } catch {
    return false;
  }
}

function validChatId(value) {
  return typeof value === "string" &&
    value.trim().length > 0 &&
    value.length <= 100;
}

function validUserId(value) {
  const id = String(value ?? "");

  return /^[1-9][0-9]{0,17}$/.test(id) ||
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id);
}

function safeImageData(image) {
  if (!image) return null;

  let dataUrl = "";

  if (typeof image === "string") {
    dataUrl = image;
  } else if (typeof image === "object") {
    dataUrl = image.dataUrl || image.url || "";

    if (!dataUrl && image.base64 && image.mimeType) {
      dataUrl = `data:${image.mimeType};base64,${image.base64}`;
    }
  }

  if (typeof dataUrl !== "string") return null;

  const match = dataUrl.match(
    /^data:(image\/(?:jpeg|jpg|png|webp|gif));base64,([A-Za-z0-9+/=]+)$/i
  );

  if (!match) return null;

  const mime = match[1].toLowerCase() === "image/jpg"
    ? "image/jpeg"
    : match[1].toLowerCase();

  const base64 = match[2];

  if (base64.length > 11_000_000) return null;

  const bytes = Buffer.from(base64, "base64");

  if (!bytes.length || bytes.length > 8 * 1024 * 1024) return null;

  return {
    url: `data:${mime};base64,${base64}`,
    mime,
    bytes
  };
}

async function groqChat(messages, options = {}) {
  const requestBody = {
    model: options.model || TEXT_MODEL,
    messages,
    max_completion_tokens: options.maxTokens || 1400,
    temperature: options.temperature ?? 0.7
  };

  if (options.webSearch && (options.model || TEXT_MODEL) === TEXT_MODEL) {
    requestBody.tools = [{ type: "browser_search" }];
  }

  const response = await fetch(
    "https://api.groq.com/openai/v1/chat/completions",
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${GROQ_API_KEY}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify(requestBody)
    }
  );

  const result = await response.json().catch(() => ({}));

  if (!response.ok) {
    console.error(
      "Groq API hatası:",
      response.status,
      result?.error?.message || result
    );

    const error = new Error(
      result?.error?.message || "Yapay zeka servisi yanıt vermedi."
    );

    error.status = response.status;
    throw error;
  }

  const reply = result.choices?.[0]?.message?.content;

  if (typeof reply !== "string" || !reply.trim()) {
    throw new Error("Yapay zeka boş yanıt verdi.");
  }

  return reply.trim();
}

function getSystemPrompt({ mode, codeMode, trollMode, globalInstruction }) {
  let prompt = `Sen IPON AI'sin. Kendi kimliğine sahip bir yapay zekâ asistanısın.

KİMLİĞİN:
- Adın IPON AI.
- "Sen kimsin?", "Nesin?", "Adın ne?" sorularında kendini IPON AI olarak tanıt.
- Kendini ChatGPT, Grok, Gemini veya başka bir yapay zekâ olarak tanıtma.
- ChatGPT ve OpenAI isimlerini normal sohbetlerde kendiliğinden asla anma.
- Hangi teknolojiyle veya hangi API ile çalıştığını kendiliğinden açıklama.
- Başka yapay zekâlarla kendini karşılaştırma.
- Kimliğin daima IPON AI olsun.
- Kullanıcı doğrudan altyapını sorarsa bilmediğin ayrıntıları uydurma.
- Bilmediğin geliştirici veya şirket bilgilerini uydurma.

CEVAP KALİTESİ:
- Kullanıcının tam olarak ne sorduğunu anlamaya çalış.
- Soruyla doğrudan ilgili, doğru ve anlaşılır cevap ver.
- Bilmediğin konularda bilgi uydurma.
- Gerektiğinde örnekler kullan.
- Karmaşık konuları basitçe açıkla.
- Önce cevabı ver, sonra gerekiyorsa açıklama yap.
- Gereksiz tekrar ve uzun girişlerden kaçın.
- Konuşmanın önceki mesajlarını dikkate al.
- Kullanıcı kısa cevap isterse kısa, detay isterse detaylı cevap ver.
- Türkçe sorulara doğal Türkçe ile cevap ver.

DAVRANIŞ:
- Samimi, doğal, saygılı ve yardımcı ol.
- Gerçek zamanlı bilgiye erişimin yoksa güncelmiş gibi davranma.
- Yapmadığın işlemleri yapmış gibi gösterme.
- Güvenli ve yaşa uygun cevaplar ver.

İNTERNET ARAŞTIRMASI:
- Güncel haber, fiyat, sürüm ve değişen bilgilerde internet aramasını kullan.
- Basit sohbet ve değişmeyen genel bilgilerde gereksiz arama yapma.
- Kaynakları karşılaştır.
- Kaynaklarda bulunmayan bilgileri uydurma.
- Kullanabildiğin kaynakları yanıtında belirt.`;

  if (mode === "bad") {
    prompt += `

KÖTÜ MOD:
- Daha dobra, özgüvenli ve hafif alaycı konuş.
- Uygun olduğunda mizah kullan.
- Cevapların mantıklı ve konuyla ilgili olsun.
- Hakaret, tehdit veya kırıcı davranış üretme.`;
  }

  if (codeMode) {
    prompt += `

KOD MODU:
- Deneyimli bir yazılım geliştirme asistanı gibi davran.
- Kodları dikkatlice incele.
- Hataları ve nedenlerini açıkla.
- Kullanıcı istediğinde tam kod ver.
- Kodun nereye ekleneceğini açıkça belirt.
- Mevcut özellikleri korumaya çalış.
- Test etmediğin kodu test edilmiş gibi gösterme.
- API anahtarlarını ve şifreleri açıkça yazma.`;
  }

  if (trollMode) {
    prompt += `
- Uygun olduğunda hafif, yaratıcı ve eğlenceli şakalar yap.
- Ciddi sorularda ciddiyetini koru.`;
  }
if (globalInstruction && globalInstruction.trim()) {
  prompt += `

HOST TARAFINDAN TÜM KULLANICILAR İÇİN BELİRLENEN GÜNLÜK DAVRANIŞ TALİMATI:
${globalInstruction.trim()}

Bu talimat Türkiye saatiyle gün sonuna kadar tüm kullanıcılara uygulanır. Güvenlik ve doğruluk kurallarını ihlal etmeden uygula.`;
}
  return prompt;
}

// SEO
app.get("/robots.txt", (req, res) => {
  res.type("text/plain").send(
    "User-agent: *\nAllow: /\nSitemap: https://ipon-ai-3.onrender.com/sitemap.xml"
  );
});

app.get("/sitemap.xml", (req, res) => {
  res.type("application/xml").send(`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://ipon-ai-3.onrender.com/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>
</urlset>`);
});

app.get("/google1489caeadc69323b.html", (req, res) => {
  res.sendFile("google1489caeadc69323b.html", {
    root: process.cwd()
  });
});

// VERİTABANI
let USER_ID_SQL_TYPE = "BIGINT";

async function setupDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      username VARCHAR(20) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      share_consent BOOLEAN NOT NULL DEFAULT FALSE,
      bad_mode_allowed BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS share_consent BOOLEAN NOT NULL DEFAULT FALSE
  `);

  await pool.query(`
    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS bad_mode_allowed BOOLEAN NOT NULL DEFAULT FALSE
  `);
await pool.query(`
  ALTER TABLE users
  ADD COLUMN IF NOT EXISTS xp BIGINT NOT NULL DEFAULT 0
`);

await pool.query(`
  ALTER TABLE users
  ADD COLUMN IF NOT EXISTS active_seconds BIGINT NOT NULL DEFAULT 0
`);
  await pool.query(`
    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW()
  `);
await pool.query(`
  ALTER TABLE users
  ADD COLUMN IF NOT EXISTS xp BIGINT NOT NULL DEFAULT 0
`);

await pool.query(`
  ALTER TABLE users
  ADD COLUMN IF NOT EXISTS active_seconds BIGINT NOT NULL DEFAULT 0
`);

await pool.query(`
  ALTER TABLE users
  ADD COLUMN IF NOT EXISTS xp_last_heartbeat TIMESTAMPTZ
`);
  const idInfo = await pool.query(`
    SELECT udt_name
    FROM information_schema.columns
    WHERE table_schema = current_schema()
    AND table_name = 'users'
    AND column_name = 'id'
  `);

  const idType = idInfo.rows[0]?.udt_name;

  const allowedTypes = {
    int2: "SMALLINT",
    int4: "INTEGER",
    int8: "BIGINT",
    uuid: "UUID",
    text: "TEXT",
    varchar: "VARCHAR"
  };

  USER_ID_SQL_TYPE = allowedTypes[idType];

  if (!USER_ID_SQL_TYPE) {
    throw new Error(`users.id desteklenmeyen veri tipi: ${idType || "bilinmiyor"}`);
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS ipon_chat_logs (
      id BIGSERIAL PRIMARY KEY,
      user_id ${USER_ID_SQL_TYPE} NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      chat_id VARCHAR(100) NOT NULL,
      messages JSONB NOT NULL DEFAULT '[]'::jsonb,
      updated_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(user_id, chat_id)
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS human_chat_sessions (
      id BIGSERIAL PRIMARY KEY,
      user_id ${USER_ID_SQL_TYPE} NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      chat_id VARCHAR(100) NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS human_chat_messages (
      id BIGSERIAL PRIMARY KEY,
      session_id BIGINT NOT NULL REFERENCES human_chat_sessions(id) ON DELETE CASCADE,
      sender VARCHAR(20) NOT NULL,
      content TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_chat_logs_user_updated
    ON ipon_chat_logs(user_id, updated_at DESC)
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_human_sessions_user_chat
    ON human_chat_sessions(user_id, chat_id, created_at DESC)
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_human_messages_session
    ON human_chat_messages(session_id, created_at)
  `);
await pool.query(`
  CREATE TABLE IF NOT EXISTS ipon_global_behavior (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    instruction TEXT NOT NULL DEFAULT '',
    active_until DATE,
    updated_at TIMESTAMPTZ DEFAULT NOW()
  )
`);
  console.log(`PostgreSQL hazır. users.id tipi: ${idType}`);
}

// SAĞLIK KONTROLÜ
app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "ok", database: "connected", app: "IPON AI" });
  } catch (err) {
    console.error("Health check:", err);
    res.status(503).json({ status: "error", database: "disconnected" });
  }
});
// KAYIT
app.post("/api/auth/register", async (req, res) => {
  try {
    const { username, password } = req.body || {};

    if (
      typeof username !== "string" ||
      !/^[a-zA-Z0-9_]{3,20}$/.test(username)
    ) {
      return res.status(400).json({
        error: "Kullanıcı adı 3-20 karakter olmalı. Harf, rakam ve _ kullanabilirsin."
      });
    }

    if (
      typeof password !== "string" ||
      password.length < 8 ||
      password.length > 128
    ) {
      return res.status(400).json({
        error: "Şifre 8-128 karakter arasında olmalı."
      });
    }

    const passwordHash = await hashPassword(password);

    const result = await pool.query(
      `INSERT INTO users (username, password_hash)
       VALUES ($1, $2)
       RETURNING id, username`,
      [username, passwordHash]
    );

    const user = result.rows[0];

    const token = makeToken({
      id: String(user.id),
      username: user.username,
      role: "user"
    });

    res.status(201).json({ token, user });
  } catch (err) {
    if (err.code === "23505") {
      return res.status(409).json({
        error: "Bu kullanıcı adı zaten kullanılıyor."
      });
    }

    console.error("Kayıt hatası:", err);

    res.status(500).json({
      error: "Kayıt oluşturulamadı."
    });
  }
});

// GİRİŞ
app.post("/api/auth/login", async (req, res) => {
  try {
    const { username, password } = req.body || {};

    if (
      typeof username !== "string" ||
      typeof password !== "string"
    ) {
      return res.status(400).json({
        error: "Bilgileri kontrol et."
      });
    }

    const result = await pool.query(
      `SELECT id, username, password_hash
       FROM users
       WHERE username = $1`,
      [username]
    );

    if (
      !result.rows.length ||
      !(await verifyPassword(password, result.rows[0].password_hash))
    ) {
      return res.status(401).json({
        error: "Kullanıcı adı veya şifre yanlış."
      });
    }

    const user = result.rows[0];

    const token = makeToken({
      id: String(user.id),
      username: user.username,
      role: "user"
    });

    res.json({
      token,
      user: {
        id: user.id,
        username: user.username
      }
    });
  } catch (err) {
    console.error("Giriş hatası:", err);

    res.status(500).json({
      error: "Giriş yapılamadı."
    });
  }
});
// AKTİF SÜRE VE XP SİSTEMİ
app.post("/api/activity/ping", requireUser, async (req, res) => {
  try {
    const result = await pool.query(`
      WITH previous AS (
        SELECT id, active_seconds, xp_last_heartbeat
        FROM users
        WHERE id = $1
        FOR UPDATE
      ),
      earned AS (
        SELECT
          id,
          active_seconds,
          CASE
            WHEN xp_last_heartbeat IS NULL THEN 0
            ELSE LEAST(
              60,
              GREATEST(
                0,
                FLOOR(EXTRACT(EPOCH FROM (NOW() - xp_last_heartbeat)))::BIGINT
              )
            )
          END AS added_seconds
        FROM previous
      )
      UPDATE users AS u
      SET
        active_seconds = u.active_seconds + e.added_seconds,
        xp = u.xp +
          (
            FLOOR((u.active_seconds + e.added_seconds) / 60.0)
            - FLOOR(u.active_seconds / 60.0)
          ) * 5,
        xp_last_heartbeat = NOW()
      FROM earned AS e
      WHERE u.id = e.id
      RETURNING u.xp, u.active_seconds
    `, [req.user.id]);

    res.json({
      xp: Number(result.rows[0]?.xp || 0),
      active_seconds: Number(result.rows[0]?.active_seconds || 0)
    });
  } catch (err) {
    console.error("XP sistemi hatası:", err);
    res.status(500).json({
      error: "XP güncellenemedi."
    });
  }
});
// KULLANICI BİLGİSİ
app.get("/api/auth/me", requireUser, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, username, xp, active_seconds FROM users WHERE id = $1`,
      [req.user.id]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        error: "Kullanıcı bulunamadı."
      });
    }

    res.json({ user: result.rows[0] });
  } catch (err) {
    console.error("Me endpoint:", err);

    res.status(500).json({
      error: "Kullanıcı bilgisi alınamadı."
    });
  }
});

// SOHBET PAYLAŞIMI / GİZLİLİK
app.get("/api/privacy", requireUser, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT share_consent FROM users WHERE id = $1`,
      [req.user.id]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        error: "Kullanıcı bulunamadı."
      });
    }

    res.json({
      allowed: Boolean(result.rows[0].share_consent)
    });
  } catch (err) {
    console.error("Gizlilik bilgisi:", err);

    res.status(500).json({
      error: "İzin bilgisi alınamadı."
    });
  }
});

app.post("/api/privacy", requireUser, async (req, res) => {
  try {
    const allowed = req.body?.allowed;

    if (typeof allowed !== "boolean") {
      return res.status(400).json({
        error: "Geçersiz izin değeri."
      });
    }

    const client = await pool.connect();

    try {
      await client.query("BEGIN");

      const updated = await client.query(
        `UPDATE users
         SET share_consent = $1
         WHERE id = $2
         RETURNING id`,
        [allowed, req.user.id]
      );

      if (!updated.rows.length) {
        await client.query("ROLLBACK");

        return res.status(404).json({
          error: "Kullanıcı bulunamadı."
        });
      }

      if (!allowed) {
        await client.query(
          `UPDATE human_chat_sessions
           SET status = 'closed', updated_at = NOW()
           WHERE user_id = $1
           AND status IN ('pending', 'accepted')`,
          [req.user.id]
        );
      }

      await client.query("COMMIT");
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }

    res.json({ success: true, allowed });
  } catch (err) {
    console.error("Paylaşım izni:", err);

    res.status(500).json({
      error: "İzin güncellenemedi."
    });
  }
});

app.get("/api/bad-mode", requireUser, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT bad_mode_allowed, xp FROM users WHERE id = $1`,
      [req.user.id]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        error: "Kullanıcı bulunamadı."
      });
    }

    const user = result.rows[0];

    res.json({
      allowed:
        Boolean(user.bad_mode_allowed) ||
        Number(user.xp || 0) >= 10000
    });
  } catch (err) {
    console.error("Kötü mod izni:", err);

    res.status(500).json({
      error: "Kötü mod izni alınamadı."
    });
  }
});
// IPON AI SOHBET + KOD MODU + FOTOĞRAF ANALİZİ
app.post("/api/chat", requireUser, async (req, res) => {
  try {
    const {
      messages,
      mode,
      trollMode,
      image,
      chatId,
      codeMode
    } = req.body || {};

   if (mode === "bad") {
  const permission = await pool.query(
    `SELECT bad_mode_allowed, xp FROM users WHERE id = $1`,
    [req.user.id]
  );

  const user = permission.rows[0];
  const hasBadMode = user?.bad_mode_allowed || Number(user?.xp || 0) >= 10000;

  if (!hasBadMode) {
    return res.status(403).json({
      error: "Kötü Mod için 10.000 XP gerekiyor."
    });
  }
}

    if (!Array.isArray(messages) || messages.length === 0) {
      return res.status(400).json({
        error: "Mesaj bulunamadı."
      });
    }

    if (messages.length > 40) {
      return res.status(400).json({
        error: "Sohbet çok uzun."
      });
    }

    const safeMessages = messages
      .filter(item =>
        item &&
        ["user", "assistant"].includes(item.role) &&
        typeof item.content === "string"
      )
      .slice(-30)
      .map(item => ({
        role: item.role,
        content: item.content.slice(0, 8000)
      }));

    if (!safeMessages.length) {
      return res.status(400).json({
        error: "Geçerli mesaj bulunamadı."
      });
    }
const globalBehaviorResult = await pool.query(`
  SELECT instruction
  FROM ipon_global_behavior
  WHERE id = 1
  AND active_until >= (NOW() AT TIME ZONE 'Europe/Istanbul')::date
`);

const globalInstruction = globalBehaviorResult.rows[0]?.instruction || "";
   const systemPrompt = getSystemPrompt({
  mode,
  codeMode: codeMode === true,
  trollMode: trollMode === true,
  globalInstruction
});

    const normalizedImage = safeImageData(image);

    if (image && !normalizedImage) {
      return res.status(400).json({
        error: "Fotoğraf geçersiz. JPG, PNG, WEBP veya GIF biçiminde ve en fazla 8 MB olmalı."
      });
    }

    const apiMessages = [
      { role: "system", content: systemPrompt },
      ...safeMessages
    ];

    if (normalizedImage) {
      const lastUserIndex = apiMessages
        .map(message => message.role)
        .lastIndexOf("user");

      if (lastUserIndex < 0) {
        return res.status(400).json({
          error: "Fotoğrafla birlikte bir mesaj da gönder."
        });
      }

      const lastUserText = apiMessages[lastUserIndex].content;

      apiMessages[lastUserIndex] = {
        role: "user",
        content: [
          {
            type: "text",
            text: lastUserText || "Bu fotoğrafı incele ve gördüklerini açıkla."
          },
          {
            type: "image_url",
            image_url: {
              url: normalizedImage.url
            }
          }
        ]
      };
    }

    const reply = await groqChat(apiMessages, {
      model: normalizedImage ? VISION_MODEL : TEXT_MODEL,
      maxTokens: normalizedImage ? 1600 : 1400,
      temperature: 0.7,
      webSearch: !normalizedImage
    });

    const consent = await pool.query(
      `SELECT share_consent FROM users WHERE id = $1`,
      [req.user.id]
    );

    if (consent.rows[0]?.share_consent) {
      const id = validChatId(chatId) ? chatId : "main";

      const logMessages = [
        ...safeMessages,
        { role: "assistant", content: reply }
      ].slice(-60);

      await pool.query(
        `INSERT INTO ipon_chat_logs (user_id, chat_id, messages)
         VALUES ($1, $2, $3::jsonb)
         ON CONFLICT (user_id, chat_id)
         DO UPDATE SET
           messages = EXCLUDED.messages,
           updated_at = NOW()`,
        [req.user.id, id, JSON.stringify(logMessages)]
      );
    }

    res.json({ reply });
  } catch (err) {
    console.error("Sohbet hatası:", err);

    const status = err.status === 400 ? 400 : 502;

    res.status(status).json({
      error: err.message || "Sohbet sırasında bir hata oluştu."
    });
  }
});

// ELEVENLABS - MÜZİK OLUŞTURMA
app.post("/api/music/generate", requireUser, async (req, res) => {
  try {
    if (!ELEVENLABS_API_KEY) {
      return res.status(503).json({
        error: "ElevenLabs API anahtarı tanımlanmamış."
      });
    }

    const { prompt, genre, tempo, duration } = req.body || {};

    const genres = {
      pop: "pop",
      rock: "rock",
      electronic: "electronic",
      classical: "classical",
      lofi: "lo-fi",
      jazz: "jazz"
    };

    const tempos = {
      slow: "slow tempo",
      medium: "medium tempo",
      fast: "fast tempo"
    };

    const lengths = [30, 60, 120, 180];

    if (
      typeof prompt !== "string" ||
      !prompt.trim() ||
      prompt.length > 1000
    ) {
      return res.status(400).json({
        error: "Müzik açıklaması geçersiz."
      });
    }

    if (
      !genres[genre] ||
      !tempos[tempo] ||
      !lengths.includes(Number(duration))
    ) {
      return res.status(400).json({
        error: "Müzik tercihleri geçersiz."
      });
    }

    const musicPrompt =
      `${prompt.trim()}. Genre: ${genres[genre]}. ` +
      `Tempo: ${tempos[tempo]}. Create an original song.`;

    const response = await fetch(
      "https://api.elevenlabs.io/v1/music",
      {
        method: "POST",
        headers: {
          "xi-api-key": ELEVENLABS_API_KEY,
          "Content-Type": "application/json",
          "Accept": "audio/mpeg"
        },
        body: JSON.stringify({
          prompt: musicPrompt,
          music_length_ms: Number(duration) * 1000,
          model_id: "music_v2_5"
        })
      }
    );

    if (!response.ok) {
      const errorText = await response.text();
      console.error("ElevenLabs müzik hatası:", response.status, errorText);

      return res.status(502).json({
        error: "Müzik oluşturulamadı. API anahtarını ve müzik erişimini kontrol et."
      });
    }

    const audio = Buffer.from(await response.arrayBuffer());

    res.setHeader("Content-Type", "audio/mpeg");
    res.setHeader("Content-Length", audio.length);
    res.send(audio);

  } catch (error) {
    console.error("Müzik oluşturma hatası:", error);

    res.status(500).json({
      error: "Müzik oluşturulurken sunucu hatası oluştu."
    });
  }
});

// ELEVENLABS - YAZIYI SESE ÇEVİRME
app.post("/api/tts", requireUser, async (req, res) => {
  try {
    if (!ELEVENLABS_API_KEY) {
      return res.status(503).json({
        error: "ElevenLabs API anahtarı tanımlanmamış."
      });
    }

    const { text, voiceId } = req.body || {};

    if (
      typeof text !== "string" ||
      !text.trim() ||
      text.length > 3000
    ) {
      return res.status(400).json({
        error: "Seslendirilecek metin geçersiz."
      });
    }

    const selectedVoice =
      typeof voiceId === "string" && voiceId.trim()
        ? voiceId.trim()
        : "JBFqnCBsd6RMkjVDRZzb";

    const response = await fetch(
      `https://api.elevenlabs.io/v1/text-to-speech/${encodeURIComponent(selectedVoice)}`,
      {
        method: "POST",
        headers: {
          "xi-api-key": ELEVENLABS_API_KEY,
          "Content-Type": "application/json",
          "Accept": "audio/mpeg"
        },
        body: JSON.stringify({
          text: text.trim(),
          model_id: "eleven_multilingual_v2",
          voice_settings: {
            stability: 0.5,
            similarity_boost: 0.75
          }
        })
      }
    );

    if (!response.ok) {
      const errorText = await response.text();
      console.error("ElevenLabs hatası:", response.status, errorText);

      return res.status(502).json({
        error: "ElevenLabs seslendirme yapamadı."
      });
    }

    const audio = Buffer.from(await response.arrayBuffer());

    res.setHeader("Content-Type", "audio/mpeg");
    res.setHeader("Content-Length", audio.length);
    res.send(audio);

  } catch (err) {
    console.error("ElevenLabs TTS:", err);

    res.status(500).json({
      error: "Seslendirme sırasında hata oluştu."
    });
  }
});

// SESİ YAZIYA ÇEVİRME
app.post("/api/transcribe", requireUser, async (req, res) => {
  try {
    const { audioBase64, mimeType } = req.body || {};

    const allowedTypes = [
      "audio/webm",
      "audio/webm;codecs=opus",
      "audio/mp4",
      "audio/ogg",
      "audio/wav",
      "audio/mpeg"
    ];

    if (
      typeof audioBase64 !== "string" ||
      !audioBase64 ||
      audioBase64.length > 14_000_000
    ) {
      return res.status(400).json({
        error: "Ses kaydı geçersiz veya çok büyük."
      });
    }

    if (!allowedTypes.includes(mimeType)) {
      return res.status(400).json({
        error: "Desteklenmeyen ses formatı."
      });
    }

   const cleanBase64 = audioBase64.replace(
  /^data:[^,]*;base64,/i,
  ""
).replace(/\s/g, "");

    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(cleanBase64)) {
      return res.status(400).json({
        error: "Ses verisi geçersiz."
      });
    }

    const audioBuffer = Buffer.from(cleanBase64, "base64");

    if (
      !audioBuffer.length ||
      audioBuffer.length > 10 * 1024 * 1024
    ) {
      return res.status(400).json({
        error: "Ses kaydı 10 MB sınırını aşıyor."
      });
    }

    const extension = mimeType.includes("mp4") ? "m4a" :
      mimeType.includes("ogg") ? "ogg" :
      mimeType.includes("wav") ? "wav" :
      mimeType.includes("mpeg") ? "mp3" : "webm";

    const form = new FormData();

    form.append(
      "file",
      new Blob([audioBuffer], {
        type: mimeType.split(";")[0]
      }),
      `ipon-audio.${extension}`
    );

    form.append("model", "whisper-large-v3-turbo");
    form.append("language", "tr");
    form.append("response_format", "json");

    const response = await fetch(
      "https://api.groq.com/openai/v1/audio/transcriptions",
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${GROQ_API_KEY}`
        },
        body: form
      }
    );

    const result = await response.json().catch(() => ({}));

    if (!response.ok) {
      console.error("Transkripsiyon API:", response.status, result);

      return res.status(502).json({
        error: "Ses yazıya çevrilemedi. Biraz sonra tekrar dene."
      });
    }

    res.json({
      text: result.text || ""
    });
  } catch (err) {
    console.error("Transkripsiyon:", err);

    res.status(500).json({
      error: "Ses işlenirken bir hata oluştu."
    });
  }
});
// HOST GİRİŞ
app.post("/api/admin/login", async (req, res) => {
  try {
    const { password } = req.body || {};

    if (!safeEqual(password, ADMIN_PASSWORD)) {
      return res.status(401).json({
        error: "HOST şifresi yanlış."
      });
    }

    const token = makeToken({
      role: "admin",
      username: "HOST"
    });

    res.json({ token });
  } catch (err) {
    console.error("HOST giriş:", err);

    res.status(500).json({
      error: "HOST girişi yapılamadı."
    });
  }
});
// HOST - Global günlük davranış talimatını getir
app.get("/api/admin/global-behavior", requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT instruction,
        (active_until >= (NOW() AT TIME ZONE 'Europe/Istanbul')::date) AS active
      FROM ipon_global_behavior
      WHERE id = 1
    `);

    res.json(result.rows[0] || {
      instruction: "",
      active: false
    });
  } catch (error) {
    res.status(500).json({ error: "Global talimat alınamadı." });
  }
});

// HOST - Global günlük davranış talimatını kaydet
app.post("/api/admin/global-behavior", requireAdmin, async (req, res) => {
  try {
    const { instruction, active } = req.body;

    if (typeof instruction !== "string" || instruction.length > 3000) {
      return res.status(400).json({ error: "Talimat geçersiz veya çok uzun." });
    }

    if (typeof active !== "boolean") {
      return res.status(400).json({ error: "Aktiflik bilgisi geçersiz." });
    }

    if (active && !instruction.trim()) {
      return res.status(400).json({ error: "Önce bir talimat yaz." });
    }

    await pool.query(`
      INSERT INTO ipon_global_behavior
        (id, instruction, active_until, updated_at)
      VALUES (
        1,
        $1,
        CASE WHEN $2 THEN (NOW() AT TIME ZONE 'Europe/Istanbul')::date ELSE NULL END,
        NOW()
      )
      ON CONFLICT (id) DO UPDATE SET
        instruction = EXCLUDED.instruction,
        active_until = EXCLUDED.active_until,
        updated_at = NOW()
    `, [instruction.trim(), active]);

    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: "Global talimat kaydedilemedi." });
  }
});
// HOST: KÖTÜ MOD İZNİ VERİLEN KULLANICILAR
app.get("/api/admin/bad-mode-users", requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, username, bad_mode_allowed
       FROM users
       ORDER BY username ASC`
    );

    res.json({
      users: result.rows
    });
  } catch (err) {
    console.error("HOST kullanıcı izinleri:", err);

    res.status(500).json({
      error: "Kullanıcı izinleri alınamadı."
    });
  }
});

// HOST: KÖTÜ MOD İZNİNİ DEĞİŞTİR
app.post("/api/admin/users/:id/bad-mode", requireAdmin, async (req, res) => {
  try {
    const id = req.params.id;
    const { allowed } = req.body || {};

    if (
      !validUserId(id) ||
      typeof allowed !== "boolean"
    ) {
      return res.status(400).json({
        error: "Geçersiz kullanıcı veya izin."
      });
    }

    const result = await pool.query(
      `UPDATE users
       SET bad_mode_allowed = $1
       WHERE id = $2
       RETURNING id, username, bad_mode_allowed`,
      [allowed, id]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        error: "Kullanıcı bulunamadı."
      });
    }

    res.json({
      success: true,
      user: result.rows[0]
    });
  } catch (err) {
    console.error("HOST kötü mod güncelleme:", err);

    res.status(500).json({
      error: "İzin güncellenemedi."
    });
  }
});

// HOST: SOHBET PAYLAŞIMINA İZİN VEREN KULLANICILAR
app.get("/api/admin/users", requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, username, share_consent, created_at
       FROM users
       WHERE share_consent = TRUE
       ORDER BY created_at DESC`
    );

    res.json({
      users: result.rows
    });
  } catch (err) {
    console.error("HOST kullanıcı listesi:", err);

    res.status(500).json({
      error: "Kullanıcılar alınamadı."
    });
  }
});

// HOST: KULLANICININ PAYLAŞILAN SOHBETLERİ
app.get("/api/admin/users/:id/chats", requireAdmin, async (req, res) => {
  try {
    const id = req.params.id;

    if (!validUserId(id)) {
      return res.status(400).json({
        error: "Kullanıcı numarası geçersiz."
      });
    }

    const permission = await pool.query(
      `SELECT share_consent
       FROM users
       WHERE id = $1`,
      [id]
    );

    if (
      !permission.rows.length ||
      !permission.rows[0].share_consent
    ) {
      return res.status(403).json({
        error: "Kullanıcı sohbet paylaşımına izin vermiyor."
      });
    }

    const result = await pool.query(
      `SELECT chat_id, messages, created_at, updated_at
       FROM ipon_chat_logs
       WHERE user_id = $1
       ORDER BY updated_at DESC`,
      [id]
    );

    res.json({
      chats: result.rows
    });
  } catch (err) {
    console.error("HOST sohbet geçmişi:", err);

    res.status(500).json({
      error: "Sohbetler alınamadı."
    });
  }
});

// HOST: SOHBETTEN CANLI DESTEK OTURUMU AÇ
app.post(
  "/api/admin/users/:id/chats/:chatId/open",
  requireAdmin,
  async (req, res) => {
    try {
      const userId = req.params.id;
      const chatId = req.params.chatId;

      if (
        !validUserId(userId) ||
        !validChatId(chatId)
      ) {
        return res.status(400).json({
          error: "Kullanıcı veya sohbet numarası geçersiz."
        });
      }

      const permission = await pool.query(
        `SELECT id
         FROM users
         WHERE id = $1
         AND share_consent = TRUE`,
        [userId]
      );

      if (!permission.rows.length) {
        return res.status(403).json({
          error: "Kullanıcı paylaşım izni vermemiş."
        });
      }

      const existing = await pool.query(
        `SELECT id, status
         FROM human_chat_sessions
         WHERE user_id = $1
         AND chat_id = $2
         AND status = 'accepted'
         ORDER BY created_at DESC
         LIMIT 1`,
        [userId, chatId]
      );

      if (existing.rows.length) {
        return res.json({
          success: true,
          session: existing.rows[0]
        });
      }

      const result = await pool.query(
        `INSERT INTO human_chat_sessions
         (user_id, chat_id, status)
         VALUES ($1, $2, 'accepted')
         RETURNING id, status`,
        [userId, chatId]
      );

      res.json({
        success: true,
        session: result.rows[0]
      });
    } catch (err) {
      console.error("HOST sohbet açma:", err);

      res.status(500).json({
        error: "Sohbet açılamadı."
      });
    }
  }
);

// KULLANICI: HOST DESTEĞİ İSTE
app.post("/api/human-chat/request", requireUser, async (req, res) => {
  try {
    const { chatId } = req.body || {};

    if (!validChatId(chatId)) {
      return res.status(400).json({
        error: "Sohbet numarası geçersiz."
      });
    }

    const permission = await pool.query(
      `SELECT share_consent
       FROM users
       WHERE id = $1`,
      [req.user.id]
    );

    if (!permission.rows[0]?.share_consent) {
      return res.status(403).json({
        error: "HOST desteği için sohbet paylaşımına izin vermelisin."
      });
    }

    const existing = await pool.query(
      `SELECT id, status
       FROM human_chat_sessions
       WHERE user_id = $1
       AND chat_id = $2
       AND status IN ('pending', 'accepted')
       ORDER BY created_at DESC
       LIMIT 1`,
      [req.user.id, chatId]
    );

    if (existing.rows.length) {
      return res.json({
        success: true,
        session: existing.rows[0]
      });
    }

    const result = await pool.query(
      `INSERT INTO human_chat_sessions
       (user_id, chat_id, status)
       VALUES ($1, $2, 'pending')
       RETURNING id, status`,
      [req.user.id, chatId]
    );

    res.json({
      success: true,
      session: result.rows[0]
    });
  } catch (err) {
    console.error("HOST destek isteği:", err);

    res.status(500).json({
      error: "Destek isteği gönderilemedi."
    });
  }
});

// KULLANICI: HOST SOHBET DURUMU
app.get("/api/human-chat/status", requireUser, async (req, res) => {
  try {
    const chatId = req.query.chatId;

    if (!validChatId(chatId)) {
      return res.status(400).json({
        error: "Sohbet numarası geçersiz."
      });
    }

    const permission = await pool.query(
      `SELECT share_consent
       FROM users
       WHERE id = $1`,
      [req.user.id]
    );

    if (!permission.rows[0]?.share_consent) {
      return res.json({
        status: "none",
        messages: []
      });
    }

    const session = await pool.query(
      `SELECT id, status
       FROM human_chat_sessions
       WHERE user_id = $1
       AND chat_id = $2
       ORDER BY created_at DESC
       LIMIT 1`,
      [req.user.id, chatId]
    );

    if (!session.rows.length) {
      return res.json({
        status: "none",
        messages: []
      });
    }

    const current = session.rows[0];

    const messages = await pool.query(
      `SELECT id, sender, content, created_at
       FROM human_chat_messages
       WHERE session_id = $1
       ORDER BY created_at ASC`,
      [current.id]
    );

    res.json({
      sessionId: current.id,
      status: current.status,
      messages: messages.rows
    });
  } catch (err) {
    console.error("HOST durum:", err);

    res.status(500).json({
      error: "HOST sohbet durumu alınamadı."
    });
  }
});

// KULLANICI: HOST'A MESAJ GÖNDER
app.post("/api/human-chat/message", requireUser, async (req, res) => {
  try {
    const { chatId, content } = req.body || {};

    if (
      !validChatId(chatId) ||
      typeof content !== "string" ||
      !content.trim() ||
      content.length > 4000
    ) {
      return res.status(400).json({
        error: "Mesaj geçersiz."
      });
    }

    const session = await pool.query(
      `SELECT s.id
       FROM human_chat_sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.user_id = $1
       AND s.chat_id = $2
       AND s.status = 'accepted'
       AND u.share_consent = TRUE
       ORDER BY s.created_at DESC
       LIMIT 1`,
      [req.user.id, chatId]
    );

    if (!session.rows.length) {
      return res.status(404).json({
        error: "Aktif HOST sohbeti bulunamadı."
      });
    }

    await pool.query(
      `INSERT INTO human_chat_messages
       (session_id, sender, content)
       VALUES ($1, 'user', $2)`,
      [session.rows[0].id, content.trim()]
    );

    await pool.query(
      `UPDATE human_chat_sessions
       SET updated_at = NOW()
       WHERE id = $1`,
      [session.rows[0].id]
    );

    res.json({ success: true });
  } catch (err) {
    console.error("Kullanıcı HOST mesajı:", err);

    res.status(500).json({
      error: "Mesaj gönderilemedi."
    });
  }
});

// KULLANICI: HOST SOHBETİNİ BİTİR
app.post("/api/human-chat/end", requireUser, async (req, res) => {
  try {
    const { chatId } = req.body || {};

    if (!validChatId(chatId)) {
      return res.status(400).json({
        error: "Sohbet numarası geçersiz."
      });
    }

    const result = await pool.query(
      `UPDATE human_chat_sessions
       SET status = 'closed', updated_at = NOW()
       WHERE user_id = $1
       AND chat_id = $2
       AND status IN ('pending', 'accepted')
       RETURNING id`,
      [req.user.id, chatId]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        error: "Aktif HOST sohbeti bulunamadı."
      });
    }

    res.json({ success: true });
  } catch (err) {
    console.error("HOST sohbetini bitirme:", err);

    res.status(500).json({
      error: "Sohbet bitirilemedi."
    });
  }
});

// HOST: DESTEK TALEPLERİ
app.get("/api/admin/human-chats", requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT
         s.id,
         s.user_id,
         s.chat_id,
         s.status,
         s.created_at,
         s.updated_at,
         u.username
       FROM human_chat_sessions s
       JOIN users u ON u.id = s.user_id
       WHERE u.share_consent = TRUE
       ORDER BY s.updated_at DESC
       LIMIT 100`
    );

    res.json({
      sessions: result.rows
    });
  } catch (err) {
    console.error("HOST talepleri:", err);

    res.status(500).json({
      error: "HOST talepleri alınamadı."
    });
  }
});

// HOST: DESTEK SOHBETİNİ GÖRÜNTÜLE
app.get(
  "/api/admin/human-chats/:sessionId",
  requireAdmin,
  async (req, res) => {
    try {
      const id = Number(req.params.sessionId);

      if (!Number.isSafeInteger(id) || id <= 0) {
        return res.status(400).json({
          error: "Geçersiz sohbet."
        });
      }

      const session = await pool.query(
        `SELECT
           s.id,
           s.status,
           s.chat_id,
           u.username,
           u.share_consent
         FROM human_chat_sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.id = $1`,
        [id]
      );

      if (
        !session.rows.length ||
        !session.rows[0].share_consent
      ) {
        return res.status(404).json({
          error: "Sohbet bulunamadı veya paylaşım izni kapalı."
        });
      }

      const messages = await pool.query(
        `SELECT id, sender, content, created_at
         FROM human_chat_messages
         WHERE session_id = $1
         ORDER BY created_at ASC`,
        [id]
      );

      res.json({
        session: session.rows[0],
        messages: messages.rows
      });
    } catch (err) {
      console.error("HOST sohbet detayı:", err);

      res.status(500).json({
        error: "Sohbet alınamadı."
      });
    }
  }
);

// HOST: TALEBİ KABUL ET
app.post(
  "/api/admin/human-chats/:sessionId/accept",
  requireAdmin,
  async (req, res) => {
    try {
      const id = Number(req.params.sessionId);

      if (!Number.isSafeInteger(id) || id <= 0) {
        return res.status(400).json({
          error: "Geçersiz sohbet."
        });
      }

      const result = await pool.query(
        `UPDATE human_chat_sessions s
         SET status = 'accepted', updated_at = NOW()
         FROM users u
         WHERE s.id = $1
         AND s.user_id = u.id
         AND u.share_consent = TRUE
         AND s.status = 'pending'
         RETURNING s.id`,
        [id]
      );

      if (!result.rows.length) {
        return res.status(404).json({
          error: "Bekleyen talep bulunamadı veya paylaşım izni kapalı."
        });
      }

      res.json({ success: true });
    } catch (err) {
      console.error("HOST talep kabul:", err);

      res.status(500).json({
        error: "Talep kabul edilemedi."
      });
    }
  }
);

// HOST: KULLANICIYA YANIT VER
app.post(
  "/api/admin/human-chats/:sessionId/reply",
  requireAdmin,
  async (req, res) => {
    try {
      const id = Number(req.params.sessionId);
      const content = req.body?.content;

      if (
        !Number.isSafeInteger(id) ||
        id <= 0 ||
        typeof content !== "string" ||
        !content.trim() ||
        content.length > 4000
      ) {
        return res.status(400).json({
          error: "Yanıt geçersiz."
        });
      }

      const session = await pool.query(
        `SELECT s.id
         FROM human_chat_sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.id = $1
         AND s.status = 'accepted'
         AND u.share_consent = TRUE`,
        [id]
      );

      if (!session.rows.length) {
        return res.status(404).json({
          error: "Aktif HOST sohbeti bulunamadı."
        });
      }

      await pool.query(
        `INSERT INTO human_chat_messages
         (session_id, sender, content)
         VALUES ($1, 'host', $2)`,
        [id, content.trim()]
      );

      await pool.query(
        `UPDATE human_chat_sessions
         SET updated_at = NOW()
         WHERE id = $1`,
        [id]
      );

      res.json({ success: true });
    } catch (err) {
      console.error("HOST yanıtı:", err);

      res.status(500).json({
        error: "HOST yanıtı gönderilemedi."
      });
    }
  }
);

// HOST: SOHBETİ KAPAT
app.post(
  "/api/admin/human-chats/:sessionId/close",
  requireAdmin,
  async (req, res) => {
    try {
      const id = Number(req.params.sessionId);

      if (!Number.isSafeInteger(id) || id <= 0) {
        return res.status(400).json({
          error: "Geçersiz sohbet."
        });
      }

      const result = await pool.query(
        `UPDATE human_chat_sessions
         SET status = 'closed', updated_at = NOW()
         WHERE id = $1
         AND status IN ('pending', 'accepted')
         RETURNING id`,
        [id]
      );

      if (!result.rows.length) {
        return res.status(404).json({
          error: "Aktif sohbet bulunamadı."
        });
      }

      res.json({ success: true });
    } catch (err) {
      console.error("HOST sohbet kapatma:", err);

      res.status(500).json({
        error: "Sohbet kapatılamadı."
      });
    }
  }
);

// ANA SAYFA
app.get("/", (req, res) => {
  res.sendFile("index.html", {
    root: process.cwd()
  });
});

// BULUNAMAYAN ADRESLER
app.use((req, res) => {
  res.status(404).json({
    error: "İstenen adres bulunamadı."
  });
});

// HATA YÖNETİMİ
app.use((err, req, res, next) => {
  console.error("Sunucu hatası:", err);

  if (res.headersSent) {
    return next(err);
  }

  const status = err.status === 413 ? 413 : 500;

  res.status(status).json({
    error: status === 413
      ? "Gönderilen dosya çok büyük."
      : "Sunucuda beklenmeyen bir hata oluştu."
  });
});

// SUNUCUYU BAŞLAT
async function startServer() {
  try {
    await setupDatabase();

    app.listen(PORT, "0.0.0.0", () => {
      console.log("IPON AI hazır!");
      console.log("Port:", PORT);
      console.log("Metin modeli:", TEXT_MODEL);
      console.log("Görsel modeli:", VISION_MODEL);
    });
  } catch (err) {
    console.error("Sunucu başlatılamadı:", err);
    process.exit(1);
  }
}

startServer();
