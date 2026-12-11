// Сервер курса бариста Rébellion: функция Supabase Edge Function с именем "api".
// Проверяет, что запрос пришёл из Telegram (подпись initData), и сохраняет прогресс в базу.
// Нужны секреты: BOT_TOKEN (токен бота от @BotFather) и ADMIN_IDS (Telegram ID владельцев через запятую).
// ADMIN_PASSWORD (не короче 8 символов) включает вход в статистику из обычного браузера по паролю.
import { createClient } from "npm:@supabase/supabase-js@2";

const PASS = 80;
const MAX_AGE = 7 * 24 * 3600; // сколько секунд действует запуск мини-приложения
const KINDS = ["m1", "m2", "m3", "m4", "exam"];

const BOT_TOKEN = Deno.env.get("BOT_TOKEN") ?? "";
const ADMIN_PASSWORD = Deno.env.get("ADMIN_PASSWORD") ?? "";
const ADMIN_IDS = (Deno.env.get("ADMIN_IDS") ?? "").split(/[\s,;]+/).filter(Boolean);
let KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
if (!KEY) {
  try { KEY = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") ?? "{}").default ?? ""; } catch { /* нет ключа */ }
}
const db = createClient(Deno.env.get("SUPABASE_URL")!, KEY, { auth: { persistSession: false } });

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { ...CORS, "Content-Type": "application/json" } });

// ---------- проверка подписи Telegram ----------
const enc = new TextEncoder();
async function hmac(key: BufferSource, data: string) {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(data)));
}
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
function sameStr(a: string, b: string) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
type TgUser = { id: number; first_name?: string; last_name?: string; username?: string; photo_url?: string };
export async function verifyInitData(initData: string, token: string, now = Date.now() / 1000): Promise<TgUser | null> {
  if (!initData || !token) return null;
  const p = new URLSearchParams(initData);
  const hash = p.get("hash");
  if (!hash) return null;
  p.delete("hash");
  const dcs = [...p.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([k, v]) => `${k}=${v}`).join("\n");
  const secret = await hmac(enc.encode("WebAppData"), token);
  if (!sameStr(hex(await hmac(secret, dcs)), hash)) return null;
  const authDate = Number(p.get("auth_date"));
  if (!authDate || now - authDate > MAX_AGE) return null;
  try {
    const u = JSON.parse(p.get("user") ?? "null");
    return u && typeof u.id === "number" ? u : null;
  } catch { return null; }
}

// ---------- помощники ----------
const str = (v: unknown, max = 200) => (typeof v === "string" ? v.slice(0, max) : null);
const isAdmin = (id: number) => ADMIN_IDS.includes(String(id));
async function must<T>(p: PromiseLike<{ data: T; error: unknown }>): Promise<T> {
  const { data, error } = await p;
  if (error) throw error;
  return data;
}
async function fetchAll<T>(make: (from: number, to: number) => PromiseLike<{ data: T[] | null; error: unknown }>) {
  const out: T[] = [];
  for (let from = 0; ; from += 1000) {
    const rows = (await must(make(from, from + 999))) ?? [];
    out.push(...rows);
    if (rows.length < 1000) return out;
  }
}
function bestOf(attempts: { kind: string; score: number; created_at: string }[]) {
  const best: Record<string, number> = {};
  let examDate: string | null = null;
  for (const a of attempts) {
    best[a.kind] = Math.max(best[a.kind] ?? 0, a.score);
    if (a.kind === "exam" && a.score >= PASS && (!examDate || a.created_at < examDate)) examDate = a.created_at;
  }
  return { best, examDate };
}

// ---------- действия ----------
// Каждый запрос записывает ученика (или обновляет имя и время визита).
async function touch(u: TgUser) {
  await must(db.from("users").upsert({
    id: u.id, first_name: str(u.first_name), last_name: str(u.last_name), username: str(u.username),
    photo_url: str(u.photo_url, 500), last_seen: new Date().toISOString(),
  }, { onConflict: "id" }));
}

async function sync(u: TgUser) {
  const [user, reads, attempts] = await Promise.all([
    must(db.from("users").select("cert_name").eq("id", u.id).single()),
    must(db.from("lesson_reads").select("lesson_id").eq("user_id", u.id)),
    must(db.from("attempts").select("kind,score,created_at").eq("user_id", u.id)),
  ]);
  const { best, examDate } = bestOf(attempts ?? []);
  return {
    id: u.id, isAdmin: isAdmin(u.id), certName: (user as { cert_name: string | null })?.cert_name ?? null,
    read: (reads ?? []).map((r: { lesson_id: string }) => r.lesson_id), best, examDate,
  };
}

async function read(u: TgUser, body: Record<string, unknown>) {
  const ids = (Array.isArray(body.lessons) ? body.lessons : [body.lesson]).map((x) => str(x, 40)).filter(Boolean).slice(0, 100);
  if (ids.length) {
    await must(db.from("lesson_reads").upsert(ids.map((l) => ({ user_id: u.id, lesson_id: l })),
      { onConflict: "user_id,lesson_id", ignoreDuplicates: true }));
  }
  return { ok: true };
}

async function attempt(u: TgUser, b: Record<string, unknown>) {
  const kind = str(b.kind, 10);
  const cid = str(b.cid, 60);
  const total = Number(b.total), right = Number(b.right);
  const answers = Array.isArray(b.answers) ? b.answers.slice(0, 300) : [];
  if (!kind || !KINDS.includes(kind) || !cid || !(total > 0) || !(right >= 0) || right > total) return { error: "bad attempt" };
  const score = Math.round((right / total) * 100);
  const ins = await must(db.from("attempts").upsert(
    { cid, user_id: u.id, kind, score, right_count: right, total },
    { onConflict: "cid", ignoreDuplicates: true },
  ).select("id"));
  const id = (ins as { id: number }[] | null)?.[0]?.id;
  if (id && answers.length) {
    await must(db.from("answers").insert(answers.map((a: Record<string, unknown>) => ({
      attempt_id: id, user_id: u.id, q: str(a.q, 20), module: str(a.m, 10),
      chosen: Array.isArray(a.a) ? a.a.slice(0, 20).map(Number) : [], ok: !!a.ok,
    }))));
  }
  return { ok: true, score };
}

async function setName(u: TgUser, b: Record<string, unknown>) {
  await must(db.from("users").update({ cert_name: str(b.name, 120) }).eq("id", u.id));
  return { ok: true };
}

async function admin() {
  const [users, reads, attempts, qstats, qwrong] = await Promise.all([
    fetchAll((f, t) => db.from("users").select("*").order("last_seen", { ascending: false }).range(f, t)),
    fetchAll((f, t) => db.from("lesson_reads").select("user_id,lesson_id").range(f, t)),
    fetchAll((f, t) => db.from("attempts").select("id,user_id,kind,score,right_count,total,created_at").order("created_at", { ascending: false }).range(f, t)),
    fetchAll((f, t) => db.from("question_stats").select("*").range(f, t)),
    fetchAll((f, t) => db.from("question_wrong_choices").select("*").range(f, t)),
  ]);
  const readsBy: Record<string, number> = {};
  for (const r of reads as { user_id: number }[]) readsBy[r.user_id] = (readsBy[r.user_id] ?? 0) + 1;
  const attBy: Record<string, { kind: string; score: number; created_at: string }[]> = {};
  for (const a of attempts as { user_id: number; kind: string; score: number; created_at: string }[]) (attBy[a.user_id] ??= []).push(a);
  return {
    pass: PASS,
    users: (users as Record<string, unknown>[]).map((u) => {
      const list = attBy[u.id as number] ?? [];
      return { ...u, reads: readsBy[u.id as number] ?? 0, attempts: list.length, ...bestOf(list) };
    }),
    recent: (attempts as unknown[]).slice(0, 50),
    questions: qstats,
    wrongChoices: qwrong,
  };
}

async function student(id: number) {
  const [user, reads, attempts, answers] = await Promise.all([
    must(db.from("users").select("*").eq("id", id).single()),
    must(db.from("lesson_reads").select("lesson_id,read_at").eq("user_id", id).order("read_at")),
    must(db.from("attempts").select("id,kind,score,right_count,total,created_at").eq("user_id", id).order("created_at", { ascending: false })),
    fetchAll((f, t) => db.from("answers").select("attempt_id,q,chosen,ok").eq("user_id", id).eq("ok", false).order("attempt_id").range(f, t)),
  ]);
  return { user, reads, attempts, wrong: answers };
}

// ---------- точка входа ----------
Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return json({ error: "POST only" }, 405);
  let body: Record<string, unknown>;
  try { body = await req.json(); } catch { return json({ error: "bad json" }, 400); }
  // Проверка связи: показывает, какие секреты заданы (сами значения не раскрывает).
  if (body.action === "ping") {
    let db_ok = false;
    try { await must(db.from("users").select("id").limit(1)); db_ok = true; } catch (e) { console.error(e); }
    return json({ ok: true, botToken: !!BOT_TOKEN, adminIds: ADMIN_IDS.length, password: ADMIN_PASSWORD.length >= 8, db: db_ok });
  }
  // Вход в статистику по паролю из обычного браузера.
  if (typeof body.password === "string" && (body.action === "admin" || body.action === "student")) {
    if (ADMIN_PASSWORD.length < 8) return json({ error: "На сервере не задан секрет ADMIN_PASSWORD (минимум 8 символов)" }, 403);
    if (!sameStr(body.password, ADMIN_PASSWORD)) {
      await new Promise((r) => setTimeout(r, 1500));
      return json({ error: "Неверный пароль" }, 403);
    }
    try {
      return json(body.action === "admin" ? await admin() : await student(Number(body.id)));
    } catch (e) {
      console.error(e);
      return json({ error: "Ошибка сервера", detail: String((e as { message?: string })?.message ?? e) }, 500);
    }
  }
  if (!BOT_TOKEN) return json({ error: "На сервере не задан секрет BOT_TOKEN" }, 500);
  const u = await verifyInitData(String(body.initData ?? ""), BOT_TOKEN);
  if (!u) return json({ error: "Не удалось подтвердить пользователя Telegram" }, 401);
  try {
    await touch(u);
    switch (body.action) {
      case "sync": return json(await sync(u));
      case "read": return json(await read(u, body));
      case "attempt": return json(await attempt(u, body));
      case "name": return json(await setName(u, body));
      case "admin":
        if (!isAdmin(u.id)) return json({ error: "not admin", id: u.id }, 403);
        return json(await admin());
      case "student":
        if (!isAdmin(u.id)) return json({ error: "not admin", id: u.id }, 403);
        return json(await student(Number(body.id)));
      default: return json({ error: "unknown action" }, 400);
    }
  } catch (e) {
    console.error(e);
    return json({ error: "Ошибка сервера", detail: String((e as { message?: string })?.message ?? e) }, 500);
  }
});
