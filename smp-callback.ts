// Supabase Edge Function: quick-responder  (satu fungsi, tiga tugas)
//  1) callback pembayaran QRIS dari SMP        -> body berisi "us_username"
//  2) callback laporan transaksi H2H dari SMP  -> body berisi "ref_id"
//  3) aksi dari web (pembeli/admin)            -> body berisi "action" + header Authorization (JWT pengguna)
//
// Secrets (Edge Functions -> Secrets):
//   SMP_CALLBACK_KEY  kunci rahasia di URL callback          (sudah ada)
//   SMP_USERNAME      username akun SMP untuk QRIS           (sudah ada)
//   SMP_MEMBER_ID     ID H2H (memberID) dari Pengaturan H2H   -- hanya bila TANPA perantara
//   SMP_PIN           PIN H2H                                 -- hanya bila TANPA perantara
//   SMP_PASSWORD      password H2H                            -- hanya bila TANPA perantara
//   SMP_RELAY_URL     alamat server perantara ber-IP tetap, mis. http://1.2.3.4:8787  (lihat smp-relay.js)
//   SMP_RELAY_SECRET  kunci rahasia perantara (sama dengan RELAY_SECRET di server perantara)
//   -- opsional --
//   SMP_METHOD        json | form | get   (kunci metode kirim; kosong = coba otomatis)
//   SMP_TRX_URL       alamat transaksi (bawaan: https://v2.solusimediapulsa.com/api/h2h/trx)
//   SMP_IPS           daftar IP SMP dipisah koma; bila diisi, callback laporan dari IP lain ditolak
import { createClient } from "npm:@supabase/supabase-js@2.45.4";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (b: unknown, s = 200) =>
  new Response(JSON.stringify(b), { status: s, headers: { "Content-Type": "application/json", ...CORS } });

// perbandingan waktu-tetap supaya kunci tidak bisa ditebak lewat selisih waktu
function same(a: string, b: string) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
// sidik jari (SHA-256, 12 karakter pertama) supaya kunci bisa dibandingkan tanpa dibuka
const fp = async (t: string) =>
  [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t)))]
    .map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 12);

function keyOk(req: Request) {
  const secret = Deno.env.get("SMP_CALLBACK_KEY") ?? "";
  const key = new URL(req.url).searchParams.get("key") ?? "";
  return { ok: secret.length >= 16 && same(key, secret), key, secret };
}

// ---------------------------------------------------------------- kirim pesanan ke SMP
type Res = { http: number; text: string; json: any; via: string };

// SMP hanya menerima IP terdaftar; Supabase tidak punya IP tetap -> lewat server perantara (smp-relay.js)
async function callViaRelay(base: string, ref: string, product: string, dest: string): Promise<Res> {
  const body = JSON.stringify({ product, dest, refID: ref });
  const ts = String(Math.floor(Date.now() / 1000));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(Deno.env.get("SMP_RELAY_SECRET") ?? ""), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(ts + "." + body));
  const sig = [...new Uint8Array(sigBuf)].map((b) => b.toString(16).padStart(2, "0")).join("");
  // alamat berakhiran .php (perantara di shared hosting) dipakai apa adanya; selain itu ditambah /trx (perantara Node.js)
  const target = /\.php(\?.*)?$/i.test(base) ? base : base.replace(/\/+$/, "") + "/trx";
  const r = await fetch(target, {
    method: "POST", headers: { "Content-Type": "application/json", "x-ts": ts, "x-sig": sig }, body, signal: AbortSignal.timeout(32000),
  });
  const rt = await r.text();
  let rj: any = null;
  try { rj = JSON.parse(rt); } catch { /* bukan JSON */ }
  if (!rj || typeof rj.text !== "string") {      // perantara menolak (kunci salah, dsb): bukan balasan SMP -> jangan dianggap gagal
    console.log("perantara menolak | http", r.status, "|", rt.slice(0, 160).replace(/\s+/g, " "));
    throw new Error("perantara: " + (rj?.error ?? "http " + r.status));
  }
  let j: any = null;
  try { j = JSON.parse(rj.text); } catch { /* bukan JSON */ }
  console.log("SMP via perantara | metode:", rj.via, "| http", rj.http, "| balasan:", rj.text.slice(0, 200).replace(/\s+/g, " "));
  return { http: rj.http, text: rj.text, json: j, via: "relay:" + rj.via };
}

async function callSmp(ref: string, product: string, dest: string): Promise<Res> {
  const relay = Deno.env.get("SMP_RELAY_URL");
  if (relay) return await callViaRelay(relay, ref, product, dest);
  const p: Record<string, string> = {
    memberID: Deno.env.get("SMP_MEMBER_ID") ?? "",
    pin: Deno.env.get("SMP_PIN") ?? "",
    password: Deno.env.get("SMP_PASSWORD") ?? "",
    product, dest, refID: ref,
  };
  console.log("SMP secrets terisi? memberID:", p.memberID.length, "huruf | pin:", p.pin.length, "| password:", p.password.length);
  const url = Deno.env.get("SMP_TRX_URL") ?? "https://v2.solusimediapulsa.com/api/h2h/trx";
  const sig = () => AbortSignal.timeout(25000);
  const qs = new URLSearchParams(p).toString();
  const tries: [string, () => Promise<Response>][] = [
    ["json", () => fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(p), signal: sig() })],
    ["form", () => fetch(url, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: qs, signal: sig() })],
    ["get", () => fetch(url + "?" + qs, { signal: sig() })],
  ];
  const only = (Deno.env.get("SMP_METHOD") ?? "").toLowerCase();
  let last: Res | null = null;
  for (const [via, go] of tries) {
    if (only && only !== via) continue;
    const r = await go();
    const text = await r.text();
    let j: any = null;
    try { j = JSON.parse(text); } catch { /* bukan JSON */ }
    last = { http: r.status, text, json: j, via };
    const incomplete = j && /parameter.*(tidak lengkap|tidak ditemukan)|memberid|id mitra/i.test(String(j.message ?? ""));
    if (j && !incomplete) break; // balasan jelas (sukses/gagal/proses)
    // pesan "parameter ... tidak lengkap/ditemukan" berarti format kirim belum cocok -> coba cara berikutnya (aman: refID sama)
  }
  console.log("SMP metode:", last?.via, "| http", last?.http, "| balasan:", String(last?.text).slice(0, 200).replace(/\s+/g, " "));
  return last!;
}

// sukses / gagal / proses. Yang tidak jelas SELALU "proses" (tidak ada refund & tidak ada klaim sukses palsu)
function classify(r: Res | null) {
  const j = r?.json;
  const msg = String(j?.message ?? r?.text ?? "Balasan kosong").replace(/\s+/g, " ").slice(0, 300);
  if (!j || typeof j !== "object") return { status: "proses", msg, sn: null as string | null, trid: null as string | null };
  const st = String(j.status ?? "").toLowerCase();
  const sn = j.sn ? String(j.sn) : (/\bSN[:\s]+([A-Za-z0-9._\/-]+)/i.exec(msg)?.[1] ?? null);
  const trid = j.tr_id != null ? String(j.tr_id) : null;
  const pending = ["pending", "proses", "process", "processing", "menunggu", "waiting"].includes(st) ||
    /sedang diproses|menunggu|pending/i.test(msg);
  if (["sukses", "success", "berhasil", "ok"].includes(st) && !/gagal/i.test(msg)) return { status: "sukses", msg, sn, trid };
  if (["gagal", "failed", "fail"].includes(st)) return { status: "gagal", msg, sn: null, trid };
  if (pending) return { status: "proses", msg, sn: null, trid };
  if (st === "error") return { status: "gagal", msg, sn: null, trid };   // permintaan ditolak SMP -> dana dikembalikan
  // penolakan bawaan dokumentasi SMP (tanpa status yang jelas): pesanan tidak pernah diterima -> aman dikembalikan
  if (/parameter|autentikasi gagal|signature|akun h2h tidak aktif|tidak tersedia|saldo tidak cukup|bayar inquiry|id mitra|memberid/i.test(msg)) return { status: "gagal", msg, sn: null, trid };
  return { status: "proses", msg, sn: null, trid };
}

async function fulfill(sb: any, id: string) {
  const { data: o, error } = await sb.rpc("service_order_claim", { p_id: id });
  if (error || !o || !o.id) return { status: "proses", detail: error?.message ?? "sedang diproses atau menunggu giliran" };
  let r: Res;
  try { r = await callSmp(o.id, o.scode, o.target); }
  catch (e) { console.log("SMP tidak terjangkau:", String(e)); return { status: "proses", detail: "SMP tidak terjangkau, akan dicek ulang" }; }
  const c = classify(r);
  const { data, error: e2 } = await sb.rpc("service_order_result", {
    p_id: o.id, p_status: c.status, p_sn: c.sn, p_msg: c.msg, p_trid: c.trid,
  });
  if (e2) { console.log("gagal mencatat hasil:", e2.message); return { status: "proses", detail: "gagal mencatat hasil" }; }
  console.log("pesanan", o.id, "->", data, "|", c.msg);
  return { status: data, detail: c.msg };
}

// ---------------------------------------------------------------- 3) aksi dari web
async function userAction(req: Request, body: any, sb: any) {
  const token = (req.headers.get("Authorization") ?? "").replace(/^Bearer\s+/i, "");
  const { data: ud } = await sb.auth.getUser(token);
  const uid = ud?.user?.id;
  if (!uid) return json({ error: "Belum login" }, 401);
  const { data: prof, error: pe } = await sb.from("profiles").select("is_admin,blocked").eq("id", uid).single();
  if (!prof || prof.blocked) {
    console.log("aksi ditolak: profil tidak terbaca atau diblokir |", pe?.message ?? "diblokir");
    return json({ error: "Akun tidak aktif", detail: pe?.message ?? null }, 403);
  }
  const id = String(body.order_id ?? "").slice(0, 32);
  const { data: o, error: oe } = await sb.from("orders").select("id,user_id,kind,status").eq("id", id).single();
  if (!o || o.kind !== "layanan") {
    console.log("aksi ditolak: pesanan tidak terbaca |", id, oe?.message ?? "bukan layanan");
    return json({ error: "Pesanan tidak ditemukan", detail: oe?.message ?? null }, 404);
  }
  if (o.user_id !== uid && !prof.is_admin) return json({ error: "Bukan pesanan Anda" }, 403);

  if (body.action === "fulfill" || body.action === "status") {
    if (o.status !== "paid") return json({ status: "final:" + o.status });
    return json(await fulfill(sb, id));
  }
  if (body.action === "resolve") {           // admin: selesaikan manual pesanan yang macet
    if (!prof.is_admin) return json({ error: "Khusus admin" }, 403);
    const st = body.status === "sukses" ? "sukses" : body.status === "gagal" ? "gagal" : "";
    if (!st) return json({ error: "Status tidak valid" }, 400);
    const { data } = await sb.rpc("service_order_result", {
      p_id: id, p_status: st, p_sn: body.sn ? String(body.sn).slice(0, 80) : null,
      p_msg: "Diselesaikan manual oleh admin", p_trid: null,
    });
    return json({ status: data });
  }
  return json({ error: "Aksi tidak dikenal" }, 400);
}

// ---------------------------------------------------------------- 2) laporan transaksi H2H
async function h2hReport(req: Request, body: any, sb: any) {
  if (!keyOk(req).ok) return json({ message: "Unauthorized" }, 401);
  const ips = (Deno.env.get("SMP_IPS") ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  if (ips.length) {
    const ip = (req.headers.get("cf-connecting-ip") ?? req.headers.get("x-real-ip") ?? (req.headers.get("x-forwarded-for") ?? "").split(",")[0]).trim();
    if (!ips.includes(ip)) { console.log("DITOLAK: IP tidak dikenal", ip); return json({ message: "Unauthorized" }, 401); }
  }
  const ref = String(body.ref_id ?? "").slice(0, 32);
  const st = String(body.status ?? "").toLowerCase();
  const status = ["sukses", "success", "berhasil"].includes(st) ? "sukses" : ["gagal", "failed", "fail"].includes(st) ? "gagal" : "proses";
  const { data, error } = await sb.rpc("service_order_result", {
    p_id: ref, p_status: status, p_sn: body.sn ? String(body.sn).slice(0, 80) : null,
    p_msg: String(body.message ?? "").replace(/\s+/g, " ").slice(0, 300),
    p_trid: body.tr_id != null ? String(body.tr_id) : null,
  });
  console.log("laporan H2H", ref, status, "->", error ? error.message : data);
  if (error) return json({ status: "error" }, 500);
  return json({ status: "ok", hasil: data });
}

// ---------------------------------------------------------------- 1) pembayaran QRIS
async function qrisCallback(req: Request, body: any, sb: any) {
  const k = keyOk(req);
  if (!k.ok) {
    console.log("DITOLAK: kunci salah. sidik jari kunci dari SMP =", await fp(k.key), "| sidik jari SMP_CALLBACK_KEY =", await fp(k.secret), "| panjang:", k.key.length, "vs", k.secret.length);
    return json({ message: "Unauthorized" }, 401);
  }
  if (String(body?.us_username ?? "") !== (Deno.env.get("SMP_USERNAME") ?? "")) {
    console.log("DITOLAK: username beda. dari SMP =", JSON.stringify(body?.us_username), "| SMP_USERNAME =", JSON.stringify(Deno.env.get("SMP_USERNAME")));
    return json({ responseCode: "4015200", responseMessage: "Username invalid" }, 401);
  }
  const rrn = String(body?.rrn ?? "").trim();
  const value = Number(body?.amount?.value);
  if (!rrn || rrn.length > 64 || !Number.isFinite(value) || value <= 0)
    return json({ responseCode: "4005200", responseMessage: "Bad request" }, 400);
  // nominal harus bilangan rupiah bulat (mis. "25347.00")
  if (Math.abs(value - Math.round(value)) > 0.001)
    return json({ responseCode: "2005200", responseMessage: "Request has been processed successfully" });

  const { data, error } = await sb.rpc("process_smp_callback", {
    p_rrn: rrn, p_amount: Math.round(value),
    p_issuer: String(body?.issuer ?? ""), p_payer: String(body?.PayerName ?? ""), p_raw: body,
  });
  console.log("callback diterima: rrn =", rrn, "| nominal =", value, "| hasil =", error ? error.message : data);
  if (error) return json({ responseCode: "5005200", responseMessage: "Server error" }, 500); // SMP akan kirim ulang
  if (data === "duplicate") return json({ responseCode: "2005201", responseMessage: "RRN already processed" });

  if (typeof data === "string" && data.startsWith("svc:")) {      // pesanan layanan lunas -> kirim ke SMP
    const job = fulfill(sb, data.slice(4));
    // @ts-ignore EdgeRuntime tersedia di Supabase Edge
    if (typeof EdgeRuntime !== "undefined") EdgeRuntime.waitUntil(job); else await job;
  }
  return json({ responseCode: "2005200", responseMessage: "Request has been processed successfully" });
}

// ---------------------------------------------------------------- pintu masuk
Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return json({ responseCode: "4055200", responseMessage: "Method not allowed" }, 405);
  let body: any;
  try { body = await req.json(); } catch { return json({ responseCode: "4005200", responseMessage: "Invalid JSON" }, 400); }

  const sb = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  if (body && typeof body.action === "string") return await userAction(req, body, sb);
  if (body && body.ref_id !== undefined) return await h2hReport(req, body, sb);
  return await qrisCallback(req, body, sb);
});
