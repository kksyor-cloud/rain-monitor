// collect-wind — Supabase Edge Function
// post-safe.com 에 로그인해서 L1(site_id) 풍속을 한 번 조회하고 crane_wind 에 저장한다.
// pg_cron 이 1분마다 이 함수를 호출한다. 세션 쿠키는 재사용하고, 만료(401)되면 다시 로그인한다.
//
// 필요한 환경변수(Supabase > Edge Functions > collect-wind > Secrets):
//   POSTSAFE_USER   : post-safe.com 조회 전용 계정 아이디
//   POSTSAFE_PASS   : 그 계정 비밀번호
//   POSTSAFE_SITE_ID: 조회할 site_id (기본 pw009 = L1)
//   CRON_SECRET     : 아무 긴 임의 문자열. cron 이 이 값을 헤더로 보내야 함
//   (SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY 는 Supabase 가 자동 주입)

import { createClient } from "jsr:@supabase/supabase-js@2";

const BASE = "https://post-safe.com";
const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

// 응답의 Set-Cookie 를 모두 모아 "name=value; name2=value2" 쿠키 문자열로 합친다
function mergeCookies(jar: string | null, res: Response): string | null {
  const map = new Map<string, string>();
  for (const kv of (jar ?? "").split(/;\s*/)) {
    const i = kv.indexOf("=");
    if (i > 0) map.set(kv.slice(0, i), kv.slice(i + 1));
  }
  // deno-lint-ignore no-explicit-any
  const list: string[] = (res.headers as any).getSetCookie?.() ?? [];
  for (const sc of list) {
    const first = sc.split(";")[0];
    const i = first.indexOf("=");
    if (i <= 0) continue;
    const name = first.slice(0, i), val = first.slice(i + 1);
    if (!val || val === "deleted") map.delete(name); else map.set(name, val);
  }
  return map.size ? [...map].map(([k, v]) => `${k}=${v}`).join("; ") : null;
}
const cookieNames = (jar: string | null) =>
  (jar ?? "").split(/;\s*/).map((kv) => kv.split("=")[0]).filter(Boolean);

function looksAuthed(txt: string): boolean {
  try {
    const j = JSON.parse(txt);
    return typeof j.current_speed !== "undefined";
  } catch {
    return false;
  }
}

Deno.serve(async (req) => {
  // --- 1. cron 공유 비밀 확인 (아무나 호출 못 하게) ---
  const cronSecret = Deno.env.get("CRON_SECRET");
  if (cronSecret && req.headers.get("x-cron-secret") !== cronSecret) {
    return json({ ok: false, reason: "forbidden" }, 403);
  }

  const sbUrl = Deno.env.get("SUPABASE_URL")!;
  const sbKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
  const sb = createClient(sbUrl, sbKey, { auth: { persistSession: false } });

  const user = Deno.env.get("POSTSAFE_USER");
  const pass = Deno.env.get("POSTSAFE_PASS");
  const siteId = Deno.env.get("POSTSAFE_SITE_ID") ?? "pw009";
  // 배포 확인용: 비밀이 들어왔는지 boolean 만 로그 (값은 절대 찍지 않음)
  console.log("secrets present:", { user: !!user, pass: !!pass, cron: !!cronSecret });
  if (!user || !pass) return json({ ok: false, reason: "missing POSTSAFE_USER/PASS" }, 200);

  const apiUrl = `${BASE}/tower_wind/api/api_realtime_simple.php?site_id=${encodeURIComponent(siteId)}`;
  const now = new Date();

  // --- 2. 저장된 세션/상태 불러오기 ---
  const { data: state } = await sb
    .from("wind_collector_state").select("*").eq("id", 1).maybeSingle();
  let cookie: string | null = state?.cookie ?? null;

  async function fetchApi(ck: string | null) {
    return await fetch(apiUrl, {
      headers: { "User-Agent": UA, "Accept": "application/json", ...(ck ? { cookie: ck } : {}) },
      redirect: "manual",
    });
  }

  // post-safe 로그인: GET / 로 PHPSESSID+csrf 획득 → POST /auth/login.php
  // 진단 정보 (비밀값은 절대 넣지 않음)
  const diag: Record<string, unknown> = {};

  async function login(): Promise<string> {
    const r1 = await fetch(BASE + "/", { headers: { "User-Agent": UA }, redirect: "manual" });
    let jar = mergeCookies(null, r1);
    const html = await r1.text();
    const csrf = /name="csrf"\s+value="([^"]+)"/.exec(html)?.[1]
      ?? /value="([^"]+)"\s+name="csrf"/.exec(html)?.[1];
    diag.get_status = r1.status;
    diag.csrf_found = !!csrf;
    if (!csrf) throw new Error("csrf token not found on login page");
    if (!jar) throw new Error("no session cookie on GET /");

    const form = new URLSearchParams({ csrf, next: "", username: user!, password: pass! });
    const r2 = await fetch(BASE + "/auth/login.php", {
      method: "POST",
      headers: {
        "User-Agent": UA,
        "Content-Type": "application/x-www-form-urlencoded",
        "cookie": jar,
        "Origin": BASE,
        "Referer": BASE + "/",
      },
      body: form.toString(),
      redirect: "manual",
    });
    jar = mergeCookies(jar, r2);
    const loc = r2.headers.get("location") ?? "";
    diag.login_status = r2.status;
    diag.login_location = loc.replace(/^https?:\/\/[^/]+/, "").slice(0, 60);
    const body2 = await r2.text();
    if (r2.status === 200) diag.login_body_hint = body2.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").match(/[^ ]*(오류|실패|일치|잘못|error|invalid)[^ ]*/i)?.[0] ?? null;
    // 로그인 후 이동하는 페이지까지 한 번 따라가서 쿠키를 마저 받는다
    // 로그인 후 리다이렉트를 끝까지 따라가고, 풍속 화면(/tower_wind/)도 한 번 연다
    const hops: string[] = [];
    let next = loc ? new URL(loc, BASE).toString() : BASE + "/tower_wind/";
    for (let k = 0; k < 6 && next; k++) {
      const r = await fetch(next, { headers: { "User-Agent": UA, cookie: jar! }, redirect: "manual" });
      jar = mergeCookies(jar, r);
      const l = r.headers.get("location");
      hops.push(`${r.status} ${new URL(next).pathname}`);
      if (l) { await r.body?.cancel(); next = new URL(l, next).toString(); continue; }
      const html = await r.text();
      diag.final_title = /<title>([^<]{0,60})/i.exec(html)?.[1] ?? null;
      diag.final_has_login_form = /name="password"/.test(html);
      if (!new URL(next).pathname.startsWith("/tower_wind/")) { next = BASE + "/tower_wind/"; continue; }
      break;
    }
    diag.hops = hops;
    diag.cookie_names = cookieNames(jar);
    return jar!;
  }

  async function bumpFail(reason: string) {
    const fails = (state?.fail_count ?? 0) + 1;
    const patch: Record<string, unknown> = {
      id: 1, fail_count: fails, updated_at: now.toISOString(),
    };
    // 3회 연속 실패하면 30분 쉬었다가 다시 시도 (계정 잠금 방지)
    if (fails >= 3) patch.next_login_after = new Date(now.getTime() + 30 * 60_000).toISOString();
    await sb.from("wind_collector_state").upsert(patch);
    console.error("collect-wind fail:", reason, "count:", fails);
  }

  // --- 3. 먼저 기존 쿠키로 조회 시도 ---
  let resp = cookie ? await fetchApi(cookie) : null;
  let txt = resp ? await resp.text() : "";

  const needLogin = !cookie || resp!.status === 401 || !looksAuthed(txt);
  if (needLogin) {
    // 로그인 백오프 확인
    const blocked = state?.next_login_after && new Date(state.next_login_after) > now;
    if (blocked) return json({ ok: false, reason: `login backoff until ${state!.next_login_after}` }, 200);

    try {
      cookie = await login();
    } catch (e) {
      await bumpFail("login error: " + (e as Error).message);
      return json({ ok: false, reason: "login failed" }, 200);
    }
    resp = await fetchApi(cookie);
    txt = await resp.text();
    if (resp.status === 401 || !looksAuthed(txt)) {
      diag.api_status = resp.status;
      diag.api_hint = txt.slice(0, 40);
      await bumpFail("api not authed after login (status " + resp.status + ")");
      console.error("diag", JSON.stringify(diag));
      return json({ ok: false, reason: "auth failed after login", diag }, 200);
    }
    // 성공: 쿠키 저장, 실패 카운트 초기화
    await sb.from("wind_collector_state").upsert({
      id: 1, cookie, fail_count: 0, next_login_after: null, updated_at: now.toISOString(),
    });
  }

  // --- 4. 파싱 & 저장 ---
  let j: { current_speed?: string; avg_speed?: string; connected?: boolean; sim?: boolean; raw_time?: string };
  try { j = JSON.parse(txt); } catch { return json({ ok: false, reason: "bad json" }, 200); }

  // raw_time 은 타임존 없는 KST → +09:00 로 해석
  const rawTs = j.raw_time
    ? new Date(j.raw_time.trim().replace(" ", "T") + "+09:00").toISOString()
    : null;

  const row = {
    site_id: siteId,
    current_speed: j.current_speed != null ? Number(j.current_speed) : null,
    avg_speed: j.avg_speed != null ? Number(j.avg_speed) : null,
    connected: !!j.connected,
    sim: !!j.sim,
    raw_ts: rawTs,
    fetched_at: now.toISOString(),
  };

  // 같은 (site_id, raw_ts) 중복은 무시 → 센서가 멈춰 같은 시각을 반복해도 쌓이지 않음
  const { error } = rawTs
    ? await sb.from("crane_wind").upsert(row, { onConflict: "site_id,raw_ts", ignoreDuplicates: true })
    : await sb.from("crane_wind").insert(row);
  if (error) return json({ ok: false, reason: "db: " + error.message }, 200);

  return json({
    ok: true, site_id: siteId,
    current_speed: row.current_speed, avg_speed: row.avg_speed,
    connected: row.connected, sim: row.sim, raw_ts: rawTs,
  }, 200);
});
