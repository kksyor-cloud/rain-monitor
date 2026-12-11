-- ============================================================
-- 풍속 기간별 집계 함수 (기록 화면용)
-- Supabase > SQL Editor 에 붙여넣고 Run (한 번만)
-- ============================================================
create or replace function public.wind_buckets(p_unit text, p_from timestamptz, p_to timestamptz)
returns table (
  bucket      timestamptz,   -- 구간 시작 (한국 시간 기준)
  n_min       int,           -- 측정 분 수
  gust_max    numeric,       -- 순간풍속 최대
  gust_avg    numeric,       -- 순간풍속 평균
  avg_max     numeric,       -- 10분 평균 최대
  avg_avg     numeric,       -- 10분 평균 평균
  over10_min  int,           -- 순간풍속 10 m/s 이상 분 수
  over15_min  int            -- 순간풍속 15 m/s 초과 분 수
)
language sql
stable
as $$
  select
    date_trunc(p_unit, raw_ts at time zone 'Asia/Seoul') at time zone 'Asia/Seoul' as bucket,
    count(*)::int,
    max(current_speed),
    round(avg(current_speed), 2),
    max(avg_speed),
    round(avg(avg_speed), 2),
    count(*) filter (where current_speed >= 10)::int,
    count(*) filter (where current_speed > 15)::int
  from public.crane_wind
  where sim = false
    and connected = true
    and raw_ts >= p_from and raw_ts < p_to
  group by 1
  order by 1;
$$;

grant execute on function public.wind_buckets(text, timestamptz, timestamptz) to anon, authenticated;

-- 확인 (최근 1일 시간별)
-- select * from public.wind_buckets('hour', now() - interval '1 day', now());
