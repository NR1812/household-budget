-- Optional sync for the household budget app. Run once in the Supabase SQL editor; safe to run again.
-- The budget is encrypted in the browser, so the server only holds ciphertext.
-- Payments sent by a phone are readable here until one of the home's devices collects them, then they are deleted.
-- Tables are closed to API users. All access goes through the functions below, each of which needs a secret.

create table if not exists public.hb_home (
  id text primary key,            -- sha256 of the home's auth secret
  pay_id text not null unique,    -- sha256 of the pay-only token kept in the phone automation
  ver bigint not null default 1,
  blob text not null check (length(blob) <= 3000000),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists public.hb_inbox (
  id uuid primary key default gen_random_uuid(),
  home_id text not null references public.hb_home(id) on delete cascade,
  at timestamptz not null default now(),
  amount text not null default '',
  merchant text not null default '',
  card text not null default '',
  body text not null default ''
);
create index if not exists hb_inbox_home on public.hb_inbox(home_id, at);
alter table public.hb_home enable row level security;
alter table public.hb_inbox enable row level security;
revoke all on public.hb_home, public.hb_inbox from public, anon, authenticated;

create or replace function public.hb_hash(s text) returns text
language sql immutable set search_path = '' as
$$ select encode(sha256(convert_to(s, 'UTF8')), 'hex') $$;

create or replace function public.hb_create(p_auth text, p_pay text, p_blob text) returns jsonb
language plpgsql security definer set search_path = '' as $$
begin
  if p_auth !~ '^[0-9a-f]{64}$' or p_pay !~ '^[0-9a-f]{32}$' then raise exception 'bad secret'; end if;
  -- Anyone can open a home, so cap how fast the free database can be filled.
  if (select count(*) from public.hb_home where created_at > now() - interval '1 day') >= 200 then
    raise exception 'too many new homes today';
  end if;
  insert into public.hb_home(id, pay_id, blob) values (public.hb_hash(p_auth), public.hb_hash(p_pay), p_blob);
  return jsonb_build_object('ver', 1);
end $$;

-- Returns null when the home does not exist.
create or replace function public.hb_pull(p_auth text) returns jsonb
language sql security definer set search_path = '' as $$
  select jsonb_build_object('ver', h.ver, 'blob', h.blob, 'inbox', coalesce((
    select jsonb_agg(to_jsonb(i) - 'home_id' order by i.at)
    from (select * from public.hb_inbox where home_id = h.id order by at limit 500) i), '[]'::jsonb))
  from public.hb_home h where h.id = public.hb_hash(p_auth)
$$;

-- Saves only if nobody saved since p_ver. Collected payments are deleted in the same transaction.
create or replace function public.hb_push(p_auth text, p_ver bigint, p_blob text, p_ack uuid[]) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_id text := public.hb_hash(p_auth); v_ver bigint;
begin
  update public.hb_home set blob = p_blob, ver = ver + 1, updated_at = now()
    where id = v_id and ver = p_ver returning ver into v_ver;
  if v_ver is null then return jsonb_build_object('ok', false); end if;
  delete from public.hb_inbox where home_id = v_id and id = any(p_ack);
  return jsonb_build_object('ok', true, 'ver', v_ver);
end $$;

create or replace function public.hb_delete(p_auth text) returns void
language sql security definer set search_path = '' as
$$ delete from public.hb_home where id = public.hb_hash(p_auth) $$;

-- iPhone: JSON {"t","amount","merchant","card"}. The token can only add payments, never read anything.
create or replace function public.hb_pay(t text, amount text default '', merchant text default '', card text default '', body text default '')
returns text language plpgsql security definer set search_path = '' as $$
declare v_id text;
begin
  select id into v_id from public.hb_home where pay_id = public.hb_hash(trim(t)) for share;
  if v_id is null then raise exception 'unknown token'; end if;
  if (select count(*) from public.hb_inbox where home_id = v_id) >= 1000 then raise exception 'inbox full'; end if;
  insert into public.hb_inbox(home_id, amount, merchant, card, body)
  values (v_id, left(coalesce(amount, ''), 60), left(coalesce(merchant, ''), 200), left(coalesce(card, ''), 80), left(coalesce(body, ''), 500));
  return 'ok';
end $$;

-- Android: plain text, so quotes in a shop name cannot break it. Line 1 token, line 2 title, the rest is the notification.
create or replace function public.hb_pay_text(text) returns text
language sql security definer set search_path = '' as $$
  select public.hb_pay(split_part(x, E'\n', 1), '', split_part(x, E'\n', 2), '',
    substr(x, length(split_part(x, E'\n', 1)) + length(split_part(x, E'\n', 2)) + 3))
  from (select replace($1, E'\r', '') as x) q
$$;

revoke all on function public.hb_hash(text), public.hb_create(text,text,text), public.hb_pull(text), public.hb_push(text,bigint,text,uuid[]),
  public.hb_delete(text), public.hb_pay(text,text,text,text,text), public.hb_pay_text(text) from public, anon, authenticated;
grant execute on function public.hb_create(text,text,text), public.hb_pull(text), public.hb_push(text,bigint,text,uuid[]),
  public.hb_delete(text), public.hb_pay(text,text,text,text,text), public.hb_pay_text(text) to anon;
