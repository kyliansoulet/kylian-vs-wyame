-- A coller dans Supabase > SQL Editor, puis "Run"
create extension if not exists pgcrypto with schema extensions;

create table if not exists pins (
  who text primary key check (who in ('kylian','william')),
  hash text not null,
  fails int not null default 0,
  locked_until timestamptz
);
create table if not exists sessions (
  token uuid primary key default gen_random_uuid(),
  who text not null,
  created_at timestamptz not null default now()
);
create table if not exists events (
  id bigserial primary key,
  target text not null,
  by_who text not null,
  amount int not null,
  reason text not null default '',
  at timestamptz not null default now()
);

-- personne n'ecrit directement dans les tables, tout passe par les fonctions
alter table pins enable row level security;
alter table sessions enable row level security;
alter table events enable row level security;
drop policy if exists "lecture events" on events;
create policy "lecture events" on events for select to anon, authenticated using (true);
grant select on events to anon, authenticated;

create or replace function kw_pins_status() returns json
language sql security definer set search_path = public as $$
  select json_build_object(
    'kylian', exists(select 1 from pins where who = 'kylian'),
    'william', exists(select 1 from pins where who = 'william'));
$$;

create or replace function kw_create_pin(p_who text, p_pin text) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare t uuid;
begin
  if p_who not in ('kylian','william') or p_pin !~ '^\d{4}$' then raise exception 'invalide'; end if;
  insert into pins(who, hash) values (p_who, crypt(p_pin, gen_salt('bf'))) on conflict do nothing;
  if not found then raise exception 'existe'; end if;
  insert into sessions(who) values (p_who) returning token into t;
  return t;
end $$;

create or replace function kw_login(p_who text, p_pin text) returns uuid
language plpgsql security definer set search_path = public, extensions as $$
declare r pins; t uuid;
begin
  select * into r from pins where who = p_who for update;
  if not found then raise exception 'absent'; end if;
  if r.locked_until is not null and r.locked_until > now() then raise exception 'bloque'; end if;
  if r.hash = crypt(p_pin, r.hash) then
    update pins set fails = 0, locked_until = null where who = p_who;
    insert into sessions(who) values (p_who) returning token into t;
    return t;
  end if;
  -- 5 mauvais codes = 30 secondes d'attente
  update pins set
    fails = case when r.fails + 1 >= 5 then 0 else r.fails + 1 end,
    locked_until = case when r.fails + 1 >= 5 then now() + interval '30 seconds' else null end
  where who = p_who;
  return null;
end $$;

create or replace function kw_add_event(p_token uuid, p_amount int, p_reason text) returns bigint
language plpgsql security definer set search_path = public as $$
declare w text; new_id bigint;
begin
  select who into w from sessions where token = p_token;
  if w is null then raise exception 'session'; end if;
  if p_amount = 0 or abs(p_amount) > 100 then raise exception 'montant'; end if;
  -- la regle : on ne touche qu'aux points de l'autre
  insert into events(target, by_who, amount, reason)
  values (case w when 'kylian' then 'william' else 'kylian' end, w, p_amount, left(coalesce(trim(p_reason), ''), 80))
  returning id into new_id;
  return new_id;
end $$;

create or replace function kw_undo_event(p_token uuid, p_id bigint) returns void
language plpgsql security definer set search_path = public as $$
declare w text;
begin
  select who into w from sessions where token = p_token;
  if w is null then raise exception 'session'; end if;
  delete from events where id = p_id and by_who = w and at > now() - interval '10 minutes';
  if not found then raise exception 'trop tard'; end if;
end $$;

grant execute on function kw_pins_status(), kw_create_pin(text,text), kw_login(text,text),
  kw_add_event(uuid,int,text), kw_undo_event(uuid,bigint) to anon, authenticated;
