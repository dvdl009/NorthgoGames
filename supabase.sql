-- Northgo Games leaderboard
-- Plak dit in Supabase: SQL Editor > New query > Run.

create table if not exists public.scores (
  id uuid primary key,
  secret text not null,
  name text not null check (char_length(name) between 1 and 24),
  levels int not null default 0 check (levels between 0 and 250),
  earned int not null default 0 check (earned >= 0),
  boss boolean not null default false,
  ch text,
  games jsonb not null default '{}'::jsonb,
  hidden boolean not null default false,
  updated_at timestamptz not null default now()
);

-- Niemand mag de tabel direct lezen of schrijven (het geheim blijft afgeschermd).
alter table public.scores enable row level security;
revoke all on public.scores from anon, authenticated;

-- Openbare ranglijst zonder het geheim en zonder verborgen spelers.
create or replace view public.leaderboard as
  select id, name, levels, earned, boss, ch, games, updated_at
  from public.scores
  where not hidden;
grant select on public.leaderboard to anon, authenticated;

-- Score opslaan: een speler kan alleen zijn eigen rij aanpassen (met zijn geheim).
create or replace function public.submit_score(
  p_id uuid, p_secret text, p_name text, p_levels int, p_earned int,
  p_boss boolean, p_ch text, p_games jsonb, p_hidden boolean
) returns void
language plpgsql security definer set search_path = public as $$
begin
  if char_length(coalesce(p_secret, '')) < 20 then
    raise exception 'ongeldig';
  end if;
  insert into scores (id, secret, name, levels, earned, boss, ch, games, hidden, updated_at)
  values (p_id, p_secret, left(coalesce(nullif(trim(p_name), ''), 'Speler'), 24),
          least(greatest(p_levels, 0), 100), greatest(p_earned, 0), p_boss,
          left(p_ch, 40), p_games, p_hidden, now())
  on conflict (id) do update set
    name = excluded.name, levels = excluded.levels, earned = excluded.earned,
    boss = excluded.boss, ch = excluded.ch, games = excluded.games,
    hidden = excluded.hidden, updated_at = now()
  where scores.secret = p_secret;
end $$;

revoke all on function public.submit_score from public;
grant execute on function public.submit_score to anon, authenticated;

-- =========================================================
-- Accounts: inloggen met gebruikersnaam + wachtwoord
-- (voortgang wordt per account in de database bewaard)
-- =========================================================
create extension if not exists pgcrypto with schema extensions;

create table if not exists ng_accounts (
  id uuid primary key default gen_random_uuid(),
  username text not null,
  pass text not null,
  token text not null,
  save jsonb,
  fails int not null default 0,
  locked_until timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create unique index if not exists ng_accounts_user on ng_accounts (lower(username));
create unique index if not exists ng_accounts_token on ng_accounts (token);
alter table ng_accounts add column if not exists is_admin boolean not null default false;
alter table ng_accounts enable row level security;
-- geen policies: de tabel is alleen bereikbaar via de functies hieronder
revoke all on ng_accounts from anon, authenticated;

create or replace function ng_register(p_user text, p_pass text)
returns json language plpgsql security definer set search_path = public, extensions as $$
declare t text;
begin
  if p_user !~ '^[A-Za-z0-9_.-]{3,20}$' then raise exception 'bad_username'; end if;
  if length(coalesce(p_pass,'')) < 6 or length(p_pass) > 72 then raise exception 'bad_password'; end if;
  if exists (select 1 from ng_accounts where lower(username) = lower(p_user)) then raise exception 'taken'; end if;
  t := encode(gen_random_bytes(24), 'hex');
  insert into ng_accounts (username, pass, token) values (p_user, crypt(p_pass, gen_salt('bf')), t);
  return json_build_object('token', t, 'username', p_user, 'save', null);
end $$;

create or replace function ng_login(p_user text, p_pass text)
returns json language plpgsql security definer set search_path = public, extensions as $$
declare a ng_accounts;
begin
  select * into a from ng_accounts where lower(username) = lower(p_user);
  if not found then return json_build_object('error', 'wrong'); end if;
  if a.locked_until is not null and a.locked_until > now() then return json_build_object('error', 'locked'); end if;
  if a.pass <> crypt(coalesce(p_pass,''), a.pass) then
    update ng_accounts set fails = fails + 1,
      locked_until = case when fails + 1 >= 8 then now() + interval '10 minutes' else null end,
      updated_at = now()
    where id = a.id;
    return json_build_object('error', 'wrong');
  end if;
  update ng_accounts set fails = 0, locked_until = null where id = a.id;
  return json_build_object('token', a.token, 'username', a.username, 'save', a.save, 'admin', a.is_admin);
end $$;

create or replace function ng_load(p_token text)
returns json language sql security definer set search_path = public as $$
  select json_build_object('username', username, 'save', save, 'admin', is_admin) from ng_accounts where token = p_token;
$$;

create or replace function ng_save(p_token text, p_save jsonb)
returns boolean language plpgsql security definer set search_path = public as $$
begin
  if octet_length(p_save::text) > 60000 then raise exception 'too_big'; end if;
  update ng_accounts set save = p_save, updated_at = now() where token = p_token;
  return found;
end $$;

revoke all on function ng_register(text,text), ng_login(text,text), ng_load(text), ng_save(text,jsonb) from public;
grant execute on function ng_register(text,text), ng_login(text,text), ng_load(text), ng_save(text,jsonb) to anon, authenticated;

-- Een admin-account maak je los aan in de SQL Editor (zet het wachtwoord NIET in deze repo):
-- insert into ng_accounts (username, pass, token, is_admin)
-- values ('NAAM', extensions.crypt('WACHTWOORD', extensions.gen_salt('bf')), encode(extensions.gen_random_bytes(24), 'hex'), true)
-- on conflict ((lower(username))) do update set pass = excluded.pass, is_admin = true;
