-- Northgo Games leaderboard
-- Plak dit in Supabase: SQL Editor > New query > Run.

create table if not exists public.scores (
  id uuid primary key,
  secret text not null,
  name text not null check (char_length(name) between 1 and 24),
  levels int not null default 0 check (levels between 0 and 100),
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
