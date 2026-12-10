-- =====================================================================
--  PalombeLive — base de données Supabase
--  À coller en entier dans Supabase → SQL Editor → New query → Run.
--  Le script peut être relancé sans risque (il ne détruit aucune donnée).
-- =====================================================================

create extension if not exists pgcrypto;

-- ---------------------------------------------------------------------
-- 1. PROFILS (un par compte, invité ou Google)
-- ---------------------------------------------------------------------
create table if not exists public.profiles (
  id          uuid primary key references auth.users(id) on delete cascade,
  pseudo      text not null check (char_length(pseudo) between 2 and 24),
  is_public   boolean not null default true,
  role        text not null default 'user' check (role in ('user','mod','admin')),
  banned      boolean not null default false,
  created_at  timestamptz not null default now()
);
create unique index if not exists profiles_pseudo_unique on public.profiles (lower(pseudo));

-- Fonctions d'aide (security definer : elles lisent les profils sans être bloquées par les règles)
create or replace function public.is_staff() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from profiles where id = auth.uid() and role in ('mod','admin') and not banned);
$$;
create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from profiles where id = auth.uid() and role = 'admin' and not banned);
$$;
create or replace function public.is_banned(uid uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select banned from profiles where id = uid), false);
$$;

-- Personne ne peut se donner un rôle ou se débannir lui-même
create or replace function public.profiles_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then return new; end if;            -- éditeur SQL / service : libre
  if tg_op = 'INSERT' then
    if not public.is_admin() then new.role := 'user'; new.banned := false; end if;
    new.created_at := now();
    return new;
  end if;
  if new.role is distinct from old.role and not public.is_admin() then
    raise exception 'Seul un administrateur peut changer un rôle';
  end if;
  if new.banned is distinct from old.banned and not public.is_staff() then
    raise exception 'Seuls les modérateurs peuvent bannir';
  end if;
  if new.id <> auth.uid() and not public.is_staff() then
    raise exception 'Tu ne peux modifier que ton propre profil';
  end if;
  new.created_at := old.created_at;
  return new;
end $$;
drop trigger if exists profiles_guard on public.profiles;
create trigger profiles_guard before insert or update on public.profiles
  for each row execute function public.profiles_guard();

alter table public.profiles enable row level security;
drop policy if exists "profils lisibles" on public.profiles;
create policy "profils lisibles" on public.profiles for select
  using (is_public or id = auth.uid() or public.is_staff());
drop policy if exists "créer son profil" on public.profiles;
create policy "créer son profil" on public.profiles for insert
  with check (id = auth.uid());
drop policy if exists "modifier son profil" on public.profiles;
create policy "modifier son profil" on public.profiles for update
  using (id = auth.uid() or public.is_staff());

-- ---------------------------------------------------------------------
-- 2. RÉGLAGES (modifiés depuis l'interface admin)
-- ---------------------------------------------------------------------
create table if not exists public.settings (
  key    text primary key,
  value  jsonb not null
);
insert into public.settings (key, value) values
  ('blurMeters', '3000'), ('cooldownSec', '60'), ('flagLimit', '3'),
  ('trackKm', '8'), ('groupKm', '3'), ('groupMin', '20')
on conflict (key) do nothing;

create or replace function public.setting_num(k text, d numeric) returns numeric
language sql stable security definer set search_path = public as $$
  select coalesce((select (value #>> '{}')::numeric from settings where key = k), d);
$$;

alter table public.settings enable row level security;
drop policy if exists "réglages lisibles" on public.settings;
create policy "réglages lisibles" on public.settings for select using (true);
drop policy if exists "réglages admin" on public.settings;
create policy "réglages admin" on public.settings for all
  using (public.is_admin()) with check (public.is_admin());

-- ---------------------------------------------------------------------
-- 3. SIGNALEMENTS DE VOLS
-- ---------------------------------------------------------------------
create table if not exists public.reports (
  id           uuid primary key default gen_random_uuid(),
  user_id      uuid not null default auth.uid() references auth.users(id) on delete cascade,
  pseudo       text not null default '',
  lat          double precision not null check (lat between 41 and 51.5),
  lng          double precision not null check (lng between -5.5 and 10),
  size         text not null check (size in ('s1','s2','s3')),
  dir          text not null check (dir in ('N','NE','E','SE','S','SO','O','NO','POSE')),
  height       text check (height in ('haut','bas')),
  commune      text check (char_length(commune) <= 80),
  dep          text check (char_length(dep) <= 3),
  conf         integer not null default 0,
  flags        integer not null default 0,
  hidden       boolean not null default false,
  auto_hidden  boolean not null default false,
  created_at   timestamptz not null default now()
);
create index if not exists reports_created_idx on public.reports (created_at desc);
create index if not exists reports_user_idx    on public.reports (user_id, created_at desc);

-- Contrôles à l'envoi : compte valide, pas banni, anti-rafale,
-- et position arrondie à ~1 km pour protéger les postes.
create or replace function public.reports_before_insert() returns trigger
language plpgsql security definer set search_path = public as $$
declare p public.profiles; cd numeric;
begin
  if auth.uid() is null then return new; end if;            -- import depuis l'éditeur SQL
  select * into p from profiles where id = auth.uid();
  if p.id is null then raise exception 'Crée d''abord ton pseudo'; end if;
  if p.banned then raise exception 'Ton compte est suspendu'; end if;
  -- heure du vol : celle envoyée par le téléphone (vols envoyés en retard faute de réseau),
  -- acceptée jusqu'à 2 h dans le passé, sinon l'heure du serveur
  if new.created_at is null or new.created_at > now() or new.created_at < now() - interval '2 hours' then
    new.created_at := now();
  end if;
  cd := public.setting_num('cooldownSec', 60);
  if exists (select 1 from reports where user_id = auth.uid()
               and created_at > new.created_at - make_interval(secs => cd::double precision)
               and created_at < new.created_at + make_interval(secs => cd::double precision)) then
    raise exception 'Trop rapide : attends un peu avant le prochain signalement';
  end if;
  if (select count(*) from reports where user_id = auth.uid() and created_at > now() - interval '2 hours') >= 20 then
    raise exception 'Trop de signalements en peu de temps : réessaie plus tard';
  end if;
  new.user_id := auth.uid();
  new.pseudo := p.pseudo;
  new.conf := 0; new.flags := 0; new.hidden := false; new.auto_hidden := false;
  new.lat := round(new.lat::numeric, 2);
  new.lng := round(new.lng::numeric, 2);
  return new;
end $$;
drop trigger if exists reports_before_insert on public.reports;
create trigger reports_before_insert before insert on public.reports
  for each row execute function public.reports_before_insert();

-- Un utilisateur ne peut pas trafiquer ses compteurs ; seuls les modérateurs masquent
create or replace function public.reports_before_update() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then return new; end if;
  if pg_trigger_depth() > 1 then return new; end if;        -- compteurs mis à jour par les confirmations / signalements
  if not public.is_staff() then raise exception 'Réservé aux modérateurs'; end if;
  -- un modérateur ne change que la visibilité
  new.user_id := old.user_id; new.pseudo := old.pseudo; new.lat := old.lat; new.lng := old.lng;
  new.size := old.size; new.dir := old.dir; new.height := old.height; new.created_at := old.created_at;
  new.conf := old.conf;
  if new.hidden = false and old.hidden = true then new.auto_hidden := false; new.flags := 0; end if;
  return new;
end $$;
drop trigger if exists reports_before_update on public.reports;
create trigger reports_before_update before update on public.reports
  for each row execute function public.reports_before_update();

alter table public.reports enable row level security;
drop policy if exists "vols visibles" on public.reports;
create policy "vols visibles" on public.reports for select
  using ((not hidden and not public.is_banned(user_id)) or user_id = auth.uid() or public.is_staff());
drop policy if exists "signaler un vol" on public.reports;
create policy "signaler un vol" on public.reports for insert
  with check (auth.uid() is not null and user_id = auth.uid());
drop policy if exists "supprimer son vol" on public.reports;
create policy "supprimer son vol" on public.reports for delete
  using (user_id = auth.uid() or public.is_staff());
drop policy if exists "modérer un vol" on public.reports;
create policy "modérer un vol" on public.reports for update
  using (public.is_staff()) with check (public.is_staff());

-- ---------------------------------------------------------------------
-- 4. CONFIRMATIONS (« Je le vois aussi »)
-- ---------------------------------------------------------------------
create table if not exists public.confirmations (
  report_id   uuid not null references public.reports(id) on delete cascade,
  user_id     uuid not null default auth.uid() references auth.users(id) on delete cascade,
  created_at  timestamptz not null default now(),
  primary key (report_id, user_id)
);
create or replace function public.confirm_before() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  new.user_id := auth.uid();
  if exists (select 1 from reports where id = new.report_id and user_id = auth.uid()) then
    raise exception 'Tu ne peux pas confirmer ton propre vol';
  end if;
  return new;
end $$;
create or replace function public.confirm_after() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  update reports set conf = conf + 1 where id = new.report_id;
  return null;
end $$;
drop trigger if exists confirm_before on public.confirmations;
create trigger confirm_before before insert on public.confirmations for each row execute function public.confirm_before();
drop trigger if exists confirm_after on public.confirmations;
create trigger confirm_after after insert on public.confirmations for each row execute function public.confirm_after();

alter table public.confirmations enable row level security;
drop policy if exists "mes confirmations" on public.confirmations;
create policy "mes confirmations" on public.confirmations for select using (user_id = auth.uid());
drop policy if exists "confirmer" on public.confirmations;
create policy "confirmer" on public.confirmations for insert with check (auth.uid() is not null);

-- ---------------------------------------------------------------------
-- 5. SIGNALEMENTS DE FAUX VOLS (masquage automatique)
-- ---------------------------------------------------------------------
create table if not exists public.flags (
  report_id   uuid not null references public.reports(id) on delete cascade,
  user_id     uuid not null default auth.uid() references auth.users(id) on delete cascade,
  reason      text check (char_length(reason) <= 60),
  created_at  timestamptz not null default now(),
  primary key (report_id, user_id)
);
create or replace function public.flag_before() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  new.user_id := auth.uid();
  if exists (select 1 from reports where id = new.report_id and user_id = auth.uid()) then
    raise exception 'Tu ne peux pas signaler ton propre vol';
  end if;
  return new;
end $$;
create or replace function public.flag_after() returns trigger
language plpgsql security definer set search_path = public as $$
declare lim numeric := public.setting_num('flagLimit', 3);
begin
  update reports
     set flags = flags + 1,
         auto_hidden = case when not hidden and flags + 1 >= lim then true else auto_hidden end,
         hidden = hidden or (flags + 1 >= lim)
   where id = new.report_id;
  return null;
end $$;
drop trigger if exists flag_before on public.flags;
create trigger flag_before before insert on public.flags for each row execute function public.flag_before();
drop trigger if exists flag_after on public.flags;
create trigger flag_after after insert on public.flags for each row execute function public.flag_after();

alter table public.flags enable row level security;
drop policy if exists "voir les signalements" on public.flags;
create policy "voir les signalements" on public.flags for select using (user_id = auth.uid() or public.is_staff());
drop policy if exists "signaler un faux" on public.flags;
create policy "signaler un faux" on public.flags for insert with check (auth.uid() is not null);
drop policy if exists "nettoyer les signalements" on public.flags;
create policy "nettoyer les signalements" on public.flags for delete using (public.is_staff());

-- ---------------------------------------------------------------------
-- 6. ABONNEMENTS ENTRE CHASSEURS
-- ---------------------------------------------------------------------
create table if not exists public.follows (
  follower    uuid not null default auth.uid() references auth.users(id) on delete cascade,
  followee    uuid not null references auth.users(id) on delete cascade,
  created_at  timestamptz not null default now(),
  primary key (follower, followee),
  check (follower <> followee)
);
alter table public.follows enable row level security;
drop policy if exists "mes abonnements" on public.follows;
create policy "mes abonnements" on public.follows for select using (follower = auth.uid() or followee = auth.uid());
drop policy if exists "s'abonner" on public.follows;
create policy "s'abonner" on public.follows for insert with check (follower = auth.uid());
drop policy if exists "se désabonner" on public.follows;
create policy "se désabonner" on public.follows for delete using (follower = auth.uid());

-- Le pseudo est-il libre ? (vérifié à l'accueil, avant même de créer le compte)
create or replace function public.pseudo_free(p text) returns boolean
language sql stable security definer set search_path = public as $$
  select not exists (select 1 from profiles where lower(pseudo) = lower(trim(p)) and id is distinct from auth.uid());
$$;

-- Fiche publique d'un chasseur (sans jamais exposer de position)
create or replace function public.public_profile(uid uuid) returns json
language plpgsql stable security definer set search_path = public as $$
declare p public.profiles; tot int; fol int; okc int;
begin
  select * into p from profiles where id = uid;
  if p.id is null or (not p.is_public and uid <> auth.uid() and not public.is_staff()) then
    return json_build_object('private', true);
  end if;
  select count(*), count(*) filter (where conf > 0) into tot, okc from reports where user_id = uid and not hidden;
  select count(*) into fol from follows where followee = uid;
  return json_build_object('id', p.id, 'pseudo', p.pseudo, 'created_at', p.created_at, 'total', tot,
    'followers', fol, 'reliab', case when tot = 0 then null else round(100.0 * okc / tot) end, 'banned', p.banned);
end $$;

-- ---------------------------------------------------------------------
-- 7. ANNONCES ET PARTENAIRES
-- ---------------------------------------------------------------------
create table if not exists public.announcements (
  id          uuid primary key default gen_random_uuid(),
  text        text not null check (char_length(text) between 1 and 140),
  type        text not null default 'info' check (type in ('info','imp')),
  until       timestamptz,
  active      boolean not null default true,
  created_at  timestamptz not null default now()
);
alter table public.announcements enable row level security;
drop policy if exists "annonces lisibles" on public.announcements;
create policy "annonces lisibles" on public.announcements for select using (active or public.is_admin());
drop policy if exists "annonces admin" on public.announcements;
create policy "annonces admin" on public.announcements for all using (public.is_admin()) with check (public.is_admin());

create table if not exists public.partners (
  id          uuid primary key default gen_random_uuid(),
  name        text not null check (char_length(name) between 1 and 40),
  text        text check (char_length(text) <= 80),
  link        text check (link is null or link ~* '^https?://'),
  deps        text[] not null default '{}',
  start_at    timestamptz,
  end_at      timestamptz,
  color       text not null default '#f0a83a' check (color ~* '^#[0-9a-f]{6}$'),
  views       integer not null default 0,
  clicks      integer not null default 0,
  created_at  timestamptz not null default now()
);
alter table public.partners enable row level security;
drop policy if exists "partenaires lisibles" on public.partners;
create policy "partenaires lisibles" on public.partners for select using (true);
drop policy if exists "partenaires admin" on public.partners;
create policy "partenaires admin" on public.partners for all using (public.is_admin()) with check (public.is_admin());

-- Compter une vue ou un clic sans donner le droit de modifier le partenaire
create or replace function public.partner_hit(pid uuid, kind text) returns void
language sql security definer set search_path = public as $$
  update partners set views  = views  + (case when kind = 'views'  then 1 else 0 end),
                      clicks = clicks + (case when kind = 'clicks' then 1 else 0 end)
   where id = pid;
$$;

-- ---------------------------------------------------------------------
-- 8. STATISTIQUES ET LISTE DES UTILISATEURS (interface admin)
-- ---------------------------------------------------------------------
create or replace function public.admin_stats() returns json
language plpgsql stable security definer set search_path = public as $$
declare d0 timestamptz := (date_trunc('day', now() at time zone 'Europe/Paris')) at time zone 'Europe/Paris';
begin
  if not public.is_staff() then raise exception 'Réservé aux modérateurs'; end if;
  return json_build_object(
    'users',         (select count(*) from profiles),
    'google',        (select count(*) from auth.users where not coalesce(is_anonymous, false)),
    'new_week',      (select count(*) from profiles where created_at > now() - interval '7 days'),
    'active_today',  (select count(distinct user_id) from reports where created_at >= d0),
    'reports_today', (select count(*) from reports where created_at >= d0),
    'to_moderate',   (select count(*) from reports where flags > 0),
    'days', (select json_agg(json_build_object('d', to_char(g, 'YYYY-MM-DD'), 'n', coalesce(c.n, 0)) order by g)
               from generate_series(d0 - interval '29 days', d0, interval '1 day') g
               left join (select date_trunc('day', created_at at time zone 'Europe/Paris') dd, count(*) n
                            from reports where created_at >= d0 - interval '29 days' group by 1) c
                 on c.dd = g at time zone 'Europe/Paris'),
    'hours', (select json_agg(coalesce(c.n, 0) order by h)
                from generate_series(0, 23) h
                left join (select extract(hour from created_at at time zone 'Europe/Paris')::int hh, count(*) n
                             from reports where created_at >= d0 - interval '29 days' group by 1) c on c.hh = h),
    'deps', (select coalesce(json_agg(json_build_object('dep', dep, 'n', n) order by n desc), '[]')
               from (select dep, count(*) n from reports where created_at >= d0 - interval '29 days' and dep is not null
                      group by dep order by n desc limit 8) x),
    'top', (select coalesce(json_agg(json_build_object('pseudo', pseudo, 'n', n, 'reliab', reliab) order by n desc), '[]')
              from (select pseudo, count(*) n, round(100.0 * count(*) filter (where conf > 0) / count(*)) reliab
                      from reports where not hidden group by pseudo order by n desc limit 6) t)
  );
end $$;

create or replace function public.admin_users() returns table (
  id uuid, pseudo text, email text, google boolean, role text, banned boolean, created_at timestamptz, total bigint, reliab numeric)
language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_staff() then raise exception 'Réservé aux modérateurs'; end if;
  return query
    select p.id, p.pseudo, u.email::text, not coalesce(u.is_anonymous, false), p.role, p.banned, p.created_at,
           count(r.id), case when count(r.id) = 0 then null else round(100.0 * count(r.id) filter (where r.conf > 0) / count(r.id)) end
      from profiles p join auth.users u on u.id = p.id
      left join reports r on r.user_id = p.id
     group by p.id, u.email, u.is_anonymous
     order by count(r.id) desc;
end $$;

-- ---------------------------------------------------------------------
-- 9. DROITS ET TEMPS RÉEL
-- ---------------------------------------------------------------------
grant usage on schema public to anon, authenticated;
grant select on public.reports, public.profiles, public.settings, public.announcements, public.partners to anon;
grant select, insert, update, delete on all tables in schema public to authenticated;
grant execute on function public.public_profile(uuid), public.partner_hit(uuid, text), public.pseudo_free(text) to anon, authenticated;
grant execute on function public.admin_stats(), public.admin_users() to authenticated;

do $$ begin
  begin
    alter publication supabase_realtime add table public.reports;
  exception when duplicate_object then null;
  end;
end $$;

-- =====================================================================
--  APRÈS TA PREMIÈRE CONNEXION GOOGLE SUR LE SITE, deviens administrateur :
--  remplace l'adresse puis exécute seulement ces 2 lignes.
--
--  update public.profiles set role = 'admin'
--   where id = (select id from auth.users where email = 'ton.adresse@gmail.com');
-- =====================================================================
