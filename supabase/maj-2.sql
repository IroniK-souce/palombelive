-- =====================================================================
-- PalombeLive — mise à jour 2 : suppression de compte, nettoyage
-- automatique, notifications (appli fermée).
-- À coller dans Supabase → SQL Editor → Run. Peut être relancé sans risque.
-- =====================================================================

create extension if not exists pg_net with schema extensions;
create extension if not exists pg_cron;

-- ---------------------------------------------------------------------
-- 1. Supprimer mon compte (et tout ce qui va avec)
-- ---------------------------------------------------------------------
create or replace function public.delete_my_account() returns void
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then raise exception 'Non connecté'; end if;
  delete from auth.users where id = auth.uid();   -- profil, vols, abonnements… suivent (on delete cascade)
end $$;
revoke all on function public.delete_my_account() from public, anon;
grant execute on function public.delete_my_account() to authenticated;

-- ---------------------------------------------------------------------
-- 2. Secrets internes (jamais lisibles depuis l'appli)
-- ---------------------------------------------------------------------
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;
create table if not exists private.secrets (key text primary key, value text not null);
revoke all on private.secrets from public, anon, authenticated;

-- ---------------------------------------------------------------------
-- 3. Abonnements aux notifications
-- ---------------------------------------------------------------------
create table if not exists public.push_subs (
  endpoint   text primary key,
  user_id    uuid not null references auth.users(id) on delete cascade,
  p256dh     text not null,
  auth       text not null,
  points     jsonb not null default '[]',     -- [{lat,lng,name}] arrondis à ~1 km
  radius     int  not null default 20 check (radius between 1 and 50),
  follow     boolean not null default false,  -- prévenir des vols des chasseurs suivis
  last_sent  timestamptz,
  updated_at timestamptz not null default now()
);
create index if not exists push_subs_user on public.push_subs(user_id);
alter table public.push_subs enable row level security;
drop policy if exists "mes notifications" on public.push_subs;
create policy "mes notifications" on public.push_subs for select using (user_id = auth.uid());
-- écriture uniquement par les fonctions ci-dessous
revoke all on public.push_subs from anon, authenticated;
grant select on public.push_subs to authenticated;

create or replace function public.push_save(p_endpoint text, p_p256dh text, p_auth text, p_points jsonb, p_radius int, p_follow boolean)
returns void language plpgsql security definer set search_path = public as $$
declare pts jsonb;
begin
  if auth.uid() is null then raise exception 'Non connecté'; end if;
  if p_endpoint !~ '^https://' or length(p_endpoint) > 1000 then raise exception 'Abonnement invalide'; end if;
  -- au plus 10 points, coordonnées arrondies (~1 km), en France
  select coalesce(jsonb_agg(jsonb_build_object(
           'lat', round((x->>'lat')::numeric, 2), 'lng', round((x->>'lng')::numeric, 2),
           'name', left(coalesce(x->>'name', ''), 40))), '[]')
    into pts
    from (select x from jsonb_array_elements(coalesce(p_points, '[]')) x
           where (x->>'lat')::numeric between 41 and 51.5 and (x->>'lng')::numeric between -5.5 and 10
           limit 10) s;
  insert into push_subs(endpoint, user_id, p256dh, auth, points, radius, follow, updated_at)
  values (p_endpoint, auth.uid(), p_p256dh, p_auth, pts, greatest(1, least(50, coalesce(p_radius, 20))), coalesce(p_follow, false), now())
  on conflict (endpoint) do update set user_id = excluded.user_id, p256dh = excluded.p256dh, auth = excluded.auth,
    points = excluded.points, radius = excluded.radius, follow = excluded.follow, updated_at = now();
end $$;

create or replace function public.push_delete(p_endpoint text) returns void
language sql security definer set search_path = public as $$
  delete from push_subs where endpoint = p_endpoint and user_id = auth.uid();
$$;

-- appelée par la fonction d'envoi pour retirer les abonnements expirés
create or replace function public.push_gone(p_secret text, p_endpoints text[]) returns void
language plpgsql security definer set search_path = public as $$
begin
  if p_secret is distinct from (select value from private.secrets where key = 'push_secret') then raise exception 'Refusé'; end if;
  delete from push_subs where endpoint = any(p_endpoints);
end $$;

revoke all on function public.push_save(text,text,text,jsonb,int,boolean), public.push_delete(text) from public, anon;
grant execute on function public.push_save(text,text,text,jsonb,int,boolean), public.push_delete(text) to authenticated;
grant execute on function public.push_gone(text, text[]) to anon, authenticated;

-- ---------------------------------------------------------------------
-- 4. À chaque nouveau vol : qui prévenir ?
-- ---------------------------------------------------------------------
create or replace function private.km(lat1 float8, lng1 float8, lat2 float8, lng2 float8) returns float8
language sql immutable as $$
  select 12742 * asin(sqrt(power(sin(radians(lat2 - lat1) / 2), 2)
       + cos(radians(lat1)) * cos(radians(lat2)) * power(sin(radians(lng2 - lng1) / 2), 2)));
$$;
create or replace function private.bearing(lat1 float8, lng1 float8, lat2 float8, lng2 float8) returns float8
language sql immutable as $$
  select (degrees(atan2(sin(radians(lng2 - lng1)) * cos(radians(lat2)),
          cos(radians(lat1)) * sin(radians(lat2)) - sin(radians(lat1)) * cos(radians(lat2)) * cos(radians(lng2 - lng1)))) + 360)::numeric % 360;
$$;

create or replace function private.notify_report() returns trigger
language plpgsql security definer set search_path = public, private as $$
declare
  sec text; url text; msgs jsonb;
  dirdeg float8 := case new.dir when 'N' then 0 when 'NE' then 45 when 'E' then 90 when 'SE' then 135
                    when 'S' then 180 when 'SO' then 225 when 'O' then 270 when 'NO' then 315 end;
  taille text := case new.size when 's1' then 'Quelques oiseaux' when 's2' then 'Vol moyen' else 'Gros vol' end;
  sens text := case when new.dir = 'POSE' then 'posé / qui tourne' else '→ ' || new.dir end;
  lieu text := coalesce(' · ' || new.commune, '');
begin
  select value into sec from private.secrets where key = 'push_secret';
  select value into url from private.secrets where key = 'push_url';
  if sec is null or url is null then return new; end if;

  with cand as (
    select s.endpoint, s.p256dh, s.auth,
      -- le point d'alerte le plus proche vers lequel le vol se dirige
      (select jsonb_build_object('d', d, 'name', p->>'name')
         from (select p, private.km(new.lat, new.lng, (p->>'lat')::float8, (p->>'lng')::float8) d
                 from jsonb_array_elements(s.points) p) q
        where (new.dir = 'POSE' and q.d <= s.radius / 2.0)
           or (new.dir <> 'POSE' and q.d <= s.radius
               and (q.d < 1.5 or abs(((private.bearing(new.lat, new.lng, (q.p->>'lat')::float8, (q.p->>'lng')::float8) - dirdeg + 540)::numeric % 360) - 180) <= 50))
        order by q.d limit 1) as near,
      (s.follow and exists (select 1 from follows f where f.follower = s.user_id and f.followee = new.user_id)) as fol
    from push_subs s
    where s.user_id <> new.user_id
      and (s.last_sent is null or s.last_sent < now() - interval '2 minutes')
  ), sel as (
    select * from cand where near is not null or fol limit 2000
  ), upd as (
    update push_subs p set last_sent = now() from sel where p.endpoint = sel.endpoint returning p.endpoint
  )
  select jsonb_agg(jsonb_build_object(
      'endpoint', endpoint, 'p256dh', p256dh, 'auth', auth, 'tag', 'vol-' || new.id, 'url', './#vol=' || new.id,
      'title', case when near is not null then '⚠️ ' || taille || ' en approche' else '🕊 ' || new.pseudo || ' a signalé un vol' end,
      'body', case when near is not null
                then taille || ' ' || sens || ' · à ' || replace(to_char((near->>'d')::numeric, 'FM990.0'), '.', ',') || ' km de '
                     || case when coalesce(near->>'name', '') = '' then 'toi' else '« ' || (near->>'name') || ' »' end || lieu
                else taille || ' ' || sens || lieu end))
    into msgs from sel;

  if msgs is not null then
    perform net.http_post(url := url, body := jsonb_build_object('secret', sec, 'msgs', msgs),
                          headers := '{"Content-Type":"application/json"}'::jsonb, timeout_milliseconds := 10000);
  end if;
  return new;
exception when others then
  return new;   -- une panne des notifications ne bloque jamais un signalement
end $$;

drop trigger if exists reports_notify on public.reports;
create trigger reports_notify after insert on public.reports for each row execute function private.notify_report();

-- ---------------------------------------------------------------------
-- 5. Nettoyage automatique, chaque nuit à 4 h 17 (heure UTC)
--    vols de plus de 3 ans, comptes invités vides inactifs depuis 1 an
-- ---------------------------------------------------------------------
select cron.schedule('palombelive-nettoyage', '17 4 * * *', $job$
  delete from public.reports where created_at < now() - interval '3 years';
  delete from auth.users u where u.is_anonymous
    and coalesce(u.last_sign_in_at, u.created_at) < now() - interval '1 year'
    and not exists (select 1 from public.reports r where r.user_id = u.id);
$job$);
