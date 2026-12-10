-- =====================================================================
-- PalombeLive — mise à jour 3 : annonces en direct + annonce en notification
-- À coller dans Supabase → SQL Editor → Run. Peut être relancé sans risque.
-- =====================================================================

-- 1. Les annonces arrivent en direct dans l'appli
do $$ begin
  alter publication supabase_realtime add table public.announcements;
exception when duplicate_object then null; end $$;

-- 2. Envoyer une annonce en notification à tous les abonnés (admin uniquement)
create or replace function public.announce_push(p_text text) returns int
language plpgsql security definer set search_path = public, private as $$
declare sec text; url text; n int := 0; batch jsonb;
begin
  if not public.is_admin() then raise exception 'Réservé à l''administrateur'; end if;
  if coalesce(trim(p_text), '') = '' then raise exception 'Message vide'; end if;
  select value into sec from private.secrets where key = 'push_secret';
  select value into url from private.secrets where key = 'push_url';
  if sec is null or url is null then raise exception 'Les notifications ne sont pas configurées'; end if;
  for batch in
    select jsonb_agg(jsonb_build_object('endpoint', endpoint, 'p256dh', p256dh, 'auth', auth,
             'title', '📣 PalombeLive', 'body', left(trim(p_text), 180), 'url', './', 'tag', 'annonce'))
      from (select endpoint, p256dh, auth, (row_number() over (order by endpoint) - 1) / 1000 as g from push_subs) s
     group by g
  loop
    perform net.http_post(url := url, body := jsonb_build_object('secret', sec, 'msgs', batch),
                          headers := '{"Content-Type":"application/json"}'::jsonb, timeout_milliseconds := 30000);
    n := n + jsonb_array_length(batch);
  end loop;
  return n;
end $$;
revoke all on function public.announce_push(text) from public, anon;
grant execute on function public.announce_push(text) to authenticated;
