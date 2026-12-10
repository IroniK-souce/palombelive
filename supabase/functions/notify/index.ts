// PalombeLive — fonction « notify » : envoie les notifications préparées par la base.
// Secrets à définir dans Supabase (Edge Functions → Secrets) :
//   VAPID_PUBLIC, VAPID_PRIVATE, PUSH_SECRET
// Réglage de la fonction : « Verify JWT » désactivé (c'est PUSH_SECRET qui protège).
import webpush from "npm:web-push@3.6.7";

const PUB = Deno.env.get("VAPID_PUBLIC") ?? "";
const PRIV = Deno.env.get("VAPID_PRIVATE") ?? "";
const SECRET = Deno.env.get("PUSH_SECRET") ?? "";
const SB_URL = "https://bzfugotgeieiviwqpamk.supabase.co";
const SB_KEY = "sb_publishable_4wF8vWOTUtjNID9stguxsA_pgcQcna_";   // clé publique
webpush.setVapidDetails("mailto:sosoanthony1@gmail.com", PUB, PRIV);

type Msg = { endpoint: string; p256dh: string; auth: string; title: string; body: string; url: string; tag: string };

Deno.serve(async (req) => {
  let data: { secret?: string; msgs?: Msg[] } | null = null;
  try { data = await req.json(); } catch { /* corps invalide */ }
  if (!SECRET || !data || data.secret !== SECRET) return new Response("refusé", { status: 401 });

  const msgs = (data.msgs ?? []).slice(0, 2000);
  const gone: string[] = [];
  let sent = 0;
  // par paquets de 50 pour ne pas saturer
  for (let i = 0; i < msgs.length; i += 50) {
    await Promise.all(msgs.slice(i, i + 50).map(async (m) => {
      try {
        await webpush.sendNotification(
          { endpoint: m.endpoint, keys: { p256dh: m.p256dh, auth: m.auth } },
          JSON.stringify({ title: m.title, body: m.body, url: m.url, tag: m.tag }),
          { TTL: 1800, urgency: "high" },
        );
        sent++;
      } catch (e) {
        const code = (e as { statusCode?: number }).statusCode;
        if (code === 404 || code === 410) gone.push(m.endpoint);   // abonnement expiré
        else console.error("échec envoi", code, (e as Error).message);
      }
    }));
  }
  if (gone.length) {
    await fetch(SB_URL + "/rest/v1/rpc/push_gone", {
      method: "POST",
      headers: { apikey: SB_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ p_secret: SECRET, p_endpoints: gone }),
    }).catch(() => {});
  }
  return new Response(JSON.stringify({ sent, gone: gone.length }), { headers: { "Content-Type": "application/json" } });
});
