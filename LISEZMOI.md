# PalombeLive

Site statique (GitHub Pages) + serveur Supabase.

- `index.html` : l'appli
- `administrateur/` : l'interface admin (accès avec un compte Google ayant le rôle admin ou mod)
- `supabase/schema.sql` : la base de données, à exécuter une fois dans Supabase → SQL Editor

Les deux clés écrites dans le code (adresse du projet + clé « publishable ») sont publiques par conception.
Ne jamais ajouter ici la clé secrète `sb_secret_…` ni le mot de passe de la base.

Mode démo forcé : ajouter `?demo` à l'adresse.
