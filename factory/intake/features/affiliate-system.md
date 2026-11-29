# Affiliate system for Bonus Library

Owner decisions (2026-11-29): networks WarriorPlus and JVZoo; purchase proof is
automatic from network notifications; only the owner is an affiliate; all
library bonuses carry giveaway rights.

WarriorPlus gives affiliates, per offer, a **Buyer Bonus URL** (shown only to
buyers through the affiliate link) and a **Webhook (IPN) URL**. JVZoo's
affiliate options are not yet confirmed.

| # | Task | Owner action |
|---|---|---|
| 1 | `affiliate-schema`: tables `bridge_pages`, `bridge_page_bonuses`, `affiliate_sales` (owner-only RLS; tokens server-generated) | Apply the migration in Supabase |
| 2 | Bridge page editor in the dashboard (product, affiliate link, headline, body, pick approved bonuses, publish) | - |
| 3 | Public bridge page `/b/<slug>`: pitch, affiliate button, bonus covers and descriptions, via a narrow security-definer read | - |
| 4 | Delivery claim page `/claim/<delivery_token>`: expiring signed downloads of that page's bonuses (the WarriorPlus Buyer Bonus URL) | Paste the URL into WarriorPlus |
| 5 | WarriorPlus webhook `/api/ipn/warriorplus/<webhook_token>`: record sale/refund events | Paste the URL into WarriorPlus |
| 6 | Refunds: a refunded sale's buyer loses access; dashboard sales list | - |
| 7 | JVZoo equivalent, once its affiliate options are confirmed | - |

Public access never uses an admin key in the browser: reads go through
security-definer functions that return only published pages, and downloads are
short-lived signed URLs for that page's bonuses only.
