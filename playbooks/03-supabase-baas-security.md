# Playbook 03: Supabase & BaaS Security Hardening Checklist

Backend-as-a-Service platforms (especially **Supabase** with PostgREST, Row-Level Security, Storage, and Edge Functions) accelerate delivery—but invert the traditional security model: **the database API is directly reachable from the browser using a public `anon` JWT embedded in the frontend bundle.**

Security therefore depends entirely on **PostgreSQL grants, RLS policies, RPC design, and Edge Function auth**.

---

## 1. Understanding the Trust Boundary

- The `anon` key (`role: "anon"`) shipped in `index.*.js` is **not a secret**—treat every caller holding the `anon` key as an untrusted internet user.
- The `service_role` key bypasses RLS completely and must **never** appear in client bundles, mobile APKs, public repositories, or unauthenticated browser-accessible config endpoints.

---

## 2. PostgREST & Row-Level Security (RLS) Audit

### High-Priority Checks
1. **Tables without RLS enabled:** Verify every table in the exposed `public` schema has `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;` (or revoke `anon`/`authenticated` grants entirely on internal tables).
2. **Over-exposed "config" or `app_settings` tables:** A frequent real-world bug is placing operational metadata, daily promo/partner credentials, internal worker flags, or fee tables into a single `app_settings` table with `SELECT` granted to `anon`.
   - **Check:** Inspect `GET /rest/v1/app_settings?select=*` using only the `anon` key.
   - **Fix:** Split public UI config from internal/privileged config; serve perk/entitlement values only through an order-gated or authenticated `SECURITY DEFINER` RPC.
3. **Unauthenticated `UPDATE` / `DELETE` / `INSERT` grants:** Test write grants carefully against non-existent synthetic UUIDs (never mutate real rows!). Note that `PATCH /rest/v1/table?id=eq.<nonexistent-uuid>` returning `204 No Content` is a 0-row no-op and does **not** by itself prove writable access to existing rows—verify actual `pg_policies` in SQL during white-box audits.
4. **OpenAPI Schema Exposure:** By default, PostgREST serves the full OpenAPI spec at `/rest/v1/` (revealing all exposed tables, columns, and RPC parameter names). Verify no internal tables or administrative RPCs are accidentally exposed in the `public` schema.

### Safe Default SQL Pattern
```sql
-- 1. Enable RLS on every public-facing table
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;

-- 2. Restrict access strictly to the owning authenticated user
CREATE POLICY "users_read_own_orders"
  ON public.orders
  FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id);

-- 3. Move private config/secrets out of anon-readable tables
REVOKE ALL ON TABLE public.internal_settings FROM anon, authenticated;
```

---

## 3. PostgreSQL RPC (`SECURITY DEFINER`) Pitfalls

- **Purchase-context-free voucher/coupon oracles:** RPCs like `check_voucher(p_code)` accessible to `anon` without rate limiting let attackers enumerate active codes and quotas.
- **Client-triggered state mutation on unpaid flows:** Never let an `anon`-callable RPC like `use_voucher(p_id)` decrement quota from the browser before a server-verified order or payment occurs (allows trivial inventory/quota burn).
- **Missing `search_path` hardening:** Every `SECURITY DEFINER` function should explicitly set `SET search_path = public, pg_temp;` and check `auth.uid()` / caller role internally before mutating state.

---

## 4. Storage Bucket Hygiene

- **Bucket listing & public-bucket over-sharing:** Audit whether storage buckets intended for private receipts, KYC documents, or internal exports are marked `public = true` or allow `anon` object listing (`POST /storage/v1/object/list/<bucket>`).
- **Upload abuse:** Restrict MIME types, file sizes, and object path prefixes (`(storage.foldername(name))[1] = auth.uid()::text`) so users cannot overwrite others' files or host active HTML/SVG payloads under a trusted origin.

---

## 5. Edge Functions (`/functions/v1/*`)

A common architectural blind spot: developers lock down PostgreSQL RLS properly, **then deploy Edge Functions that accept the public `anon` key** (or `--no-verify-jwt`) and perform privileged work using the `service_role` key or server egress.

### What to Check
- **Unauthenticated server-side scraping / SSRF proxies:** Edge Functions that fetch upstream third-party APIs or sync external catalogs on demand (`POST /functions/v1/sync-*`) using client-supplied identifiers, with no user auth or server-side rate limit.
- **Unbounded heavy queries:** PostgREST queries like `?select=*&limit=1000&order=...` can saturate small Postgres instances under modest concurrency if not capped (`max-rows` in PostgREST config + edge caching/rate limits).
- **Global vs. per-client throttles:** Avoid global rate-limit counters (e.g., locking checkout globally after N failed attempts); key throttles by client identity/IP/session so one misbehaving client cannot deny service to all legitimate users.

### Defensive Remediation
- Verify a real authenticated user JWT (or an internal cron/webhook shared secret via HMAC) inside every privileged Edge Function.
- Enforce `max-rows` limits in PostgREST, add database indexes for sorted public catalog queries, and cache read-heavy catalog responses at the CDN edge.
