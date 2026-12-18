-- Tracker Kompetensi CEBOK3 — tabel progres per akun (Supabase)
-- Jalankan sekali di Supabase: SQL Editor > New query > tempel semua > Run.
-- Aman dijalankan ulang. Tidak mengubah tabel QAQC Tracker (schema.sql).
--
-- Isi:
--   cebok_progress : satu baris per akun, per outcome, per domain.
--                    outcome = kode outcome di cebok.html (mis. 'math', 'design').
--                    domain  = 'c' (kognitif) atau 'a' (afektif).
--                    level   = level tertinggi yang sudah dicapai (0 = belum).
--                    note    = catatan bukti milik sendiri.
-- Keamanan: Row Level Security. Tiap akun hanya bisa membaca dan mengubah
-- barisnya sendiri. Peran di QAQC Tracker (pending/qc/lead) tidak berpengaruh.

create table if not exists public.cebok_progress (
  user_id     uuid not null default auth.uid()
              references auth.users(id) on delete cascade,
  outcome     text not null check (char_length(outcome) between 1 and 40),
  domain      text not null check (domain in ('c','a')),
  level       int  not null default 0 check (level between 0 and 6),
  note        text not null default '' check (char_length(note) <= 2000),
  updated_at  timestamptz not null default now(),
  primary key (user_id, outcome, domain)
);

alter table public.cebok_progress enable row level security;

revoke all on public.cebok_progress from anon;
grant select, insert, update, delete on public.cebok_progress to authenticated;

drop policy if exists cebok_read on public.cebok_progress;
create policy cebok_read on public.cebok_progress for select to authenticated
  using (user_id = auth.uid());

drop policy if exists cebok_add on public.cebok_progress;
create policy cebok_add on public.cebok_progress for insert to authenticated
  with check (user_id = auth.uid());

drop policy if exists cebok_edit on public.cebok_progress;
create policy cebok_edit on public.cebok_progress for update to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());

drop policy if exists cebok_remove on public.cebok_progress;
create policy cebok_remove on public.cebok_progress for delete to authenticated
  using (user_id = auth.uid());
