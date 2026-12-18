-- QAQC Tracker (cloud) — Supabase schema
-- Jalankan sekali di Supabase: SQL Editor > New query > tempel semua > Run.
-- Aman dijalankan ulang (idempotent) untuk fungsi, trigger dan policy.
--
-- Isi:
--   profiles  : satu baris per akun (nama, perusahaan, peran). Akun pertama = Lead QC,
--               akun berikutnya "pending" sampai disetujui Lead QC.
--   settings  : batas hari dokumen (default 14) dan nama proyek.
--   items     : semua item SOR, NCR, RFIT, ITR, MRIR, ITP, MSRA, FAT.
--               recv_date = diterima QC, sent_date = dikirim (ke subkon/klien),
--               due_date = batas respon, resp_date = tanggal respon.
--   activity  : riwayat perubahan otomatis (siapa, kapan, field apa).
-- Keamanan: Row Level Security. Pending tidak bisa membaca data. QC hanya bisa
-- mengubah item miliknya atau yang belum ada pemiliknya. Lead bisa semua.
-- Bentrok edit: setiap item punya kolom version; aplikasi hanya menyimpan bila
-- version masih sama, jadi edit dua orang tidak saling menimpa diam-diam.

create extension if not exists pgcrypto;

-- ---------------------------------------------------------------- tables
create table if not exists public.profiles (
  id          uuid primary key references auth.users(id) on delete cascade,
  email       text not null default '',
  full_name   text not null default '' check (char_length(full_name) <= 80),
  company     text not null default '' check (char_length(company) <= 80),
  role        text not null default 'pending'
              check (role in ('pending','viewer','qc','lead')),
  created_at  timestamptz not null default now()
);

create table if not exists public.settings (
  id          int primary key default 1 check (id = 1),
  project     text not null default 'Proyek' check (char_length(project) <= 80),
  doc_days    int  not null default 14 check (doc_days between 1 and 120),
  updated_at  timestamptz not null default now()
);
insert into public.settings (id) values (1) on conflict (id) do nothing;

create table if not exists public.items (
  id            uuid primary key default gen_random_uuid(),
  key           text not null unique default gen_random_uuid()::text
                check (char_length(key) <= 400),
  reg           text not null
                check (reg in ('SOR','NCR','RFIT','ITR','MRIR','ITP','MSRA','FAT')),
  doc_no        text not null default '' check (char_length(doc_no) <= 120),
  sub           text not null default '' check (char_length(sub) <= 40),
  title         text not null default '' check (char_length(title) <= 600),
  rev           text not null default '' check (char_length(rev) <= 20),
  trn           text not null default '' check (char_length(trn) <= 80),
  recv_date     date,
  sent_date     date,
  due_date      date,
  resp_date     date,
  accepted_date date,
  ball          text not null default '' check (char_length(ball) <= 40),
  status        text not null default 'Open' check (status in ('Open','Closed')),
  doc_status    text not null default '' check (char_length(doc_status) <= 80),
  remarks       text not null default '' check (char_length(remarks) <= 2000),
  owner         uuid references public.profiles(id) on delete set null,
  created_by    uuid references public.profiles(id) on delete set null,
  updated_by    uuid references public.profiles(id) on delete set null,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),
  version       int not null default 1
);
create index if not exists items_reg_status on public.items (reg, status);
create index if not exists items_owner on public.items (owner);
alter table public.items add column if not exists rev text not null default '';
alter table public.items add column if not exists trn text not null default '';
alter table public.items add column if not exists recv_date date;

create table if not exists public.activity (
  id        bigserial primary key,
  item_id   uuid not null,
  label     text not null default '',
  actor     uuid,
  action    text not null check (action in ('create','update','delete')),
  changes   jsonb,
  at        timestamptz not null default now()
);
create index if not exists activity_item on public.activity (item_id, at desc);

-- ---------------------------------------------------------------- helpers
create or replace function public.my_role() returns text
language sql stable security definer set search_path = public as $$
  select role from public.profiles where id = auth.uid()
$$;

create or replace function public.is_member() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select role in ('viewer','qc','lead')
                   from public.profiles where id = auth.uid()), false)
$$;

-- Akun baru: profil otomatis. Akun pertama di proyek ini menjadi Lead QC.
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  perform pg_advisory_xact_lock(724203);
  insert into public.profiles (id, email, full_name, company, role)
  values (
    new.id,
    coalesce(new.email, ''),
    left(coalesce(new.raw_user_meta_data->>'full_name', ''), 80),
    left(coalesce(new.raw_user_meta_data->>'company', ''), 80),
    case when exists (select 1 from public.profiles where role = 'lead')
         then 'pending' else 'lead' end
  )
  on conflict (id) do nothing;
  return new;
end $$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- Profil: hanya Lead yang boleh mengubah peran; Lead terakhir tidak bisa diturunkan.
create or replace function public.profiles_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  new.id := old.id;
  new.email := old.email;
  new.created_at := old.created_at;
  if new.role is distinct from old.role then
    if coalesce(public.my_role(), '') <> 'lead' then
      raise exception 'Hanya Lead QC yang bisa mengubah peran';
    end if;
    if old.role = 'lead' and new.role <> 'lead'
       and (select count(*) from public.profiles where role = 'lead') <= 1 then
      raise exception 'Harus ada minimal satu Lead QC';
    end if;
  end if;
  return new;
end $$;

drop trigger if exists profiles_guard on public.profiles;
create trigger profiles_guard before update on public.profiles
  for each row execute function public.profiles_guard();

-- Item: version, waktu dan pengubah diisi server, bukan aplikasi.
create or replace function public.items_touch() returns trigger
language plpgsql as $$
begin
  if tg_op = 'UPDATE' then
    new.id := old.id;
    new.key := old.key;
    new.created_at := old.created_at;
    new.created_by := old.created_by;
    new.version := old.version + 1;
  else
    new.created_at := now();
    new.created_by := auth.uid();
    new.version := 1;
  end if;
  new.updated_at := now();
  new.updated_by := auth.uid();
  return new;
end $$;

drop trigger if exists items_touch on public.items;
create trigger items_touch before insert or update on public.items
  for each row execute function public.items_touch();

-- Riwayat perubahan otomatis.
create or replace function public.items_log() returns trigger
language plpgsql security definer set search_path = public as $$
declare
  d jsonb := '{}'::jsonb;
  k text;
  o jsonb;
  n jsonb;
begin
  if tg_op = 'INSERT' then
    insert into public.activity (item_id, label, actor, action)
    values (new.id, new.reg || ' ' || new.doc_no, auth.uid(), 'create');
    return new;
  elsif tg_op = 'DELETE' then
    insert into public.activity (item_id, label, actor, action, changes)
    values (old.id, old.reg || ' ' || old.doc_no, auth.uid(), 'delete',
            to_jsonb(old) - 'id' - 'key');
    return old;
  end if;
  o := to_jsonb(old);
  n := to_jsonb(new);
  for k in select jsonb_object_keys(n) loop
    if k not in ('updated_at','updated_by','version','created_at','created_by')
       and (o -> k) is distinct from (n -> k) then
      d := d || jsonb_build_object(k, jsonb_build_array(o -> k, n -> k));
    end if;
  end loop;
  if d <> '{}'::jsonb then
    insert into public.activity (item_id, label, actor, action, changes)
    values (new.id, new.reg || ' ' || new.doc_no, auth.uid(), 'update', d);
  end if;
  return new;
end $$;

drop trigger if exists items_log on public.items;
create trigger items_log after insert or update or delete on public.items
  for each row execute function public.items_log();

-- ---------------------------------------------------------------- security
alter table public.profiles enable row level security;
alter table public.settings enable row level security;
alter table public.items    enable row level security;
alter table public.activity enable row level security;

revoke all on public.profiles, public.settings, public.items, public.activity from anon;
grant select, update on public.profiles to authenticated;
grant select, update on public.settings to authenticated;
grant select, insert, update, delete on public.items to authenticated;
grant select on public.activity to authenticated;
grant execute on function public.my_role(), public.is_member() to authenticated;

drop policy if exists profiles_read on public.profiles;
create policy profiles_read on public.profiles for select to authenticated
  using (id = auth.uid() or public.is_member());

drop policy if exists profiles_self on public.profiles;
create policy profiles_self on public.profiles for update to authenticated
  using (id = auth.uid()) with check (id = auth.uid());

drop policy if exists profiles_lead on public.profiles;
create policy profiles_lead on public.profiles for update to authenticated
  using (public.my_role() = 'lead') with check (true);

drop policy if exists settings_read on public.settings;
create policy settings_read on public.settings for select to authenticated
  using (true);

drop policy if exists settings_lead on public.settings;
create policy settings_lead on public.settings for update to authenticated
  using (public.my_role() = 'lead') with check (public.my_role() = 'lead');

drop policy if exists items_read on public.items;
create policy items_read on public.items for select to authenticated
  using (public.is_member());

drop policy if exists items_add on public.items;
create policy items_add on public.items for insert to authenticated
  with check (
    public.my_role() = 'lead'
    or (public.my_role() = 'qc' and (owner is null or owner = auth.uid()))
  );

drop policy if exists items_edit on public.items;
create policy items_edit on public.items for update to authenticated
  using (
    public.my_role() = 'lead'
    or (public.my_role() = 'qc' and (owner is null or owner = auth.uid()))
  )
  with check (
    public.my_role() = 'lead'
    or (public.my_role() = 'qc' and (owner is null or owner = auth.uid()))
  );

drop policy if exists items_remove on public.items;
create policy items_remove on public.items for delete to authenticated
  using (public.my_role() = 'lead');

drop policy if exists activity_read on public.activity;
create policy activity_read on public.activity for select to authenticated
  using (public.is_member());

-- ---------------------------------------------------------------- realtime
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    begin
      alter publication supabase_realtime add table public.items;
    exception when duplicate_object then null;
    end;
  end if;
end $$;
