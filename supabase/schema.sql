-- QC Butuh Ini Uhuy (cloud): QAQC Tracker, Supabase schema v2
-- Jalankan di Supabase: SQL Editor > New query > tempel semua > Run.
-- Aman dijalankan ulang, dan aman dijalankan di atas versi lama (v1 yang memakai email).
--
-- Login TANPA email: username + kata sandi.
--   Browser masuk sebagai pengguna anonim Supabase (harus diaktifkan:
--   Authentication > Sign In / Providers > Allow anonymous sign-ins), lalu fungsi
--   qct_login / qct_register di bawah mengecek username + sandi dan mengikat sesi
--   browser itu ke akun. Sandi disimpan sebagai hash bcrypt di tabel tertutup.
--   Tidak ada email yang disimpan atau dikirim.
--
-- Isi:
--   profiles        : satu baris per akun (username, nama, perusahaan, peran).
--                     Akun ber-username pertama = Lead QC, berikutnya "pending"
--                     sampai disetujui Lead QC.
--   accounts_secret : hash sandi dan penguncian setelah salah berkali-kali (tertutup).
--   sessions        : sesi browser (pengguna anonim Supabase) ke akun (tertutup).
--   settings        : batas hari dokumen (default 14) dan nama proyek.
--   items           : item SOR, NCR, RFIT, ITR, MRIR, ITP, MSRA, FAT.
--   activity        : riwayat perubahan item otomatis.
-- Keamanan: Row Level Security di semua tabel. Pending tidak bisa membaca item.
-- QC hanya bisa mengubah item miliknya atau yang belum ada pemiliknya. Lead bisa semua.

create extension if not exists pgcrypto;

-- ---------------------------------------------------------------- tables
create table if not exists public.profiles (
  id          uuid primary key default gen_random_uuid(),
  username    text,
  full_name   text not null default '' check (char_length(full_name) <= 80),
  company     text not null default '' check (char_length(company) <= 80),
  role        text not null default 'pending'
              check (role in ('pending','viewer','qc','lead')),
  created_at  timestamptz not null default now()
);
-- dari v1: lepas kaitan ke akun email Supabase dan hapus kolom email
alter table public.profiles drop constraint if exists profiles_id_fkey;
alter table public.profiles alter column id set default gen_random_uuid();
alter table public.profiles add column if not exists username text;
alter table public.profiles drop column if exists email;
do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'profiles_username_key') then
    alter table public.profiles add constraint profiles_username_key unique (username);
  end if;
  if not exists (select 1 from pg_constraint where conname = 'profiles_username_fmt') then
    alter table public.profiles add constraint profiles_username_fmt
      check (username is null or username ~ '^[a-z0-9][a-z0-9._-]{2,29}$');
  end if;
end $$;

create table if not exists public.accounts_secret (
  profile_id    uuid primary key references public.profiles(id) on delete cascade,
  pass_hash     text not null,
  failed        int  not null default 0,
  locked_until  timestamptz
);

create table if not exists public.sessions (
  uid         uuid primary key references auth.users(id) on delete cascade,
  profile_id  uuid not null references public.profiles(id) on delete cascade,
  created_at  timestamptz not null default now()
);
create index if not exists sessions_profile on public.sessions (profile_id);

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
-- Akun yang sedang masuk di browser ini (null bila belum masuk).
create or replace function public.me() returns uuid
language sql stable security definer set search_path = public as $$
  select profile_id from public.sessions where uid = auth.uid()
$$;

create or replace function public.my_role() returns text
language sql stable security definer set search_path = public as $$
  select role from public.profiles where id = public.me()
$$;

create or replace function public.is_member() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select role in ('viewer','qc','lead')
                   from public.profiles where id = public.me()), false)
$$;

-- v1 membuat profil otomatis untuk setiap akun Supabase; sekarang tidak lagi
-- (pengguna anonim tidak boleh menjadi profil).
drop trigger if exists on_auth_user_created on auth.users;
drop function if exists public.handle_new_user();

-- Profil: id dan username tetap; hanya Lead yang boleh mengubah peran;
-- Lead terakhir yang bisa masuk tidak bisa diturunkan.
create or replace function public.profiles_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  new.id := old.id;
  new.username := old.username;
  new.created_at := old.created_at;
  if new.role is distinct from old.role then
    if coalesce(public.my_role(), '') <> 'lead' then
      raise exception 'Hanya Lead QC yang bisa mengubah peran';
    end if;
    if old.role = 'lead' and new.role <> 'lead'
       and (select count(*) from public.profiles p
            join public.accounts_secret s on s.profile_id = p.id
            where p.role = 'lead' and p.id <> old.id) = 0 then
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
    new.created_by := public.me();
    new.version := 1;
  end if;
  new.updated_at := now();
  new.updated_by := public.me();
  return new;
end $$;

drop trigger if exists items_touch on public.items;
create trigger items_touch before insert or update on public.items
  for each row execute function public.items_touch();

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
    values (new.id, new.reg || ' ' || new.doc_no, public.me(), 'create');
    return new;
  elsif tg_op = 'DELETE' then
    insert into public.activity (item_id, label, actor, action, changes)
    values (old.id, old.reg || ' ' || old.doc_no, public.me(), 'delete',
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
    values (new.id, new.reg || ' ' || new.doc_no, public.me(), 'update', d);
  end if;
  return new;
end $$;

drop trigger if exists items_log on public.items;
create trigger items_log after insert or update or delete on public.items
  for each row execute function public.items_log();

-- ---------------------------------------------------------------- login (tanpa email)
create or replace function public.qct_profile_json(p uuid) returns jsonb
language sql stable security definer set search_path = public as $$
  select jsonb_build_object('id', id, 'username', username, 'full_name', full_name,
                            'company', company, 'role', role)
  from public.profiles where id = p
$$;

create or replace function public.qct_whoami() returns jsonb
language sql stable security definer set search_path = public as $$
  select public.qct_profile_json(public.me())
$$;

create or replace function public.qct_register(p_username text, p_password text,
                                               p_full_name text, p_company text)
returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare
  u   text := lower(btrim(coalesce(p_username, '')));
  pid uuid;
  r   text;
begin
  if auth.uid() is null then raise exception 'Sesi browser belum siap, muat ulang halaman'; end if;
  if u !~ '^[a-z0-9][a-z0-9._-]{2,29}$' then
    raise exception 'Username 3-30 karakter: huruf kecil, angka, titik, minus atau garis bawah';
  end if;
  if char_length(coalesce(p_password, '')) < 8 or octet_length(p_password) > 72 then
    raise exception 'Kata sandi 8-72 karakter';
  end if;
  if btrim(coalesce(p_full_name, '')) = '' then raise exception 'Isi nama lengkap'; end if;
  perform pg_advisory_xact_lock(724203);
  if exists (select 1 from public.profiles where username = u) then
    raise exception 'Username sudah dipakai';
  end if;
  r := case when exists (select 1 from public.profiles p
                         join public.accounts_secret s on s.profile_id = p.id
                         where p.role = 'lead')
            then 'pending' else 'lead' end;
  insert into public.profiles (username, full_name, company, role)
  values (u, left(btrim(p_full_name), 80), left(btrim(coalesce(p_company, '')), 80), r)
  returning id into pid;
  insert into public.accounts_secret (profile_id, pass_hash)
  values (pid, crypt(p_password, gen_salt('bf', 10)));
  insert into public.sessions (uid, profile_id) values (auth.uid(), pid)
  on conflict (uid) do update set profile_id = excluded.profile_id, created_at = now();
  return public.qct_profile_json(pid);
end $$;

-- Tidak memakai raise untuk sandi salah, supaya hitungan gagal tetap tersimpan.
create or replace function public.qct_login(p_username text, p_password text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare
  u   text := lower(btrim(coalesce(p_username, '')));
  rec record;
begin
  if auth.uid() is null then
    return jsonb_build_object('ok', false, 'msg', 'Sesi browser belum siap, muat ulang halaman');
  end if;
  select p.id, s.pass_hash, s.failed, s.locked_until into rec
  from public.profiles p join public.accounts_secret s on s.profile_id = p.id
  where p.username = u;
  if not found then
    perform crypt(coalesce(p_password, ''), gen_salt('bf', 10));
    return jsonb_build_object('ok', false, 'msg', 'Username atau kata sandi salah');
  end if;
  if rec.locked_until is not null and rec.locked_until > now() then
    return jsonb_build_object('ok', false, 'msg',
      'Terlalu banyak percobaan. Coba lagi setelah ' ||
      to_char(rec.locked_until at time zone 'Asia/Jakarta', 'HH24:MI') ||
      ' WIB, atau minta Lead QC mengatur ulang sandi.');
  end if;
  if crypt(coalesce(p_password, ''), rec.pass_hash) <> rec.pass_hash then
    update public.accounts_secret
      set failed = failed + 1,
          locked_until = case when failed + 1 >= 8 then now() + interval '15 minutes'
                              else locked_until end
    where profile_id = rec.id;
    return jsonb_build_object('ok', false, 'msg', 'Username atau kata sandi salah');
  end if;
  update public.accounts_secret set failed = 0, locked_until = null where profile_id = rec.id;
  insert into public.sessions (uid, profile_id) values (auth.uid(), rec.id)
  on conflict (uid) do update set profile_id = excluded.profile_id, created_at = now();
  return jsonb_build_object('ok', true, 'profile', public.qct_profile_json(rec.id));
end $$;

create or replace function public.qct_logout() returns void
language sql security definer set search_path = public as $$
  delete from public.sessions where uid = auth.uid()
$$;

create or replace function public.qct_set_password(p_old text, p_new text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare h text;
begin
  select pass_hash into h from public.accounts_secret where profile_id = public.me();
  if h is null then raise exception 'Belum masuk'; end if;
  if crypt(coalesce(p_old, ''), h) <> h then raise exception 'Kata sandi lama salah'; end if;
  if char_length(coalesce(p_new, '')) < 8 or octet_length(p_new) > 72 then
    raise exception 'Kata sandi 8-72 karakter';
  end if;
  update public.accounts_secret
    set pass_hash = crypt(p_new, gen_salt('bf', 10)), failed = 0, locked_until = null
  where profile_id = public.me();
end $$;

-- Lead QC mengatur sandi sementara untuk anggota yang lupa sandi
-- (lalu mengabarkannya sendiri, mis. lewat WhatsApp). Sesi lama anggota itu diputus.
create or replace function public.qct_reset_password(p_profile uuid, p_new text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if coalesce(public.my_role(), '') <> 'lead' then raise exception 'Hanya Lead QC'; end if;
  if char_length(coalesce(p_new, '')) < 8 or octet_length(p_new) > 72 then
    raise exception 'Kata sandi 8-72 karakter';
  end if;
  update public.accounts_secret
    set pass_hash = crypt(p_new, gen_salt('bf', 10)), failed = 0, locked_until = null
  where profile_id = p_profile;
  if not found then raise exception 'Akun ini belum punya username'; end if;
  delete from public.sessions where profile_id = p_profile and uid <> auth.uid();
end $$;

-- Lead QC menghapus akun lama dari versi email (tanpa username).
-- Item miliknya jadi tanpa pemilik.
create or replace function public.qct_remove_legacy(p_profile uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if coalesce(public.my_role(), '') <> 'lead' then raise exception 'Hanya Lead QC'; end if;
  delete from public.profiles where id = p_profile and username is null;
  if not found then raise exception 'Hanya akun lama tanpa username yang bisa dihapus di sini'; end if;
end $$;

-- ---------------------------------------------------------------- security
alter table public.profiles        enable row level security;
alter table public.accounts_secret enable row level security;
alter table public.sessions        enable row level security;
alter table public.settings        enable row level security;
alter table public.items           enable row level security;
alter table public.activity        enable row level security;

revoke all on public.profiles, public.accounts_secret, public.sessions, public.settings,
              public.items, public.activity from anon, authenticated;
grant select on public.profiles to authenticated;
grant update (full_name, company, role) on public.profiles to authenticated;
grant select, update on public.settings to authenticated;
grant select, insert, update, delete on public.items to authenticated;
grant select on public.activity to authenticated;

revoke all on function public.me(), public.my_role(), public.is_member(),
  public.qct_profile_json(uuid), public.qct_whoami(),
  public.qct_register(text,text,text,text), public.qct_login(text,text),
  public.qct_logout(), public.qct_set_password(text,text),
  public.qct_reset_password(uuid,text), public.qct_remove_legacy(uuid) from public, anon;
grant execute on function public.me(), public.my_role(), public.is_member(),
  public.qct_whoami(), public.qct_register(text,text,text,text), public.qct_login(text,text),
  public.qct_logout(), public.qct_set_password(text,text),
  public.qct_reset_password(uuid,text), public.qct_remove_legacy(uuid) to authenticated;

drop policy if exists profiles_read on public.profiles;
create policy profiles_read on public.profiles for select to authenticated
  using (id = public.me() or public.is_member());

drop policy if exists profiles_self on public.profiles;
create policy profiles_self on public.profiles for update to authenticated
  using (id = public.me()) with check (id = public.me());

drop policy if exists profiles_lead on public.profiles;
create policy profiles_lead on public.profiles for update to authenticated
  using (public.my_role() = 'lead') with check (true);

drop policy if exists settings_read on public.settings;
create policy settings_read on public.settings for select to authenticated
  using (public.me() is not null);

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
    or (public.my_role() = 'qc' and (owner is null or owner = public.me()))
  );

drop policy if exists items_edit on public.items;
create policy items_edit on public.items for update to authenticated
  using (
    public.my_role() = 'lead'
    or (public.my_role() = 'qc' and (owner is null or owner = public.me()))
  )
  with check (
    public.my_role() = 'lead'
    or (public.my_role() = 'qc' and (owner is null or owner = public.me()))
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
