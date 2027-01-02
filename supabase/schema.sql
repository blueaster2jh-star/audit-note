-- 홈페이지 게시판: 읽기는 누구나, 쓰기는 관리자만. 메모는 관리자만 읽음.
create schema if not exists private;
revoke all on schema private from public;

create table private.admins (user_id uuid primary key references auth.users(id) on delete cascade);

create function private.is_admin() returns boolean
language sql stable security definer set search_path = ''
as $$ select exists (select 1 from private.admins where user_id = (select auth.uid())) $$;
revoke all on function private.is_admin() from public;
grant usage on schema private to authenticated;
grant execute on function private.is_admin() to authenticated;

-- 화면이 로그인한 사람이 관리자인지 물어볼 때 씀 (호출한 사람 본인만 확인)
create function public.am_i_admin() returns boolean
language sql stable security invoker set search_path = ''
as $$ select private.is_admin() $$;
revoke all on function public.am_i_admin() from public, anon;
grant execute on function public.am_i_admin() to authenticated;

create table public.diary (
  id text primary key check (length(id) between 1 and 100),
  created_at timestamptz not null default now(),
  date date not null,
  cat text not null check (cat in ('업무','배움','생각','일상')),
  title text not null check (length(title) between 1 and 200),
  body text not null default '',
  sample boolean not null default false
);
create table public.cases (
  id text primary key check (length(id) between 1 and 100),
  created_at timestamptz not null default now(),
  field text not null check (field in ('인사·복무','회계·계약','급여','시설','학사','기타')),
  kind text not null default '지적 사례' check (kind in ('지적 사례','사전컨설팅','행정심판 재결','판례')),
  title text not null check (length(title) between 1 and 200),
  finding text not null default '',
  basis text not null default '',
  action text not null default '',
  prevent text not null default '',
  sample boolean not null default false
);
create table public.ideas (
  id text primary key check (length(id) between 1 and 100),
  created_at timestamptz not null default now(),
  title text not null check (length(title) between 1 and 200),
  body text not null default '',
  tags text[] not null default '{}',
  status text not null check (status in ('구상','검토','실행')),
  star boolean not null default false,
  sample boolean not null default false
);
create table public.memos (
  rule_id text primary key check (length(rule_id) between 1 and 100),
  body text not null default ''
);

do $$ declare t text; begin
  foreach t in array array['diary','cases','ideas','memos'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from anon, authenticated', t);
    execute format('grant select, insert, update, delete on public.%I to authenticated', t);
    execute format('create policy "admin insert" on public.%I for insert to authenticated with check ((select private.is_admin()))', t);
    execute format('create policy "admin update" on public.%I for update to authenticated using ((select private.is_admin())) with check ((select private.is_admin()))', t);
    execute format('create policy "admin delete" on public.%I for delete to authenticated using ((select private.is_admin()))', t);
    if t = 'memos' then
      execute format('create policy "admin read" on public.%I for select to authenticated using ((select private.is_admin()))', t);
    else
      execute format('grant select on public.%I to anon', t);
      execute format('create policy "everyone read" on public.%I for select to anon, authenticated using (true)', t);
    end if;
  end loop;
end $$;
