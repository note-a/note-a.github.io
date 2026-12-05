-- VISUAL STUDIES 사진 수업 — Supabase 설정
-- 1) Authentication > Sign In / Providers 에서 "Allow anonymous sign-ins" 켜기
-- 2) SQL Editor 에 이 파일을 통째로 붙여넣고 Run 한 번

create extension if not exists pgcrypto with schema extensions;

-- ───────── 사람 (선생님 1명 + 학생들). 학생은 직접 가입 · 이름 + 비밀번호로 로그인 ─────────
create table if not exists public.members (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  class text check (class in ('ipsi', 'hobby')),
  role text not null default 'student' check (role in ('student', 'teacher')),
  pw_hash text not null,
  created_at timestamptz not null default now()
);
create table if not exists public.sessions (
  auth_uid uuid primary key,
  member_id uuid not null references public.members on delete cascade,
  created_at timestamptz not null default now()
);
alter table public.members add column if not exists avatar text;
alter table public.members enable row level security;
alter table public.sessions enable row level security;

create or replace function public.me() returns uuid
language sql stable security definer set search_path = public as $$
  select member_id from public.sessions where auth_uid = auth.uid();
$$;
create or replace function public.is_teacher() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.members where id = public.me() and role = 'teacher');
$$;
drop function if exists public.find_pw(text);
create unique index if not exists members_student_name on public.members (lower(btrim(name))) where role = 'student';
create or replace function public.find_teacher(pw text) returns uuid
language sql stable security definer set search_path = public, extensions as $$
  select id from public.members where role = 'teacher' and pw_hash = extensions.crypt(pw, pw_hash) limit 1;
$$;
create or replace function public.find_student(nm text, pw text) returns uuid
language sql stable security definer set search_path = public, extensions as $$
  select id from public.members where role = 'student' and lower(btrim(name)) = lower(btrim(nm)) and pw_hash = extensions.crypt(pw, pw_hash) limit 1;
$$;
revoke all on function public.find_teacher(text) from public, anon, authenticated;
revoke all on function public.find_student(text, text) from public, anon, authenticated;

create or replace function public.has_teacher() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.members where role = 'teacher');
$$;
drop function if exists public.whoami();
create or replace function public.whoami() returns table (id uuid, name text, class text, role text, avatar text)
language sql stable security definer set search_path = public as $$
  select m.id, m.name, m.class, m.role, m.avatar from public.members m where m.id = public.me();
$$;
drop function if exists public.login(text);
drop function if exists public.login(text, text);
create or replace function public.login(nm text, pw text) returns table (id uuid, name text, class text, role text, avatar text)
language plpgsql security definer set search_path = public, extensions as $$
#variable_conflict use_column
declare mid uuid;
begin
  if auth.uid() is null then raise exception '세션이 없어요. 새로고침 후 다시 해 주세요'; end if;
  if coalesce(btrim(nm), '') = '' then mid := public.find_teacher(pw);
  else mid := public.find_student(nm, pw); end if;
  if mid is null then raise exception '이름이나 비밀번호가 맞지 않아요'; end if;
  insert into public.sessions (auth_uid, member_id) values (auth.uid(), mid)
    on conflict (auth_uid) do update set member_id = excluded.member_id, created_at = now();
  return query select m.id, m.name, m.class, m.role, m.avatar from public.members m where m.id = mid;
end;
$$;
drop function if exists public.signup(text, text, text);
create or replace function public.signup(nm text, cls text, pw text) returns table (id uuid, name text, class text, role text, avatar text)
language plpgsql security definer set search_path = public, extensions as $$
#variable_conflict use_column
declare mid uuid; n text := btrim(coalesce(nm, ''));
begin
  if auth.uid() is null then raise exception '세션이 없어요. 새로고침 후 다시 해 주세요'; end if;
  if length(n) < 1 or length(n) > 20 then raise exception '이름은 1~20자로 써 주세요'; end if;
  if cls is null or cls not in ('ipsi', 'hobby') then raise exception '반을 골라 주세요'; end if;
  if length(coalesce(pw, '')) < 4 then raise exception '비밀번호는 4자 이상으로 해 주세요'; end if;
  if exists (select 1 from public.members x where x.role = 'student' and lower(btrim(x.name)) = lower(n)) then
    raise exception '이미 있는 이름이에요. 이름 뒤에 숫자나 글자를 붙여 주세요'; end if;
  insert into public.members (name, class, role, pw_hash)
    values (n, cls, 'student', extensions.crypt(pw, extensions.gen_salt('bf'))) returning public.members.id into mid;
  insert into public.sessions (auth_uid, member_id) values (auth.uid(), mid)
    on conflict (auth_uid) do update set member_id = excluded.member_id, created_at = now();
  return query select m.id, m.name, m.class, m.role, m.avatar from public.members m where m.id = mid;
end;
$$;
create or replace function public.set_my_avatar(img text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if public.me() is null then raise exception '다시 들어와 주세요'; end if;
  if img is not null and (length(img) > 400000 or img !~ '^data:image/(jpeg|png|webp);base64,') then raise exception '사진을 다시 골라 주세요'; end if;
  update public.members set avatar = img where id = public.me();
end;
$$;
create or replace function public.set_my_password(oldpw text, newpw text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare r public.members;
begin
  select * into r from public.members where id = public.me();
  if r.id is null then raise exception '다시 들어와 주세요'; end if;
  if r.pw_hash <> extensions.crypt(oldpw, r.pw_hash) then raise exception '지금 비밀번호가 맞지 않아요'; end if;
  if length(coalesce(newpw, '')) < (case when r.role = 'teacher' then 6 else 4 end) then raise exception '새 비밀번호가 너무 짧아요'; end if;
  update public.members set pw_hash = extensions.crypt(newpw, extensions.gen_salt('bf')) where id = r.id;
end;
$$;
create or replace function public.logout() returns void
language sql security definer set search_path = public as $$
  delete from public.sessions where auth_uid = auth.uid();
$$;
create or replace function public.setup_teacher(nm text, pw text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if exists (select 1 from public.members where role = 'teacher') then raise exception '선생님 계정이 이미 있어요'; end if;
  if length(pw) < 6 then raise exception '선생님 비밀번호는 6자 이상으로 해 주세요'; end if;
  insert into public.members (name, role, pw_hash) values (nm, 'teacher', extensions.crypt(pw, extensions.gen_salt('bf')));
end;
$$;
drop function if exists public.add_student(text, text, text);
create or replace function public.set_password(mid uuid, pw text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if not public.is_teacher() then raise exception '선생님만 할 수 있어요'; end if;
  if exists (select 1 from public.members where id = mid and role = 'teacher') then
    if length(pw) < 6 then raise exception '선생님 비밀번호는 6자 이상으로 해 주세요'; end if;
  elsif length(coalesce(pw, '')) < 4 then raise exception '비밀번호는 4자 이상으로 해 주세요'; end if;
  update public.members set pw_hash = extensions.crypt(pw, extensions.gen_salt('bf')) where id = mid;
end;
$$;

drop policy if exists "members read" on public.members;
create policy "members read" on public.members for select using (id = public.me() or public.is_teacher());
drop policy if exists "members teacher update" on public.members;
create policy "members teacher update" on public.members for update using (public.is_teacher()) with check (public.is_teacher());
drop policy if exists "members teacher delete" on public.members;
create policy "members teacher delete" on public.members for delete using (public.is_teacher() and role = 'student');

-- ───────── 수업 · 입시 일정 (선생님이 쓰고 학생은 자기 것 읽기) ─────────
create table if not exists public.lessons (
  id bigint generated always as identity primary key,
  member_id uuid not null references public.members on delete cascade,
  date date not null, time text, place text, plan text, rain_plan text, learned text, homework text,
  created_at timestamptz not null default now()
);
create table if not exists public.schedules (
  id bigint generated always as identity primary key,
  member_id uuid not null references public.members on delete cascade,
  school text not null, track text, exam_date date
);
do $$
declare t text;
begin
  foreach t in array array['lessons', 'schedules'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('drop policy if exists "%s read" on public.%I', t, t);
    execute format('create policy "%s read" on public.%I for select using (member_id = public.me() or public.is_teacher())', t, t);
    execute format('drop policy if exists "%s teacher" on public.%I', t, t);
    execute format('create policy "%s teacher" on public.%I for all using (public.is_teacher()) with check (public.is_teacher())', t, t);
  end loop;
end $$;

-- ───────── 작가노트 (학생이 쓰고 선생님이 첨삭) ─────────
create table if not exists public.notes (
  id bigint generated always as identity primary key,
  member_id uuid not null references public.members on delete cascade default public.me(),
  body text not null, teacher_comment text,
  created_at timestamptz not null default now()
);
alter table public.notes enable row level security;
drop policy if exists "notes read" on public.notes;
create policy "notes read" on public.notes for select using (member_id = public.me() or public.is_teacher());
drop policy if exists "notes insert" on public.notes;
create policy "notes insert" on public.notes for insert with check (member_id = public.me() or public.is_teacher());
drop policy if exists "notes teacher update" on public.notes;
create policy "notes teacher update" on public.notes for update using (public.is_teacher()) with check (public.is_teacher());
drop policy if exists "notes delete" on public.notes;
create policy "notes delete" on public.notes for delete using (member_id = public.me() or public.is_teacher());

-- ───────── 공지 ─────────
create table if not exists public.notices (
  id bigint generated always as identity primary key,
  class text not null default 'all' check (class in ('all', 'ipsi', 'hobby')),
  body text not null,
  created_at timestamptz not null default now()
);
alter table public.notices enable row level security;
drop policy if exists "notices read" on public.notices;
create policy "notices read" on public.notices for select using (public.me() is not null);
drop policy if exists "notices teacher" on public.notices;
create policy "notices teacher" on public.notices for all using (public.is_teacher()) with check (public.is_teacher());

-- ───────── 캘린더 일정 (선생님: 전체·반·학생별 / 학생: 내 일정) ─────────
create table if not exists public.events (
  id bigint generated always as identity primary key,
  member_id uuid references public.members on delete cascade,
  class text not null default 'all' check (class in ('all', 'ipsi', 'hobby')),
  date date not null,
  title text not null,
  created_by uuid default public.me() references public.members on delete set null,
  created_at timestamptz not null default now()
);
alter table public.events enable row level security;
create or replace function public.my_class() returns text
language sql stable security definer set search_path = public as $$
  select class from public.members where id = public.me();
$$;
drop policy if exists "events read" on public.events;
create policy "events read" on public.events for select using (
  public.is_teacher() or member_id = public.me()
  or (member_id is null and public.me() is not null and (class = 'all' or class = public.my_class())));
drop policy if exists "events insert" on public.events;
create policy "events insert" on public.events for insert with check (public.is_teacher() or member_id = public.me());
drop policy if exists "events delete" on public.events;
create policy "events delete" on public.events for delete using (public.is_teacher() or member_id = public.me());

-- ───────── 사진 코멘트 ─────────
create table if not exists public.comments (
  id bigint generated always as identity primary key,
  photo_path text not null,
  body text not null,
  author uuid not null default public.me() references public.members on delete cascade,
  who text,
  created_at timestamptz not null default now()
);
alter table public.comments enable row level security;
drop policy if exists "comments read" on public.comments;
create policy "comments read" on public.comments for select
  using (public.is_teacher() or split_part(photo_path, '/', 1) = public.me()::text);
drop policy if exists "comments insert" on public.comments;
create policy "comments insert" on public.comments for insert
  with check (author = public.me() and (public.is_teacher() or split_part(photo_path, '/', 1) = public.me()::text));
drop policy if exists "comments delete" on public.comments;
create policy "comments delete" on public.comments for delete using (public.is_teacher() or author = public.me());

-- ───────── 교재 진도 · 포트폴리오 · 결과물 프로젝트 ─────────
create table if not exists public.progress (            -- 교재 장별 진도 (선생님이 체크)
  member_id uuid primary key references public.members on delete cascade,
  done jsonb not null default '{}'::jsonb
);
alter table public.progress enable row level security;
drop policy if exists "progress read" on public.progress;
create policy "progress read" on public.progress for select using (member_id = public.me() or public.is_teacher());
drop policy if exists "progress teacher" on public.progress;
create policy "progress teacher" on public.progress for all using (public.is_teacher()) with check (public.is_teacher());

create table if not exists public.portfolio (           -- 포트폴리오 순서
  member_id uuid primary key references public.members on delete cascade,
  items jsonb not null default '[]'::jsonb
);
create table if not exists public.projects (            -- 취미반 목표
  member_id uuid primary key references public.members on delete cascade,
  title text not null default '작은 사진책 한 권',
  stage int not null default 0
);
alter table public.projects add column if not exists goal text not null default 'book';
alter table public.projects add column if not exists meta jsonb not null default '{}'::jsonb;
alter table public.projects alter column title set default '';
do $$
declare t text;
begin
  foreach t in array array['portfolio', 'projects'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('drop policy if exists "%s own" on public.%I', t, t);
    execute format('create policy "%s own" on public.%I for all using (member_id = public.me() or public.is_teacher()) with check (member_id = public.me() or public.is_teacher())', t, t);
  end loop;
end $$;

-- ───────── 촬영 기록 (촬영할 때마다 한 묶음 · 사진은 저장소 photos/<학생>/<묶음 번호>/) ─────────
create table if not exists public.shoots (
  id bigint generated always as identity primary key,
  member_id uuid not null default public.me() references public.members on delete cascade,
  title text not null,
  date date not null default current_date,
  stage text not null default '테스트',
  memo text,
  teacher_note text,
  created_at timestamptz not null default now()
);
alter table public.shoots enable row level security;
drop policy if exists "shoots own" on public.shoots;
create policy "shoots own" on public.shoots for all
  using (member_id = public.me() or public.is_teacher()) with check (member_id = public.me() or public.is_teacher());
create or replace function public.shoots_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_teacher() then
    new.teacher_note := case when tg_op = 'INSERT' then null else old.teacher_note end;
  end if;
  return new;
end;
$$;
drop trigger if exists shoots_guard on public.shoots;
create trigger shoots_guard before insert or update on public.shoots for each row execute function public.shoots_guard();

-- ───────── 입시반 목표 대학 (학생마다 · 학교별 준비 항목 체크) ─────────
create table if not exists public.targets (
  id bigint generated always as identity primary key,
  member_id uuid not null default public.me() references public.members on delete cascade,
  school text not null,
  rank int not null default 1,
  track text,
  done jsonb not null default '{}'::jsonb,
  extra jsonb not null default '[]'::jsonb,
  memo text,
  created_at timestamptz not null default now(),
  unique (member_id, school)
);
alter table public.targets enable row level security;
drop policy if exists "targets own" on public.targets;
create policy "targets own" on public.targets for all
  using (member_id = public.me() or public.is_teacher()) with check (member_id = public.me() or public.is_teacher());

-- ───────── 과제 (선생님이 냄 · 학생은 완료 체크와 답만) ─────────
create table if not exists public.tasks (
  id bigint generated always as identity primary key,
  member_id uuid not null references public.members on delete cascade,
  cat text not null,
  title text not null,
  body text,
  due date,
  done boolean not null default false,
  answer text,
  done_at timestamptz,
  created_at timestamptz not null default now()
);
alter table public.tasks enable row level security;
drop policy if exists "tasks read" on public.tasks;
create policy "tasks read" on public.tasks for select using (member_id = public.me() or public.is_teacher());
drop policy if exists "tasks teacher" on public.tasks;
create policy "tasks teacher" on public.tasks for all using (public.is_teacher()) with check (public.is_teacher());
drop policy if exists "tasks student update" on public.tasks;
create policy "tasks student update" on public.tasks for update using (member_id = public.me()) with check (member_id = public.me());
create or replace function public.tasks_guard() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_teacher() then
    new.member_id := old.member_id; new.cat := old.cat; new.title := old.title; new.body := old.body; new.due := old.due;
    new.done_at := case when new.done and not old.done then now() when not new.done then null else old.done_at end;
  end if;
  return new;
end;
$$;
drop trigger if exists tasks_guard on public.tasks;
create trigger tasks_guard before update on public.tasks for each row execute function public.tasks_guard();

-- 학교별 준비 항목 (선생님이 고침 · 모두 읽음)
create table if not exists public.kv (k text primary key, v jsonb not null default '{}'::jsonb);
alter table public.kv enable row level security;
drop policy if exists "kv read" on public.kv;
create policy "kv read" on public.kv for select using (public.me() is not null);
drop policy if exists "kv teacher" on public.kv;
create policy "kv teacher" on public.kv for all using (public.is_teacher()) with check (public.is_teacher());

-- ───────── 모두 보는 내용 (선생님이 고침) ─────────
create table if not exists public.questions (id bigint generated always as identity primary key, cat text, body text not null);
create table if not exists public.quests (id bigint generated always as identity primary key, title text not null, body text);
create table if not exists public.recipes (id bigint generated always as identity primary key, title text not null, steps text not null);
create table if not exists public.places (id bigint generated always as identity primary key, name text not null, descr text, meet text);
do $$
declare t text;
begin
  foreach t in array array['questions', 'quests', 'recipes', 'places'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('drop policy if exists "%s read" on public.%I', t, t);
    execute format('create policy "%s read" on public.%I for select using (public.me() is not null)', t, t);
    execute format('drop policy if exists "%s teacher" on public.%I', t, t);
    execute format('create policy "%s teacher" on public.%I for all using (public.is_teacher()) with check (public.is_teacher())', t, t);
  end loop;
end $$;

-- 기본 내용 (비어 있을 때만 넣음)
insert into public.questions (cat, body) select * from (values ('자기소개 · 동기', '사진을 시작하게 된 계기는 무엇인가요?'), ('자기소개 · 동기', '왜 이 학교 사진과에 지원했나요?'), ('자기소개 · 동기', '입학하면 어떤 작업을 해 보고 싶나요?'), ('자기소개 · 동기', '본인이 생각하는 좋은 사진은 무엇인가요?'), ('작업 · 포트폴리오', '포트폴리오에서 가장 중요한 한 장을 고르고 이유를 말해 보세요.'), ('작업 · 포트폴리오', '이 연작의 순서는 어떤 기준으로 정했나요?'), ('작업 · 포트폴리오', '작업하면서 가장 어려웠던 점과 해결한 방법은?'), ('작업 · 포트폴리오', '이 사진을 찍을 때 노출과 렌즈는 어떻게 정했나요?'), ('작업 · 포트폴리오', '작가노트의 첫 문장을 왜 그렇게 썼나요?'), ('작업 · 포트폴리오', '다음 작업은 무엇을 찍을 계획인가요?'), ('사진 이론', '노출의 3요소를 설명해 보세요.'), ('사진 이론', '피사계 심도에 영향을 주는 요소는 무엇인가요?'), ('사진 이론', '필름과 디지털 센서는 빛을 어떻게 다르게 기록하나요?'), ('사진 이론', '색온도와 화이트밸런스는 어떤 관계인가요?'), ('사진 이론', '광각 렌즈와 망원 렌즈의 원근감 차이를 설명해 보세요.'), ('사진사 · 미학', '좋아하는 사진가 한 명과 그 이유는?'), ('사진사 · 미학', '''결정적 순간''이란 무엇인가요?'), ('사진사 · 미학', '스투디움과 푼크툼을 설명해 보세요.'), ('사진사 · 미학', '회화주의와 스트레이트 포토그래피는 어떻게 다른가요?'), ('사진사 · 미학', '뉴 토포그래픽스는 이전 풍경사진과 무엇이 다른가요?'), ('사진사 · 미학', '포스트모더니즘 사진에서 ''전유''란 무엇인가요?'), ('사진사 · 미학', '한국 사진사에서 기억나는 사진가 한 명을 소개해 보세요.'), ('사진과 사회', 'AI로 만든 이미지도 사진이라고 할 수 있을까요?'), ('사진과 사회', 'SNS 시대에 사진의 의미는 어떻게 달라졌나요?'), ('사진과 사회', '다큐멘터리 사진에는 어떤 윤리 문제가 있을까요?')) v where not exists (select 1 from public.questions);
insert into public.quests (title, body) select * from (values ('한 자리 한 시간', '같은 자리에서 한 시간 동안 빛이 바뀌는 걸 12장. 발은 움직이지 않는다.'), ('그림자만', '사물은 빼고 그림자만 20장. 그림자가 주인공이 되게.'), ('색 하나', '하루 동안 한 가지 색만 찾아 찍기. 그 색이 화면의 3분의 1을 넘지 않게.'), ('36장', '필름 한 롤처럼 하루 36장만 찍고 하나도 지우지 않기. 36장 전부 가져오기.'), ('같은 대상 50장', '컵, 의자처럼 평범한 대상 하나를 50장. 같은 사진이 한 장도 없게.'), ('창문', '창 안에서 밖을, 밖에서 안을. 유리 한 장 사이의 거리를 생각하며 10장.'), ('손', '얼굴 없이 손만으로 그 사람을 보여주기. 아는 사람 5명.'), ('같은 길 일주일', '매일 같은 길, 같은 시간에 한 장씩 일주일. 무엇이 달라졌는지 찾기.'), ('소리 찍기', '소리가 들리는 것 같은 사진 10장. 소리를 내는 물건은 빼고.'), ('내 방의 초상', '나를 모르는 사람이 보고 나를 짐작할 수 있게 내 방을 8장.'), ('1미터', '1미터 안에서만 찍기. 줌 대신 몸을 움직여 거리를 바꾸기.'), ('밤', '삼각대 없이 밤 사진 10장. 감도와 셔터속도를 같이 적어 오기.')) v where not exists (select 1 from public.quests);
insert into public.recipes (title, steps) select * from (values ('필름 톤 — 따뜻하고 부드럽게', '노출 +0.3
대비 −10
밝은 영역 −30, 어두운 영역 +20
톤 곡선: 검정 점을 살짝 올려 매트하게
색온도 따뜻하게
색 보정: 그림자에 청록 살짝
효과: 그레인 20~30'), ('맑은 하이키', '노출 +0.7
대비 −20
밝은 영역 −40, 흰색 계열 +10
채도 −10, 생동감 +10
색온도 살짝 차갑게'), ('흑백 고대비', '흑백으로 변환
대비 +30
검정 계열 −20, 흰색 계열 +15
흑백 혼합: 빨강·주황 밝게(피부), 파랑 어둡게(하늘)
효과: 비네팅 −10, 그레인 25')) v where not exists (select 1 from public.recipes);
insert into public.places (name, descr, meet) select * from (values ('연남동 · 연희동', '낮은 주택, 골목, 담장 위 식물', '홍대입구역 3번 출구'), ('서촌', '한옥 골목, 오래된 가게 간판', '경복궁역'), ('망원한강공원', '노을, 강변 실루엣', '망원역에서 걸어서')) v where not exists (select 1 from public.places);

-- ───────── 파일 저장소 ─────────
insert into storage.buckets (id, name, public) values ('materials', 'materials', false), ('photos', 'photos', false)
on conflict (id) do nothing;

drop policy if exists "vs materials read" on storage.objects;
create policy "vs materials read" on storage.objects for select
  using (bucket_id = 'materials' and public.me() is not null);
drop policy if exists "vs materials write" on storage.objects;
create policy "vs materials write" on storage.objects for insert
  with check (bucket_id = 'materials' and public.is_teacher());
drop policy if exists "vs materials delete" on storage.objects;
create policy "vs materials delete" on storage.objects for delete
  using (bucket_id = 'materials' and public.is_teacher());

drop policy if exists "vs photos read" on storage.objects;
create policy "vs photos read" on storage.objects for select
  using (bucket_id = 'photos' and ((storage.foldername(name))[1] = public.me()::text or public.is_teacher()));
drop policy if exists "vs photos write" on storage.objects;
create policy "vs photos write" on storage.objects for insert
  with check (bucket_id = 'photos' and ((storage.foldername(name))[1] = public.me()::text or public.is_teacher()));
drop policy if exists "vs photos delete" on storage.objects;
create policy "vs photos delete" on storage.objects for delete
  using (bucket_id = 'photos' and ((storage.foldername(name))[1] = public.me()::text or public.is_teacher()));
