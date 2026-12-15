-- Run this once in Supabase Dashboard > SQL Editor.

create table if not exists public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  full_name text not null default '',
  email text,
  role text not null default 'student' check (role in ('student', 'admin')),
  created_at timestamptz not null default now()
);

create table if not exists public.student_enrollments (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.profiles (id) on delete cascade,
  course_title text not null,
  progress_percent integer not null default 0
    check (progress_percent between 0 and 100),
  enrolled_at timestamptz not null default now()
);

create table if not exists public.student_registrations (
  student_id uuid primary key references public.profiles (id) on delete cascade,
  full_name text not null,
  email text not null,
  phone text not null,
  home_address text not null,
  guardian_name text not null,
  guardian_relationship text not null,
  guardian_phone text not null,
  selected_courses text[] not null check (
    cardinality(selected_courses) > 0
    and selected_courses <@ array[
      'Basic Computer Appreciation',
      'Microsoft Word',
      'Excel',
      'PowerPoint',
      'Internet & Email',
      'Graphic Design',
      'Web Design',
      'Web Development',
      'Basic Coding',
      'Other ICT courses'
    ]::text[]
  ),
  other_course text,
  submitted_at timestamptz not null default now()
);

create index if not exists student_enrollments_student_id_idx
  on public.student_enrollments (student_id);

create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.profiles
    where id = (select auth.uid())
      and role = 'admin'
  );
$$;

revoke all on function public.is_admin() from public;
grant execute on function public.is_admin() to authenticated;

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  selected_course_names text[];
  student_name text;
  student_phone text;
  student_address text;
  parent_name text;
  parent_relationship text;
  parent_phone text;
  other_course_name text;
begin
  insert into public.profiles (id, full_name, email)
  values (
    new.id,
    coalesce(new.raw_user_meta_data ->> 'full_name', ''),
    new.email
  )
  on conflict (id) do nothing;

  if case
       when jsonb_typeof(new.raw_user_meta_data -> 'selected_courses') = 'array'
         then jsonb_array_length(new.raw_user_meta_data -> 'selected_courses') > 0
       else false
     end then
    select coalesce(array_agg(selected.value), '{}'::text[])
    into selected_course_names
    from jsonb_array_elements_text(new.raw_user_meta_data -> 'selected_courses') as selected(value)
    where selected.value = any (array[
      'Basic Computer Appreciation',
      'Microsoft Word',
      'Excel',
      'PowerPoint',
      'Internet & Email',
      'Graphic Design',
      'Web Design',
      'Web Development',
      'Basic Coding',
      'Other ICT courses'
    ]::text[]);

    student_name := nullif(btrim(new.raw_user_meta_data ->> 'full_name'), '');
    student_phone := nullif(btrim(new.raw_user_meta_data ->> 'phone'), '');
    student_address := nullif(btrim(new.raw_user_meta_data ->> 'home_address'), '');
    parent_name := nullif(btrim(new.raw_user_meta_data ->> 'guardian_name'), '');
    parent_relationship := nullif(btrim(new.raw_user_meta_data ->> 'guardian_relationship'), '');
    parent_phone := nullif(btrim(new.raw_user_meta_data ->> 'guardian_phone'), '');
    other_course_name := nullif(btrim(new.raw_user_meta_data ->> 'other_course'), '');

    if cardinality(selected_course_names) = 0
       or student_name is null
       or student_phone is null
       or student_address is null
       or parent_name is null
       or parent_relationship is null
       or parent_phone is null
       or (
         'Other ICT courses' = any(selected_course_names)
         and other_course_name is null
       ) then
      raise exception 'Student registration information is incomplete or invalid';
    end if;

    insert into public.student_registrations (
      student_id, full_name, email, phone, home_address,
      guardian_name, guardian_relationship, guardian_phone,
      selected_courses, other_course
    )
    values (
      new.id, student_name, new.email, student_phone, student_address,
      parent_name, parent_relationship, parent_phone,
      selected_course_names, other_course_name
    )
    on conflict (student_id) do nothing;

    insert into public.student_enrollments (student_id, course_title)
    select
      new.id,
      case
        when course.course_title = 'Other ICT courses'
          then 'Other ICT: ' || other_course_name
        else course.course_title
      end
    from unnest(selected_course_names) as course(course_title);
  end if;

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_user();

insert into public.profiles (id, full_name, email, created_at)
select
  id,
  coalesce(raw_user_meta_data ->> 'full_name', ''),
  email,
  created_at
from auth.users
on conflict (id) do nothing;

alter table public.profiles enable row level security;
alter table public.student_enrollments enable row level security;
alter table public.student_registrations enable row level security;

grant select on public.profiles to authenticated;
grant select on public.student_enrollments to authenticated;
grant select on public.student_registrations to authenticated;

drop policy if exists "Users can read their profile or admins can read all profiles"
  on public.profiles;
create policy "Users can read their profile or admins can read all profiles"
  on public.profiles
  for select
  to authenticated
  using (id = (select auth.uid()) or (select public.is_admin()));

drop policy if exists "Students can read their enrollments or admins can read all"
  on public.student_enrollments;
create policy "Students can read their enrollments or admins can read all"
  on public.student_enrollments
  for select
  to authenticated
  using (student_id = (select auth.uid()) or (select public.is_admin()));

drop policy if exists "Students can read their registration or admins can read all"
  on public.student_registrations;
create policy "Students can read their registration or admins can read all"
  on public.student_registrations
  for select
  to authenticated
  using (student_id = (select auth.uid()) or (select public.is_admin()));

-- After creating the first account, promote it to admin in the SQL Editor:
-- update public.profiles set role = 'admin' where email = 'your-admin@email.com';
