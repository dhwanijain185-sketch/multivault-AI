-- MediVault AI: Supabase/PostgreSQL starter schema
-- Apply only after reviewing with your security and clinical governance team.
create extension if not exists pgcrypto;

create type public.app_role as enum ('patient','doctor','admin');
create type public.document_category as enum ('blood_test','xray','mri','prescription','consultation','other');

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  role public.app_role not null default 'patient',
  full_name text not null,
  health_id text unique,
  date_of_birth date,
  phone text,
  created_at timestamptz not null default now()
);

create table public.doctor_verifications (
  doctor_id uuid primary key references public.profiles(id) on delete cascade,
  registration_number text not null unique,
  specialty text,
  verified boolean not null default false,
  reviewed_by uuid references public.profiles(id),
  reviewed_at timestamptz
);

create table public.medical_documents (
  id uuid primary key default gen_random_uuid(),
  patient_id uuid not null references public.profiles(id),
  uploaded_by uuid not null references public.profiles(id),
  category public.document_category not null default 'other',
  title text not null,
  storage_path text not null unique,
  mime_type text,
  report_date date,
  extracted_text text,
  created_at timestamptz not null default now()
);

create table public.doctor_permissions (
  id uuid primary key default gen_random_uuid(),
  patient_id uuid not null references public.profiles(id),
  doctor_id uuid not null references public.profiles(id),
  granted_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz,
  scope text[] not null default array['read_records'],
  check (patient_id <> doctor_id)
);

create table public.consultations (
  id uuid primary key default gen_random_uuid(),
  patient_id uuid not null references public.profiles(id),
  doctor_id uuid not null references public.profiles(id),
  notes text not null,
  consultation_at timestamptz not null default now()
);

create table public.prescriptions (
  id uuid primary key default gen_random_uuid(),
  patient_id uuid not null references public.profiles(id),
  doctor_id uuid not null references public.profiles(id),
  document_id uuid references public.medical_documents(id),
  instructions text,
  created_at timestamptz not null default now()
);

create table public.audit_logs (
  id bigint generated always as identity primary key,
  actor_id uuid references public.profiles(id),
  patient_id uuid references public.profiles(id),
  action text not null,
  resource_type text not null,
  resource_id text,
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;
alter table public.doctor_verifications enable row level security;
alter table public.medical_documents enable row level security;
alter table public.doctor_permissions enable row level security;
alter table public.consultations enable row level security;
alter table public.prescriptions enable row level security;
alter table public.audit_logs enable row level security;

-- Patient can read/update own profile. Admin policies must be implemented with
-- a trusted server-side role claim; never trust a client-supplied role.
create policy "profile owner reads own profile" on public.profiles
for select to authenticated using (id = auth.uid());
create policy "profile owner updates own profile" on public.profiles
for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

-- Patients can see their own documents. Doctors can read only while verified,
-- permission is active and not expired. The storage bucket must have equivalent
-- policies; use signed URLs generated server-side after the same checks.
create policy "patient reads own documents" on public.medical_documents
for select to authenticated using (patient_id = auth.uid());
create policy "authorized verified doctor reads documents" on public.medical_documents
for select to authenticated using (
  exists (
    select 1 from public.doctor_verifications v
    join public.doctor_permissions p on p.doctor_id = v.doctor_id
    where v.doctor_id = auth.uid() and v.verified = true
      and p.patient_id = medical_documents.patient_id
      and p.revoked_at is null and p.expires_at > now()
      and 'read_records' = any(p.scope)
  )
);
create policy "patient grants own permissions" on public.doctor_permissions
for insert to authenticated with check (patient_id = auth.uid());
create policy "patient manages own permissions" on public.doctor_permissions
for update to authenticated using (patient_id = auth.uid()) with check (patient_id = auth.uid());

-- NOTE: This is a starter schema, not a complete production security policy.
-- Add policies for document inserts, consultations, prescriptions, admin review,
-- audit-log append-only writes, and private Storage bucket objects. Enforce every
-- role and consent check in trusted server functions. Do not expose service-role
-- keys in the browser. Audit logs should be written server-side and immutable.
