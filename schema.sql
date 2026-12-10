-- INSTALACIÓN DESDE CERO: ejecutar completo en Supabase > SQL Editor
create table if not exists actividades (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users on delete cascade,
  fecha date not null,
  hora time not null default '08:00',
  titulo text not null,
  descripcion text,
  estado text not null default 'pendiente' check (estado in ('pendiente','gestionado')),
  anexos jsonb not null default '[]',
  created_at timestamptz default now()
);
create index if not exists actividades_user_fecha on actividades(user_id, fecha);
alter table actividades enable row level security;
-- Bucket privado para anexos (carpeta por usuario)
insert into storage.buckets (id, name, public) values ('anexos','anexos',false)
  on conflict do nothing;

create table if not exists permisos (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users on delete cascade,
  grantee_id uuid not null references auth.users on delete cascade,
  nivel text not null check (nivel in ('lectura','escritura')),
  unique (owner_id, grantee_id)
);
alter table permisos enable row level security;
create policy "ver permisos" on permisos for select using (owner_id = auth.uid() or grantee_id = auth.uid());
create policy "quitar permisos" on permisos for delete using (owner_id = auth.uid());

create or replace function puede(o uuid, escribir boolean) returns boolean
language sql security definer stable set search_path = public as $$
  select o = auth.uid() or exists (select 1 from permisos
    where owner_id = o and grantee_id = auth.uid() and (not escribir or nivel = 'escritura'))
$$;

create or replace function compartir_agenda(p_email text, p_nivel text) returns void
language plpgsql security definer set search_path = public as $$
declare g uuid;
begin
  select id into g from auth.users where lower(email) = lower(trim(p_email));
  if g is null then raise exception 'No existe un usuario con ese correo'; end if;
  if g = auth.uid() then raise exception 'Ese es tu propio correo'; end if;
  insert into permisos(owner_id, grantee_id, nivel) values (auth.uid(), g, p_nivel)
  on conflict (owner_id, grantee_id) do update set nivel = excluded.nivel;
end $$;

create or replace function mis_agendas() returns table(owner_id uuid, email text, nivel text)
language sql security definer stable set search_path = public as $$
  select p.owner_id, u.email::text, p.nivel from permisos p
  join auth.users u on u.id = p.owner_id where p.grantee_id = auth.uid()
$$;

create or replace function mis_permisos() returns table(id uuid, email text, nivel text)
language sql security definer stable set search_path = public as $$
  select p.id, u.email::text, p.nivel from permisos p
  join auth.users u on u.id = p.grantee_id where p.owner_id = auth.uid()
$$;

-- Actividades: dueño, o con permiso
create policy "act ver" on actividades for select using (puede(user_id, false));
create policy "act crear" on actividades for insert with check (puede(user_id, true));
create policy "act editar" on actividades for update using (puede(user_id, true)) with check (puede(user_id, true));
create policy "act borrar" on actividades for delete using (puede(user_id, true));

-- Anexos: la carpeta raíz es el id del dueño
create policy "anx ver" on storage.objects for select
  using (bucket_id = 'anexos' and puede(((storage.foldername(name))[1])::uuid, false));
create policy "anx crear" on storage.objects for insert
  with check (bucket_id = 'anexos' and puede(((storage.foldername(name))[1])::uuid, true));
create policy "anx editar" on storage.objects for update
  using (bucket_id = 'anexos' and puede(((storage.foldername(name))[1])::uuid, true));
create policy "anx borrar" on storage.objects for delete
  using (bucket_id = 'anexos' and puede(((storage.foldername(name))[1])::uuid, true));
