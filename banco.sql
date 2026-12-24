create extension if not exists pgcrypto with schema extensions;

create table public.config (
  id int primary key default 1 check (id = 1),
  saldo_inicial bigint not null default 1500,
  senha_hash text
);
insert into public.config (id) values (1);

create table public.adm_sessoes (token uuid primary key default gen_random_uuid(), criado timestamptz not null default now());

create table public.jogadores (
  id bigint generated always as identity primary key,
  nome text not null,
  saldo bigint not null,
  token uuid not null unique default gen_random_uuid()
);
create unique index jogadores_nome on public.jogadores (lower(nome));

create table public.rodadas (
  id bigint generated always as identity primary key,
  produto text not null,
  minimo bigint not null,
  status text not null default 'aberta' check (status in ('aberta','vendida','sem_lances','cancelada')),
  lance bigint,
  lider_id bigint references public.jogadores(id) on delete set null,
  lider_nome text,
  criado timestamptz not null default now()
);
create unique index uma_aberta on public.rodadas ((1)) where status = 'aberta';

create table public.lances (
  id bigint generated always as identity primary key,
  rodada_id bigint not null references public.rodadas(id) on delete cascade,
  nome text not null,
  valor bigint not null
);

alter table public.config enable row level security;
alter table public.adm_sessoes enable row level security;
alter table public.jogadores enable row level security;
alter table public.rodadas enable row level security;
alter table public.lances enable row level security;
revoke all on public.config, public.adm_sessoes, public.jogadores, public.rodadas, public.lances from anon, authenticated;

create function public.exigir_adm(p_token uuid) returns void language plpgsql security definer set search_path = '' as $$
begin
  if not exists (select 1 from public.adm_sessoes where token = p_token) then
    raise exception 'Acesso de ADM inválido. Entre novamente.';
  end if;
end $$;

create function public.adm_entrar(p_senha text) returns json language plpgsql security definer set search_path = '' as $$
declare h text; t uuid;
begin
  select senha_hash into h from public.config where id = 1 for update;
  if h is null then
    if length(coalesce(p_senha,'')) < 6 then return json_build_object('erro','Crie uma senha com pelo menos 6 caracteres.'); end if;
    update public.config set senha_hash = extensions.crypt(p_senha, extensions.gen_salt('bf')) where id = 1;
  elsif extensions.crypt(coalesce(p_senha,''), h) <> h then
    perform pg_sleep(1);
    return json_build_object('erro','Senha incorreta.');
  end if;
  insert into public.adm_sessoes default values returning token into t;
  return json_build_object('token', t);
end $$;

create function public.entrar(p_nome text) returns json language plpgsql security definer set search_path = '' as $$
declare n text; s bigint; t uuid;
begin
  n := btrim(regexp_replace(coalesce(p_nome,''), '\s+', ' ', 'g'));
  if length(n) < 2 or length(n) > 20 then raise exception 'O nome precisa ter de 2 a 20 letras.'; end if;
  select saldo_inicial into s from public.config where id = 1 for update;
  if (select count(*) from public.jogadores) >= 100 then raise exception 'A sala está cheia.'; end if;
  if exists (select 1 from public.jogadores where lower(nome) = lower(n)) then
    raise exception 'Esse nome já está em uso. Escolha outro.';
  end if;
  insert into public.jogadores (nome, saldo) values (n, s) returning token into t;
  return json_build_object('token', t);
end $$;

create function public.estado(p_token uuid default null, p_adm uuid default null) returns json language sql security definer set search_path = '' as $$
  select json_build_object(
    'saldo_inicial', (select saldo_inicial from public.config where id = 1),
    'tem_senha', (select senha_hash is not null from public.config where id = 1),
    'adm', exists (select 1 from public.adm_sessoes where token = p_adm),
    'eu', (select json_build_object('id', id, 'nome', nome, 'saldo', saldo) from public.jogadores where token = p_token),
    'rodada', (select json_build_object('id', id, 'produto', produto, 'minimo', minimo, 'status', status, 'lance', lance, 'lider_id', lider_id, 'lider', lider_nome)
               from public.rodadas order by id desc limit 1),
    'lances', coalesce((select json_agg(x) from (select nome, valor from public.lances
               where rodada_id = (select max(id) from public.rodadas) order by id desc limit 8) x), '[]'::json),
    'jogadores', coalesce((select json_agg(x) from (select id, nome, saldo from public.jogadores order by saldo desc, nome) x), '[]'::json)
  )
$$;

create function public.dar_lance(p_token uuid, p_rodada bigint, p_valor bigint) returns void language plpgsql security definer set search_path = '' as $$
declare r public.rodadas; j public.jogadores;
begin
  select * into r from public.rodadas where id = p_rodada for update;
  if r.id is null or r.status <> 'aberta' then raise exception 'Essa rodada já foi encerrada.'; end if;
  select * into j from public.jogadores where token = p_token;
  if j.id is null then raise exception 'Entre no jogo novamente.'; end if;
  if r.lider_id = j.id then raise exception 'O maior lance já é seu.'; end if;
  if p_valor is null or p_valor < r.minimo then raise exception 'O lance mínimo é %.', r.minimo; end if;
  if r.lance is not null and p_valor <= r.lance then raise exception 'Alguém foi mais rápido. O lance atual é %.', r.lance; end if;
  if p_valor > j.saldo then raise exception 'Saldo insuficiente.'; end if;
  update public.rodadas set lance = p_valor, lider_id = j.id, lider_nome = j.nome where id = r.id;
  insert into public.lances (rodada_id, nome, valor) values (r.id, j.nome, p_valor);
end $$;

create function public.adm_iniciar(p_adm uuid, p_produto text, p_minimo bigint) returns void language plpgsql security definer set search_path = '' as $$
begin
  perform public.exigir_adm(p_adm);
  if length(btrim(coalesce(p_produto,''))) < 1 or length(p_produto) > 80 then raise exception 'Escreva o nome do produto (até 80 letras).'; end if;
  if p_minimo is null or p_minimo < 1 or p_minimo > 1000000000 then raise exception 'Lance mínimo inválido.'; end if;
  if exists (select 1 from public.rodadas where status = 'aberta') then raise exception 'Já existe uma rodada aberta.'; end if;
  insert into public.rodadas (produto, minimo) values (btrim(p_produto), p_minimo);
end $$;

create function public.adm_encerrar(p_adm uuid, p_rodada bigint, p_cancelar boolean, p_lance_visto bigint) returns void language plpgsql security definer set search_path = '' as $$
declare r public.rodadas;
begin
  perform public.exigir_adm(p_adm);
  select * into r from public.rodadas where id = p_rodada for update;
  if r.id is null or r.status <> 'aberta' then raise exception 'Essa rodada já foi encerrada.'; end if;
  if p_cancelar then
    update public.rodadas set status = 'cancelada' where id = r.id;
    return;
  end if;
  if r.lance is distinct from p_lance_visto then raise exception 'Chegou um lance novo agora. Confira e encerre de novo.'; end if;
  if r.lider_id is null then
    update public.rodadas set status = 'sem_lances' where id = r.id;
  else
    update public.jogadores set saldo = saldo - r.lance where id = r.lider_id;
    update public.rodadas set status = 'vendida' where id = r.id;
  end if;
end $$;

create function public.adm_novo_jogo(p_adm uuid, p_saldo bigint) returns void language plpgsql security definer set search_path = '' as $$
begin
  perform public.exigir_adm(p_adm);
  if p_saldo is null or p_saldo < 1 or p_saldo > 1000000000 then raise exception 'Valor inicial inválido.'; end if;
  update public.config set saldo_inicial = p_saldo where id = 1;
  delete from public.rodadas where id is not null;
  delete from public.jogadores where id is not null;
end $$;

create function public.adm_remover(p_adm uuid, p_jogador bigint) returns void language plpgsql security definer set search_path = '' as $$
begin
  perform public.exigir_adm(p_adm);
  if exists (select 1 from public.rodadas where status = 'aberta' and lider_id = p_jogador) then
    raise exception 'Essa pessoa está ganhando a rodada. Encerre ou cancele antes.';
  end if;
  delete from public.jogadores where id = p_jogador;
end $$;

revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function public.adm_entrar(text), public.entrar(text), public.estado(uuid,uuid), public.dar_lance(uuid,bigint,bigint),
  public.adm_iniciar(uuid,text,bigint), public.adm_encerrar(uuid,bigint,boolean,bigint), public.adm_novo_jogo(uuid,bigint), public.adm_remover(uuid,bigint) to anon;
