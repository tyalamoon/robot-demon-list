-- Track new submissions using the authenticated request, never a supplied name.
create schema if not exists rdl_private;
revoke all on schema rdl_private from public, anon, authenticated;
create table rdl_private.receipts (
  source text not null,
  item_id text not null,
  account_id uuid references auth.users(id) on delete cascade,
  kind text not null,
  title text not null,
  status text not null,
  submitted_at timestamptz not null default now(),
  reason text,
  primary key (source,item_id)
);
alter table rdl_private.receipts enable row level security;
revoke all on rdl_private.receipts from public, anon, authenticated;
create index receipts_by_account on rdl_private.receipts(account_id,submitted_at desc);

create function rdl_private.track_submission() returns trigger
language plpgsql security definer set search_path = '' as $$
declare
  label text;
  heading text;
  lines text[];
begin
  if tg_op = 'DELETE' then
    delete from rdl_private.receipts where source=tg_table_name and item_id=old.id::text;
    return old;
  elsif tg_op = 'UPDATE' then
    update rdl_private.receipts set status=new.status::text, reason=null
      where source=tg_table_name and item_id=new.id::text and status<>new.status::text;
    return new;
  end if;
  if new.status <> 'pending' then return new; end if;
  if tg_table_name = 'record_submissions' then
    lines := string_to_array(replace(replace(coalesce(new.notes,''),chr(13),''),chr(92)||'n',chr(10)),chr(10));
    label := case when lines[2]='Submission type: Run' then 'Run' else 'Record' end;
    heading := new.level_name || ' · ' || case
      when label='Run' and lines[3] ~ '^Run range: [0-9]+-[0-9]+%$' then replace(substr(lines[3],12),'-','–')
      else new.percent::text || '%' end;
  else
    label := case new.contribution_type when 'level_suggestion' then 'Level' when 'idea' then 'Idea' else 'Suggestion' end;
    heading := coalesce(new.payload->>'level_name',new.payload->>'idea_title',new.payload->>'pack_name',new.payload->>'target_level',label);
  end if;
  insert into rdl_private.receipts(source,item_id,account_id,kind,title,status)
    values(tg_table_name,new.id::text,auth.uid(),label,left(coalesce(heading,label),180),'pending');
  return new;
end $$;
revoke all on function rdl_private.track_submission() from public,anon,authenticated;
create trigger rdl_track_record after insert or update of status or delete on public.record_submissions
  for each row execute function rdl_private.track_submission();
create trigger rdl_track_contribution after insert or update of status or delete on public.rdl_contributions
  for each row execute function rdl_private.track_submission();

create function public.rdl_my_submissions(p_offset integer default 0)
returns table(kind text,title text,status text,submitted_at timestamptz,reason text)
language sql stable security definer set search_path = '' as $$
  select r.kind,r.title,r.status,r.submitted_at,r.reason
    from rdl_private.receipts r where r.account_id=auth.uid()
    order by r.submitted_at desc,r.source,r.item_id limit 21 offset greatest(p_offset,0)
$$;
revoke all on function public.rdl_my_submissions(integer) from public,anon;
grant execute on function public.rdl_my_submissions(integer) to authenticated;

create function public.rdl_reject_submission(p_source text,p_id text,p_reason text)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null or not coalesce(public.is_rdl_owner(),false) then
    raise exception 'Owner access required';
  end if;
  if p_reason is null or p_reason !~ '[^[:space:]]' or length(p_reason)>500 then
    raise exception 'Enter a reason of up to 500 characters';
  end if;
  if p_source='record_submissions' then
    update public.record_submissions set status='rejected' where id::text=p_id and status='pending';
  elsif p_source='rdl_contributions' then
    update public.rdl_contributions set status='rejected' where id::text=p_id and status='pending';
  else
    raise exception 'Unknown submission type';
  end if;
  if not found then raise exception 'Submission no longer pending'; end if;
  -- Older submissions have no verified account. Never assign them to the reviewer.
  insert into rdl_private.receipts as r(source,item_id,kind,title,status,reason)
    values(p_source,p_id,'Legacy','Earlier submission','rejected',btrim(p_reason))
    on conflict(source,item_id) do update set status='rejected',reason=excluded.reason;
  return exists(select 1 from rdl_private.receipts where source=p_source and item_id=p_id and account_id is not null);
end $$;
revoke all on function public.rdl_reject_submission(text,text,text) from public,anon;
grant execute on function public.rdl_reject_submission(text,text,text) to authenticated;
