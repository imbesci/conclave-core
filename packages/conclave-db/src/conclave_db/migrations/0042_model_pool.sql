-- The models an admin has enabled for each provider, limits for subagents and default thinking levels, versioned inside
-- platform_config like every other platform setting.
--
-- The default is the list the model picker offered until now. Three older OpenRouter models are left out because a
-- provider can have at most 10; they are put back below when they are in use. A default, not an update: the table is
-- append-only, and rows written before this keep their audit trail. Same lists as DEFAULT_MODEL_POOLS in model_pool.py.
alter table platform_config
  add column if not exists model_pools jsonb not null default '{
    "openrouter": [
      {"id": "anthropic/claude-opus-4.6", "name": "Claude Opus 4.6", "note": "Hardest reasoning and long documents. Slower, and among the most expensive."},
      {"id": "anthropic/claude-sonnet-4.6", "name": "Claude Sonnet 4.6", "note": "Strong all-rounder for analysis, writing and tool use. Medium speed and cost."},
      {"id": "anthropic/claude-sonnet-4.5", "name": "Claude Sonnet 4.5", "note": "Strong all-rounder for analysis, writing and tool use. Medium speed and cost."},
      {"id": "anthropic/claude-haiku-4.5", "name": "Claude Haiku 4.5", "note": "Quick lookups, summaries and simple steps. Fast and cheap."},
      {"id": "openai/gpt-5.4", "name": "GPT-5.4", "note": "Hard reasoning, code and calculations. Slower and more expensive."},
      {"id": "openai/gpt-5-mini", "name": "GPT-5 Mini", "note": "Routine steps that still need some reasoning. Fast and cheap."},
      {"id": "openai/gpt-4.1", "name": "GPT-4.1", "note": "Following instructions closely without a thinking step. Medium speed and cost."},
      {"id": "google/gemini-3.1-pro-preview", "name": "Gemini 3.1 Pro", "note": "Long documents, charts and images. Medium speed, higher cost."},
      {"id": "google/gemini-3.5-flash", "name": "Gemini 3.5 Flash", "note": "Reading a lot of material quickly. Fast, lower cost."},
      {"id": "deepseek/deepseek-r1-0528", "name": "DeepSeek R1", "note": "Step-by-step reasoning on a budget. Slow, but cheap."}
    ],
    "bedrock": [
      {"id": "us.anthropic.claude-opus-4-6-v1", "name": "Claude Opus 4.6", "note": "Hardest reasoning and long documents. Slower, and among the most expensive."},
      {"id": "us.anthropic.claude-sonnet-4-6", "name": "Claude Sonnet 4.6", "note": "Strong all-rounder for analysis, writing and tool use. Medium speed and cost."},
      {"id": "us.anthropic.claude-sonnet-4-5-20250929-v1:0", "name": "Claude Sonnet 4.5", "note": "Strong all-rounder for analysis, writing and tool use. Medium speed and cost."},
      {"id": "us.anthropic.claude-opus-4-5-20251101-v1:0", "name": "Claude Opus 4.5", "note": "Hardest reasoning and long documents. Slower, and among the most expensive."},
      {"id": "us.anthropic.claude-haiku-4-5-20251001-v1:0", "name": "Claude Haiku 4.5", "note": "Quick lookups, summaries and simple steps. Fast and cheap."},
      {"id": "amazon.nova-pro-v1:0", "name": "Amazon Nova Pro", "note": "General work on text and images. Medium speed, lower cost."},
      {"id": "amazon.nova-2-lite-v1:0", "name": "Amazon Nova 2 Lite", "note": "Simple, high-volume steps. Fast and cheap."}
    ]
  }'::jsonb,
  add column if not exists max_subagent_turns int not null default 40
    check (max_subagent_turns between 5 and 80),
  add column if not exists max_concurrent_subagents int not null default 3
    check (max_concurrent_subagents between 1 and 10),
  add column if not exists lead_thinking_level text not null default 'medium'
    check (lead_thinking_level in ('off', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max')),
  add column if not exists subagent_thinking_level text not null default 'medium'
    check (subagent_thinking_level in ('off', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max'));

-- Models in use now stay enabled. Until now anyone could type an OpenRouter id for one run, so besides the lead and
-- specialist models that means: models of runs in the last 30 days, people's own default models, and models saved on
-- workflows. When one isn't in the list, a new version puts all of them first, latest use first, and drops unused
-- models from the end to stay within 10.
do $$
declare
  cur   platform_config;
  pools jsonb;
  pool  jsonb;
  used  text[];
  prov  text;
  why   text := 'Enabled the models already in use';
begin
  select * into cur from platform_config order by version desc limit 1;
  if not found then
    return;
  end if;
  pools := cur.model_pools;
  foreach prov in array array['openrouter', 'bedrock'] loop
    pool := pools -> prov;
    with setting (id, rank) as (
      values (trim(cur.lead_model), 0), (trim(cur.specialist_model), 1)
    ),
    seen (id, rank, at) as (
      -- With no provider chosen, the id says whose it is: only OpenRouter's have a slash.
      select id, rank, null::timestamptz from setting
      where prov = case
        when cur.model_provider in ('openrouter', 'bedrock') then cur.model_provider
        when position('/' in id) > 0 then 'openrouter'
        else 'bedrock'
      end
      union all
      -- Runs record 'openrouter/<id>' and 'amazon-bedrock/<id>'.
      select substr(m.key, position('/' in m.key) + 1), 2, coalesce(t.ended_at, t.created_at)
      from task t
      cross join lateral jsonb_object_keys(
        case when jsonb_typeof(t.usage -> 'models') = 'object' then t.usage -> 'models' else '{}'::jsonb end
      ) as m(key)
      where cur.model_provider in ('', prov)
        and coalesce(t.ended_at, t.created_at) >= now() - interval '30 days'
        and split_part(m.key, '/', 1) = case prov when 'bedrock' then 'amazon-bedrock' else prov end
      union all
      select saved.id, 2, saved.at
      from (
        select trim(default_model), updated_at, extras ->> 'default_model_provider' from user_preference
        union all
        select trim(model_id), updated_at, null from workflow_agent
      ) as saved(id, at, provider)
      where cur.model_provider in ('', prov)
        and prov = coalesce(
          nullif(saved.provider, ''), case when position('/' in saved.id) > 0 then 'openrouter' else 'bedrock' end
        )
    ),
    ranked as (
      select id, min(rank) as rank, max(at) as at from seen
      where id ~ '^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,199}$'
        -- As each provider writes them. The two settings are kept as they are: they already run.
        and (rank < 2 or (prov = 'openrouter') = (id ~ '^[A-Za-z0-9._-]+/[A-Za-z0-9._:/+-]{1,180}$'))
      group by id
    )
    select coalesce(array_agg(id order by rank, at desc nulls last, id), '{}') into used from ranked;

    if cardinality(used) > 10 then
      why := why || format(
        '. %s had %s models in use: kept the lead and specialist models and the most recently used, 10 in all',
        case prov when 'bedrock' then 'Amazon Bedrock' else 'OpenRouter' end, cardinality(used)
      );
      used := used[1:10];
    end if;
    continue when not exists (
      select 1 from unnest(used) as u(id) where not pool @> jsonb_build_array(jsonb_build_object('id', u.id))
    );

    select jsonb_agg(entry order by place) into pool
    from (
      select entry, place from (
        select coalesce(
                 (select e.m from jsonb_array_elements(pool) as e(m) where e.m ->> 'id' = u.id),
                 (select jsonb_build_object('id', k.id, 'name', k.name, 'note', k.note)
                  from (values
                    ('anthropic/claude-opus-4.5', 'Claude Opus 4.5', 'Hardest reasoning and long documents. Slower, and among the most expensive.'),
                    ('openai/gpt-5.2', 'GPT-5.2', 'Hard reasoning, code and calculations. Slower and more expensive.'),
                    ('google/gemini-2.5-pro-preview', 'Gemini 2.5 Pro', 'Long documents, charts and images. Medium speed, higher cost.')
                  ) as k(id, name, note)
                  where k.id = u.id),
                 jsonb_build_object('id', u.id, 'name', left(regexp_replace(u.id, '^.*/', ''), 80), 'note', '')
               ) as entry,
               u.ord as place
        from unnest(used) with ordinality as u(id, ord)
        union all
        select e.m, 100 + e.ord
        from jsonb_array_elements(pool) with ordinality as e(m, ord)
        where e.m ->> 'id' <> all (used)
      ) as wanted
      order by place
      limit 10
    ) as kept;
    pools := jsonb_set(pools, array[prov], pool);
  end loop;
  if pools <> cur.model_pools then
    insert into platform_config (
      model_provider, lead_model, specialist_model, default_label_mode, max_task_runtime_seconds,
      max_concurrent_tasks_per_room, actions_frozen, disabled_servers, disabled_tools, export_deny_regex,
      verification_floor, system_prompts, model_pools, changed_by, reason
    )
    values (
      cur.model_provider, cur.lead_model, cur.specialist_model, cur.default_label_mode, cur.max_task_runtime_seconds,
      cur.max_concurrent_tasks_per_room, cur.actions_frozen, cur.disabled_servers, cur.disabled_tools,
      cur.export_deny_regex, cur.verification_floor, cur.system_prompts, pools, 'system',
      why
    );
  end if;
end $$;
