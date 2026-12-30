-- 0073_whole_feature_flags.sql: consolidate feature flags into 27 clean, flat whole-feature toggles.
--
-- Migration safety invariants:
-- 1. Never turns a previously denied, disabled, or killed feature back ON (zero-leak conservative merge).
-- 2. Preserves parent/child & memory-merge effective rule precedence across ALL scope tiers
--    (global < division < group < space < user): a one-sided allow is kept ONLY if the other flag
--    defaults ON (or has a global allow) and has NO deny at any broader scope tier.
-- 3. Merges conservatively on conflict if target rows already exist, preserving kills, disables, and
--    the stricter 'intersection' private_room_policy.
-- 4. Escalates kills, default_enabled=false, and active deny rules from removed fractional sub-flags
--    (`calculators.*`, `platform_tools.*`) up to their parent whole feature.
-- 5. Aligns `applied_flag_version` on live timed change requests without letting a temporary disable
--    revert re-enable a feature whose merged counterpart was permanently disabled, and deduplicates
--    overlapping timed disables so the longer timer wins.

-- 1. Propagate kills, global disables, and active deny rules from removed fractional sub-flags up to their whole feature (H1).
do $$
declare
  grp record;
  sub_killed boolean;
  sub_reason text;
  sub_kby text;
  sub_kat timestamptz;
  sub_disabled boolean;
  drule record;
  d_tier int;
begin
  for grp in
    select * from (values
      ('calculators',    array['calculators.agents', 'calculators.user_authoring']),
      ('platform_tools', array[
        'platform_tools.find_work', 'platform_tools.start_session', 'platform_tools.copy_to_room',
        'platform_tools.create_grid', 'platform_tools.post_to_room', 'platform_tools.save_draft',
        'platform_tools.needs_me'
      ])
    ) as t(parent_key, sub_keys)
  loop
    -- 1a. Emergency kill escalation
    select true, kill_reason, killed_by, killed_at
      into sub_killed, sub_reason, sub_kby, sub_kat
    from feature_flag
    where feature_key = any(grp.sub_keys) and kill_switched = true
    order by killed_at desc nulls last
    limit 1;

    if found then
      update feature_flag
      set kill_switched = true,
          kill_reason = case when kill_switched then kill_reason else coalesce(sub_reason, '') end,
          killed_by = case when kill_switched then killed_by else sub_kby end,
          killed_at = case when kill_switched then killed_at else sub_kat end,
          version = version + 1,
          updated_at = now()
      where feature_key = grp.parent_key;

      update feature_change_request
      set reverted_at = now(),
          decision_reason = 'Auto-revert superseded: sub-feature was killed during migration 0073'
      where feature_key = grp.parent_key
        and action = 'disable'
        and status = 'applied'
        and expires_at is not null
        and reverted_at is null;
    end if;

    -- 1b. Default-off escalation (unless the sub-flag has an active global allow overriding default_enabled=false)
    select exists(
      select 1 from feature_flag sf
      where sf.feature_key = any(grp.sub_keys)
        and sf.default_enabled = false
        and not exists (
          select 1 from feature_flag_rule sr
          where sr.feature_key = sf.feature_key and sr.scope_kind = 'global' and sr.scope_id = '*'
            and sr.effect = 'allow' and (sr.expires_at is null or sr.expires_at > now())
        )
    ) into sub_disabled;

    if sub_disabled then
      update feature_flag
      set default_enabled = false,
          version = version + 1,
          updated_at = now()
      where feature_key = grp.parent_key;

      -- Drop ALL allow rules on the parent (scoped allows must not re-enable a default-off sub-feature).
      delete from feature_flag_rule
      where feature_key = grp.parent_key and effect = 'allow';

      -- Supersede any active timed disable on parent so its revert cannot re-enable the disabled sub-feature.
      update feature_change_request
      set reverted_at = now(),
          decision_reason = 'Auto-revert superseded: sub-feature was disabled during migration 0073'
      where feature_key = grp.parent_key
        and action = 'disable'
        and status = 'applied'
        and expires_at is not null
        and reverted_at is null;
    end if;

    -- 1c. Stricter private_room_policy escalation
    if exists (
      select 1 from feature_flag
      where feature_key = any(grp.sub_keys) and private_room_policy = 'intersection'
    ) then
      update feature_flag
      set private_room_policy = 'intersection',
          updated_at = now()
      where feature_key = grp.parent_key;
    end if;

    -- 1d. Active deny rules on removed sub-flags carry onto parent (and suppress narrower parent allows that would override them)
    for drule in
      select scope_kind, scope_id,
             case when bool_or(expires_at is null) then null else max(expires_at) end as expires_at,
             min(created_by) as created_by,
             min(created_at) as created_at
      from feature_flag_rule
      where feature_key = any(grp.sub_keys)
        and effect = 'deny'
        and (expires_at is null or expires_at > now())
      group by scope_kind, scope_id
    loop
      d_tier := case drule.scope_kind
        when 'global' then 0 when 'division' then 1 when 'group' then 2 when 'space' then 3 else 4
      end;
      delete from feature_flag_rule
      where feature_key = grp.parent_key
        and effect = 'allow'
        and (case scope_kind
               when 'global' then 0 when 'division' then 1 when 'group' then 2 when 'space' then 3 else 4
             end) > d_tier;

      insert into feature_flag_rule (
        rule_id, feature_key, scope_kind, scope_id, effect, expires_at, created_by, created_at, updated_at
      )
      values (
        'ffr_e_' || md5(grp.parent_key || ':' || drule.scope_kind || ':' || drule.scope_id),
        grp.parent_key, drule.scope_kind, drule.scope_id, 'deny', drule.expires_at,
        coalesce(drule.created_by, 'system'), coalesce(drule.created_at, now()), now()
      )
      on conflict (feature_key, scope_kind, scope_id) do update
        set effect = 'deny',
            expires_at = case
              when feature_flag_rule.effect = 'deny' then
                case when feature_flag_rule.expires_at is null or excluded.expires_at is null then null
                     else greatest(feature_flag_rule.expires_at, excluded.expires_at) end
              else excluded.expires_at
            end,
            updated_at = now();

      update feature_flag
      set version = version + 1,
          updated_at = now()
      where feature_key = grp.parent_key;
    end loop;
  end loop;
end $$;

-- 2. Migrate 1:1 renamed flags (`automations.*`, `sandbox.*`, `chat_bridges`) with cross-scope zero-leak folding.
do $$
declare
  rec record;
  src feature_flag%rowtype;
  par feature_flag%rowtype;
  has_src boolean;
  has_par boolean;
  p_def boolean;
  c_def boolean;
  p_global_allow boolean;
  c_global_allow boolean;
  eff_enabled boolean;
  eff_killed boolean;
  eff_kill_reason text;
  eff_killed_by text;
  eff_killed_at timestamptz;
  eff_policy text;
  target_ver int;
  sc record;
  sc_tier int;
  p_rule feature_flag_rule%rowtype;
  c_rule feature_flag_rule%rowtype;
  has_pr boolean;
  has_cr boolean;
  p_has_broader_deny boolean;
  c_has_broader_deny boolean;
  merged_effect text;
  merged_expires timestamptz;
  merged_req text;
  merged_by text;
  merged_created timestamptz;
  par_has_timed_disable boolean;
  src_has_timed_disable boolean;
  par_max_disable_exp timestamptz;
  src_max_disable_exp timestamptz;
begin
  for rec in
    select * from (values
      ('monitors',            'automations.monitors',        'automations', 'automations', 'Monitors & watchlists',              'Continuous metric monitors, watchlists, threshold alerts, and background watcher runs.'),
      ('workflows',           'automations.workflows',       'automations', 'automations', 'Autonomous workflows & event bus',   'Cron and webhook-driven workflow agents, event sources, and workflow state.'),
      ('playbooks',           'automations.playbooks',       'automations', 'automations', 'Scheduled playbooks',                'Recurring Temporal-scheduled desk playbooks with materiality diff alerts.'),
      ('skills',              'automations.skills',          'automations', 'automations', 'Slash-command skills',               'Reusable slash-command prompt templates with typed parameters and composer autocomplete.'),
      ('sandbox_python',      'sandbox.python',              'sandbox',     'room_tools',  'Sandboxed Python & shell workbench', 'Run Python analysis scripts, shell commands, and persistent workbenches in isolated microVMs.'),
      ('office_deliverables', 'sandbox.office_deliverables', 'sandbox',     'room_tools',  'Office deliverables & brand kits',   'Generate and revise Word, Excel, PowerPoint, and PDF deliverables with Corporate Brand Kits, Slide Packs, and Geometric QA (disable Sandboxed Python separately to block arbitrary Python file generation).'),
      ('microsoft_teams',     'chat_bridges',                null,          'integrations','Microsoft Teams integration',        'Teams bot account linking, interactive Adaptive Card approvals, and room-to-Teams channel bridges.')
    ) as t(new_key, old_key, old_parent, cat, disp, descr)
  loop
    select * into src from feature_flag where feature_key = rec.old_key;
    has_src := found;
    has_par := false;
    par := null;
    if rec.old_parent is not null then
      select * into par from feature_flag where feature_key = rec.old_parent;
      has_par := found;
    end if;

    if has_src or has_par then
      p_def := (not has_par) or coalesce(par.default_enabled, true);
      c_def := (not has_src) or coalesce(src.default_enabled, true);
      eff_enabled := p_def and c_def;
      eff_killed := (has_src and coalesce(src.kill_switched, false)) or (has_par and coalesce(par.kill_switched, false));
      eff_kill_reason := case
        when has_src and coalesce(src.kill_switched, false) then coalesce(src.kill_reason, '')
        when has_par and coalesce(par.kill_switched, false) then coalesce(par.kill_reason, '')
        else ''
      end;
      eff_killed_by := case
        when has_src and coalesce(src.kill_switched, false) then src.killed_by
        when has_par and coalesce(par.kill_switched, false) then par.killed_by
        else null
      end;
      eff_killed_at := case
        when has_src and coalesce(src.kill_switched, false) then src.killed_at
        when has_par and coalesce(par.kill_switched, false) then par.killed_at
        else null
      end;
      eff_policy := case
        when (has_src and src.private_room_policy = 'intersection')
          or (has_par and par.private_room_policy = 'intersection') then 'intersection'
        else coalesce(src.private_room_policy, par.private_room_policy)
      end;
      target_ver := greatest(coalesce(src.version, 1), coalesce(par.version, 1));

      insert into feature_flag (
        feature_key, parent_key, category, display_name, description,
        default_enabled, kill_switched, kill_reason, killed_by, killed_at,
        private_room_policy, owners, approval_policy, version, updated_by, updated_at
      )
      values (
        rec.new_key, null, rec.cat, rec.disp, rec.descr,
        eff_enabled, eff_killed, eff_kill_reason, eff_killed_by, eff_killed_at,
        eff_policy,
        coalesce(src.owners, par.owners, '[{"kind":"role","id":"platform_admin"}]'::jsonb),
        coalesce(src.approval_policy, par.approval_policy, '{"enable_stages":[{"kind":"owner","label":"Feature owner"}],"disable_requires_approval":false,"allow_owner_self_approve":true,"reminder_hours":24,"ttl_hours":168}'::jsonb),
        target_ver,
        coalesce(src.updated_by, par.updated_by, 'system'),
        coalesce(src.updated_at, par.updated_at, now())
      )
      on conflict (feature_key) do update
        set parent_key = null,
            category = excluded.category,
            display_name = excluded.display_name,
            description = excluded.description,
            default_enabled = feature_flag.default_enabled and excluded.default_enabled,
            kill_switched = feature_flag.kill_switched or excluded.kill_switched,
            kill_reason = case
              when feature_flag.kill_switched then feature_flag.kill_reason
              when excluded.kill_switched then excluded.kill_reason
              else ''
            end,
            killed_by = case
              when feature_flag.kill_switched then feature_flag.killed_by
              when excluded.kill_switched then excluded.killed_by
              else null
            end,
            killed_at = case
              when feature_flag.kill_switched then feature_flag.killed_at
              when excluded.kill_switched then excluded.killed_at
              else null
            end,
            private_room_policy = case
              when feature_flag.private_room_policy = 'intersection' or excluded.private_room_policy = 'intersection'
                then 'intersection'
              else coalesce(feature_flag.private_room_policy, excluded.private_room_policy)
            end,
            version = greatest(feature_flag.version, excluded.version);

      select version into target_ver from feature_flag where feature_key = rec.new_key;

      p_global_allow := false;
      c_global_allow := false;
      if has_par then
        select exists(
          select 1 from feature_flag_rule
          where feature_key = rec.old_parent and scope_kind = 'global' and scope_id = '*'
            and effect = 'allow' and (expires_at is null or expires_at > now())
        ) into p_global_allow;
      end if;
      if has_src then
        select exists(
          select 1 from feature_flag_rule
          where feature_key = rec.old_key and scope_kind = 'global' and scope_id = '*'
            and effect = 'allow' and (expires_at is null or expires_at > now())
        ) into c_global_allow;
      end if;

      -- Fold rules across every scope present on either old_key or old_parent with zero cross-scope leaks.
      for sc in
        select distinct scope_kind, scope_id
        from feature_flag_rule
        where feature_key in (rec.old_key, coalesce(rec.old_parent, ''))
          and (expires_at is null or expires_at > now())
      loop
        sc_tier := case sc.scope_kind
          when 'global' then 0 when 'division' then 1 when 'group' then 2 when 'space' then 3 else 4
        end;
        p_rule := null;
        c_rule := null;
        has_pr := false;
        has_cr := false;
        if has_par then
          select * into p_rule from feature_flag_rule
          where feature_key = rec.old_parent and scope_kind = sc.scope_kind and scope_id = sc.scope_id
            and (expires_at is null or expires_at > now())
          limit 1;
          has_pr := found;
        end if;
        if has_src then
          select * into c_rule from feature_flag_rule
          where feature_key = rec.old_key and scope_kind = sc.scope_kind and scope_id = sc.scope_id
            and (expires_at is null or expires_at > now())
          limit 1;
          has_cr := found;
        end if;

        merged_effect := null;
        if (has_pr and p_rule.effect = 'deny') or (has_cr and c_rule.effect = 'deny') then
          merged_effect := 'deny';
          if has_pr and p_rule.effect = 'deny' and has_cr and c_rule.effect = 'deny' then
            merged_expires := case when p_rule.expires_at is null or c_rule.expires_at is null then null else greatest(p_rule.expires_at, c_rule.expires_at) end;
            merged_req := coalesce(c_rule.request_id, p_rule.request_id);
            merged_by := coalesce(c_rule.created_by, p_rule.created_by);
            merged_created := least(c_rule.created_at, p_rule.created_at);
          elsif has_pr and p_rule.effect = 'deny' then
            merged_expires := p_rule.expires_at;
            merged_req := p_rule.request_id;
            merged_by := p_rule.created_by;
            merged_created := p_rule.created_at;
          else
            merged_expires := c_rule.expires_at;
            merged_req := c_rule.request_id;
            merged_by := c_rule.created_by;
            merged_created := c_rule.created_at;
          end if;
        elsif has_pr and p_rule.effect = 'allow' and has_cr and c_rule.effect = 'allow' then
          merged_effect := 'allow';
          merged_expires := least(p_rule.expires_at, c_rule.expires_at);
          merged_req := coalesce(c_rule.request_id, p_rule.request_id);
          merged_by := coalesce(c_rule.created_by, p_rule.created_by);
          merged_created := least(c_rule.created_at, p_rule.created_at);
        elsif has_pr and p_rule.effect = 'allow' and not has_cr then
          -- One-sided parent allow: safe ONLY if child is open by default (or global allow) and has NO deny at any broader tier.
          c_has_broader_deny := false;
          if has_src then
            select exists(
              select 1 from feature_flag_rule
              where feature_key = rec.old_key
                and effect = 'deny'
                and (expires_at is null or expires_at > now())
                and (case scope_kind
                       when 'global' then 0 when 'division' then 1 when 'group' then 2 when 'space' then 3 else 4
                     end) < sc_tier
            ) into c_has_broader_deny;
          end if;
          if (c_def or c_global_allow) and not c_has_broader_deny then
            merged_effect := 'allow';
            merged_expires := p_rule.expires_at;
            merged_req := p_rule.request_id;
            merged_by := p_rule.created_by;
            merged_created := p_rule.created_at;
          end if;
        elsif has_cr and c_rule.effect = 'allow' and not has_pr then
          -- One-sided child allow: safe ONLY if parent is open by default (or global allow) and has NO deny at any broader tier.
          p_has_broader_deny := false;
          if has_par then
            select exists(
              select 1 from feature_flag_rule
              where feature_key = rec.old_parent
                and effect = 'deny'
                and (expires_at is null or expires_at > now())
                and (case scope_kind
                       when 'global' then 0 when 'division' then 1 when 'group' then 2 when 'space' then 3 else 4
                     end) < sc_tier
            ) into p_has_broader_deny;
          end if;
          if (p_def or p_global_allow) and not p_has_broader_deny then
            merged_effect := 'allow';
            merged_expires := c_rule.expires_at;
            merged_req := c_rule.request_id;
            merged_by := c_rule.created_by;
            merged_created := c_rule.created_at;
          end if;
        end if;

        if merged_effect is not null then
          insert into feature_flag_rule (
            rule_id, feature_key, scope_kind, scope_id, effect, expires_at, request_id, created_by, created_at, updated_at
          )
          values (
            'ffr_m_' || md5(rec.new_key || ':' || sc.scope_kind || ':' || sc.scope_id),
            rec.new_key, sc.scope_kind, sc.scope_id, merged_effect, merged_expires, merged_req,
            coalesce(merged_by, 'system'), coalesce(merged_created, now()), now()
          )
          on conflict (feature_key, scope_kind, scope_id) do update
            set effect = case
                  when feature_flag_rule.effect = 'deny' or excluded.effect = 'deny' then 'deny'
                  else 'allow'
                end,
                expires_at = case
                  when feature_flag_rule.effect = 'deny' or excluded.effect = 'deny' then
                    case when feature_flag_rule.expires_at is null or excluded.expires_at is null then null
                         else greatest(feature_flag_rule.expires_at, excluded.expires_at) end
                  else least(feature_flag_rule.expires_at, excluded.expires_at)
                end,
                updated_at = now();
        end if;
      end loop;

      -- Check active timed disables on parent vs child so a temporary disable revert can NEVER re-enable a permanently disabled or globally denied flag.
      par_has_timed_disable := false;
      par_max_disable_exp := null;
      if has_par then
        select count(*) > 0, max(expires_at)
          into par_has_timed_disable, par_max_disable_exp
        from feature_change_request
        where feature_key = rec.old_parent
          and action = 'disable'
          and status = 'applied'
          and expires_at is not null
          and reverted_at is null
          and coalesce((prior_state->>'default_enabled')::boolean, false) = true;
      end if;
      select count(*) > 0, max(expires_at)
        into src_has_timed_disable, src_max_disable_exp
      from feature_change_request
      where feature_key = rec.old_key
        and action = 'disable'
        and status = 'applied'
        and expires_at is not null
        and reverted_at is null
        and coalesce((prior_state->>'default_enabled')::boolean, false) = true;

      -- Migrate child change requests and safely align live timed reverts (H2 / High #3).
      update feature_change_request
      set feature_key = rec.new_key,
          reverted_at = case
            when status = 'applied' and expires_at is not null and reverted_at is null and action = 'disable'
                 and (
                   eff_killed
                   or (has_par and not p_def and not par_has_timed_disable)
                   or (has_par and exists (
                     select 1 from feature_flag_rule
                     where feature_key = rec.old_parent and scope_kind = 'global' and scope_id = '*'
                       and effect = 'deny' and (expires_at is null or expires_at > now())
                   ))
                   or (par_has_timed_disable and par_max_disable_exp > expires_at)
                 )
              then now()
            else reverted_at
          end,
          decision_reason = case
            when status = 'applied' and expires_at is not null and reverted_at is null and action = 'disable'
                 and (
                   eff_killed
                   or (has_par and not p_def and not par_has_timed_disable)
                   or (has_par and exists (
                     select 1 from feature_flag_rule
                     where feature_key = rec.old_parent and scope_kind = 'global' and scope_id = '*'
                       and effect = 'deny' and (expires_at is null or expires_at > now())
                   ))
                   or (par_has_timed_disable and par_max_disable_exp > expires_at)
                 )
              then 'Auto-revert superseded during migration 0073'
            else decision_reason
          end,
          applied_flag_version = case
            when status = 'applied' and expires_at is not null and reverted_at is null
                 and applied_flag_version = coalesce(src.version, applied_flag_version)
              then target_ver
            else applied_flag_version
          end
      where feature_key = rec.old_key;

      -- Clone active timed requests from a deleted legacy parent ONLY when safe (never resurrect a permanently off or globally denied child).
      if has_par then
        insert into feature_change_request (
          request_id, feature_key, action, desired_state, prior_state, applied_flag_version,
          reason, requested_by, workflow_id, stages, current_stage, status,
          scheduled_for, expires_at, applied_at, reverted_at, decision_reason, created_at, updated_at
        )
        select
          request_id || '_' || substr(md5(rec.new_key), 1, 6),
          rec.new_key, action, desired_state, prior_state,
          case when applied_flag_version = coalesce(par.version, applied_flag_version) then target_ver else applied_flag_version end,
          reason, requested_by, workflow_id, stages, current_stage, status,
          scheduled_for, expires_at, applied_at, reverted_at, decision_reason, created_at, updated_at
        from feature_change_request
        where feature_key = rec.old_parent
          and (
            status in ('pending', 'approved', 'scheduled')
            or (
              status = 'applied' and expires_at is not null and reverted_at is null
              and not (
                action = 'disable'
                and (
                  eff_killed
                  or (not c_def and not src_has_timed_disable)
                  or exists (
                    select 1 from feature_flag_rule
                    where feature_key = rec.old_key and scope_kind = 'global' and scope_id = '*'
                      and effect = 'deny' and (expires_at is null or expires_at > now())
                  )
                  or (src_has_timed_disable and src_max_disable_exp >= expires_at)
                )
              )
            )
          )
        on conflict (request_id) do nothing;
      end if;
    else
      insert into feature_flag (feature_key, parent_key, category, display_name, description)
      values (rec.new_key, null, rec.cat, rec.disp, rec.descr)
      on conflict (feature_key) do nothing;
    end if;
  end loop;
end $$;

-- 3. Consolidate pinned_memory + autonomous_memory into single whole-feature `memory` flag (zero-leak cross-scope merge).
do $$
declare
  p_row feature_flag%rowtype;
  a_row feature_flag%rowtype;
  has_p boolean := false;
  has_a boolean := false;
  p_def boolean := true;
  a_def boolean := true;
  p_global_allow boolean := false;
  a_global_allow boolean := false;
  eff_enabled boolean := true;
  eff_killed boolean := false;
  eff_reason text := '';
  eff_kby text := null;
  eff_kat timestamptz := null;
  eff_policy text := null;
  target_ver int := 1;
  sc record;
  sc_tier int;
  pr feature_flag_rule%rowtype;
  ar feature_flag_rule%rowtype;
  has_pr boolean;
  has_ar boolean;
  p_has_broader_deny boolean;
  a_has_broader_deny boolean;
  merged_effect text;
  merged_expires timestamptz;
  merged_req text;
  merged_by text;
  merged_created timestamptz;
  p_has_timed_disable boolean := false;
  a_has_timed_disable boolean := false;
  p_max_disable_exp timestamptz := null;
  a_max_disable_exp timestamptz := null;
  winner_disable_req text := null;
begin
  select * into p_row from feature_flag where feature_key = 'pinned_memory';
  has_p := found;
  select * into a_row from feature_flag where feature_key = 'autonomous_memory';
  has_a := found;

  if has_p or has_a then
    p_def := (not has_p) or coalesce(p_row.default_enabled, true);
    a_def := (not has_a) or coalesce(a_row.default_enabled, true);
    eff_enabled := p_def and a_def;
    eff_killed := (has_p and coalesce(p_row.kill_switched, false)) or (has_a and coalesce(a_row.kill_switched, false));
    eff_reason := case
      when has_a and coalesce(a_row.kill_switched, false) then coalesce(a_row.kill_reason, '')
      when has_p and coalesce(p_row.kill_switched, false) then coalesce(p_row.kill_reason, '')
      else ''
    end;
    eff_kby := case
      when has_a and coalesce(a_row.kill_switched, false) then a_row.killed_by
      when has_p and coalesce(p_row.kill_switched, false) then p_row.killed_by
      else null
    end;
    eff_kat := case
      when has_a and coalesce(a_row.kill_switched, false) then a_row.killed_at
      when has_p and coalesce(p_row.kill_switched, false) then p_row.killed_at
      else null
    end;
    eff_policy := case
      when (has_a and a_row.private_room_policy = 'intersection')
        or (has_p and p_row.private_room_policy = 'intersection') then 'intersection'
      else coalesce(a_row.private_room_policy, p_row.private_room_policy)
    end;
    target_ver := greatest(coalesce(p_row.version, 1), coalesce(a_row.version, 1));
  end if;

  insert into feature_flag (
    feature_key, parent_key, category, display_name, description,
    default_enabled, kill_switched, kill_reason, killed_by, killed_at,
    private_room_policy, owners, approval_policy, version
  )
  values (
    'memory', null, 'workspaces', 'Memory',
    'Governed Memories hub, pinned room context, autonomous extraction and graduation, peer sharing, publishing, and Pre-Flight Inspector.',
    eff_enabled, eff_killed, eff_reason, eff_kby, eff_kat,
    eff_policy,
    coalesce(a_row.owners, p_row.owners, '[{"kind":"role","id":"platform_admin"}]'::jsonb),
    coalesce(a_row.approval_policy, p_row.approval_policy, '{"enable_stages":[{"kind":"owner","label":"Feature owner"}],"disable_requires_approval":false,"allow_owner_self_approve":true,"reminder_hours":24,"ttl_hours":168}'::jsonb),
    target_ver
  )
  on conflict (feature_key) do update
    set default_enabled = feature_flag.default_enabled and excluded.default_enabled,
        kill_switched = feature_flag.kill_switched or excluded.kill_switched,
        kill_reason = case
          when feature_flag.kill_switched then feature_flag.kill_reason
          when excluded.kill_switched then excluded.kill_reason
          else ''
        end,
        killed_by = case
          when feature_flag.kill_switched then feature_flag.killed_by
          when excluded.kill_switched then excluded.killed_by
          else null
        end,
        killed_at = case
          when feature_flag.kill_switched then feature_flag.killed_at
          when excluded.kill_switched then excluded.killed_at
          else null
        end,
        private_room_policy = case
          when feature_flag.private_room_policy = 'intersection' or excluded.private_room_policy = 'intersection'
            then 'intersection'
          else coalesce(feature_flag.private_room_policy, excluded.private_room_policy)
        end,
        version = greatest(feature_flag.version, excluded.version);

  select version into target_ver from feature_flag where feature_key = 'memory';

  select exists(
    select 1 from feature_flag_rule
    where feature_key = 'pinned_memory' and scope_kind = 'global' and scope_id = '*'
      and effect = 'allow' and (expires_at is null or expires_at > now())
  ) into p_global_allow;
  select exists(
    select 1 from feature_flag_rule
    where feature_key = 'autonomous_memory' and scope_kind = 'global' and scope_id = '*'
      and effect = 'allow' and (expires_at is null or expires_at > now())
  ) into a_global_allow;

  -- Deterministic cross-scope zero-leak rule merge (C3 / Critical #2).
  for sc in
    select distinct scope_kind, scope_id
    from feature_flag_rule
    where feature_key in ('autonomous_memory', 'pinned_memory')
      and (expires_at is null or expires_at > now())
  loop
    sc_tier := case sc.scope_kind
      when 'global' then 0 when 'division' then 1 when 'group' then 2 when 'space' then 3 else 4
    end;
    pr := null;
    ar := null;
    has_pr := false;
    has_ar := false;
    select * into pr from feature_flag_rule
    where feature_key = 'pinned_memory' and scope_kind = sc.scope_kind and scope_id = sc.scope_id
      and (expires_at is null or expires_at > now()) limit 1;
    has_pr := found;
    select * into ar from feature_flag_rule
    where feature_key = 'autonomous_memory' and scope_kind = sc.scope_kind and scope_id = sc.scope_id
      and (expires_at is null or expires_at > now()) limit 1;
    has_ar := found;

    merged_effect := null;
    if (has_pr and pr.effect = 'deny') or (has_ar and ar.effect = 'deny') then
      merged_effect := 'deny';
      if has_pr and pr.effect = 'deny' and has_ar and ar.effect = 'deny' then
        merged_expires := case when pr.expires_at is null or ar.expires_at is null then null else greatest(pr.expires_at, ar.expires_at) end;
        merged_req := coalesce(ar.request_id, pr.request_id);
        merged_by := coalesce(ar.created_by, pr.created_by);
        merged_created := least(pr.created_at, ar.created_at);
      elsif has_ar and ar.effect = 'deny' then
        merged_expires := ar.expires_at;
        merged_req := ar.request_id;
        merged_by := ar.created_by;
        merged_created := ar.created_at;
      else
        merged_expires := pr.expires_at;
        merged_req := pr.request_id;
        merged_by := pr.created_by;
        merged_created := pr.created_at;
      end if;
    elsif has_pr and pr.effect = 'allow' and has_ar and ar.effect = 'allow' then
      merged_effect := 'allow';
      merged_expires := least(pr.expires_at, ar.expires_at);
      merged_req := coalesce(ar.request_id, pr.request_id);
      merged_by := coalesce(ar.created_by, pr.created_by);
      merged_created := least(pr.created_at, ar.created_at);
    elsif has_pr and pr.effect = 'allow' and not has_ar then
      select exists(
        select 1 from feature_flag_rule
        where feature_key = 'autonomous_memory'
          and effect = 'deny'
          and (expires_at is null or expires_at > now())
          and (case scope_kind
                 when 'global' then 0 when 'division' then 1 when 'group' then 2 when 'space' then 3 else 4
               end) < sc_tier
      ) into a_has_broader_deny;
      if (a_def or a_global_allow) and not a_has_broader_deny then
        merged_effect := 'allow';
        merged_expires := pr.expires_at;
        merged_req := pr.request_id;
        merged_by := pr.created_by;
        merged_created := pr.created_at;
      end if;
    elsif has_ar and ar.effect = 'allow' and not has_pr then
      select exists(
        select 1 from feature_flag_rule
        where feature_key = 'pinned_memory'
          and effect = 'deny'
          and (expires_at is null or expires_at > now())
          and (case scope_kind
                 when 'global' then 0 when 'division' then 1 when 'group' then 2 when 'space' then 3 else 4
               end) < sc_tier
      ) into p_has_broader_deny;
      if (p_def or p_global_allow) and not p_has_broader_deny then
        merged_effect := 'allow';
        merged_expires := ar.expires_at;
        merged_req := ar.request_id;
        merged_by := ar.created_by;
        merged_created := ar.created_at;
      end if;
    end if;

    if merged_effect is not null then
      insert into feature_flag_rule (
        rule_id, feature_key, scope_kind, scope_id, effect, expires_at, request_id, created_by, created_at, updated_at
      )
      values (
        'ffr_m_' || md5('memory:' || sc.scope_kind || ':' || sc.scope_id),
        'memory', sc.scope_kind, sc.scope_id, merged_effect, merged_expires, merged_req,
        coalesce(merged_by, 'system'), coalesce(merged_created, now()), now()
      )
      on conflict (feature_key, scope_kind, scope_id) do update
        set effect = case
              when feature_flag_rule.effect = 'deny' or excluded.effect = 'deny' then 'deny'
              else 'allow'
            end,
            expires_at = case
              when feature_flag_rule.effect = 'deny' or excluded.effect = 'deny' then
                case when feature_flag_rule.expires_at is null or excluded.expires_at is null then null
                     else greatest(feature_flag_rule.expires_at, excluded.expires_at) end
              else least(feature_flag_rule.expires_at, excluded.expires_at)
            end,
            updated_at = now();
    end if;
  end loop;

  -- Safely migrate timed disable requests across merged memory flags (High #3):
  -- If either half was permanently off (default_enabled=false without a timed disable restoring true) or globally denied,
  -- NEVER auto-revert to ON. If both have active timed disables, keep only the latest-expiring one active.
  select count(*) > 0, max(expires_at)
    into p_has_timed_disable, p_max_disable_exp
  from feature_change_request
  where feature_key = 'pinned_memory' and action = 'disable'
    and status = 'applied' and expires_at is not null and reverted_at is null
    and coalesce((prior_state->>'default_enabled')::boolean, false) = true;

  select count(*) > 0, max(expires_at)
    into a_has_timed_disable, a_max_disable_exp
  from feature_change_request
  where feature_key = 'autonomous_memory' and action = 'disable'
    and status = 'applied' and expires_at is not null and reverted_at is null
    and coalesce((prior_state->>'default_enabled')::boolean, false) = true;

  if not eff_killed
     and (p_def or p_has_timed_disable)
     and (a_def or a_has_timed_disable)
     and (p_has_timed_disable or a_has_timed_disable)
     and not exists (
       select 1 from feature_flag_rule
       where feature_key in ('pinned_memory', 'autonomous_memory')
         and scope_kind = 'global' and scope_id = '*'
         and effect = 'deny' and (expires_at is null or expires_at > now())
     ) then
    select request_id into winner_disable_req
    from feature_change_request
    where feature_key in ('autonomous_memory', 'pinned_memory')
      and action = 'disable' and status = 'applied' and expires_at is not null and reverted_at is null
      and coalesce((prior_state->>'default_enabled')::boolean, false) = true
    order by expires_at desc, created_at desc
    limit 1;
  end if;

  update feature_change_request
  set feature_key = 'memory',
      reverted_at = case
        when status = 'applied' and expires_at is not null and reverted_at is null and action = 'disable'
             and request_id is distinct from winner_disable_req
          then now()
        else reverted_at
      end,
      decision_reason = case
        when status = 'applied' and expires_at is not null and reverted_at is null and action = 'disable'
             and request_id is distinct from winner_disable_req
          then 'Auto-revert superseded during migration 0073'
        else decision_reason
      end,
      applied_flag_version = case
        when status = 'applied' and expires_at is not null and reverted_at is null
             and (
               (feature_key = 'autonomous_memory' and applied_flag_version = coalesce(a_row.version, applied_flag_version))
               or (feature_key = 'pinned_memory' and applied_flag_version = coalesce(p_row.version, applied_flag_version))
             )
          then target_ver
        else applied_flag_version
      end
  where feature_key in ('autonomous_memory', 'pinned_memory');
end $$;

-- 4. Insert newly introduced whole-feature flags.
insert into feature_flag (feature_key, parent_key, category, display_name, description) values
  ('in_browser_editing', null, 'room_tools',   'In-browser document editing', 'Live WASM editing for Word, Excel, and PowerPoint files plus the direct Markdown, HTML, CSV, JSON, and chart editor.'),
  ('parallel_subagents', null, 'ai_controls',  'Parallel subagents',          'Allow lead agents to delegate work to parallel subagents with nested progress cards and Gantt swimlane views.'),
  ('redacted_releases',  null, 'integrations', 'Controlled declassification', 'Allow users to request redacted releases of restricted messages to wider rooms for Compliance approval.')
on conflict (feature_key) do nothing;

-- 5. Remove obsolete fractional, parent-wrapper, renamed, and UI-utility flags.
delete from feature_flag
where feature_key in (
  'automations',
  'automations.monitors',
  'automations.workflows',
  'automations.playbooks',
  'automations.skills',
  'sandbox',
  'sandbox.python',
  'sandbox.office_deliverables',
  'calculators.agents',
  'calculators.user_authoring',
  'platform_tools.find_work',
  'platform_tools.start_session',
  'platform_tools.copy_to_room',
  'platform_tools.create_grid',
  'platform_tools.post_to_room',
  'platform_tools.save_draft',
  'platform_tools.needs_me',
  'pinned_memory',
  'autonomous_memory',
  'chat_bridges',
  'agent_modes',
  'diff_viewer'
);

-- 6. Sync canonical metadata (flat parent_key = null, categories, titles, descriptions) on all 27 flags.
insert into feature_flag (feature_key, parent_key, category, display_name, description) values
  ('data_rooms',             null, 'workspaces',   'Data rooms',                         'Extraction grids, bulk/ZIP uploads, question sets, split-screen cell review, and Excel export.'),
  ('calculators',            null, 'workspaces',   'Calculators & scenario modeler',     'Interactive scenario models, sensitivity tables, visual calculator builder, governed library, and agent calculator tools.'),
  ('diagrams',               null, 'workspaces',   'Collaborative diagrams',             'Multiplayer Excalidraw whiteboards embedded in rooms or standalone, with cursors, templates, and AI revisions.'),
  ('memory',                 null, 'workspaces',   'Memory',                             'Governed Memories hub, pinned room context, autonomous extraction and graduation, peer sharing, publishing, and Pre-Flight Inspector.'),
  ('sandbox_python',         null, 'room_tools',   'Sandboxed Python & shell workbench', 'Run Python analysis scripts, shell commands, and persistent workbenches in isolated microVMs.'),
  ('office_deliverables',    null, 'room_tools',   'Office deliverables & brand kits',   'Generate and revise Word, Excel, PowerPoint, and PDF deliverables with Corporate Brand Kits, Slide Packs, and Geometric QA (disable Sandboxed Python separately to block arbitrary Python file generation).'),
  ('in_browser_editing',     null, 'room_tools',   'In-browser document editing',        'Live WASM editing for Word, Excel, and PowerPoint files plus the direct Markdown, HTML, CSV, JSON, and chart editor.'),
  ('document_review',        null, 'room_tools',   'Document co-review & tracked changes','Anchored co-review comments across PDFs, Office files, and text, Word tracked changes, AI Apply Comments, and Quick-Revise.'),
  ('ocr_scans',              null, 'room_tools',   'Scanned document OCR',               'On-box OCR extraction and bounding-box citation highlights for scanned PDFs.'),
  ('inline_visuals',         null, 'room_tools',   'Inline visuals & interactive frames','Render interactive inline charts, Mermaid diagrams, and sandboxed HTML/SVG previews.'),
  ('monitors',               null, 'automations',  'Monitors & watchlists',              'Continuous metric monitors, watchlists, threshold alerts, and background watcher runs.'),
  ('workflows',              null, 'automations',  'Autonomous workflows & event bus',   'Cron and webhook-driven workflow agents, event sources, and workflow state.'),
  ('playbooks',              null, 'automations',  'Scheduled playbooks',                'Recurring Temporal-scheduled desk playbooks with materiality diff alerts.'),
  ('skills',                 null, 'automations',  'Slash-command skills',               'Reusable slash-command prompt templates with typed parameters and composer autocomplete.'),
  ('digest',                 null, 'automations',  'Daily digest & morning brief',       'AI-curated daily digest feed and scheduled morning brief summaries.'),
  ('parallel_subagents',     null, 'ai_controls',  'Parallel subagents',                 'Allow lead agents to delegate work to parallel subagents with nested progress cards and Gantt swimlane views.'),
  ('agent_questions',        null, 'ai_controls',  'Interactive agent questions',        'Allow agents to pause at key decisions, ask structured multi-type questions in the room, and resume with the answer.'),
  ('platform_tools',         null, 'ai_controls',  'Agent platform actions',             'Allow agents to search across a person''s rooms, summarize what needs them, and create or copy items across rooms with confirmation.'),
  ('model_picker',           null, 'ai_controls',  'Model & reasoning-effort picker',    'Let users override the default model or reasoning effort per conversation or in personal preferences.'),
  ('verification',           null, 'ai_controls',  'Automated verification & formula audits','Claim-by-claim Proof Drawer checks, room verification policies, pre-send gates, workbook formula audits, and model quality telemetry.'),
  ('desk_signoff',           null, 'integrations', 'Desk approval sign-off',             'Four-eyes desk approval stamps on agent answers and room artifacts.'),
  ('redacted_releases',      null, 'integrations', 'Controlled declassification',        'Allow users to request redacted releases of restricted messages to wider rooms for Compliance approval.'),
  ('external_file_sources',  null, 'integrations', 'External file sources',              'Browse and import files from SharePoint, OneDrive, and mounted network folders.'),
  ('custom_connectors',      null, 'integrations', 'Custom MCP connectors',              'Configure and use external custom MCP servers and OBO OAuth integrations beyond built-in firm data stores.'),
  ('outbound_actions',       null, 'integrations', 'Outbound agent actions',             'Allow agents to trigger external write actions such as sending email via actions-mcp.'),
  ('microsoft_teams',        null, 'integrations', 'Microsoft Teams integration',        'Teams bot account linking, interactive Adaptive Card approvals, and room-to-Teams channel bridges.'),
  ('external_notifications', null, 'integrations', 'External notification channels',     'Deliver notifications outside the app over email, browser push, or Teams DMs.')
on conflict (feature_key) do update
  set parent_key = excluded.parent_key,
      category = excluded.category,
      display_name = excluded.display_name,
      description = excluded.description;
