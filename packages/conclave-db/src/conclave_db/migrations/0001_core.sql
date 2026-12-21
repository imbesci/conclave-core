-- Conclave core schema: people, groups, interned labels, spaces, epochs, tasks and everything labeled.

create table acg_group (
  group_id     text primary key,
  display_name text not null
);

create table principal (
  principal_id text primary key,
  display_name text not null,
  barrier      text,                       -- information-barrier class, e.g. private / public
  can_act      boolean not null default true
);

create table principal_group (
  principal_id text not null references principal on delete cascade,
  group_id     text not null references acg_group on delete cascade,
  primary key (principal_id, group_id)
);

-- Interned labels: one row per distinct (all_of, any_of). Arrays are stored sorted.
create table label (
  label_id   serial primary key,
  all_of     text[] not null default '{}',
  any_of     text[] not null default '{}',
  created_at timestamptz not null default now(),
  unique (all_of, any_of)
);

create table space (
  space_id         text primary key,
  kind             text not null check (kind in ('personal', 'private', 'division')),
  name             text not null,
  created_by       text not null references principal,
  -- division spaces: declared scope, as admission alternatives; each alternative is a set of required groups
  admission        jsonb not null default '[]',
  barriers         text[] not null default '{}',
  current_epoch    int not null default 0,
  created_at       timestamptz not null default now()
);

create table space_member (
  space_id     text not null references space on delete cascade,
  principal_id text not null references principal on delete cascade,
  joined_epoch int not null,
  joined_at    timestamptz not null default now(),
  primary key (space_id, principal_id)
);

create table epoch (
  space_id            text not null references space on delete cascade,
  epoch               int not null,
  participants        text[] not null,
  audience            jsonb not null,      -- the group sets the scope was computed from
  permitted_label_ids int[] not null,
  plabels_hash        text not null,
  started_at          timestamptz not null default now(),
  ended_at            timestamptz,
  end_reason          text,
  primary key (space_id, epoch)
);

create table agent_definition (
  role        text not null,
  version     int not null,
  tools       text[] not null,
  model       text,
  description text not null default '',
  created_at  timestamptz not null default now(),
  primary key (role, version)
);

create table task (
  task_id        text primary key,
  space_id       text not null,
  epoch          int not null,
  requested_by   text not null references principal,
  agent_role     text not null,
  agent_version  int not null,
  parent_task_id text references task,
  root_task_id   text not null,
  scope          text[] not null,
  status         text not null default 'running' check (status in ('running', 'done', 'cancelled', 'failed')),
  created_at     timestamptz not null default now(),
  ended_at       timestamptz,
  foreign key (space_id, epoch) references epoch (space_id, epoch),
  foreign key (agent_role, agent_version) references agent_definition (role, version)
);
create index task_root_idx on task (root_task_id);

-- What each task's context has read: the high-water mark that labels everything it produces.
create table read_log (
  id         bigserial primary key,
  task_id    text not null references task,
  root_task_id text not null,
  label_id   int not null references label,
  server     text not null,
  object_ref text,
  read_at    timestamptz not null default now()
);
create index read_log_root_idx on read_log (root_task_id);

create table artifact (
  artifact_id text primary key,
  space_id    text not null,
  epoch       int not null,
  task_id     text references task,
  label_ids   int[] not null,
  uri         text not null,
  kind        text not null,
  name        text not null,
  size_bytes  bigint,
  created_at  timestamptz not null default now()
);

create table message (
  message_id text primary key,
  space_id   text not null references space on delete cascade,
  epoch      int not null,
  author     text not null,               -- principal id or agent:<role>
  kind       text not null default 'chat', -- chat | agent | event | task | approval
  body       jsonb not null,
  label_ids  int[] not null default '{}',
  task_id    text,
  created_at timestamptz not null default now()
);
create index message_space_idx on message (space_id, created_at);

create table approval (
  approval_id text primary key,
  task_id     text not null references task,
  approver    text not null references principal,
  tool        text not null,
  args_digest text not null,
  summary     jsonb not null,
  status      text not null default 'pending' check (status in ('pending', 'approved', 'declined', 'expired')),
  decided_at  timestamptz,
  created_at  timestamptz not null default now(),
  unique (task_id, tool, args_digest)
);

create table token_mint_log (
  jti        text primary key,
  task_id    text not null,
  audience   text not null,
  tool       text not null,
  decision   text not null,
  reason     text,
  created_at timestamptz not null default now()
);

create table entitlement_event (
  id           bigserial primary key,
  principal_id text not null,
  group_id     text not null,
  op           text not null check (op in ('add', 'remove')),
  received_at  timestamptz not null default now()
);
