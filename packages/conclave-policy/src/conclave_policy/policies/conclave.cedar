// Conclave admission and tool policies.
//
// Data scope is NOT decided here: labels and the per-person rule decide what a space's agents can read.
// Cedar decides who may be in a space together and which tools a person's request may use.

// Anyone may join a space unless a rule below forbids it.
permit (principal, action == Action::"JoinSpace", resource);

// Information barriers: incompatible barrier compartments (including default private-side vs
// public-side, plus any firm-configured multi-compartment deal walls) never share a space without
// an active compliance-approved, time-bounded wall-crossing for that exact person and space.
forbid (principal, action == Action::"JoinSpace", resource)
when { principal.barrier == "private" && resource.barriers.contains("public") && !context.has_wall_crossing };

forbid (principal, action == Action::"JoinSpace", resource)
when { principal.barrier == "public" && resource.barriers.contains("private") && !context.has_wall_crossing };

forbid (principal, action == Action::"JoinSpace", resource)
when { context.barrier_conflict && !context.has_wall_crossing };

// Spaces with a declared admission policy (division spaces and deal-bound private rooms) admit only
// people who meet that policy (evaluated in code, passed in context; true when no admission policy is set).
forbid (principal, action == Action::"JoinSpace", resource)
when { !context.meets_admission };

// Read-only tools are open to anyone working in the space.
permit (principal, action == Action::"UseTool", resource)
when { !resource.writes };

// Tools that act outside the platform need a person who is allowed to act.
permit (principal, action == Action::"UseTool", resource)
when { resource.writes && principal.can_act };
