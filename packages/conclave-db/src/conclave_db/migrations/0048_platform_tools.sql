-- Divisions that list their agents' tools get the ones that find a person's work and say what needs them. They read only
-- what that person may open, and have their own switches in Features.
update division
set enabled_tools = array_append(enabled_tools, 'conclave.*'),
    updated_at = now()
where cardinality(enabled_tools) > 0
  and not ('conclave.*' = any(enabled_tools));
