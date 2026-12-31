from __future__ import annotations

from session_svc.search.sources.calculators import _find_scenarios
from session_svc.search.sources.diagrams import _find_diagrams
from session_svc.search.sources.files import _find_files
from session_svc.search.sources.grids import _find_grids
from session_svc.search.sources.messages import _load_messages, _load_notes, _text_source
from session_svc.search.sources.monitors import _find_monitors
from session_svc.search.sources.results import Source, register
from session_svc.search.sources.rooms_and_people import _find_people, _find_rooms, _find_skills

register(Source("room", "Rooms", _find_rooms, by_room=False))


register(Source("person", "People", _find_people, by_room=False))


register(Source("file", "Files", _find_files))


register(Source("grid", "Data rooms", _find_grids))


register(Source("monitor", "Monitors", _find_monitors))


register(Source("scenario", "Calculators", _find_scenarios))


register(Source("diagram", "Diagrams", _find_diagrams))


register(Source("answer", "Agent answers", _text_source("answer", _load_messages)))


register(Source("message", "Messages", _text_source("message", _load_messages)))


register(Source("note", "Pinned notes", _text_source("note", _load_notes)))


register(Source("skill", "Skills", _find_skills, by_room=False))
