"""Only accept explicit user actions, never paths or template names."""
import csv
from datetime import timedelta
from io import StringIO
from .analysis import (
    Analysis, sample_data, SAMPLE_NAMES, CONTROLS, CANONICAL_ALIASES,
    report_for,
)
from preprocessing.column_mapper import detect_column_mapping


def replace_data(session, data):
    # Finish parsing and scoring before dropping the last usable dataset.
    _ = data.outliers
    session.state.clear()
    session.downloads.clear()
    session.state["data"] = data


def update_session(session, form, upload):
    state = session.state
    action = form.get("action")
    data = state.get("data") or sample_data(SAMPLE_NAMES[0])
    case_id = state.get("case_id")
    incident = next((i for i in data.incidents if i.incident_id == case_id), None)
    suffix = "&case=" + case_id if incident else ""
    if action == "sample":
        replace_data(session, sample_data(form.get("name")))
    elif action == "upload":
        name, content = upload
        text = content.decode("utf-8-sig")
        headers = next(csv.reader(StringIO(text)), [])
        if len(headers) == 1:
            for delimiter in ("\t", ";"):
                if delimiter in headers[0]:
                    headers = next(csv.reader(StringIO(text), delimiter=delimiter))
                    break
        if not headers or not any(headers) or len(headers) > 512 or any(len(h) > 256 for h in headers):
            raise ValueError("Invalid headers")
        if not detect_column_mapping(headers).is_valid:
            state["pending"] = (name, text, headers)
            return "data"
        replace_data(session, Analysis(name, text))
    elif action == "mapping":
        name, content, headers = state.get("pending", (data.name, data.content, data.headers))
        mapping = {k: form.get(k) for k in CANONICAL_ALIASES if form.get(k) in headers}
        if len(set(mapping.values())) != len(mapping):
            raise ValueError("Duplicate mapping")
        replace_data(session, Analysis(name, content, sample="pending" not in state and data.sample, mapping=mapping))
    elif action == "cancel":
        state.pop("pending", None)
    elif action == "filters":
        filters = {"term": form.get("term", "").strip()[:200]}
        if form.get("global"):
            state.pop("evidence", None)
            state.pop("scope", None)
        else:
            filters.update(source=form.getlist("source"), severity=form.getlist("severity"))
        state["filters"] = filters
        session.downloads.clear()
        return "events" + suffix
    elif action in ("clear", "evidence", "interval"):
        state.pop("filters", None)
        state.pop("evidence", None)
        state.pop("scope", None)
        session.downloads.clear()
        if action == "interval":
            series, index = int(form.get("series")), int(form.get("index"))
            if not 0 <= series < len(data.activity) or not 0 <= index < len(data.activity[series]["labels"]):
                raise ValueError("Invalid interval")
            width = timedelta(minutes=data.activity[series]["minutes"])
            start = data.start.replace(second=0, microsecond=0) + index * width
            state["evidence"] = {e.event_id for e in data.events if start <= e.timestamp < start + width}
            state["scope"] = f"Activity from {start:%d %b %H:%M} to {start+width:%d %b %H:%M}"
        elif action == "evidence":
            key = form.get("key")
            if form.get("kind") == "step" and incident:
                ids = next(s.event_ids for s in state["case"][0].steps if s.step_id == key)
            elif form.get("kind") == "rule":
                ids = next(d.event_ids for d in data.detections if d.detection_id == key)
            elif form.get("kind") == "technique" and incident:
                ids = next(m.supporting_event_ids for m in state["case"][2] if m.technique_id == key)
            elif form.get("kind") == "case" and incident:
                ids = incident.event_ids
            else:
                ids = [key]
            state["evidence"] = set(ids)
        return "events" + suffix
    elif action == "simulate":
        state["controls"] = [c for c in CONTROLS if c in form.getlist("controls")]
        return "response" + suffix
    elif action == "generate" and incident and form.get("case") == case_id:
        state["report"] = report_for(data, incident, state["case"], use_provider=form.get("mode") == "ai")
        session.downloads.clear()
        return "reports" + suffix
    else:
        raise ValueError("Unknown action")
    return "overview"
