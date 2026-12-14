"""Session-scoped analysis and view models for the web interface."""
import csv
import json
from datetime import timedelta
from functools import cached_property, lru_cache
from io import StringIO
from math import ceil
from pathlib import Path

from workspace import (
    CSVLogParser, analyze_events, reconstruct_incident, detect_anomalies,
    calculate_risk_score, recommend_actions, run_what_if_analysis,
    generate_report, get_configured_provider, count_severities, CANONICAL_ALIASES,
)

SAMPLES = Path(__file__).resolve().parents[1] / "data" / "sample_attacks"
SAMPLE_NAMES = (
    "combined_attack.csv", "brute_force.csv", "compromised_login.csv",
    "data_exfiltration.csv", "normal_activity.csv", "port_scan.csv",
    "privilege_escalation.csv",
)
CONTROLS = (
    "MFA", "Rate Limiting", "Privileged Access Management", "Endpoint Detection",
    "Network Segmentation", "Egress Filtering", "Data Loss Prevention", "Firewall Filtering",
)
VIEWS = {
    "overview": ("Overview", "grid"),
    "events": ("Event explorer", "layers"),
    "detections": ("Detections", "radar"),
    "anomalies": ("ML anomalies", "pulse"),
    "incidents": ("Incidents", "shield"),
    "path": ("Attack path", "path"),
    "mitre": ("MITRE ATT&CK", "matrix"),
    "response": ("Response plan", "check"),
    "reports": ("Reports", "file"),
    "data": ("Data source", "database"),
}
STAGES = {
    "CREDENTIAL_ACCESS": ("key", "purple"),
    "INITIAL_ACCESS": ("login", "blue"),
    "PRIVILEGE_ESCALATION": ("up", "amber"),
    "COLLECTION": ("folder", "teal"),
    "EXFILTRATION": ("cloud", "red"),
}
EVENT_FIELDS = ("timestamp", "event_id", "source", "event_type", "severity", "source_ip",
                "destination_ip", "username", "action")
PAGE_SIZE = 30


class Analysis:
    def __init__(self, name, content, sample=False, mapping=None):
        self.name, self.content, self.sample = name, content, sample
        self.parsed = CSVLogParser().parse_csv_string(content, mapping, name)
        self.events, self.detections, self.incidents = analyze_events(self.parsed.events)
        if not self.events:
            raise ValueError("No readable events")
        self.events = sorted(self.events, key=lambda e: e.timestamp)
        self.detections = sorted(self.detections, key=lambda d: d.timestamp, reverse=True)
        self.sources = sorted({e.source for e in self.events})
        self.severities = count_severities(self.events)
        self.start, self.end = self.events[0].timestamp, self.events[-1].timestamp
        self.headers = list(self.parsed.column_mapping.values()) + self.parsed.unmapped_columns

    @cached_property
    def scores(self):
        return detect_anomalies(self.events)

    @cached_property
    def outliers(self):
        return sorted([item for item in self.scores if item.is_anomaly],
                      key=lambda item: item.anomaly_score, reverse=True)

    @cached_property
    def activity(self):
        # Keep even very long log ranges bounded, with human-readable bin widths.
        span = (self.end - self.start).total_seconds()
        minimum = max(1, ceil(span / 60 / 96))
        widths = [n for n in (1, 2, 5, 10, 15, 30, 60, 120, 360, 720, 1440, 10080)
                  if n >= minimum][:3] or [minimum]
        times = {e.event_id: e.timestamp for e in self.events}
        series = [
            [e.timestamp for e in self.events],
            [d.timestamp for d in self.detections],
            [i.start_time for i in self.incidents],
            [times[a.event_id] for a in self.outliers if a.event_id in times],
        ]
        start = self.start.replace(second=0, microsecond=0)
        results = []
        for minutes in widths:
            def slot(moment):
                return int((moment - start).total_seconds() // (minutes * 60))

            size = slot(self.end) + 1
            labels = [(start + timedelta(minutes=i * minutes)).strftime(
                "%H:%M" if self.start.date() == self.end.date() else "%d %b %H:%M"
            ) for i in range(size)]
            counts = [[0] * size for _ in series]
            for row, timestamps in zip(counts, series):
                for stamp in timestamps:
                    row[max(0, min(size - 1, slot(stamp)))] += 1
            results.append(dict(minutes=minutes, labels=labels, counts=counts))
        return results


@lru_cache(maxsize=len(SAMPLE_NAMES))
def sample_data(name):
    if name not in SAMPLE_NAMES:
        raise ValueError("Unknown sample")
    return Analysis(name, (SAMPLES / name).read_text(encoding="utf-8-sig"), sample=True)


def filtered_events(data, filters, evidence=None):
    term = filters.get("term", "").casefold()
    sources = set(filters.get("source", data.sources))
    levels = set(filters.get("severity", data.severities))
    return [e for e in data.events if e.source in sources and e.severity.lower() in levels
            and (evidence is None or e.event_id in evidence)
            and (not term or any(term in str(v).casefold() for v in vars(e).values() if v))]


def export_csv(events):
    output = StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(EVENT_FIELDS)

    def cell(value):
        if isinstance(value, str) and (value.startswith(("\t", "\r", "\n"))
                                       or value.lstrip().startswith(("=", "+", "-", "@"))):
            return "'" + value
        return value
    for event in events:
        writer.writerow([cell(getattr(event, key)) for key in EVENT_FIELDS])
    return output.getvalue()


def report_for(data, incident, case, use_provider=False):
    if not incident:
        counts = dict(events=len(data.events), detections=len(data.detections),
                      incidents=0, anomalies=len(data.outliers), skipped_rows=data.parsed.failed_rows)
        summary = ("No incident was identified in the analyzed events. "
                   "Review any detections, unusual events and gaps in coverage before drawing conclusions.")
        markdown = "# Baseline report\n\n" + summary + "\n\n" + "\n".join(
            f"- {k.replace('_', ' ').title()} — {v}" for k, v in counts.items())
        return None, markdown, json.dumps(dict(summary=summary, **counts), indent=2)
    chain, causes, mappings, _ = case
    provider = get_configured_provider() if use_provider else None
    report = generate_report(
        incident_or_findings=incident, events=data.events, detections=data.detections,
        attack_chain=chain, root_causes=causes, mitre_mappings=mappings,
        anomaly_results=data.scores, provider=provider, force_fallback=provider is None,
    )
    report.provider_info = None
    report.raw_response = None
    if provider and report.generation_method != "llm":
        # Provider errors can include server details. Avoid exporting the exception.
        report.validation_warnings = ["AI assistance was unavailable. This report uses local findings."]
    elif report.validation_warnings:
        report.validation_warnings = ["Some generated claims could not be verified. Review the evidence."]
    return report, report.to_markdown(), report.to_json()


def number(value, limit):
    return min(int(value), limit) if value and value.isdecimal() and len(value) <= 9 else 0


def page_context(state, query, download):
    data = state.get("data") or sample_data(SAMPLE_NAMES[0])
    view = query.get("view", "overview")
    if view not in VIEWS and view != "present":
        view = "overview"
    incident = next((i for i in data.incidents if i.incident_id == query.get("case")),
                    data.incidents[0] if data.incidents else None)
    ctx = dict(view=view, views=VIEWS, data=data, samples=SAMPLE_NAMES, incident=incident,
               stages=STAGES, fields=CANONICAL_ALIASES)
    if incident and view in ("overview", "present", "incidents", "path", "mitre", "response", "reports"):
        if state.get("case_id") != incident.incident_id:
            state["case_id"] = incident.incident_id
            state["case"] = reconstruct_incident(incident, data.events, data.detections)
            state.pop("report", None)
        chain, causes, mappings, graph = state["case"]
        ctx.update(chain=chain, causes=causes, mappings=mappings, graph=graph)
        if view == "response":
            context = incident.to_dict()
            context.update(attack_chain=chain, root_cause=causes[0].to_dict() if causes else {})
            controls = state.get("controls", ["MFA"])
            ctx.update(risk=calculate_risk_score(context), actions=recommend_actions(context),
                       simulation=run_what_if_analysis(chain, controls), controls=controls, options=CONTROLS)
    if view in ("overview", "present"):
        ctx.update(activity=data.activity, metrics=[
            ("events", "Total events", len(data.events), "blue"),
            ("detections", "Detections", len(data.detections), "amber"),
            ("incidents", "Incidents", len(data.incidents), "red"),
            ("anomalies", "ML anomalies", len(data.outliers), "purple"),
        ])
    if view in ("events", "detections", "anomalies"):
        if view == "events":
            filters = state.get("filters", {})
            evidence = state.get("evidence")
            records = filtered_events(data, filters, evidence)
            ctx.update(filters=filters, linked=evidence is not None, scope=state.get("scope"),
                       csv_url=download(export_csv(records), "events.csv", "text/csv"))
        elif view == "detections":
            records = data.detections
        else:
            records = data.outliers
            histogram = [0] * 10
            for item in data.scores:
                histogram[min(9, max(0, int(item.anomaly_score * 10)))] += 1
            ctx["histogram"] = histogram
        pages = max(1, ceil(len(records) / PAGE_SIZE))
        page = max(1, number(query.get("page"), pages))
        ctx.update(rows=records[(page-1)*PAGE_SIZE:page*PAGE_SIZE], total=len(records), page=page, pages=pages)
    if view == "reports":
        if "report" not in state:
            state["report"] = report_for(data, incident, state.get("case"))
        report, md, payload = state["report"]
        name = incident.incident_id if incident else "baseline"
        ctx.update(report=report, provider=bool(incident and get_configured_provider()),
                   md_url=download(md, name + ".md", "text/markdown"),
                   json_url=download(payload, name + ".json", "application/json"))
    return ctx
