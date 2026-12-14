"""Web regression tests using the ASGI application without a listening socket."""
import asyncio
from html import unescape
import json
import re
from urllib.parse import urlsplit

import pytest
import requests

from web.analysis import SAMPLE_NAMES, VIEWS, sample_data
from web_app import WorkspaceSession, app, render


class Browser:
    """Send multipart requests and retain only the session cookie between them."""
    cookie = ""

    def request(self, path="/", fields=None, file=None, status=200, authorized=True):
        headers = {"Cookie": self.cookie}
        files = None
        if fields:
            if authorized:
                headers["X-CyberTrace-Action"] = "1"
            files = [(k, (None, str(v))) for k, v in fields.items()]
            if file:
                files.append(("file", file))
        req = requests.Request("POST" if fields else "GET", "http://localhost" + path,
                               headers=headers, files=files).prepare()
        url = urlsplit(req.url)
        scope = dict(type="http", method=req.method, scheme="http", path=url.path,
                     query_string=url.query.encode(), server=("localhost", 80),
                     headers=[(k.lower().encode(), v.encode()) for k, v in req.headers.items()])
        messages = []

        async def send(message):
            messages.append(message)

        async def receive():
            return {"type": "http.request", "body": req.body or b"", "more_body": False}

        asyncio.run(app(scope, receive, send))
        head = messages[0]
        assert head["status"] == status
        response = dict(head["headers"])
        if b"set-cookie" in response:
            self.cookie = response[b"set-cookie"].decode().split(";")[0]
        return b"".join(msg["body"] for msg in messages[1:]).decode()

    def action(self, action, file=None, **kwargs):
        return json.loads(self.request("/workspace", {"action": action, **kwargs}, file))["url"]


@pytest.mark.parametrize("name", SAMPLE_NAMES)
def test_all_pages_render_for_each_sample(name):
    data = sample_data(name)
    session = WorkspaceSession(state={"data": data})
    for view in [*VIEWS, "present"]:
        html = render(session, {"view": view})
        assert "<h1>" in html and 'd=""' not in html
    for group in data.activity:
        assert list(map(sum, group["counts"])) == [
            len(data.events), len(data.detections), len(data.incidents), len(data.outliers)
        ]


def test_summary_excludes_uploaded_identifiers_and_raw_records():
    b = Browser()
    raw = "timestamp,source,username,source_ip,hostname,raw_message\n2024-01-01 10:00:00,private-source,user-secret,192.168.1.10,host-secret,<script>alert('sensitive')</script>"
    assert b.action("upload", ("confidential.csv", raw)) == "/?view=overview"
    html = b.request("/?view=present")
    for word in ["confidential", "private-source", "user-secret", "192.168.1.10", "host-secret",
                 "sensitive", "/download/", "workspace.py", "provider_info"]:
        assert word not in html
    page = b.request("/?view=events")
    assert "user-secret" in page and "&lt;script&gt;" in page and "<script>alert" not in page


def test_drilldown_filters_download_and_session_isolation():
    b = Browser()
    html = b.request()
    activity = json.loads(unescape(re.search(r'data-series="(.*?)"', html).group(1)))
    events = b.request(b.action("interval", series=0, index=0))
    assert f'{activity[0]["counts"][0][0]} of 178 events' in events
    path = b.request("/?view=path")
    assert "STEP-0001" in path and "Stage connections" in path
    events = b.request(b.action("evidence", kind="step", key="STEP-0001"))
    assert "35 of 178 events" in events
    assert "178 of 178" in b.request(b.action("clear"))
    events = b.request(b.action("filters", source="auth.log", severity="medium"))
    assert "35 of 178 events" in events
    link = re.search(r'href="(/download/[^"]+)"', events).group(1)
    assert len(b.request(link).splitlines()) == 36
    Browser().request(link, status=404)
    assert "No events match" in b.request(b.action("filters", term="no-match", **{"global":"1"}))
    b.request(link, status=404)
    b.request("/workspace", {"action": "clear"}, authorized=False, status=403)


def test_manual_timestamp_mapping_and_failed_replacement():
    b = Browser()
    route = b.action("upload", ("logs.csv", "clockfield,username\n2026-01-01 09:00:00,=example"))
    assert "Choose which column" in b.request(route)
    b.action("mapping", timestamp="clockfield")
    assert "logs.csv" in b.request()
    events = b.request("/?view=events")
    csv = b.request(re.search(r'href="(/download/[^"]+)"', events).group(1))
    assert "'=example" in csv
    for name, body in (("bad.csv", ""), ("bad.csv", "timestamp\nbad"), ("bad.txt", "ignore")):
        error = b.request("/workspace", {"action": "upload"}, (name, body), status=400)
        assert "Traceback" not in error
    assert "logs.csv" in b.request()


def test_report_links_expire_after_dataset_replacement():
    b = Browser()
    html = b.request("/?view=reports")
    links = re.findall(r'href="(/download/[^"]+)"', html)
    assert len(links) == 2 and "INC-0001" in b.request(links[0])
    report = json.loads(b.request(links[1]))
    assert report["generation_method"] == "deterministic_fallback" and not report["provider_info"]
    b.action("sample", name="normal_activity.csv")
    b.request(links[1], status=404)
    baseline = b.request("/?view=reports")
    assert "Baseline report" in baseline and "INC-0001" not in baseline
