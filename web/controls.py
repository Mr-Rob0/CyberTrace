"""HTML controls for CyberTrace's shared investigation workspace."""

import json
import re
from contextlib import nullcontext
from html import escape
from secrets import token_urlsafe

from plotly.io import to_json


def html(value):
    return escape(str(value), quote=True)


def inline(text):
    return re.sub(r"\*\*(.+?)\*\*|`([^`]+)`|\*([^*]+)\*", lambda match: next(
        f"<{tag}>{value}</{tag}>"
        for tag, value in zip(("strong", "code", "em"), match.groups())
        if value is not None
    ), html(text))


class Rerender(BaseException):
    """Restart rendering after an action changes earlier controls."""


class Region:
    def __init__(self, ui, opening="", closing=""):
        self.ui = ui
        self.opening = opening
        self.closing = closing
        self.children = []

    def render(self):
        return self.opening + "".join(
            child.render() if isinstance(child, Region) else child for child in self.children
        ) + self.closing

    def __enter__(self):
        self.ui.stack.append(self)
        return self

    def __exit__(self, *_):
        self.ui.stack.pop()

    def metric(self, label, value):
        self.children.append(f'<div class="metric"><span>{html(label)}</span><strong>{html(value)}</strong></div>')


class WebWorkspace:
    def __init__(self, state, action, values, upload):
        self.session_state = state
        self.action = action
        self.values = values
        self.upload = upload
        self.root = Region(self)
        self.stack = [self.root]
        self.downloads = {}
        self.details_count = 0
        self.tabs_count = 0

    def add(self, content):
        self.stack[-1].children.append(content)

    def region(self, opening, closing):
        region = Region(self, opening, closing)
        self.add(region)
        return region

    def columns(self, widths, gap=None):
        widths = [1] * widths if isinstance(widths, int) else widths
        tracks = " ".join(f"minmax(0,{width}fr)" for width in widths)
        grid = self.region(f'<div class="grid" style="--tracks:{tracks}">', "</div>")
        with grid:
            return [self.region('<div class="cell">', "</div>") for _ in widths]

    def expander(self, label, expanded=False):
        self.details_count += 1
        opened = " open" if expanded else ""
        return self.region(
            f'<details class="panel" data-detail="{self.details_count}"{opened}><summary>{html(label)}</summary><div class="detail-body">',
            "</div></details>",
        )

    def tabs(self, labels):
        self.tabs_count += 1
        prefix = f"tabs-{self.tabs_count}"
        tabs = self.region(f'<div class="tabs" data-tabs="{prefix}">', "</div>")
        with tabs:
            tab_buttons = []
            for index, label in enumerate(labels):
                selected = str(index == 0).lower()
                tab_buttons.append(
                    f'<button type="button" role="tab" id="{prefix}-tab-{index}" aria-selected="{selected}" '
                    f'tabindex="{0 if index == 0 else -1}" '
                    f'aria-controls="{prefix}-{index}">{html(label)}</button>'
                )
            self.add('<div class="tab-list" role="tablist">' + "".join(tab_buttons) + "</div>")
            return [
                self.region(
                    f'<section role="tabpanel" id="{prefix}-{index}" aria-labelledby="{prefix}-tab-{index}"'
                    + ("" if index == 0 else " hidden") + ">",
                    "</section>",
                )
                for index in range(len(labels))
            ]

    def choice(self, key, options, default, multiple=False, on_change=None, args=()):
        state = self.session_state
        current = state.get(key, default)
        if multiple:
            current = [value for value in current if value in options]
        elif current not in options:
            current = default
        if self.action == key:
            self.action = None
            submitted = [value for value in self.values if value in options]
            if multiple or submitted:
                new_value = submitted if multiple else submitted[0]
                if new_value != current:
                    current = new_value
                    state[key] = current
                    if on_change:
                        on_change(*args)
                        self.rerun()
        state[key] = current
        return current

    def selectbox(self, label, options, index=0, key=None, format_func=str, **kwargs):
        current = self.choice(key, options, options[index])
        items = "".join(
            f'<option value="{html(value)}"{" selected" if value == current else ""}>{html(format_func(value))}</option>'
            for value in options
        )
        hidden = "sr-only" if kwargs.get("label_visibility") == "collapsed" else ""
        self.add(f'<label class="field"><span class="{hidden}">{html(label)}</span><select data-control="{html(key)}">{items}</select></label>')
        return current

    def radio(self, label, options, key, on_change=None, args=(), **kwargs):
        current = self.choice(key, options, options[0], on_change=on_change, args=args)
        buttons = "".join(
            f'<button type="button" data-action="{html(key)}" data-value="{html(value)}" '
            f'aria-pressed="{str(value == current).lower()}">{html(value)}</button>'
            for value in options
        )
        self.add(f'<nav class="navigation" aria-label="{html(label)}">{buttons}</nav>')
        return current

    def multiselect(self, label, options, key, default=None):
        current = self.choice(key, options, default or [], multiple=True)
        items = "".join(
            f'<label><input type="checkbox" value="{html(value)}"{" checked" if value in current else ""}> {html(value)}</label>'
            for value in options
        )
        self.add(
            f'<details class="filter" data-detail="{html(key)}"><summary>{html(label.rstrip(":"))} '
            f'<span>{len(current)} / {len(options)}</span></summary>'
            f'<fieldset data-control="{html(key)}" aria-label="{html(label)}">{items}</fieldset></details>'
        )
        return current

    def text_input(self, label, key, placeholder=""):
        if self.action == key and self.values:
            self.session_state[key] = self.values[0]
        current = self.session_state.get(key, "")
        self.add(f'<label class="field"><span>{html(label)}</span><input type="search" data-control="{html(key)}" value="{html(current)}" placeholder="{html(placeholder)}"></label>')
        return current

    def number_input(self, label, min_value, max_value, value, step, key, help=None):
        current = self.session_state.get(key, value)
        if self.action == key and self.values:
            try:
                current = max(min_value, min(max_value, type(value)(self.values[0])))
                self.session_state[key] = current
            except ValueError:
                pass
        self.add(f'<label class="field" title="{html(help or "")}">{html(label)}<input type="number" data-control="{html(key)}" min="{min_value}" max="{max_value}" step="{step}" value="{current}"></label>')
        return current

    def file_uploader(self, label, key, **kwargs):
        self.add(f'<label class="field"><span class="sr-only">{html(label)}</span><input type="file" accept=".csv,text/csv" data-control="{html(key)}"></label>')
        return self.upload if self.action == key else None

    def button(self, label, key, on_click=None, args=(), type="secondary", **kwargs):
        self.add(f'<button type="button" class="button {html(type)}" data-action="{html(key)}">{html(label)}</button>')
        if self.action != key:
            return False
        self.action = None
        if on_click:
            on_click(*args)
            self.rerun()
        return True

    def download_button(self, label, data, file_name, mime, **kwargs):
        index = token_urlsafe(12)
        self.downloads[index] = (data, file_name, mime)
        self.add(f'<a class="button download" href="/download/{index}">{html(label)}</a>')

    def rerun(self):
        raise Rerender

    def spinner(self, message):
        return nullcontext()

    def markdown(self, text, unsafe_allow_html=False):
        if unsafe_allow_html:
            self.add(text)
            return
        for line in str(text).splitlines():
            if line.strip() == "---":
                self.add("<hr>")
            elif match := re.match(r"^(#{1,6})\s+(.+)$", line):
                level = max(2, len(match[1]))
                self.add(f"<h{level}>{inline(match[2])}</h{level}>")
            elif line.startswith("- "):
                self.add(f'<div class="bullet">{inline(line[2:])}</div>')
            elif line.strip():
                self.add(f"<p>{inline(line)}</p>")

    write = markdown

    def caption(self, text):
        self.add(f'<p class="caption">{inline(text)}</p>')

    def notice(self, text, kind):
        self.add(f'<p class="notice {kind}">{inline(text)}</p>')

    def error(self, text):
        self.notice(text, "error")

    def info(self, text):
        self.notice(text, "info")

    def success(self, text):
        self.notice(text, "success")

    def json(self, data):
        self.add(f"<pre>{html(json.dumps(data, indent=2, default=str))}</pre>")

    def dataframe(self, data, height=None, hide_index=False, **kwargs):
        limit = f' style="max-height:{int(height)}px"' if height else ""
        table = data.to_html(index=not hide_index, escape=True, border=0, na_rep="—")
        header, separator, body = table.partition("</thead>")
        header = re.sub(
            r"<th>([^<]+)</th>",
            r'<th scope="col"><button type="button" class="sort-column">\1</button></th>',
            header,
        )
        table = header + separator + body
        self.add(f'<div class="table-wrap"{limit} tabindex="0" role="region" aria-label="Data table">{table}</div>')

    def plotly_chart(self, figure, config=None, **kwargs):
        figure = figure.to_dict()
        layout = figure["layout"]
        layout.update(paper_bgcolor="#132127", plot_bgcolor="#132127", autosize=True)
        layout.pop("width", None)
        payload = to_json(figure).replace("<", "\\u003c")
        settings = json.dumps({"responsive": True, "displaylogo": False, **(config or {})})
        self.add(f'<div class="chart" data-chart-config="{html(settings)}"><script type="application/json">{payload}</script></div>')
