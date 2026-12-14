"""
Regression tests for Events Table visibility and filter behaviour in CyberTrace.
Verifies that the Events Table remains rendered and functional across all filter
interactions, including when zero events match, and stays consistent with the
Attributes schema mapping across datasets and navigation.
"""

import os
import pytest
from streamlit.testing.v1 import AppTest


@pytest.fixture
def app_path():
    return os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app.py"))


def _get_events_tables(app: AppTest):
    """Retrieve the events dataframe containing the canonical telemetry headers."""
    return [
        df for df in app.dataframe
        if "Timestamp" in list(df.value.columns) and "Event ID" in list(df.value.columns)
    ]


def _get_schema_tables(app: AppTest):
    """Retrieve the attributes/schema mapping dataframe from Dataset Inspector."""
    return [
        df for df in app.dataframe
        if "Canonical Field" in list(df.value.columns) and "CSV Header" in list(df.value.columns)
    ]


def test_events_table_renders_unfiltered(app_path):
    """Scenario 1: Open the application without filters; table renders with complete rows."""
    app = AppTest.from_file(app_path, default_timeout=30)
    app.run()
    assert not app.exception

    app.radio(key="workspace_section").set_value("Events").run()
    assert not app.exception

    events_tables = _get_events_tables(app)
    assert len(events_tables) == 1, "Events table must be rendered on initial page load"
    assert events_tables[0].value.shape[0] == 178, "Default combined_attack.csv has 178 events"
    assert list(events_tables[0].value.columns) == [
        "Timestamp", "Event ID", "Source", "Type", "Severity", "Src IP", "Dst IP", "User", "Action"
    ]


def test_events_table_individual_filters(app_path):
    """Scenario 2 & 3: Apply each filter individually and modify selected values."""
    app = AppTest.from_file(app_path, default_timeout=30)
    app.run()
    app.radio(key="workspace_section").set_value("Events").run()

    # Apply source filter to auth.log
    app.multiselect(key="source_filter").set_value(["auth.log"]).run()
    assert not app.exception
    events_tables = _get_events_tables(app)
    assert len(events_tables) == 1, "Events table must remain rendered after applying source filter"
    assert events_tables[0].value.shape[0] == 55

    # Change source filter to syslog
    app.multiselect(key="source_filter").set_value(["syslog"]).run()
    assert not app.exception
    events_tables = _get_events_tables(app)
    assert len(events_tables) == 1, "Events table must remain rendered after changing source filter"
    assert events_tables[0].value.shape[0] == 96

    # Restore sources and filter by severity
    app.multiselect(key="source_filter").set_value(["audit.log", "auth.log", "firewall", "syslog"]).run()
    app.multiselect(key="sev_filter").set_value(["high"]).run()
    assert not app.exception
    events_tables = _get_events_tables(app)
    assert len(events_tables) == 1, "Events table must remain rendered after applying severity filter"
    assert events_tables[0].value.shape[0] == 6

    # Search filter
    app.multiselect(key="sev_filter").set_value(["low", "medium", "high", "critical", "info"]).run()
    app.text_input(key="telemetry_search").set_value("192.168").run()
    assert not app.exception
    events_tables = _get_events_tables(app)
    assert len(events_tables) == 1, "Events table must remain rendered after text search"
    assert events_tables[0].value.shape[0] == 178


def test_events_table_multiple_filters_and_clear(app_path):
    """Scenario 4 & 5: Apply multiple filters simultaneously, then clear all filters."""
    app = AppTest.from_file(app_path, default_timeout=30)
    app.run()
    app.radio(key="workspace_section").set_value("Events").run()

    # Filter by source AND severity
    app.multiselect(key="source_filter").set_value(["auth.log"]).run()
    app.multiselect(key="sev_filter").set_value(["medium"]).run()
    assert not app.exception
    events_tables = _get_events_tables(app)
    assert len(events_tables) == 1, "Events table must remain rendered under multiple filters"
    assert events_tables[0].value.shape[0] == 35

    # Clear filters
    app.button(key="clear_filt_btn").click().run()
    assert not app.exception
    events_tables = _get_events_tables(app)
    assert len(events_tables) == 1, "Events table must remain rendered after clearing filters"
    assert events_tables[0].value.shape[0] == 178, "Clearing filters must restore full event dataset"


def test_events_table_remains_visible_when_zero_events_match(app_path):
    """Scenario 6: Filters that return 0 matches must keep the table rendered with 0 rows and notice."""
    app = AppTest.from_file(app_path, default_timeout=30)
    app.run()
    app.radio(key="workspace_section").set_value("Events").run()

    # Apply search query that matches 0 events
    app.text_input(key="telemetry_search").set_value("NO_MATCHING_EVIDENCE_XYZ_123").run()
    assert not app.exception

    events_tables = _get_events_tables(app)
    assert len(events_tables) == 1, "Events table must NOT disappear when zero events match"
    assert events_tables[0].value.shape[0] == 0, "Table should show 0 rows"
    assert list(events_tables[0].value.columns) == [
        "Timestamp", "Event ID", "Source", "Type", "Severity", "Src IP", "Dst IP", "User", "Action"
    ]
    info_texts = [info.value for info in app.info]
    assert any("No events match the selected filters" in t for t in info_texts), (
        f"Expected notice message inside events table area, found: {info_texts}"
    )

    # Empty source filter selection
    app.text_input(key="telemetry_search").set_value("").run()
    app.multiselect(key="source_filter").set_value([]).run()
    assert not app.exception
    events_tables = _get_events_tables(app)
    assert len(events_tables) == 1, "Events table must remain rendered with empty sources"
    assert events_tables[0].value.shape[0] == 0


def test_dataset_switch_and_attributes_consistency(app_path):
    """Scenario 7, 8 & 9: Dataset switching, navigation, and Attributes section consistency."""
    app = AppTest.from_file(app_path, default_timeout=30)
    app.run()
    app.radio(key="workspace_section").set_value("Events").run()

    # Check Attributes mapping table in initial dataset
    schema_tables = _get_schema_tables(app)
    assert len(schema_tables) == 1, "Attributes schema table must be present"
    assert schema_tables[0].value.shape[0] == 14

    # Apply filter, then switch dataset to port_scan.csv
    app.multiselect(key="source_filter").set_value(["auth.log"]).run()
    app.selectbox(key="selected_dataset").set_value("port_scan.csv").run()
    assert not app.exception

    events_tables = _get_events_tables(app)
    assert len(events_tables) == 1, "Events table must remain rendered after dataset switch"
    assert events_tables[0].value.shape[0] == 75, "port_scan.csv should load all 75 events cleanly"

    # Attributes schema table remains present and consistent
    schema_tables = _get_schema_tables(app)
    assert len(schema_tables) == 1, "Attributes schema table must remain visible and independent"

    # Navigate to Investigations and return to Events
    app.radio(key="workspace_section").set_value("Investigations").run()
    assert not app.exception
    app.radio(key="workspace_section").set_value("Events").run()
    assert not app.exception

    events_tables = _get_events_tables(app)
    assert len(events_tables) == 1, "Events table must remain rendered after returning to Events"
    assert events_tables[0].value.shape[0] == 75

