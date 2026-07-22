#!/usr/bin/env python3
"""
Generate kev-dashboard.ndjson - importable OpenSearch Dashboards saved
objects (index pattern + 8 visualizations + dashboard) for the CISA KEV
integration. Targets the OpenSearch Dashboards bundled with Wazuh 4.x.

Regenerate after edits:  python3 dashboards/generate_dashboard.py
Import via: Dashboards Management -> Saved objects -> Import
"""

import json
import os

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kev-dashboard.ndjson")

FINDINGS_IP = "kev-findings"      # index-pattern saved-object id we create
ALERTS_IP = "wazuh-alerts-*"      # id used by the Wazuh app for its pattern

INDEX_REF = "kibanaSavedObjectMeta.searchSourceJSON.index"


def search_source(query):
    return json.dumps({
        "query": {"query": query, "language": "lucene"},
        "filter": [],
        "indexRefName": INDEX_REF,
    })


def vis(vid, title, vis_state, query, index_pattern, description=""):
    return {
        "type": "visualization",
        "id": vid,
        "attributes": {
            "title": title,
            "description": description,
            "uiStateJSON": "{}",
            "visState": json.dumps(vis_state),
            "kibanaSavedObjectMeta": {"searchSourceJSON": search_source(query)},
        },
        "references": [
            {"name": INDEX_REF, "type": "index-pattern", "id": index_pattern}
        ],
    }


def metric_vis(vid, title, query, description=""):
    state = {
        "title": title,
        "type": "metric",
        "aggs": [{"id": "1", "enabled": True, "type": "count",
                  "schema": "metric", "params": {"customLabel": title}}],
        "params": {
            "addTooltip": True, "addLegend": False, "type": "metric",
            "metric": {
                "percentageMode": False, "useRanges": False,
                "colorSchema": "Green to Red", "metricColorMode": "None",
                "colorsRange": [{"from": 0, "to": 10000}],
                "labels": {"show": True}, "invertColors": False,
                "style": {"bgFill": "#000", "bgColor": False,
                          "labelColor": False, "subText": "", "fontSize": 48},
            },
        },
    }
    return vis(vid, title, state, query, FINDINGS_IP, description)


def terms(agg_id, field, size, schema="segment", label=None):
    params = {"field": field, "orderBy": "1", "order": "desc", "size": size,
              "otherBucket": False, "otherBucketLabel": "Other",
              "missingBucket": False, "missingBucketLabel": "Missing"}
    if label:
        params["customLabel"] = label
    return {"id": agg_id, "enabled": True, "type": "terms",
            "schema": schema, "params": params}


def count_metric(label="Count"):
    return {"id": "1", "enabled": True, "type": "count", "schema": "metric",
            "params": {"customLabel": label}}


def date_histogram(agg_id, field, schema="segment"):
    return {"id": agg_id, "enabled": True, "type": "date_histogram",
            "schema": schema,
            "params": {"field": field, "timeRange": {"from": "now-30d", "to": "now"},
                       "useNormalizedEsInterval": True, "scaleMetricValues": False,
                       "interval": "auto", "drop_partials": False,
                       "min_doc_count": 1, "extended_bounds": {}}}


def axes(orientation):
    """Category/value axes + series params for bar/line charts."""
    if orientation == "horizontal":
        cat_pos, val_pos = "left", "bottom"
    else:
        cat_pos, val_pos = "bottom", "left"
    return {
        "grid": {"categoryLines": False},
        "categoryAxes": [{"id": "CategoryAxis-1", "type": "category",
                          "position": cat_pos, "show": True, "style": {},
                          "scale": {"type": "linear"},
                          "labels": {"show": True, "filter": False,
                                     "truncate": 200, "rotate": 0},
                          "title": {}}],
        "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value",
                       "position": val_pos, "show": True, "style": {},
                       "scale": {"type": "linear", "mode": "normal"},
                       "labels": {"show": True, "rotate": 0, "filter": True,
                                  "truncate": 100},
                       "title": {"text": "Count"}}],
        "addTooltip": True, "addLegend": True, "legendPosition": "right",
        "times": [], "addTimeMarker": False,
        "labels": {"show": False},
        "thresholdLine": {"show": False, "value": 10, "width": 1,
                          "style": "full", "color": "#E7664C"},
    }


def series(chart_type, label="Count"):
    return [{"show": True, "type": chart_type, "mode": "normal",
             "data": {"label": label, "id": "1"},
             "valueAxis": "ValueAxis-1", "drawLinesBetweenPoints": True,
             "lineWidth": 2, "interpolate": "linear", "showCircles": True}]


objects = [
    # ---- index pattern -----------------------------------------------------
    {
        "type": "index-pattern",
        "id": FINDINGS_IP,
        "attributes": {"title": "kev-findings", "timeFieldName": "last_seen"},
        "references": [],
    },

    # ---- metric tiles ------------------------------------------------------
    metric_vis("kev-viz-active", "KEV: Active findings", "status:active",
               "Current KEV-listed vulnerabilities across the fleet"),
    metric_vis("kev-viz-past-due", "KEV: Past CISA deadline",
               "status:active AND kev.due_date:[* TO now]",
               "Active findings whose CISA remediation due date has passed"),
    metric_vis("kev-viz-ransomware", "KEV: Ransomware-linked",
               "status:active AND kev.known_ransomware_campaign_use:Known",
               "Active findings CISA associates with known ransomware campaigns"),

    # ---- worklist table ----------------------------------------------------
    vis("kev-viz-worklist", "KEV: Remediation worklist", {
        "title": "KEV: Remediation worklist",
        "type": "table",
        "aggs": [
            count_metric("Findings"),
            {"id": "2", "enabled": True, "type": "max", "schema": "metric",
             "params": {"field": "kev.due_date", "customLabel": "CISA due date"}},
            {"id": "3", "enabled": True, "type": "min", "schema": "metric",
             "params": {"field": "first_seen", "customLabel": "First seen"}},
            terms("4", "agent.name", 100, "bucket", "Agent"),
            terms("5", "package.name", 100, "bucket", "Package"),
            terms("6", "vulnerability.id", 100, "bucket", "CVE"),
        ],
        "params": {"perPage": 15, "showPartialRows": False,
                   "showMetricsAtAllLevels": False,
                   "sort": {"columnIndex": None, "direction": None},
                   "showTotal": False, "totalFunc": "sum", "percentageCol": ""},
    }, "status:active", FINDINGS_IP),

    # ---- breakdowns --------------------------------------------------------
    vis("kev-viz-by-asset", "KEV: Exposure by asset", {
        "title": "KEV: Exposure by asset",
        "type": "horizontal_bar",
        "aggs": [count_metric("Active findings"),
                 terms("2", "agent.name", 20)],
        "params": dict(axes("horizontal"), type="histogram",
                       seriesParams=series("histogram", "Active findings")),
    }, "status:active", FINDINGS_IP),

    vis("kev-viz-by-vendor", "KEV: Exposure by vendor/product", {
        "title": "KEV: Exposure by vendor/product",
        "type": "pie",
        "aggs": [count_metric("Active findings"),
                 terms("2", "kev.vendor_project", 10),
                 terms("3", "kev.product", 5)],
        "params": {"type": "pie", "addTooltip": True, "addLegend": True,
                   "legendPosition": "right", "isDonut": True,
                   "labels": {"show": True, "values": True,
                              "last_level": True, "truncate": 100}},
    }, "status:active", FINDINGS_IP),

    # ---- trends ------------------------------------------------------------
    vis("kev-viz-new-detections", "KEV: New detections over time", {
        "title": "KEV: New detections over time",
        "type": "histogram",
        "aggs": [count_metric("New KEV alerts"),
                 date_histogram("2", "timestamp")],
        "params": dict(axes("vertical"), type="histogram",
                       seriesParams=series("histogram", "New KEV alerts")),
    }, "rule.groups:kev AND rule.id:100211", ALERTS_IP,
       "Level 15 KEV alerts (rule 100211) from wazuh-alerts-*"),

    vis("kev-viz-remediation-trend", "KEV: Active vs remediated", {
        "title": "KEV: Active vs remediated",
        "type": "line",
        "aggs": [count_metric("Findings"),
                 date_histogram("2", "last_seen"),
                 terms("3", "status", 3, "group", "Status")],
        "params": dict(axes("vertical"), type="line",
                       seriesParams=series("line", "Findings")),
    }, "*", FINDINGS_IP),
]

# ---- dashboard -------------------------------------------------------------
PANELS = [
    # (vis id,                       x,  y,  w,  h)
    ("kev-viz-active",               0,  0, 16,  8),
    ("kev-viz-past-due",            16,  0, 16,  8),
    ("kev-viz-ransomware",          32,  0, 16,  8),
    ("kev-viz-worklist",             0,  8, 48, 16),
    ("kev-viz-by-asset",             0, 24, 24, 16),
    ("kev-viz-by-vendor",           24, 24, 24, 16),
    ("kev-viz-new-detections",       0, 40, 24, 14),
    ("kev-viz-remediation-trend",   24, 40, 24, 14),
]

panels_json = []
references = []
for idx, (vid, x, y, w, h) in enumerate(PANELS):
    panels_json.append({
        "version": "7.10.0",
        "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(idx + 1)},
        "panelIndex": str(idx + 1),
        "embeddableConfig": {},
        "panelRefName": f"panel_{idx}",
    })
    references.append({"name": f"panel_{idx}", "type": "visualization", "id": vid})

objects.append({
    "type": "dashboard",
    "id": "kev-dashboard",
    "attributes": {
        "title": "CISA KEV Exposure",
        "description": "KEV posture from the kev-findings index maintained by "
                       "the wazuh-kev integration, plus KEV alert trends.",
        "hits": 0,
        "panelsJSON": json.dumps(panels_json),
        "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
        "timeRestore": False,
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
            {"query": {"query": "", "language": "lucene"}, "filter": []})},
    },
    "references": references,
})

with open(OUT, "w") as fh:
    for obj in objects:
        fh.write(json.dumps(obj, separators=(",", ":")) + "\n")
    fh.write(json.dumps({"exportedCount": len(objects), "missingRefCount": 0,
                         "missingReferences": []}) + "\n")

print(f"Wrote {len(objects)} saved objects to {OUT}")
