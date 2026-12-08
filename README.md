# Intrusion monitoring

A local, loopback-only platform for spotting suspicious network activity. It combines a
host-connection sensor, CIC-IDS2017 flow classifiers, and cross-flow time-window rules, then
routes findings into a Streamlit dashboard with analyst verdicts and a 24-hour event history.

```text
psutil host poll ────┐
CSV forwarder ───────┼──► collector (127.0.0.1:8510) ──► SQLite (.runtime/) ──► Streamlit (127.0.0.1:8501)
local sensor POST ───┘
```

## Requirements

- Python 3.14 and the packages in [requirements.txt](requirements.txt).
- The training notebook has extra dependencies in [notebooks/requirements.txt](notebooks/requirements.txt).
- Lint and test tools live in [requirements-dev.txt](requirements-dev.txt).

```powershell
python -m pip install -r requirements.txt
```

## Project layout

| Location | Purpose |
| --- | --- |
| [intrusion_monitor/](intrusion_monitor/) | Application code. `collector.py` receives live flows, `forwarder.py` follows CSV exports, `patterns.py` evaluates time windows, and `store.py` manages event history. |
| [intrusion_monitor/dashboard/](intrusion_monitor/dashboard/) | Streamlit views for CSV predictions, live monitoring, and analyst review. |
| [intrusion_monitor/prediction.py](intrusion_monitor/prediction.py) | Shared preprocessing, bundle validation, and prediction functions. |
| [app.py](app.py), [live_collector.py](live_collector.py), [forward_flows.py](forward_flows.py), [flow_prediction.py](flow_prediction.py) | Thin launchers that keep the documented commands and imports stable. |
| [notebooks/model.ipynb](notebooks/model.ipynb) | Dataset preparation, training, evaluation, and model export. |
| [models/](models/) | Trained Random Forest, XGBoost, and Extra Trees bundles. |
| [data/samples/sample_flows.csv](data/samples/sample_flows.csv) | The dashboard's 128 example flows. |
| [tests/](tests/) | Unit, integration, and layout checks for detection, storage, the receiver, the forwarder, bundles, and configuration. |
| [pyproject.toml](pyproject.toml), [requirements-dev.txt](requirements-dev.txt), [.github/workflows/ci.yml](.github/workflows/ci.yml) | pytest and ruff settings, developer dependencies, and the Windows CI workflow. |
| [.streamlit/config.toml](.streamlit/config.toml) | Dashboard theme, loopback binding, upload limit, and telemetry setting. |
| `.runtime/` | Local SQLite history, exporter checkpoints, and collector logs. Set `FLOW_MONITOR_DIR` to use a different directory. |

## Run the platform

From the project folder, start the collector and dashboard with the Python environment used to
train the model:

```powershell
& 'C:\Programs\anaconda3\python.exe' live_collector.py --dashboard
```

Open [http://127.0.0.1:8501](http://127.0.0.1:8501). The collector keeps running after the browser
tab closes. Closing the dashboard does **not** stop collection; press `Ctrl+C` in the launch
terminal to stop the collector.

Startup behaviour:

- If a dashboard already answers on port `8501`, the collector reuses it.
- Otherwise it starts Streamlit on the next free port in `8501`–`8510` and prints that URL.
- If no port is free, collection continues without a dashboard.
- If the dashboard exits later, the collector reports it and keeps collecting.

To run only the dashboard:

```powershell
python -m streamlit run app.py --server.address=127.0.0.1
```

The repository's [.streamlit/config.toml](.streamlit/config.toml) binds manual Streamlit launches
to loopback and disables usage telemetry.

## Detection sources

### Host sensor

Every two seconds the collector samples established TCP connections whose peer is not loopback. The
first poll establishes a baseline; later polls record only newly observed sockets, ignoring
connections to local listening ports. A finding opens when one process contacts the configured
number of distinct ports (12 by default) on one peer within the configured window (60 seconds by
default), and the same process/peer pair does not alert again in that window. Polling can miss
short-lived connections, so host alerts are indicators that warrant investigation rather than proof.

### Model scoring

Completed flows are described by the 16 CIC-IDS2017 measurements shown in the dashboard's input
schema. Each bundle stores the cutoff selected on Thursday validation data at a fixed false-alert
budget; the active cutoff and budget are shown in the sidebar and in `/health`. Random Forest is the
default detector, XGBoost is available as an independent score, and Extra Trees runs only as a
background trial. Missing or invalid measurements are imputed with the training medians inside each
pipeline.

### Cross-flow patterns

When a flow includes `source_ip` and `observed_at`, the collector also evaluates observation-time
windows per sensor and source. A **Pattern** finding opens at 12 distinct destination ports or 20
flows to one peer (defaults) within 60 seconds. Each rule produces at most one finding per source and
UTC minute, and per peer for the repeated-flow rule. Late observations recompute affected windows
among retained records, and duplicate flow IDs do not add observations. These rules use exporter
metadata independently of the 16-feature classifiers.

## Configuration

| Setting | Option | Environment | Default |
| --- | --- | --- | --- |
| Distinct ports that open a host finding (also used by the pattern port rule) | `--port-limit` | `FLOW_PORT_LIMIT` | `12` |
| Flows to one peer that open a pattern finding | `--peer-limit` | `FLOW_PEER_LIMIT` | `20` |
| Observation window and host re-alert interval, in seconds | `--window` | `FLOW_WINDOW` | `60` |
| Runtime directory for SQLite, cursors, and logs | — | `FLOW_MONITOR_DIR` | `.runtime/` |
| Flow receiver | — | — | `127.0.0.1:8510` |
| Dashboard | — | — | `127.0.0.1:8501` (falls back to `8502`–`8510`) |

Options apply to `live_collector.py`. The live monitor reads the active rules from `/health` and
labels the **Sensors and collection** panel with them.

## Flow ingestion

### CSV forwarder

The forwarder tails an append-only CSV written by a local flow exporter and POSTs completed,
newline-terminated rows to the collector:

```powershell
& 'C:\Programs\anaconda3\python.exe' forward_flows.py 'C:\flows\active.csv' --sensor workstation
```

- On first attachment it starts at the end of an existing file, so historical rows are not replayed.
- It sends up to 128 completed rows per batch, retries temporary failures (network errors and 5xx
  responses) every two seconds, and checkpoints accepted offsets under `.runtime/cursors/`.
- Restart with the same path and sensor name to resume where it stopped.
- The header must contain each of the 16 model features exactly once; extra columns are allowed.
- Recognised context columns are `Source IP` / `Src IP`, `Destination IP` / `Dst IP`, and
  `Timestamp` / `observed_at`.
- ISO 8601 timestamps with an offset are used as-is. For local exporter formats, pass
  `--timestamp-format "%d/%m/%Y %H:%M:%S" --timezone Asia/Kolkata`. If a timestamp column is present
  but cannot be parsed, the flow is still scored, it is excluded from time-window rules, and a
  warning is printed.
- Add `--model xgboost` to score with XGBoost instead of Random Forest.

### Direct JSON API

Sensors can POST directly to the collector. The dashboard's **Sensors and collection** panel shows a
ready-to-edit request template.

```text
POST http://127.0.0.1:8510/v1/flows
Content-Type: application/json
```

```json
{
  "sensor": "workstation",
  "model": "random_forest",
  "flows": [
    {
      "id": "flow-0001",
      "source_ip": "192.0.2.10",
      "destination_ip": "198.51.100.5",
      "observed_at": "2026-12-07T12:00:00+05:30",
      "features": {
        "Destination Port": 443,
        "Flow Duration": 1234.5
      }
    }
  ]
}
```

Rules enforced by the receiver:

- `sensor` and each `id` are strings of 1–128 characters; `id` must be stable for the flow.
- Send 1–256 flows and at most 1 MiB per request.
- `features` must contain every feature in the selected bundle. Values are finite numbers or `null`,
  and at least one measurement must be present.
- `Destination Port`, when supplied, must be an integer from 0 to 65535.
- `source_ip`, `destination_ip`, and `observed_at` are optional. `observed_at` must be ISO 8601
  with a timezone offset.
- `model` is optional and defaults to the endpoint. Use `/v1/flows/xgboost` for XGBoost; a request
  model that disagrees with the endpoint is rejected.
- Each sensor and flow ID is stored once; duplicates are counted, not rescored.

A successful response reports both counts:

```json
{"accepted": 1, "duplicates": 0}
```

Errors return JSON: `400` invalid payload, `403` non-loopback or browser-originated request, `404`
unknown route, `408` read timeout, `413` body over 1 MiB, `415` wrong content type, `503` event store
busy, and `500` unexpected failure.

## Alert review

The live monitor polls `/health` every five seconds. **Sensors and collection** lists the models,
cutoffs, budgets, and detection rules loaded by the running collector. Sample and uploaded CSVs use
the Random Forest or XGBoost bundles on disk; the Extra Trees bundle participates only in the
background trial.

Choose **Open alerts**, select an event and an analyst verdict, and click **Save verdict**. The
choices are **Confirmed threat**, **False alarm**, and **Inconclusive**. **Review outcomes** groups
alert and verdict counts by detector, model, and cutoff. A legacy review with no verdict can be
classified under **Reviewed**. The first saved verdict wins if two analysts review the same event
concurrently; a second attempt reports that the event was already reviewed or has expired.

The collector keeps observations and verdicts for 24 hours in `.runtime/events.sqlite3`, pruning
expired rows every 60 seconds. The event table shows the 200 newest matching events, with times
shown in your browser's local timezone; the Extra Trees trial table remains UTC.

## Extra Trees background trial

The final trial cell in [the training notebook](notebooks/model.ipynb) produces
`models/flow_detector_extratrees.joblib`. At startup the collector enables the trial when Extra Trees
and XGBoost are present with matching feature schemas. Every new model flow receives a background
score from each, even when Random Forest is the primary detector. Only the primary detector and
explicit pattern rules open alerts.

**Extra Trees trial** shows comparisons, disagreements, and a reproducible sample of up to 20
Extra-Trees-only flows per UTC receipt day within retention. Record trial verdicts there to assess
additional detections and review workload on fresh traffic. Trial verdicts are counted separately
from operational alert verdicts.

## Dashboard workspaces

- **Live monitor** — host status, connection count, hourly activity, the event feed, alert review,
  review outcomes, and the Extra Trees trial.
- **Sample traffic** — scores the bundled 128-flow CIC-IDS2017 Friday sample.
- **Upload CSV** — scores a CSV against the selected bundle, with a downloadable template, paginated
  predictions, a score distribution with the cutoff marked, missing-measurement counts, and a
  prediction download.
- **Prediction model** — chooses Random Forest or XGBoost for sample and uploaded traffic. The
  sidebar also shows the active cutoff, validation budget, and any model-export version warnings.
- Uploads are limited to 200 MB and 250,000 flows per file.

## Health and logs

`GET http://127.0.0.1:8510/health` reports:

- `service`, `model`, and `available_models`
- `model_details` with each bundle's `features`, `cutoff`, and validation `budget`
- `rules` with `port_limit`, `peer_limit`, and `window`
- `flow_context` and `shadow_trial` capabilities

Collector diagnostics are written to `.runtime/logs/collector.log`, rotating at 1 MB with three
backups. Use a different `FLOW_MONITOR_DIR` to relocate the database, cursors, and logs together.

## Security

The receiver binds `127.0.0.1` only and rejects requests that carry a browser `Origin` or a
non-loopback `Host`. Streamlit binds loopback by default. There is no authentication layer, so do not
expose either service through a proxy, tunnel, or port forward; keep the platform on a trusted host.

## Troubleshooting

- **"Collector offline or starting"** — start `live_collector.py` and check `/health`. History remains
  visible while the collector is stopped.
- **Port 8510 already in use** — another collector is running; stop it before starting a new one.
- **Dashboard port busy** — the collector reuses a healthy dashboard on 8501 or picks `8502`–`8510`
  and prints the URL it used.
- **Timestamp warnings from the forwarder** — set `--timestamp-format` and `--timezone` to match the
  exporter, or emit ISO 8601 timestamps with offsets.
- **New CSV rows never appear** — the forwarder starts at end-of-file and sends only complete lines.
  Confirm the exporter appends newline-terminated rows.
- **"Could not analyze this CSV"** — check for missing or repeated feature columns using the
  downloaded template, and keep the file within the upload limits.
- **Verdict will not save** — the event was already reviewed or has fallen outside the 24-hour
  retention window.

## Train and verify

Install the notebook dependencies with `python -m pip install -r notebooks/requirements.txt`, then
open [model.ipynb](notebooks/model.ipynb). Its export cells write to the project's `models/`
directory and stamp the library versions used for training.

To run the project checks from the repository root:

```powershell
python -m pip install -r requirements-dev.txt
python -m ruff check .
python -m pytest -q
```

`python -m unittest discover -s tests -v` still runs the layout checks. Continuous integration runs
the same lint and test commands on Windows.
