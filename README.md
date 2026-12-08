# Intrusion monitoring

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

From the project folder, start the collector and dashboard together with the Python environment used to train the model.

```powershell
& 'C:\Programs\anaconda3\python.exe' live_collector.py --dashboard
```

Open [the live monitor](http://127.0.0.1:8501). The collector runs while its process is active, including when the browser tab is closed. Closing the dashboard leaves collection running; press Ctrl+C in the launch terminal to stop the collector. If a dashboard already answers on port 8501 the collector reuses it, otherwise it starts one on the next free port and prints that URL. `.streamlit/config.toml` binds manual Streamlit launches to loopback as well, and the flow receiver always listens on `127.0.0.1`. For another Python 3.14 environment, install `requirements.txt` first.

To run only the dashboard, use `python -m streamlit run app.py --server.address=127.0.0.1`.

## Live data sources

- **Host** records the initial snapshot of established, non-loopback TCP connections and newly observed sockets every two seconds. Its rule flags a process contacting 12 distinct ports on one peer within 60 seconds, excluding connections on local listening ports. Polling can miss short-lived connections. These alerts warrant investigation.
- **Model** scores completed flows using the 16 CIC-IDS2017 measurements. Random Forest and XGBoost each use a cutoff chosen on Thursday validation data. A local flow exporter supplies these measurements.

Detection thresholds are configurable with `--port-limit`, `--peer-limit`, and `--window` (or `FLOW_PORT_LIMIT`, `FLOW_PEER_LIMIT`, `FLOW_WINDOW`) on `live_collector.py`. The live monitor reads the active values from `/health`.

To connect a local exporter writing an append-only CSV, run the forwarder in a second terminal. Replace the path with the exporter's output file.

```powershell
& 'C:\Programs\anaconda3\python.exe' forward_flows.py 'C:\flows\active.csv' --sensor workstation
```

On first attachment the forwarder starts at the end of an existing file. It sends completed rows, retries temporary network failures, and checkpoints accepted batches. Restart with the same path and sensor name to resume. Each flow must occupy one line with the feature columns listed in the dashboard's input schema.

Add `--model xgboost` to the forwarder command or submit the same JSON to `/v1/flows/xgboost` to score new flows with XGBoost. Random Forest is the default at `/v1/flows`. After a collector update, restart its process and check `/health` for `xgboost` in `available_models`. Each sensor and flow ID is stored once, including across model changes. The live event table records the model used for new predictions. For sample data or uploaded CSVs, use **Prediction model** in the sidebar. From Python, use `predict_flows("flows.csv", "flow_detector_xgboost.joblib")`.

Sensor software can also POST JSON directly to `http://127.0.0.1:8510/v1/flows`. The dashboard's **Sensors and collection** section shows the request structure. Send a sensor name and 1–256 flows, each with a stable ID and its feature values. Destination IP is optional. Use numbers or null for missing measurements. The response reports accepted and duplicate counts. Both services bind to loopback.

## Alert review

The live monitor reads collector capabilities from `/health` every five seconds. **Sensors and collection** lists the models and detection thresholds loaded by the running collector. Sample and uploaded CSVs use the Random Forest or XGBoost bundles on disk; the Extra Trees bundle participates only in the background trial.

Choose **Open alerts**, select an event and an analyst verdict, and click **Save verdict**. The choices are **Confirmed threat**, **False alarm**, and **Inconclusive**. **Review outcomes** groups alert and verdict counts by detector, model, and cutoff. A legacy review with no verdict can be classified under **Reviewed**. The first saved verdict wins if two analysts review the same event concurrently. The collector keeps observations and verdicts for 24 hours in `.runtime/events.sqlite3`. The event table shows the 200 newest matching events. Times are in UTC.

## Cross-flow patterns

For time-window analysis, send `source_ip` and `observed_at` on each flow. Use an ISO 8601 timestamp with an offset, for example `2026-12-07T12:00:00+05:30`. Include `destination_ip` for per-peer counts. Older exporters can continue sending only model measurements. The CSV forwarder recognizes `Source IP` / `Src IP`, `Destination IP` / `Dst IP`, and `Timestamp` / `observed_at`. For a local timestamp such as `07/12/2026 12:00:00`, specify `--timestamp-format "%d/%m/%Y %H:%M:%S" --timezone Asia/Kolkata` if that matches the exporter.

The collector counts distinct destination ports per sensor and source, and flows from that source to the same peer, over the preceding 60 seconds of observation time. A **Pattern** finding opens at 12 distinct ports or 20 flows to one peer. The latter is an initial review threshold: normal applications can also cross it. Each rule produces at most one finding per source and UTC minute, and per peer for the repeated-flow rule. Late observations update affected windows among retained records. Duplicate flow IDs do not add observations. These rules use exporter metadata independently of the 16-feature classifiers.

## Extra Trees background trial

The final trial cell in [the training notebook](notebooks/model.ipynb) produces `models/flow_detector_extratrees.joblib`. At startup the collector enables the trial when Extra Trees and XGBoost are present with matching feature schemas. Every new model flow receives a background score from each, even when Random Forest is the primary detector. Only the primary detector and explicit pattern rules open alerts.

**Extra Trees trial** shows comparisons, disagreements and a reproducible sample of up to 20 Extra Trees-only flows per UTC receipt day within retention. Record trial verdicts there to assess additional detections and review workload on fresh traffic. Trial verdicts are counted separately from operational alert verdicts.

## Train and verify

Install the notebook dependencies with `python -m pip install -r notebooks/requirements.txt`, then open [model.ipynb](notebooks/model.ipynb). Its export cells write to the project's `models/` directory and stamp the library versions used for training. To run the project checks from the repository root:

```powershell
python -m pip install -r requirements-dev.txt
python -m ruff check .
python -m pytest -q
```

`python -m unittest discover -s tests -v` still runs the layout checks. Continuous integration runs the same lint and test commands on Windows.
