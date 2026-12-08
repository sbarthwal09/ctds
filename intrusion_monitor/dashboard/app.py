"""Run locally with: python -m streamlit run app.py"""

from hashlib import sha256
from io import BytesIO
from pathlib import Path

import altair as alt
import numpy as np
import pandas as pd
import streamlit as st

from intrusion_monitor.dashboard.live import show_live
from intrusion_monitor.paths import MODEL_DIR, SAMPLE_PATH
from intrusion_monitor.prediction import (
    MODEL_FILES, MODEL_LABELS, bundle_warnings, load_bundle, prepare_features, score_features,
)


PAGE_SIZE = 100
MAX_UPLOAD_ROWS = 250_000


@st.cache_resource
def load_detector(model_path, model_revision):
    # The modification time in the cache key picks up a new notebook export.
    return load_bundle(model_path)


def analyze_csv(data, bundle):
    stream = BytesIO(data)
    header = pd.read_csv(stream, header=None, nrows=1, encoding_errors="replace")
    names = [str(name).strip() for name in header.iloc[0]]
    prepare_features(pd.DataFrame(columns=names), bundle["features"])
    stream.seek(0)

    batches = []
    rows = 0
    for batch in pd.read_csv(stream, chunksize=20_000, encoding_errors="replace",
                             index_col=False, on_bad_lines="error"):
        rows += len(batch)
        if rows > MAX_UPLOAD_ROWS:
            raise ValueError(f"This CSV exceeds the {MAX_UPLOAD_ROWS:,}-flow limit. "
                             "Split it and upload a smaller file.")
        features = prepare_features(batch, bundle["features"])
        predictions = score_features(features, bundle)
        predictions.insert(0, "Flow", batch.index + 1)
        predictions["Destination port"] = features["Destination Port"]
        predictions["Flow duration (µs)"] = features["Flow Duration"]
        predictions["Missing measurements"] = features.isna().sum(axis=1)
        batches.append(predictions)
    if not batches or not len(batches[0]):
        raise ValueError("The CSV contains column headers only. Add at least one flow.")
    return pd.concat(batches, ignore_index=True)


def show_distribution(results, cutoff):
    counts, edges = np.histogram(results["Attack score"], bins=np.linspace(0, 1, 31))
    bins = pd.DataFrame({"Start": edges[:-1], "End": edges[1:], "Flows": counts})
    bars = alt.Chart(bins).mark_bar(color="#16746E").encode(
        x=alt.X("Start:Q", bin="binned", title="Attack score", scale=alt.Scale(domain=[0, 1])),
        x2="End:Q", y=alt.Y("Flows:Q", title="Number of flows"),
        tooltip=[alt.Tooltip("Start:Q", format=".3f"), alt.Tooltip("End:Q", format=".3f"), "Flows"],
    )
    line = alt.Chart(pd.DataFrame({"Cutoff": [cutoff]})).mark_rule(
        color="#B04A28", strokeWidth=2, strokeDash=[5, 4]
    ).encode(x="Cutoff:Q")
    st.altair_chart((bars + line).properties(height=270), width="stretch")
    st.caption(f"The dashed line marks the model cutoff of {cutoff:.5f}. "
               "Flows at or above it are flagged for review.")


def main():
    st.set_page_config(page_title="Intrusion monitoring", page_icon=":material/radar:", layout="wide")
    st.sidebar.header(":material/radar: Intrusion monitor")

    available = [key for key, filename in MODEL_FILES.items() if (MODEL_DIR / filename).is_file()]
    source = st.sidebar.radio("Workspace", ["Live monitor", "Sample traffic", "Upload CSV"])
    if source == "Live monitor":
        st.title("Live intrusion monitoring")
        show_live()
        return
    if not available:
        st.error("Run the detector export cell in notebooks/model.ipynb, then reload this page.")
        st.stop()

    with st.sidebar:
        upload = None
        if source == "Upload CSV":
            upload = st.file_uploader("Flow measurements", type=["csv"])
        st.divider()
        model_key = st.selectbox("Prediction model", available, format_func=MODEL_LABELS.get)
        model_path = MODEL_DIR / MODEL_FILES[model_key]
        revision = model_path.stat().st_mtime_ns
        bundle = load_detector(model_path, revision)
        features = bundle["features"]
        cutoff = bundle["threshold"]
        st.caption(f"Alert cutoff · {cutoff:.5f}")
        budget = bundle.get("validation_budget")
        if budget is not None:
            st.caption(f"Validation budget · {budget:g} false alerts / 1,000 benign")
        for message in bundle_warnings(bundle):
            st.warning(message)
        with st.expander(f"Input schema · {len(features)} columns"):
            st.text("\n".join(features))
            st.download_button("Download CSV template", pd.DataFrame(columns=features).to_csv(index=False),
                               "flow_template.csv", "text/csv", on_click="ignore")

    st.title("Network flow analysis")
    if source == "Sample traffic":
        data = SAMPLE_PATH.read_bytes()
        filename = SAMPLE_PATH.name
        st.caption("Sample traffic · 128 flows from Friday afternoon in CIC-IDS2017")
    elif upload is None:
        st.session_state.pop("analysis", None)
        st.info("Choose a flow CSV in the sidebar to start analysis. The input schema includes a downloadable template.")
        return
    else:
        data = upload.getvalue()
        filename = upload.name
        st.caption(f"Uploaded traffic · {filename}")

    analysis_key = (revision, sha256(data).digest(), model_key)
    previous = st.session_state.get("analysis")
    if previous is None or previous[0] != analysis_key:
        st.session_state.pop("analysis", None)
        try:
            with st.spinner("Scoring flows…"):
                results = analyze_csv(data, bundle)
        except (ValueError, pd.errors.ParserError) as exc:
            st.error(f"Could not analyze this CSV. {exc}")
            return
        st.session_state.analysis = (analysis_key, results)
    else:
        results = previous[1]

    flagged = results["Predicted label"].eq("Malicious")
    total = len(results)
    metrics = st.columns(4)
    for column, label, value in zip(
        metrics, ["Total flows", "Flagged flows", "Predicted benign", "Flagged share"],
        [f"{total:,}", f"{flagged.sum():,}", f"{(~flagged).sum():,}", f"{flagged.mean():.1%}"],
    ):
        column.metric(label, value, border=True)

    incomplete = results["Missing measurements"].gt(0).sum()
    if incomplete:
        st.warning(f"{incomplete:,} flows contain missing or invalid measurements. "
                   "The model used its training medians for those values.")

    predictions, distribution = st.tabs(["Flow predictions", "Score distribution"])
    with predictions:
        controls, download = st.columns([2, 1], vertical_alignment="bottom")
        view = controls.segmented_control("Show flows", ["All", "Flagged", "Benign"], default="All",
                                          required=True, label_visibility="collapsed")
        download.download_button(
            "Download all predictions", lambda: results.to_csv(index=False).encode("utf-8"),
            f"{Path(filename).stem}_predictions.csv", "text/csv", icon=":material/download:",
            on_click="ignore", width="stretch",
        )
        visible = results if view == "All" else results.loc[flagged if view == "Flagged" else ~flagged]
        if view == "Flagged":
            visible = visible.sort_values("Attack score", ascending=False, kind="stable")
        if visible.empty:
            st.info("No flows match this filter.")
        else:
            pages = (len(visible) + PAGE_SIZE - 1) // PAGE_SIZE
            page = st.number_input("Page", 1, pages, 1, width=120,
                                   key=f"page_{analysis_key[1].hex()}_{view}") if pages > 1 else 1
            start = (page - 1) * PAGE_SIZE
            end = min(start + PAGE_SIZE, len(visible))
            st.dataframe(visible.iloc[start:end], hide_index=True, width="stretch",
                         column_config={"Attack score": st.column_config.ProgressColumn(
                             min_value=0, max_value=1, format="%.5f"
                         )})
            st.caption(f"Showing {start + 1:,}–{end:,} of {len(visible):,} flows. "
                       "Flow numbers follow the original CSV order.")
    with distribution:
        show_distribution(results, cutoff)


if __name__ == "__main__":
    main()
