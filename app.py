
import streamlit as st
import pandas as pd
import numpy as np
import joblib
from pathlib import Path

# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="AI Cyber Defence",
    page_icon="🛡️",
    layout="wide"
)

# --------------------------------------------------
# LOAD TRAINED MODEL
# --------------------------------------------------

MODEL_PATH = (
    Path(__file__).parent
    / "ai_model"
    / "cyber_defence_rf.joblib"
)

@st.cache_resource
def load_model():
    return joblib.load(MODEL_PATH)

try:
    artifact = load_model()
    model = artifact["model"]
    imputer = artifact["imputer"]
    features = artifact["features"]

except Exception as e:
    st.error(f"Could not load the trained model: {e}")
    st.stop()

# --------------------------------------------------
# HEADER
# --------------------------------------------------

st.title("🛡️ AI-Powered Intelligent Cyber Defence")
st.caption(
    "Machine-learning-based network traffic classification "
    "and security monitoring prototype"
)

st.info(
    "This is a student research prototype. Predictions are "
    "indicative, not confirmed security incidents. "
    "Human review is required."
)

# --------------------------------------------------
# SIDEBAR
# --------------------------------------------------

st.sidebar.title("Navigation")

page = st.sidebar.radio(
    "Choose a section",
    ["Overview", "Threat Detection", "About the Model"]
)

# --------------------------------------------------
# OVERVIEW
# --------------------------------------------------

if page == "Overview":

    st.subheader("System Overview")

    col1, col2 = st.columns(2)

    with col1:
        st.metric("Model", "Random Forest")

    with col2:
        st.metric("Input Features", len(features))

    st.markdown("### How the system works")

    st.write(
        "1. Upload a compatible network traffic CSV.\n"
        "2. The application validates the input columns.\n"
        "3. The saved model classifies each network record.\n"
        "4. The dashboard displays predictions for human review."
    )

    st.markdown("### Getting started")

    st.write(
        "Open Threat Detection from the sidebar to upload "
        "a CIC-IDS2017-compatible CSV file."
    )

# --------------------------------------------------
# THREAT DETECTION
# --------------------------------------------------

elif page == "Threat Detection":

    st.subheader("Network Traffic Analysis")

    uploaded_file = st.file_uploader(
        "Upload a network traffic CSV",
        type=["csv"]
    )

    if uploaded_file is not None:

        try:
            data = pd.read_csv(uploaded_file, low_memory=False)
            data.columns = data.columns.str.strip()

            # Remove actual labels if present.
            # Labels must never be used as model inputs.
            if "Label" in data.columns:
                data = data.drop(columns=["Label"])

            missing_features = [
                col for col in features
                if col not in data.columns
            ]

            if missing_features:
                st.error(
                    "This CSV does not match the supported "
                    "CIC-IDS2017 feature schema."
                )
                st.write("Missing columns:", missing_features)

            else:

                st.success("CSV uploaded and required columns found.")

                st.write("Uploaded records:", len(data))

                if st.button("Analyse Network Traffic"):

                    with st.spinner("Analysing network records..."):

                        # Select features in the exact training order
                        X = data[features].copy()

                        # Convert values to numeric
                        for col in features:
                            X[col] = pd.to_numeric(
                                X[col],
                                errors="coerce"
                            )

                        # Handle infinite values
                        X.replace(
                            [np.inf, -np.inf],
                            np.nan,
                            inplace=True
                        )

                        # Apply training-time imputation
                        X = pd.DataFrame(
                            imputer.transform(X),
                            columns=features,
                            index=X.index
                        )

                        # Predict classes
                        predictions = model.predict(X)

                        results = data.copy()
                        results["Predicted Class"] = predictions

                        results["Risk Category"] = np.where(
                            results["Predicted Class"] == "BENIGN",
                            "Low",
                            "High"
                        )

                        st.session_state["results"] = results
                        st.session_state["reviewed"] = {}

                    st.success("Analysis completed!")

        except Exception as e:
            st.error(f"Analysis failed: {e}")

    # Display results after analysis
    if "results" in st.session_state:

        results = st.session_state["results"]

        total = len(results)
        benign = (results["Predicted Class"] == "BENIGN").sum()
        suspicious = total - benign

        st.markdown("### Analysis Summary")

        col1, col2, col3 = st.columns(3)

        col1.metric("Records Analysed", f"{total:,}")
        col2.metric("Predicted BENIGN", f"{benign:,}")
        col3.metric("Potentially Suspicious", f"{suspicious:,}")

        st.markdown("### Prediction Distribution")

        distribution = results["Predicted Class"].value_counts()
        st.bar_chart(distribution)

        st.markdown("### Potentially Suspicious Records")

        alerts = results[
            results["Predicted Class"] != "BENIGN"
        ].copy()

        if alerts.empty:
            st.success("No attack-class predictions in this upload.")
        else:
            st.dataframe(
                alerts.head(100),
                use_container_width=True
            )

            st.caption(
                "Showing at most 100 records. These are model "
                "predictions, not confirmed attacks."
            )

            st.markdown("### Human Review")

            selected = st.number_input(
                "Select a displayed alert row number",
                min_value=0,
                max_value=len(alerts) - 1,
                value=0,
                step=1
            )

            decision = st.selectbox(
                "Review decision",
                ["Needs review", "Reviewed - Escalate",
                 "Reviewed - No further action"]
            )

            if st.button("Save Review Decision"):
                st.session_state["reviewed"][int(selected)] = decision
                st.success("Review decision saved for this session.")

            st.write("Session review decisions:")
            st.write(st.session_state["reviewed"])

# --------------------------------------------------
# ABOUT THE MODEL
# --------------------------------------------------

elif page == "About the Model":

    st.subheader("Model Information")

    st.write("Algorithm: Random Forest Classifier")
    st.write("Number of decision trees: 100")
    st.write("Training features:", len(features))

    st.write("Classes recognised:")
    st.write(model.classes_.tolist())

    st.warning(
        "The model was trained on selected CIC-IDS2017 "
        "traffic classes. It cannot reliably identify attack "
        "types absent from its training data."
    )

    st.write(
        "Feature importance and further validation will be "
        "added in a later development step."
    )

st.divider()

st.caption(
    "AI Cyber Defence | IISF 2027 Hackathon Prototype | "
    "Human-in-the-loop security analysis"
)
