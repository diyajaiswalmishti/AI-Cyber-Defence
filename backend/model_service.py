
import joblib
import pandas as pd
import numpy as np

from pathlib import Path


# Locate the project directory
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Locate the saved model
MODEL_PATH = PROJECT_ROOT / "ai_model" / "cyber_defence_rf.joblib"


# Load the trained model artifact
artifact = joblib.load(MODEL_PATH)

model = artifact["model"]
imputer = artifact["imputer"]
FEATURES = artifact["features"]
CLASSES = artifact["classes"]


def predict_traffic(df: pd.DataFrame):
    """
    Validate network traffic data,
    preprocess its features and generate predictions.
    """

    # Remove accidental spaces from column names
    df = df.copy()
    df.columns = df.columns.str.strip()

    # Check whether all required features exist
    missing_features = [
        feature for feature in FEATURES
        if feature not in df.columns
    ]

    if missing_features:
        raise ValueError(
            f"Missing required features: {missing_features}"
        )

    # Select features in the exact training order
    X = df[FEATURES].copy()

    # Convert values to numeric
    for column in FEATURES:
        X[column] = pd.to_numeric(
            X[column], errors="coerce"
        )

    # Replace infinite values with missing values
    X = X.replace([np.inf, -np.inf], np.nan)

    # Use the imputer fitted during model training
    X_processed = imputer.transform(X)

    # Generate predictions
    predictions = model.predict(X_processed)

    # Count predicted classes
    distribution = pd.Series(
        predictions
    ).value_counts().to_dict()

    return {
        "total_records": len(df),
        "predictions": predictions.tolist(),
        "distribution": distribution,
        "classes": list(CLASSES)
    }
