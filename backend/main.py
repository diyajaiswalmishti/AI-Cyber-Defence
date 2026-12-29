
import os
import io

import pandas as pd

from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware

from backend.model_service import predict_traffic
from backend.database import initialise_database, get_connection


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

app = FastAPI(
    title="AI Cyber Defence API",
    description="API for AI-powered network traffic classification",
    version="1.0.0"
)


# --------------------------------------------------
# CORS CONFIGURATION
# --------------------------------------------------

# Local frontend addresses
allowed_origins = [
    "http://127.0.0.1:5500",
    "http://localhost:5500"
]

# Add the deployed frontend URL through Render environment variables.
# Multiple origins can be separated by commas.
frontend_origins = os.getenv("FRONTEND_ORIGIN", "")

for origin in frontend_origins.split(","):
    origin = origin.strip().rstrip("/")

    if origin:
        allowed_origins.append(origin)

# Remove duplicate origins
allowed_origins = list(dict.fromkeys(allowed_origins))

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --------------------------------------------------
# DATABASE INITIALISATION
# --------------------------------------------------

@app.on_event("startup")
def startup_event():
    initialise_database()


# --------------------------------------------------
# HOME ENDPOINT
# --------------------------------------------------

@app.get("/")
def home():
    return {
        "message": "AI Cyber Defence API is running!",
        "status": "online"
    }


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }


# --------------------------------------------------
# ANALYSIS HISTORY
# --------------------------------------------------

@app.get("/history")
def get_analysis_history():

    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            SELECT *
            FROM analyses
            ORDER BY created_at DESC, id DESC
            """
        )

        records = [
            dict(row)
            for row in cursor.fetchall()
        ]

        return {
            "status": "success",
            "total_analyses": len(records),
            "history": records
        }

    finally:
        connection.close()


# --------------------------------------------------
# NETWORK TRAFFIC PREDICTION
# --------------------------------------------------

@app.post("/predict")
async def predict(file: UploadFile = File(...)):

    # Validate filename
    if (
        not file.filename
        or not file.filename.lower().endswith(".csv")
    ):
        raise HTTPException(
            status_code=400,
            detail="Please upload a CSV file."
        )

    # Read uploaded file
    content = await file.read()

    if not content:
        raise HTTPException(
            status_code=400,
            detail="The uploaded file is empty."
        )

    # Read CSV
    try:
        df = pd.read_csv(io.BytesIO(content))
        df.columns = df.columns.str.strip()

    except Exception:
        raise HTTPException(
            status_code=400,
            detail="Could not read the CSV file."
        )

    # Validate dataset
    if df.empty:
        raise HTTPException(
            status_code=400,
            detail="The CSV contains no records."
        )

    if len(df) > 50000:
        raise HTTPException(
            status_code=413,
            detail="Please upload at most 50,000 records for now."
        )

    # --------------------------------------------------
    # MODEL PREDICTION
    # --------------------------------------------------

    try:

        result = await run_in_threadpool(
            predict_traffic,
            df
        )

        distribution = result["distribution"]

        benign_count = int(
            distribution.get("BENIGN", 0)
        )

        ftp_count = int(
            distribution.get("FTP-Patator", 0)
        )

        ssh_count = int(
            distribution.get("SSH-Patator", 0)
        )

        # --------------------------------------------------
        # SAVE ANALYSIS SUMMARY TO SQLITE
        # --------------------------------------------------

        connection = get_connection()

        try:

            cursor = connection.execute(
                """
                INSERT INTO analyses (
                    filename,
                    records_analysed,
                    benign_count,
                    ftp_patator_count,
                    ssh_patator_count
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    file.filename,
                    result["total_records"],
                    benign_count,
                    ftp_count,
                    ssh_count
                )
            )

            analysis_id = cursor.lastrowid

            connection.commit()

        finally:
            connection.close()

        # --------------------------------------------------
        # BUILD RESPONSE
        # --------------------------------------------------

        response = {
            "status": "success",
            "analysis_id": analysis_id,
            "filename": file.filename,
            "records_analysed": result["total_records"],
            "class_distribution": distribution,
            "classes": result["classes"],
            "prediction_preview": result["predictions"][:100]
        }

        # --------------------------------------------------
        # OPTIONAL EVALUATION
        # --------------------------------------------------

        if "Label" in df.columns:

            actual = (
                df["Label"]
                .astype(str)
                .str.strip()
            )

            predicted = pd.Series(
                result["predictions"]
            )

            correct = (actual == predicted).sum()

            response["evaluation"] = {
                "correct_predictions": int(correct),

                "incorrect_predictions": int(
                    len(df) - correct
                ),

                "accuracy_percent": round(
                    float(
                        (actual == predicted).mean() * 100
                    ),
                    2
                )
            }

        return response

    except ValueError as error:

        raise HTTPException(
            status_code=422,
            detail=str(error)
        )

    except Exception as error:

        # Log the actual error in backend logs for debugging.
        print(f"Prediction failed: {error}")

        raise HTTPException(
            status_code=500,
            detail="Prediction failed. Check the backend logs."
        )
