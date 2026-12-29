

from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware

import pandas as pd
import io

from backend.model_service import predict_traffic
from backend.database import initialise_database, get_connection


app = FastAPI(
    title="AI Cyber Defence API",
    description="API for AI-powered network traffic classification",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Create database and table when the API starts
@app.on_event("startup")
def startup_event():
    initialise_database()


@app.get("/")
def home():
    return {
        "message": "AI Cyber Defence API is running!",
        "status": "online"
    }


@app.get("/health")
def health_check():
    return {"status": "healthy"}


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

        records = [dict(row) for row in cursor.fetchall()]

        return {
            "status": "success",
            "total_analyses": len(records),
            "history": records
        }

    finally:
        connection.close()

@app.post("/predict")
async def predict(file: UploadFile = File(...)):

    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(
            status_code=400,
            detail="Please upload a CSV file."
        )

    content = await file.read()

    if not content:
        raise HTTPException(
            status_code=400,
            detail="The uploaded file is empty."
        )

    try:
        df = pd.read_csv(io.BytesIO(content))
        df.columns = df.columns.str.strip()

    except Exception:
        raise HTTPException(
            status_code=400,
            detail="Could not read the CSV file."
        )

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

    try:
        result = await run_in_threadpool(
            predict_traffic, df
        )

        distribution = result["distribution"]

        benign_count = int(distribution.get("BENIGN", 0))
        ftp_count = int(distribution.get("FTP-Patator", 0))
        ssh_count = int(distribution.get("SSH-Patator", 0))

        # Save analysis summary to SQLite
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

        response = {
            "status": "success",
            "analysis_id": analysis_id,
            "filename": file.filename,
            "records_analysed": result["total_records"],
            "class_distribution": distribution,
            "classes": result["classes"],
            "prediction_preview": result["predictions"][:100]
        }

        # Evaluation only when actual labels are supplied
        if "Label" in df.columns:

            actual = df["Label"].astype(str).str.strip()
            predicted = pd.Series(result["predictions"])

            correct = (actual == predicted).sum()

            response["evaluation"] = {
                "correct_predictions": int(correct),
                "incorrect_predictions": int(len(df) - correct),
                "accuracy_percent": round(
                    float((actual == predicted).mean() * 100),
                    2
                )
            }

        return response

    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail=str(error)
        )

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Prediction failed. Check the backend logs."
        )
