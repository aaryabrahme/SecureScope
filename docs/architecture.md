# SecureScope Architecture

```mermaid
flowchart TD
    F[Sample files: TXT, CSV, PDF, DOCX, XLSX] --> S[Scanner: patterns, entropy, Aadhaar checksum]
    L[Synthetic access logs] --> A[Anomaly detection: Local Outlier Factor]
    S --> C[Correlation and risk scoring]
    A --> C
    C --> R[Unified JSON report]
    R --> D[Streamlit dashboard]
    R -->|seeds an empty database| DB[(SQLite)]
    API[FastAPI] <--> DB
    API -->|starts a scan of sample_data| S
    D --> X[Alert explanation assistant]
    API --> X
    X -->|masked evidence, only with an API key| G[Gemini API]
    X -->|no key or failed call| RB[Rule-based explanation]
```

Detected values are masked in logs, reports and API responses. The dashboard does not need the API server to run.