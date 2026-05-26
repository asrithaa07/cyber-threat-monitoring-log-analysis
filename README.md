# Cyber Threat Monitoring & Log Analysis Platform

An advanced, real-time Security Information and Event Management (SIEM) simulator built using **Java 21**, **Spring Boot**, **Elasticsearch**, **Kibana**, and **Docker**.

The platform ingests massive volumes of logs via high-throughput REST APIs, performs real-time in-memory anomaly detection using sliding windows, records threat alerts, and provides full-text searching and Kibana visualizations.

---

## Architecture Overview

```
 [External System / Simulator] 
              │
              ▼ (REST API / Bulk)
    ┌──────────────────┐
    │   Spring Boot    │
    │   Log Ingestion  │
    └─────────┬────────┘
              │
              ├──────────────────────────────────┐
              ▼                                  ▼
    ┌──────────────────┐               ┌──────────────────┐
    │  Anomaly Engine  │               │  Elastic Service │
    │ (Sliding Window) │               └─────────┬────────┘
    └─────────┬────────┘                         │
              │ (Generate Alert)                 │ (Ingest log)
              ▼                                  ▼
    ┌──────────────────┐               ┌──────────────────┐
    │ Threat Recorder  │──────────────>│   Elasticsearch  │ <─── [ Kibana ]
    └──────────────────┘ (Save Alert)  └──────────────────┘     (Dashboards)
```

1. **Log Ingestion**: Exposes single (`POST /api/logs`) and bulk (`POST /api/logs/bulk`) endpoints.
2. **Real-time Threat Monitoring**: Processes logs through a concurrent, thread-safe rule engine utilizing in-memory sliding windows.
3. **Log Storage & Indexing**: Indexes ingested logs and triggered threat alerts into separate Elasticsearch indices (`logs` and `threats`).
4. **Visual Analytics**: Direct Kibana integration for real-time dashboards mapping failed logins, request volume spikes, and security incident severity.

---

## Threat Scenarios Detected

The platform monitors log events and triggers alerts when abnormal thresholds are crossed:

| Scenario / Threat | Trigger Rule | Default Severity | Alert Type |
| :--- | :--- | :---: | :--- |
| **Brute Force Login** | $\ge$ 5 `LOGIN_FAILURE` attempts for the same username within 60 seconds. | **HIGH** | `BRUTE_FORCE_ATTEMPT` |
| **DDoS / Request Flooding** | $\ge$ 100 API requests from the same IP address within 10 seconds. | **HIGH** | `SUSPICIOUS_IP_ACTIVITY` |
| **Unauthorized Access Spike** | $\ge$ 3 `UNAUTHORIZED_ACCESS` events from the same IP within 60 seconds. | **CRITICAL** | `UNAUTHORIZED_ACCESS_SPIKE` |
| **System Failure Loop** | $\ge$ 10 `SYSTEM_ERROR` occurrences globally within 60 seconds. | **HIGH** | `SYSTEM_FAILURE_LOOP` |

---

## Getting Started

### Prerequisites
- **macOS** with **Java 21** installed.
- **Docker & Docker Compose** (ensure Docker Desktop is running).

### Setup and Running

1. **Start the ELK Stack**:
   Spin up the pre-configured Elasticsearch and Kibana containers:
   ```bash
   docker-compose up -d elasticsearch kibana
   ```
   *Note: This runs Elasticsearch on port `9200` and Kibana on port `5601` with local security disabled for development simplicity.*

2. **Verify Elasticsearch**:
   Ensure Elasticsearch is up and running by visiting `http://localhost:9200` or running:
   ```bash
   curl http://localhost:9200
   ```

3. **Run the Spring Boot Application**:
   Start the backend application using the Maven wrapper:
   ```bash
   ./mvnw spring-boot:run
   ```
   The backend will start on port `8080`.

---

## REST API Endpoints

### 1. Ingest Log
- **Endpoint**: `POST /api/logs`
- **Payload**:
  ```json
  {
    "username": "admin",
    "ipAddress": "192.168.1.10",
    "eventType": "LOGIN_FAILURE",
    "severity": "HIGH",
    "message": "Failed login attempt: incorrect password"
  }
  ```

### 2. Bulk Ingest Logs
- **Endpoint**: `POST /api/logs/bulk`
- **Payload**: Array of log objects.

### 3. Retrieve and Filter Logs
- **Endpoint**: `GET /api/logs`
- **Query Params**: `severity`, `eventType`, `username`, `ipAddress`, `page`, `size`
- **Example**: `GET /api/logs?severity=HIGH&eventType=LOGIN_FAILURE`

### 4. Keyword Search
- **Endpoint**: `GET /api/logs/search`
- **Query Params**: `keyword` (searches inside `message`, `username`, `ipAddress`, and `eventType`)
- **Example**: `GET /api/logs/search?keyword=failed`

### 5. Fetch Threat Alerts
- **Endpoint**: `GET /api/threats`
- **Description**: Returns all generated security alerts sorted chronologically (newest first).

### 6. Run Incident Simulator
- **Endpoint**: `POST /api/logs/simulate`
- **Query Params**: `count` (default: 10000)
- **Description**: Generates 10,000+ realistic logs, including simulated attacks:
  - 5 consecutive failures for `admin` (Brute Force)
  - 150 rapid requests from `198.51.100.12` (DDoS)
  - 5 unauthorized access logs (Access Spike)
  - 15 consecutive database connection failures (System Failure Loop)

---

## Kibana Dashboard Visualization

1. Open Kibana at `http://localhost:5601`.
2. Go to **Management > Stack Management > Data Views** (or Index Patterns).
3. Create Data Views:
   - Index Pattern: `logs` (Timestamp field: `timestamp`)
   - Index Pattern: `threats` (Timestamp field: `timestamp`)
4. Go to **Discover** or **Dashboard** to view and construct interactive visual panels.
