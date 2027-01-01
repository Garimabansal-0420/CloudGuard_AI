## 📊 NetFlow_v2 vs  Netflow_v3 Schema Specifications

This repository contains the standardized feature schemas for network flow classification and preprocessing:

- **`NetFlow_v2_Features_Cleaned.csv`**: Contains 43 core features mapping basic packet size distributions, DNS parameters, stream duration metrics, and protocol headers.
- **`NetFlow_v3_Features_Cleaned.csv`**: Contains 53 advanced features, adding 10 critical network metrics focusing on Inter-Packet Arrival Times (IAT) and millisecond timestamps:
  - `FLOW_START_MILLISECONDS` & `FLOW_END_MILLISECONDS`
  - `SRC_TO_DST_IAT_MIN`, `MAX`, `AVG`, `STDDEV` (Source to Destination Inter-Packet Arrival Times)
  - `DST_TO_SRC_IAT_MIN`, `MAX`, `AVG`, `STDDEV` (Destination to Source Inter-Packet Arrival Times)
