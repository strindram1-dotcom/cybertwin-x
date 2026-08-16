# CyberTwin-X — Streamlit Frontend

Neon-purple Streamlit dashboard for the CyberTwin-X security digital twin.
It runs entirely on **data you upload** — no dummy/sample dataset is bundled.

## Setup
```bash
pip install -r requirements.txt
streamlit run app.py
```

## Feeding real data
Use the sidebar to upload two CSVs exported from your own authorized sources
(CMDB, IAM/AD export, network inventory, vulnerability scanner, etc). Empty
templates are included:

**nodes_template.csv** — one row per asset / user / device / service / permission
```
id,name,type,criticality,exposed
```
- `type`: User, Device, Service, Permission, Asset, or Network
- `criticality`: 1–5 (business impact if compromised)
- `exposed`: Y/N (reachable from an untrusted network)

**edges_template.csv** — one row per relationship/trust link
```
source,target,relation,risk_weight
```
- `relation`: e.g. has_access, authenticates_to, connects_to, trusts
- `risk_weight`: 1–10

You can also add nodes/edges one at a time from the sidebar forms instead of
CSVs.

## Modules
- **Overview** — counts, composition of the environment
- **Security Graph** — interactive network graph (color = type, size = risk)
- **Attack Path Analysis** — shortest/all simple paths between an entry point and a critical asset
- **Risk & Critical Assets** — composite risk scoring (criticality + exposure + centrality + connectivity)
- **Defensive Planning** — what-if simulation: remove an edge or isolate a node and see if the attack path closes, without touching production