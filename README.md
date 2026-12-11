# Detection of attacks and misconfigurations in a 5G core, monitoring NRF registrations and NF-to-NF service calls : Files, Models and Test Results

---

## Table of contents

1. [What is the NRF in the 5G core](#1-what-is-the-nrf-in-the-5g-core)
    - [The role of the NRF](#the-role-of-the-nrf)
    - [What the NRF stores: the NF profile](#what-the-nrf-stores-the-nf-profile)
    - [Does the NRF have its own profile?](#does-the-nrf-have-its-own-profile)
    - [NF and NF services: an example](#nf-and-nf-services-an-example)
    - [Discovery and access: how a consumer reaches a producer](#discovery-and-access-how-a-consumer-reaches-a-producer)
    - [What the NRF is not](#what-the-nrf-is-not)
    - [Why the NRF matters for this experiment](#why-the-nrf-matters-for-this-experiment)
2. [Overview and scope](#2-overview-and-scope)
    - [The problem](#the-problem)
    - [What this experiment detects](#what-this-experiment-detects)
    - [Why it is hard](#why-it-is-hard)
3. [Network functions and SBI interfaces involved](#3-network-functions-and-sbi-interfaces-involved)
    - [NFs, services and reference points used in the experiment](#nfs-services-and-reference-points-used-in-the-experiment)
    - [Where the events are observed](#where-the-events-are-observed)
    - [Event tags E1 to E9](#event-tags-e1-to-e9)
4. [Data sources: where the fields come from and how to get them in a real network](#4-data-sources-where-the-fields-come-from-and-how-to-get-them-in-a-real-network)
    - [The raw tables](#the-raw-tables)
    - [Fields of the raw tables](#fields-of-the-raw-tables)
    - [How to obtain each group of fields in a real network](#how-to-obtain-each-group-of-fields-in-a-real-network)
5. [The 16 features](#5-the-16-features)
6. [Simulated anomalies and benign look-alikes](#6-simulated-anomalies-and-benign-look-alikes)
    - [Five anomaly types (110 episodes, 2–6 hours each)](#five-anomaly-types-110-episodes-26-hours-each)
    - [Benign changes generated on purpose](#benign-changes-generated-on-purpose)
7. [Repository files](#7-repository-files)
8. [How to run](#8-how-to-run)
    - [Install](#install)
    - [Start MLflow](#start-mlflow)
    - [Run the pipeline](#run-the-pipeline)
9. [Evaluation method](#9-evaluation-method)
    - [Unit of evaluation: the instance-hour](#unit-of-evaluation-the-instance-hour)
    - [Train, validation and test split](#train-validation-and-test-split)
    - [How every family is trained and scored](#how-every-family-is-trained-and-scored)
    - [Alert threshold](#alert-threshold)
    - [Test scoring](#test-scoring)
    - [Metrics used to compare the models](#metrics-used-to-compare-the-models)
10. [Model families](#10-model-families)
11. [Results](#11-results)
    - [Validation (best trial per family)](#validation-best-trial-per-family)
    - [Test](#test)
    - [Test episode recall per anomaly type](#test-episode-recall-per-anomaly-type)
    - [Test share of benign-change hours alerted (lower is better)](#test-share-of-benign-change-hours-alerted-lower-is-better)
    - [Reading the results](#reading-the-results)
12. [Conclusions](#12-conclusions)
13. [Limitations](#13-limitations)
14. [Next steps](#14-next-steps)
15. [References](#15-references)

---

## 1. What is the NRF in the 5G core

![5G core Service-Based Architecture with the NRF and the SCP](docs/sba_topology.svg)

*5G core Service-Based Architecture in the style of the 3GPP reference figure (TS 23.501 clause 4.2.3), with the SCP added on the service-based interface. The NRF and the SCP are highlighted; the UDR, the SEPP and other NFs are left out for clarity.*

The 5G core control plane uses a **Service-Based Architecture (SBA)**. Each network function (NF) exposes what it does as **services**, named after the NF (`Namf_…`, `Nsmf_…`, `Nudm_…`), over the **service-based interface (SBI)**: REST APIs over HTTP/2, with JSON bodies and mutual TLS. Any NF that is allowed to can consume another NF's services.

In the picture:
- **The control-plane NFs** (NSSF, NEF, NRF, PCF, UDM, AF above the bus; AUSF, AMF, SMF below it) all sit on the SBI, drawn as the horizontal bus, and each exposes one service-based interface (`Nnssf`, `Namf`, `Nsmf`, …).
- **The NRF** (Network Repository Function) is the registry, the discovery service and the OAuth2 authorisation server of the SBA. It is the subject of this chapter.
- **The SCP** (Service Communication Proxy) is optional. With *indirect communication* (TS 23.501 Annex E), consumers send their requests through the SCP, which can also discover and select the producer on their behalf (delegated discovery). It sees every call, which is why it is the best place to observe NF-to-NF traffic.
- **The user plane** (UE, radio access, UPF, data network) is reached from the control plane through classic point-to-point reference points: N1 (UE) and N2 (radio access) on the AMF, N4 (PFCP, not SBI) between the SMF and the UPF, then N3 and N6 for user traffic.

### The role of the NRF

The NRF is the central discovery mechanism of the 5G core. NFs **register** their capabilities in it, and other NFs **discover** through it the services they need.

The distinction matters: the NRF does not simply keep a list of deployed NF instances. It keeps the **registration information** of each instance, **including the services that instance offers** and how to reach them.

It provides three services, defined in 3GPP TS 29.510:

| NRF service | Operations | What it does | Event tag in this project |
|---|---|---|---|
| `Nnrf_NFManagement` | NFRegister, NFUpdate (including heartbeats), NFDeregister, NFStatusSubscribe, NFStatusNotify | Keeps the NF profiles up to date and tells subscribers when NFs appear, change or disappear | E1–E5 |
| `Nnrf_NFDiscovery` | NFDiscover | Returns the NF profiles that match a request: NF type, service, PLMN, slice, DNN and so on | E6 |
| `Nnrf_AccessToken` | Access token request (OAuth 2.0 client credentials) | Issues the tokens that authorise a consumer to call a producer's service | E7 |

### What the NRF stores: the NF profile

The NRF keeps one **NF profile** per registered NF instance. The profile is the registration record that describes the instance, its capabilities and the services it provides.

| Information | Profile attributes | Example | Used in this experiment |
|---|---|---|---|
| NF instance identity | `nfInstanceId` | a UUID (`amf-01` in the simulation) | Yes: `id_in_inventory`, `second_source_for_id` |
| NF type | `nfType` | AMF, SMF, UDM, PCF, AUSF | Yes: peer groups, call edges |
| NF status | `nfStatus` | REGISTERED, SUSPENDED, UNDISCOVERABLE | No |
| Address and endpoint | `fqdn`, `ipv4Addresses` | `amf01.core.example.com` | Yes: `addr_in_inventory`, `cert_matches_profile` |
| Selection attributes | `priority`, `capacity`, `load` | priority 1 = preferred | Indirectly: rogue NFs abuse them to attract traffic |
| Heartbeat | `heartBeatTimer` | seconds between heartbeats | No |
| NF services offered | `nfServices` (each with `serviceInstanceId`, `serviceName`, `versions`, `scheme`, `ipEndPoints`, `nfServiceStatus`) | `Namf_Communication`, `Nsmf_PDUSession` | Yes: changed service endpoints raise `diff_risk_score` |
| Capabilities | PLMN, S-NSSAIs, DNNs, TAIs (`amfInfo`, `smfInfo`, …), supported features | slice 1, `internet` DNN | Yes: `ranges_added`, `diff_risk_score` |
| Subscriber ranges | `supiRanges`, `gpsiRanges`, routing indicators, group IDs (in `udmInfo`, `udrInfo`, `ausfInfo`, `pcfInfo`, …): the subscribers whose data this instance holds | SUPIs `imsi-222010000000000` to `imsi-222010499999999` | Yes: `ranges_added`, `diff_risk_score` |
| Authorisation lists | `allowedNfTypes`, `allowedNfDomains`, `allowedNssais`, `allowedOperationsPerNfType` | only AMF and SMF may call this UDM | Yes: `allowlist_widened` |

**OAuth2 access tokens are not part of the NF profile.** The NRF generates a token on request (`Nnrf_AccessToken`) and signs it with its private key, so nothing has to be stored for validation: producers check the signature with the NRF's public key. The NRF usually keeps an issuance log (who asked for which scope and when), which is the source of `token_requests.csv` in this project.

### Does the NRF have its own profile?

Not in the usual sense. In a deployment with a single NRF, the NRF does **not** register a profile with itself, and other NFs don't discover it through the NRF.

**How NFs find the NRF.** Every NF needs the NRF's address before it can register or discover anything, so the NRF address is **pre-configured** on each NF, as part of its deployment configuration, or found through **DNS** under a well-known name. TS 23.501 describes this as the bootstrap step that comes before any NRF operation.

**When the NRF does have a profile.** There is an NF profile type for the NRF itself (`nfType` = NRF, with an `nrfInfo` section). It is used when there are **several NRFs**:
- **Hierarchical deployments.** A large operator can have local NRFs per site, region or network slice, plus a PLMN-level NRF above them. A lower-level NRF can register its own profile in the higher-level one. Its `nrfInfo` summarises what it serves (for example which UDM, AMF or SMF instances and subscriber ranges sit behind it), so the top NRF knows where to forward a discovery request it cannot answer itself.
- **Roaming.** The NRF of a visited network reaches the home network's NRF through the SEPP, using configuration or DNS rather than its own registry.

Other infrastructure functions do register normally: the **SCP** has its own profile type (`scpInfo`) and registers in the NRF like any other NF.

**What this means for this experiment.** Because the NRF is the root of trust and is not described in its own registry, nothing in this experiment's data watches the NRF itself. Attacks that target it need separate controls:
- tampering with the pre-configured NRF address on an NF, which would point it at a rogue NRF;
- compromise of the NRF's signing key, which would let an attacker issue valid access tokens.

In a multi-NRF deployment, the same approach can be extended to NRF-to-NRF registrations, checking changes to `nrfInfo` the way this project checks other profile changes.

### NF and NF services: an example

Imagine two AMF instances. The NRF holds one profile for each, and each profile lists the services that instance offers:

```text
NRF repository
├── AMF instance amf-01
│   ├── address: amf01.core.example.com      status: REGISTERED
│   └── services: Namf_Communication (available)
│                 Namf_EventExposure (available)
│                 Namf_MT            (available)
└── AMF instance amf-02
    ├── address: amf02.core.example.com      status: REGISTERED
    └── services: Namf_Communication (available)
                  Namf_EventExposure (available)
```

So the NRF knows that there are two AMF instances and which services each one offers, possibly with different capabilities or availability. A consumer that needs `Namf_MT` can only be pointed to `amf-01`.

### Discovery and access: how a consumer reaches a producer

Suppose an SMF needs an AMF that provides `Namf_Communication`:

```mermaid
sequenceDiagram
    participant SMF as SMF (consumer)
    participant NRF
    participant AMF as AMF amf-01 (producer)
    AMF->>NRF: NFRegister: PUT /nnrf-nfm/v1/nf-instances/amf-01 with its NF profile and services
    NRF-->>AMF: 201 Created
    loop every heartBeatTimer
        AMF->>NRF: NFUpdate heartbeat: PATCH /nnrf-nfm/v1/nf-instances/amf-01
    end
    SMF->>NRF: NFDiscover: GET /nnrf-disc/v1/nf-instances with target-nf-type=AMF, service-names=namf-comm
    NRF-->>SMF: 200 OK: matching NF profiles (amf-01, amf-02) with their service instances
    SMF->>NRF: Access token request: POST /oauth2/token with scope=namf-comm
    NRF-->>SMF: 200 OK: signed access token
    SMF->>AMF: Namf_Communication request with Authorization: Bearer token
    AMF-->>SMF: 2xx response
```

1. **Registration:** the AMF registers its profile, then keeps it alive with periodic heartbeats.
2. **Discovery:** the SMF asks the NRF for AMFs offering `Namf_Communication`, with selection criteria such as PLMN, S-NSSAI or DNN. The NRF returns the matching profiles, with each instance's service information.
3. **Authorisation:** the SMF requests an access token for that service. The NRF checks the AMF's allow-lists before issuing it.
4. **Call:** the SMF calls the AMF's API directly, or through the SCP, presenting the token.

### What the NRF is not

The NRF is **not** a repository of NF software, configuration files or full runtime state. It holds **registration and discovery metadata**:
- **NF level:** which NF instances exist and are registered.
- **NF service level:** which services they offer and how those services can be reached.

3GPP TS 29.510 defines the NRF as maintaining the NF profiles of available NF instances and their supported services, and defines discovery as returning NF instances with their associated NF service instances. In short, the NRF maintains both the **NF inventory** and the **service inventory** of the core, and the NF profile is the container that links the two.

The NRF also does **not see the service calls themselves**: after discovery and token issuance, consumers talk to producers directly or through the SCP. That is why this experiment combines NRF data with SCP (or service-mesh) logs.

### Why the NRF matters for this experiment

Consumers trust what the NRF returns: discovery decides **where traffic goes**, and the allow-lists and tokens decide **who may call whom**. Whoever can change NF profiles can redirect traffic or open access. The anomalies studied in this repository follow directly from that:

| What happens to the NRF | Anomaly type in this project |
|---|---|
| A fake NF registers a profile that wins discovery | `rogue_impostor` |
| A real NF's identity is registered again from another source | `duplicate_id` |
| A real NF's profile is updated with a new address | `hijack` |
| A producer's allow-list is widened so a forbidden consumer gets tokens | `privilege_widening` |
| The NRF is bypassed: an NF calls a service outside its role | `lateral_edge` (visible only in SCP logs) |

---

## 2. Overview and scope

**The goal of this project is the analysis and prediction of anomaly detection on 5G SA core signalling related to rogue or changed NF registrations in the NRF and new NF-to-NF call edges on the SBI, with six ML model families tracked in MLflow.**

This repository is an end-to-end experiment for a communications service provider (CSP):

1. **Simulate** 45 days of 5G SA core telemetry data: NRF registrations, OAuth2 token requests, SCP call roll-ups (that are the SBI Traffic Aggregation data with SCP identified as the source of the telemetry info), inventory and change feed. Attacks and realistic benign changes are injected in these data.
2. **Build 16 security features** per NF instance and per hour from that telemetry.
3. **Train and compare six anomaly-detection model families** (from a RobustZ baseline to rules, unsupervised ML, supervised ML and a hybrid), with every run, metric and model tracked in **MLflow**.

The simulated period covers 45 days in hourly windows, from 5 January to 18 February 2026 (synthetic dates set in the generator). The first 10 days (5–14 January) are a clean baseline; the data is then split by time into training (up to 1 February), validation (2–8 February) and test (9–18 February).

> All data in this repository is **synthetic**. The results show that the feature set and the comparison pipeline work, not how the models would perform on a real network. The data sources section explains how to replace the simulator with real NRF, SCP and inventory data.

### The problem

In a 5G SA core, network functions (NFs) find and call each other through the **NRF** (Network Repository Function, see [chapter 1](#1-what-is-the-nrf-in-the-5g-core)). Every NF registers a profile in the NRF: its type, address and services, the subscriber ranges (SUPI or phone-number ranges) whose data it holds, and which NF types may call it. Consumers then discover producers through the NRF and obtain OAuth2 access tokens from it before calling them.

The NRF profile is therefore the **root of trust** of the service-based architecture. If an attacker or a faulty change corrupts it, everything downstream behaves "correctly" against a poisoned source of truth.

### What this experiment detects

The experiment focuses on one family of anomalies with two complementary views:

| View | Question | Examples |
|---|---|---|
| **Registry view** (NRF) | Which NFs are allowed to exist in the NRF, and with which profile? | A fake UDM registers; a real NF's address is changed; a producer's allow-list is widened |
| **Graph view** (SBI calls) | Who actually calls whom, for which service and operation? | An AMF suddenly calls a UDR service it never used; forbidden calls succeed |

In Telemetry applications terminology:

- A **call edge** is the triple `consumer NF type | service | operation`, for example `AMF | Nudm_SDM | GET /{supi}/am-data`. The set of normal edges is stable and dictated by 3GPP procedures, so a new edge is a strong signal of lateral movement or of a misconfiguration.
- A **call roll-up** is an aggregation of telemetry measurements for calls belonging to the same logical call edge.


### Why it is hard

Many legitimate operations look like attacks: autoscaling, rolling upgrades, disaster-recovery (DR) failover, NRF restarts with mass re-registration, certificate rotation, late resource-inventory updates. A useful detector must separate **rare but planned** from **rare and malicious**. The simulator generates these benign look-alikes on purpose, and the evaluation measures false alarms on each of them.

---

## 3. Network functions and SBI interfaces involved

### NFs, services and reference points used in the experiment

Each arrow is a call edge of the normal baseline (consumer → producer), labelled with the 3GPP reference point and the producer service. All NFs register with the NRF; the consumer types (AMF, SMF, AUSF, UDM, PCF, NEF) also request access tokens from it.

```mermaid
flowchart LR
    subgraph NFS["5G SA core network functions"]
        AMF["AMF"]
        SMF["SMF"]
        AUSF["AUSF"]
        UDM["UDM"]
        UDR["UDR"]
        PCF["PCF"]
        NSSF["NSSF"]
        NEF["NEF"]
    end
    UPF["UPF"]
    NRF[("NRF<br/>registry, discovery, OAuth2")]

    AMF -->|N12 Nausf_UEAuthentication| AUSF
    AMF -->|N8 Nudm_UECM, Nudm_SDM| UDM
    AMF -->|N11 Nsmf_PDUSession| SMF
    AMF -->|N15 Npcf_AMPolicyControl| PCF
    AMF -->|N22 Nnssf_NSSelection| NSSF
    SMF -->|N11 Namf_Communication| AMF
    SMF -->|N10 Nudm_SDM, Nudm_UECM| UDM
    SMF -->|N7 Npcf_SMPolicyControl| PCF
    AUSF -->|N13 Nudm_UEAuthentication| UDM
    UDM -->|N35 Nudr_DR| UDR
    PCF -->|N36 Nudr_DR| UDR
    NEF -->|N52 Nudm_EventExposure| UDM
    NEF -->|N30 Npcf_PolicyAuthorization| PCF
    SMF -.->|N4 PFCP, not SBI| UPF
    NFS -.->|E1 E2 register and update, E7 token| NRF
```

These 12 services and 15 call edges (drawn as 13 arrows, because the AMF→UDM and SMF→UDM arrows each carry two services) are the `EDGES` dictionary in `NRF_synthetic_data.py`. They define the normal traffic, the policy matrix (which consumer types may call each service) and the NEF edges approved when the NEF goes live. The UPF uses PFCP on N4, not the SBI, and has no normal SBI consumer edges. It only appears as a consumer in attacks: lateral edges and privilege widening.

### Where the events are observed

All SBI traffic is HTTP/2 over mutual TLS. With indirect communication, consumer calls go through the SCP (Service Communication Proxy) or a service mesh. That is why the consumer identity must be taken from SCP logs or from the access token, not from the producer's view of the connection.

```mermaid
flowchart LR
    C["Consumer NF"] -->|E1 E2 register and update| NRF[("NRF")]
    C -->|E7 access token request| NRF
    C -->|E9 SBI call with Bearer token| SCP{{"SCP or service mesh"}}
    SCP -->|E9| P["Producer NF"]
    NRF --> L1[/"NRF access, audit and token logs"/]
    SCP --> L2[/"SCP or mesh access logs"/]
    P --> L3[/"Producer metrics"/]
    T["E8: mutual TLS on every connection"] -.-> NRF
    T -.-> SCP
    O["Orchestrator, GitOps, Kubernetes audit"] --> L4[/"change feed"/]
    D["OSS resource inventory, 5GC element queried with NRM, NFVO"] --> L5[/"inventory"/]
    S["TS 23.502, NRF allow-lists, mesh policy"] --> L6[/"policy matrix"/]
```

### Event tags E1 to E9

E1–E9 are this project's own shorthand for "the protocol event a feature is extracted from". They are not 3GPP names. Each maps to a 3GPP operation, except E8, which is the TLS layer under every SBI connection. **Only E1, E2, E7, E8 and E9 are used by this project; E3–E6 are listed for completeness and marked *(unused)*.**

| Tag | Name | 3GPP service / mechanism | HTTP request | From → to | Spec | Observed at | In the simulation |
|---|---|---|---|---|---|---|---|
| **E1** | NF registration | Nnrf_NFManagement, NFRegister | `PUT /nnrf-nfm/v1/nf-instances/{nfInstanceId}` | NF → NRF | TS 29.510 | NRF access or audit log | `nrf_events.csv`, `REGISTER` |
| **E2** | NF profile update (also heartbeats) | Nnrf_NFManagement, NFUpdate | `PATCH` (JSON Patch) or `PUT` on the same resource | NF → NRF | TS 29.510 | NRF access or audit log | `nrf_events.csv`, `UPDATE` (no heartbeats) |
| E3 *(unused)* | NF deregistration | Nnrf_NFManagement, NFDeregister | `DELETE /nnrf-nfm/v1/nf-instances/{nfInstanceId}` | NF → NRF | TS 29.510 | NRF access log | **Not used**: not generated |
| E4 *(unused)* | Status subscription | Nnrf_NFManagement, NFStatusSubscribe | `POST /nnrf-nfm/v1/subscriptions` | NF → NRF | TS 29.510 | NRF access log | **Not used**: not generated |
| E5 *(unused)* | Status notification | Nnrf_NFManagement, NFStatusNotify | `POST` to the subscriber's callback URI | NRF → NF | TS 29.510 | NRF outbound log | **Not used**: not generated |
| E6 *(unused)* | NF discovery | Nnrf_NFDiscovery | `GET /nnrf-disc/v1/nf-instances?target-nf-type=…` | NF or SCP → NRF | TS 29.510 | NRF access log | **Not used**: not generated |
| **E7** | Access token request | Nnrf_AccessToken (OAuth 2.0 client credentials) | `POST /oauth2/token` | NF → NRF | TS 29.510, TS 33.501 | NRF token-endpoint log | `token_requests.csv` |
| **E8** | TLS identity | Mutual TLS handshake (not a 3GPP message) | none: certificate SAN, fingerprint, source IP | both sides (client and server authenticate each other on every SBI connection) | TS 33.501 | Where TLS terminates: NRF, SCP, or a sidecar proxy (typically an Envoy container, part of Istio or a similar service mesh, running in the same pod as the NF) | `src_ip`, `cert_san`, `cert_fp` in `nrf_events.csv` |
| **E9** | SBI service call | Any NF-to-NF service | Any method and path, `Authorization: Bearer <token>` | consumer → producer, directly or via SCP | TS 29.500, TS 23.501 Annex E | SCP or mesh access logs, producer metrics | `sbi_calls.csv`, `producer_load.csv`, `post_register_traffic.csv` |


#### Why E3–E6 are not used

E3–E6 are **not used in the simulation**: `NRF_synthetic_data.py` generates no deregistrations, status subscriptions, notifications or discovery requests, and **none of the 10 raw tables contains E3–E6 data**. `nrf_events.csv` holds only `REGISTER` (E1) and `UPDATE` (E2) events. The tags appear in the Python docstrings only as part of the full E1–E9 reference table, where they are marked "not generated".

They were left out on purpose, for three reasons:

1. **They serve other anomaly classes.** This project targets rogue or changed registrations and new call edges, which are best seen in the registration content (E1, E2), the connection identity (E8), the tokens (E7) and the calls (E9). E3–E6 matter mostly for other problems:
    - **E3** deregistration: NF flapping, register/deregister loops;
    - **E4 / E5** status subscriptions and notifications: reconnaissance (subscribing to every NF type), callbacks pointing outside the operator's domain;
    - **E6** discovery: discovery sweeps, or a consumer claiming a different NF type than its certificate shows.
2. **They are costly to simulate realistically.** Discovery and notifications need credible normal behaviour (caching, validity periods, notification fan-out) plus their own benign cases and attacks, which would have grown the generator well beyond the target class.
3. **Their main effect is already captured.** The consequence of discovery that matters here, a rogue NF winning selection and pulling traffic, is measured directly by `time_to_first_traffic_s` and `new_instance_traffic_share_10m`. NRF restarts are modelled as mass re-registrations (E1) instead of deregistration followed by registration.

Adding E3–E6 is listed in the [next steps](#14-next-steps) as a way to extend the detector to these other anomaly classes.
---

## 4. Data sources: where the fields come from and how to get them in a real network

The simulator writes the **raw tables** a real deployment would collect. The features are computed later by `NRF_features.py`, so replacing the simulator with real data only requires filling the same tables (see `load_raw()`).

### The raw tables

The **Events used** column shows which event tags (see [Event tags E1 to E9](#event-tags-e1-to-e9)) each table is built from. The columns of each table, and how `NRF_synthetic_data.py` generates them, are described in the next section. The ten CSV files are listed with `meta.json`, which describes the dataset. Tables marked *none* come from management, configuration or ground-truth data, not from protocol events. No table uses E3–E6.

| Table | Events used | Grain | Real-world source |
|---|---|---|---|
| `inventory.csv` | none (management data) | one row per approved NF instance (45) | OSS resource inventory (TM Forum TMF639), 5GC element queried with NRM, NFVO |
| `policy_matrix.csv` | none (specs and configuration) | one row per (service, allowed consumer type) (15) | TS 23.502 consumer lists, NRF `allowedNfTypes`, mesh authorization policy |
| `change_feed.csv` | none (orchestration and change data) | one row per orchestrator event or maintenance window (193) | Orchestrator, GitOps, Kubernetes audit log, change calendar (ITSM) |
| `nrf_events.csv` | E1, E2, E8 | one row per NRF registration or update (1,647) | NRF access or audit log (E1, E2) + TLS metadata (E8) |
| `post_register_traffic.csv` | E1, E9 | one row per registration (258) | Join of E1 with the first E9 requests received |
| `token_requests.csv` | E7, E8 | one row per instance and hour (27,049) | NRF token-endpoint log (E7) joined with E8 |
| `sbi_calls.csv` | E9 (token scope from the token issued at E7) | one row per hour, consumer instance, service, operation, token scope (85,585) | SCP or mesh access logs (E9) |
| `producer_load.csv` | E9 | one row per live instance and hour (38,725) | Producer metrics or SCP logs grouped by destination |
| `labels.csv` | none (ground truth) | one row per non-normal instance-hour (821) | SOC incidents, red-team or injected tests |
| `episodes.csv` | none (reference only, not read by any script) | one row per anomaly episode (110) | incident records |
| `meta.json` | none (run settings) | one JSON object per dataset | Metadata of the collection or ingestion run (period covered, baseline length) |

The next section describes every field of these tables.

### Fields of the raw tables

This section lists every field of every raw table: what it means, and how `NRF_synthetic_data.py` computes it. All functions named below are methods of the `Simulator` class unless stated otherwise.

#### Building blocks used by the generator

The field descriptions in this section refer to these elements by their exact names, in italics (for example *Day/night curve*). The last column shows where each one is defined in the code.

| Element | What it is | Defined in (`NRF_synthetic_data.py`) |
|---|---|---|
| Simulation clock | Time is counted in hours `h` from `START` (Monday 2026-01-05 00:00). `T(h)` turns hours into a timestamp; `win(hs)` turns hour indexes into hourly window starts. | Constant `START`; `Simulator.T()`, `Simulator.win()`; total hours `self.H` in `Simulator.__init__()` |
| Hourly windows | Traffic, token and load tables have one row per hour (`window_start`), not per request. | `Simulator.win()`; `window_start` written by `add_calls()`, `add_tokens()`, `add_load()` |
| Day/night curve | Traffic multiplier per hour: `0.75 + 0.25 · sin(2π · (hour − 9) / 24)`, so between 0.5 and 1.0 with the peak around 15:00, times 0.85 on Saturdays and Sundays. | `self.diurnal` in `Simulator.__init__()` |
| Random noise | Volumes are Poisson draws around a mean that is multiplied by a log-normal factor (σ = 0.1). Status codes are binomial draws. Everything comes from one random generator seeded by `--seed`. | `self.rng = np.random.default_rng(seed)` in `Simulator.__init__()`; draws `rng.poisson`, `rng.lognormal(0, 0.1)`, `rng.binomial` in `normal_traffic()`, `add_calls()`, `add_load()`, `add_post()` |
| Ramp-up | Instances deployed after hour 0 (autoscale, NEF) reach full traffic linearly over their first 6 hours. | `ramp` in `normal_traffic()` |
| Maintenance windows | Tuesdays and Thursdays 01:00–05:00. `maint_time()` picks a random moment inside one. | `self.maint` in `Simulator.__init__()`; `Simulator.maint_time()` |
| Fingerprints | Certificate fingerprints are the first 16 hex characters of a SHA-1 hash of a label, e.g. `_hex("amf-01")`; rotated certificates replace it from their rotation time. | Module function `_hex()`; `Simulator.fp_at()` |
| Instance catalogue | `build_instances()` and `_mk()` create all instances first (see `inventory.csv`); every other table refers to them by `nf_instance_id`. | `self.insts`; `Simulator.build_instances()`, `Simulator._mk()` |

#### `inventory.csv`

**What it is:** the list of NF instances the operator has approved, playing the role of the OSS resource inventory: one row per approved NF instance (45 rows: 40 deployed and 5 reserved IDs that are never deployed).

| Field | Meaning | How it is generated |
|---|---|---|
| `nf_instance_id` | Instance identifier; stands in for the 3GPP `nfInstanceId` (a UUID in a real network) | *Instance catalogue* (`_mk()`): NF type in lower case plus a two-digit number, e.g. `amf-03` |
| `nf_type` | NF type | The type given to each instance in the *Instance catalogue*: 33 base instances from `NF_COUNTS`, 5 autoscale from `AUTOSCALE_EXTRA`, 2 NEF, 5 reserved |
| `fqdn` | Approved FQDN | `<id>.5gc.mnc001.mcc001.3gppnetwork.org` |
| `approved_ips` | Approved primary and disaster-recovery (DR) addresses, separated by `\|` | Primary `10.{10+t}.0.{k}`, DR `10.{110+t}.0.{k}`, where `t` is the position of the NF type in `TYPE_IDX` and `k` the instance number |
| `live_from` | When the instance is deployed; empty if it is not deployed | *Simulation clock* time `T(live_h)`: hour 0 for base instances; a random moment in the *Maintenance windows* at least one day after the baseline for autoscale; for the two NEF instances, one random *Maintenance windows* slot from baseline + 5 days up to 2 days before the end (20 January with the default seed); **empty** for the 5 reserved IDs, which are never deployed. Internally the generator still gives them a deployment hour 5 years after the start, so they never get traffic, but the CSV leaves the field empty, as a real inventory would for an instance not yet deployed |
| `known_from` | When the resource inventory knows about the instance | The *Simulation clock* start, except `amf-07` and `amf-08`, which get `live_from` + 24 h (inventory lag) |

#### `policy_matrix.csv`

**What it is:** the access policy, i.e. which consumer NF types are allowed to call each service: one row per (service, allowed consumer type) pair (15 rows).

| Field | Meaning | How it is generated |
|---|---|---|
| `service` | A producer service, e.g. `Nudm_SDM` | Every service that appears in `EDGES` |
| `allowed_consumer_type` | One NF type allowed to call it | At import, `ALLOWED` collects, for each service, the consumer types that call it in `EDGES`; `run()` writes one row per (service, consumer type) pair |

#### `change_feed.csv`

**What it is:** the record of planned changes: one row per orchestrator event or maintenance window (193 rows: 180 orchestrator events and 13 maintenance windows). It lets the features tell whether an NRF change was expected. 
An orchestrator event is a record related to a change to an NF instance that was planned and carried out by the operator's automation. It stands in for what a real network would get from the NFV orchestrator (NFVO), Kubernetes audit logs, GitOps commits or change tickets.

| Field | Meaning | How it is generated |
|---|---|---|
| `change_id` | Change record identifier | `C00001`, `C00002`… from a counter in `add_change()`; `M<hour>` for *Maintenance windows* |
| `kind` | `orchestrator_event` or `maintenance_window` | `add_change()` writes orchestrator events; `run()` adds one record per *Maintenance windows* slot (Tuesday and Thursday) |
| `nf_instance_id` | Instance concerned | The instance of the planned change; `*` for *Maintenance windows*, meaning "applies to all instances" |
| `ts_start` | Start of the change | Orchestrator events: event time minus a lag of 0–4 minutes (8 % of them 12–40 minutes, the late events); *Maintenance windows*: 01:00 |
| `ts_end` | End of the change | Orchestrator events: event time + 1 minute; *Maintenance windows*: 05:00 |
| `approved_edges` | New call edges declared by the change, as `consumer\|service\|operation`, separated by `;` | Filled only for the two NEF go-live records, from `EDGES["NEF"]`; empty otherwise |
| `approved_from` | When the approved edges join the baseline | NEF registration time + 6 hours; empty otherwise |

Orchestrator events are written for: initial registrations, autoscale and NEF go-live, rolling upgrades, slice launches, DR failover and failback, 70 % of certificate rotations, feature trials and remediations. Routine updates, NRF restarts, pod reschedules and attacks have none.

**What "70 % of certificate rotations" means.** For each of the 15 simulated certificate rotations, `normal_events()` writes the NRF event (an `UPDATE` with a new certificate fingerprint and no changed profile fields) and then adds an orchestrator record only with probability 0.7 (`if rng.random() < 0.7: self.add_change(h, iid)`). About 10 rotations therefore have a matching change record and about 5 have none. The figure is a modelling assumption, not taken from 3GPP or from real data: certificate renewal is often fully automated, by the NF's PKI client (3GPP uses CMPv2, TS 33.310) or by a tool such as Kubernetes cert-manager, so in a real network the change feed explains most rotations, but not all.

With the current features, this has **no effect on the models**. A rotation changes no profile field, so its `diff_risk_score` is 0 and it is not a *material* change; `NRF_features.py` only checks orchestrator matches for material changes and sets `orch_event_matched = 1` otherwise. Rotations do raise `second_source_for_id`, because the fingerprint changes, which is why they are a benign look-alike. Treating a certificate change as material would make the unorchestrated 30 % look suspicious and turn them into harder benign cases; this is not implemented.

#### `nrf_events.csv`

**What it is:** the NRF's log of profile changes: one row per NF registration (E1) or profile update (E2) received by the NRF, with the TLS identity of the connection (E8); 1,647 rows (258 `REGISTER`, 1,389 `UPDATE`). Rows are written by `ev()` or by `legit_ev()`, which fills in the instance's legitimate identity from the *Instance catalogue*, and are sorted by time.

| Field | Meaning | How it is generated |
|---|---|---|
| `evt_id` | Event identifier | `E000001`, `E000002`… in generation order, so not chronological |
| `ts` | Time the NRF received the request | *Simulation clock* time `T(h)` of the scenario |
| `nf_instance_id` | `nfInstanceId` in the request URL | The instance's ID; rogue impostors use a new `<type>-<4 hex digits>` ID or a reserved ID |
| `event_type` | `REGISTER` (E1) or `UPDATE` (E2) | Set by each scenario |
| `nf_type` | Type in the registered profile | The instance's type |
| `src_ip` | Source IP of the connection (E8) | Legitimate events: the registered IP (the DR IP during a failover); pod reschedules: a new pod address `10.{10+t}.1.x`; attacks: a foreign address `10.200–249.x.x`, except stealth hijacks (the DR IP) and reserved-ID impostors (the reserved ID's approved IP) |
| `cert_san` | Name in the client certificate (E8) | SAN stands for Subject Alternative Name, a standard X.509 certificate field indicating that the certificate is valid for the listed DNS names, IP addresses or URIs. Legitimate events: the instance's FQDN; attacks: the registered FQDN or a wrong name (`localhost`, `nrf.internal`, `pod-7f3a`). Hijacks keep the real FQDN in the certificate, so when they change the FQDN the certificate never matches the new profile |
| `cert_fp` | Certificate fingerprint (E8) | *Fingerprints*: legitimate events use `fp_at()`, the original `_hex(id)` replaced after each scheduled rotation; attacks use a new hash (`_hex(id + "dup")`, `_hex(id + "hj")`, `_hex(id + "x" + episode)`) or the stolen real fingerprint (stealth hijacks, 70 % of other hijacks) |
| `profile_fqdn`, `profile_ip` | Address registered in the profile | Legitimate events: the instance's own; attacks: `<id>.lab.example.net`, look-alike FQDNs (`5gc-b`, `5gc-x`), foreign IPs, or the reserved ID's approved address |
| `priority`, `capacity` | Selection attributes (TS 29.510), both integers 0–65535 and relative to other instances of the same NF type: `priority` sets the preference order (**lower value = preferred**); `capacity` is a weight, so among instances with the same priority, traffic is shared in proportion to capacity. There are no standard values: only the ratios between peers matter | 10 and 100 for every event, except rogue impostors and duplicate IDs: 1 and 65000 (best priority, capacity near the maximum), to win discovery |
| `changed_paths` | Changed profile fields, JSON-Patch style, separated by `;` | `*new*` first registration; `/load` or `/load;/capacity` routine update (about 0.8 per instance per day); `/load` pod reschedule; `/supportedFeatures` or empty rolling upgrade; `/amfInfo/taiList` (AMF), `/smfInfo/sNssaiSmfInfoList` (SMF) or `/sNssais` (UDM, PCF) slice launch; `/ipv4Addresses` DR failover and stealth hijack; `/fqdn;/ipv4Addresses` hijack with a changed FQDN; `/ipv4Addresses;/nfServiceEndpoints` duplicate ID; `/allowedNfTypes` privilege widening, plus the producer's own subscriber-range list when ranges are added (`;/udmInfo/supiRanges`, `;/udrInfo/supiRanges`, `;/ausfInfo/supiRanges` or `;/pcfInfo/supiRangeList`); remediations repeat the path of the attack they undo (`/ipv4Addresses;/nfServiceEndpoints` after a duplicate ID, `/ipv4Addresses` after a hijack, the same path after a privilege widening); empty for NRF restarts and certificate rotations |
| `n_ranges_added` | Answers: *"Which subscribers, areas or slices does this NF claim to handle?"* Number of entries the event added to the profile: subscriber (SUPI) ranges, which are real ranges, or TAIs and slices (S-NSSAIs), which are single values. A count defined for this project, not a 3GPP standard; the kind of entry is shown by the event's `changed_paths` | A random value set by each scenario (in a real network: the number of new entries between the old and the new profile):<br>• **Slice and TAI additions** (benign): always 1, 2 or 3 entries: TAIs on an AMF, slices on an SMF, UDM or PCF<br>• **Rogue impostor**: 1, 2 or 3 claimed ranges in 60 % of registrations, otherwise 0<br>• **Privilege widening**: 1, 2 or 3 SUPI ranges in 50 % of updates, otherwise 0<br>• **All other events**: 0<br>1, 2 and 3 are equally likely. `NRF_features.py` sums the value per instance-hour into `ranges_added` |
| `n_allowlist_added` | Answers: *"Which NF types, domains, slices or operations may call this NF?"* Number of entries the event added to the profile's authorisation lists (`allowedNfTypes`, `allowedNfDomains`, `allowedNssais`, `allowedOperationsPerNfType`), which the NRF checks before issuing access tokens. A count defined for this project, not a 3GPP standard; each entry counts 1, whatever it allows | A random value set by each scenario (in a real network: the number of new entries between the old and the new profile):<br>• **Privilege widening**: always 1, 2, 3 or 4 entries (`/allowedNfTypes`)<br>• **Rogue impostor**: 1 or 2 entries in 30 % of registrations, otherwise 0<br>• **Slice and TAI additions** (benign): 0 or 1 entry, e.g. allowing a new slice<br>• **All other events**: 0<br>Within each scenario all values are equally likely. `NRF_features.py` sums the value per instance-hour into `allowlist_widened` |

#### `post_register_traffic.csv`

**What it is:** what happened right after each registration: one row per `REGISTER` event (258 rows), with the time until the first request reached the new instance and its share of its NF type's traffic in the first 10 minutes. Written by `add_post()`; `UPDATE` events (hijack, privilege widening) have none.

| Field | Meaning | How it is generated |
|---|---|---|
| `evt_id` | Link to the registration in `nrf_events.csv` | The `evt_id` returned by `ev()` |
| `nf_instance_id` | Registering instance | |
| `reg_ts` | Registration time | Same as the event's `ts` |
| `ttft_s` | Seconds until the first request reached the instance | Drawn per scenario: initial 5–60; autoscale and NEF 60–900; rolling upgrade 30–300; DR 15–120; NRF restart 1–4; noisy impostor 3–90; stealth or reserved impostor 120–900; duplicate ID 5–120 |
| `type_requests_10m` | Requests received by the whole NF type in the 10 minutes | `PRODUCER_LOAD[type] × NF_COUNTS[type]` × *Day/night curve* / 6 × *Random noise* (2 instances assumed for the NEF) |
| `requests_10m` | Requests received by this instance in those 10 minutes | `share × type_requests_10m`, with `share` drawn per scenario: 1/N for initial registrations, DR and NRF restarts (N = number of instances of the type); 0.6–1.1 × 1/N rolling upgrade; 0–0.06 autoscale and NEF; 0.2–0.6 noisy impostor; 0.02–0.12 stealth or reserved impostor; 0.1–0.4 duplicate ID |

#### `token_requests.csv`

**What it is:** the access-token activity at the NRF: one row per consumer instance per hour (27,049 rows), with the number of token requests (E7) and how many claimed an identity different from the TLS certificate (E8). Written by `add_tokens()`. An instance-hour can have several rows (for example normal and attacker rows for a reused ID); `NRF_features.py` sums them.

| Field | Meaning | How it is generated |
|---|---|---|
| `window_start` | Hour | *Hourly windows* (`win(h)`) |
| `nf_instance_id` | Requesting instance | Only consumer types (those in `EDGES`: AMF, SMF, AUSF, UDM, PCF, NEF) request tokens normally |
| `n_requests` | Token requests in the hour | Normal: Poisson(6) per hour, a *Random noise* draw (`normal_traffic()`); attacks: Poisson(12) plus the mismatched ones (`_bad_tokens()`), or Poisson(6) + 2 (lateral edges) |
| `n_sub_mismatch` | Requests whose claimed identity differs from the TLS certificate (E7 vs E8) | Normal: 1 in 0.3 % of hours (benign misconfiguration), else 0; attacks: Poisson(3) per hour in 45 % of impostor, 40 % of duplicate-ID and 30 % of hijack episodes; 2 per hour in 30 % of lateral-edge episodes |

#### `sbi_calls.csv`

**What it is:** the NF-to-NF service calls seen by the SCP: one row per hour, consumer instance, call edge and token scope (85,585 rows), with call counts by response status (E9). Written by `add_calls()`.

| Field | Meaning | How it is generated |
|---|---|---|
| `window_start` | Hour | *Hourly windows* (`win(h)`) |
| `nf_instance_id` | Consumer instance | The calling instance |
| `consumer_type` | Consumer NF type | The caller's type; with `service` and `operation` it forms the call edge |
| `service`, `operation` | Called service and operation template | Normal calls: each edge of `EDGES` for the caller's type; attacks and feature trials: a service the type is not allowed to call, chosen by `violating_edge()`, with its operation from `SERVICE_OP` |
| `token_scope_service` | Service the presented token was issued for | Equal to `service`, except misused tokens: the caller's own first service in `EDGES` (`Nudm_SDM` for UPF, UDR and NSSF, which have no normal edges), in 60 % of forbidden-call streams and 50 % of privilege-widening streams, unless that is the called service itself |
| `n_calls` | Calls in the hour | Normal: Poisson(edge rate × *Day/night curve* × *Random noise* × *Ramp-up*), rates from 60 to 800 per hour; feature trials Poisson(30–150); impostors copy their type's edges at Poisson(30); forbidden calls: 3–12 (low-and-slow), 30–400 (enforcement gap), 20–150 (probing), 30–300 (privilege widening), and 15–60 when impostors, duplicate IDs or hijacks also make forbidden calls |
| `n_401`, `n_403`, `n_5xx` | Unauthorised, forbidden and server-error responses | *Random noise* binomial draws made one after another, each from the calls not yet assigned, so the four status counts always add up to `n_calls`. Expected shares: normal 0.05 % / 0 % / 0.2 %; enforcement gap 1 % / 3 % / 0.2 %; probing 5 % / 90 % / 0.2 %; privilege widening 1 % / 2 % / 0.2 % |
| `n_2xx` | Successful responses | `n_calls − n_401 − n_403 − n_5xx` |

#### `producer_load.csv`

**What it is:** the traffic received by each NF: one row per live NF instance per hour (38,725 rows). These rows also define the instance-hours on which the features and models are computed.

| Field | Meaning | How it is generated |
|---|---|---|
| `window_start` | Hour | *Hourly windows* from the instance's `live_from` to the end |
| `nf_instance_id`, `nf_type` | Receiving instance and its type | Every deployed instance, plus rogue impostors during their episode |
| `n_requests_received` | Requests received in the hour | `add_load()`: Poisson(`PRODUCER_LOAD[type]` × *Day/night curve* × *Ramp-up* × *Random noise*); impostors × 0.1 (stealth or reserved) or × 0.4 (noisy). These rows define the instance-hours scored by the models. |

#### `labels.csv`

**What it is:** the ground truth: one row per instance-hour that is not plain normal (821 rows: 428 anomalous hours and 393 benign-change hours). It is used only to train and score the models, never as a model input.

| Field | Meaning | How it is generated |
|---|---|---|
| `nf_instance_id`, `window_start` | Labelled instance-hour | `mark()` labels a range of hours for one instance |
| `label` | 1 = anomaly, 0 = benign change | Attacks (`_inj_*()`) mark their episode hours with 1; benign scenarios mark their hours with 0. A benign mark never overwrites an anomaly. |
| `subtype` | Anomaly type or benign change, e.g. `hijack`, `benign_nrf_resync` | Set by the scenario. Most benign marks cover the event hour; NEF go-live and feature trials 6 hours; inventory lag 24 hours |
| `episode_id` | Episode of an anomaly | `EP000`… for anomalies; empty for benign changes |

**Three kinds of instance-hours.** `labels.csv` contains rows with `label = 1` and rows with `label = 0`, but the `label = 0` rows are not plain normal hours: every one of them is a **benign-change hour**, and its `subtype` always starts with `benign_`. Plain normal hours are not written at all.

| Kind | Rows in `labels.csv` | `label` | `subtype` | Count (default dataset) |
|---|---|---|---|---|
| Anomaly | yes | 1 | the attack type, e.g. `hijack` | 428 |
| Benign change | yes | **0** | `benign_…`, e.g. `benign_nrf_resync` | **393** |
| Plain normal | **no** | 0 (filled in by `NRF_features.py`) | `normal` (filled in) | 37,904 |

The 393 benign-change rows break down as:

| Subtype | Rows |
|---|---|
| `benign_nrf_resync` | 112 |
| `benign_remediation` | 55 |
| `benign_feature_trial` | 48 |
| `benign_inventory_lag` | 45 |
| `benign_rolling_upgrade` | 44 |
| `benign_pod_reschedule` | 39 |
| `benign_cert_rotation` | 15 |
| `benign_nf_introduction` | 12 |
| `benign_slice_launch` | 10 |
| `benign_dr_failover` | 9 |
| `benign_autoscale` | 4 |

Benign-change hours are written although their label is 0 because they are the **hard negatives**: legitimate events designed to look suspicious. Keeping their subtype lets the evaluation measure false alarms per benign change (see the benign false-alarm table in the results).

When `NRF_features.py` joins the labels to the 38,725 instance-hours of `producer_load.csv`, every hour missing from `labels.csv` gets `label = 0` and `subtype = "normal"`.

**When `label` is set to 1.** Only malicious cases get `label = 1`. Benign changes are always `0`, however suspicious they look: autoscale, NRF restart, DR failover and the other hard negatives above are labelled `0` with a `benign_…` subtype. The labels are set by the generator from the scenario that produced each hour, not by thresholds on the data:

- An instance-hour is `1` when the instance is **actively involved in an attack in that hour**: it makes the malicious change, or it generates the attack's traffic. Each attack (`_inj_*()`) marks its instances for the episode's hours, 2 to 6 hours drawn at random, with the anomaly type as `subtype` and an `episode_id`.
- If a benign change falls in an hour already labelled `1`, the hour stays `1`: `mark()` never overwrites an anomaly with a benign label.
- Two episodes never share an instance at the same time, so an anomalous hour belongs to exactly one episode.

A natural reading is "`1` from the attack until it is fixed and removed". That holds only for three of the five types.

**Where it holds: duplicate ID, hijack, privilege widening.** These episodes end with a simulated fix (`_remediate()`): an orchestrated restore of the profile or allow-list, recorded in `change_feed.csv`.
- The `1` labels run to the end of the episode's last hour.
- The fix happens 3–24 minutes into the next hour, and that hour is labelled `0` with subtype `benign_remediation` on the instance that was fixed.
- So the labels follow the attack up to the hour boundary before the fix. The few minutes between that boundary and the fix are still affected, but they fall in an hour labelled benign.

*Example: hijack `EP066` (default dataset).* At 05:55 on 4 February 2026 the profile of `udm-01` is updated with a new address (`/ipv4Addresses`, `10.112.0.1`). The episode lasts 3 hours, and the operator restores the legitimate address at 08:08.

| nf_instance_id | window_start | label | subtype | episode_id |
|---|---|---|---|---|
| `udm-01` | 2026-02-04 05:00 | 1 | `hijack` | `EP066` |
| `udm-01` | 2026-02-04 06:00 | 1 | `hijack` | `EP066` |
| `udm-01` | 2026-02-04 07:00 | 1 | `hijack` | `EP066` |
| `udm-01` | 2026-02-04 08:00 | 0 | `benign_remediation` | (empty) |

The hour of the hijack (05:00) is labelled `1` although the change only happens at 05:55: the label covers the whole hour that contains the attack. The hour of the fix (08:00) is `0`, although the wrong address is still in the profile until 08:08. Duplicate-ID episodes look the same, for example `EP038` on `amf-01`: three hours labelled `1`, then a `benign_remediation` hour.

**Where it doesn't hold: rogue impostor and lateral edge.** Nothing is fixed or removed: no deregistration of the impostor is simulated, and no policy block of the lateral call. The `1` labels end when the attack's activity stops, after the 2–6 hours drawn for the episode. There is no remediation hour after them, and no later row for the instance.

*Example: rogue impostor `EP004` (default dataset).* A fake SMF, `smf-eda2`, registers at 01:24 on 15 January 2026 with priority 1 and capacity 65000, to attract traffic. It receives requests for three hours, then goes silent.

| nf_instance_id | window_start | label | subtype | episode_id |
|---|---|---|---|---|
| `smf-eda2` | 2026-01-15 01:00 | 1 | `rogue_impostor` | `EP004` |
| `smf-eda2` | 2026-01-15 02:00 | 1 | `rogue_impostor` | `EP004` |
| `smf-eda2` | 2026-01-15 03:00 | 1 | `rogue_impostor` | `EP004` |

After 04:00 the impostor has no traffic and no row in `producer_load.csv`, so it is no longer scored. Its profile is never deregistered: `nrf_events.csv` has only its `REGISTER` event.

*Example: lateral edge `EP005` (default dataset).* On 16 January 2026, `pcf-01` calls `Nudm_UEAuthentication`, a UDM service a PCF is not allowed to call (it is not in `policy_matrix.csv` for PCF), with a token issued for its own `Nudr_DR` scope. There is no NRF event at all: the attack is visible only in `sbi_calls.csv`.

| nf_instance_id | window_start | label | subtype | episode_id | Out-of-policy calls in `sbi_calls.csv` |
|---|---|---|---|---|---|
| `pcf-01` | 2026-01-16 00:00 | 1 | `lateral_edge` | `EP005` | 142 (138 answered 2xx) |
| `pcf-01` | 2026-01-16 01:00 | 1 | `lateral_edge` | `EP005` | 134 (129 answered 2xx) |
| `pcf-01` | 2026-01-16 02:00 | 1 | `lateral_edge` | `EP005` | 138 (133 answered 2xx) |

From 03:00 the calls stop and `pcf-01` is back to normal hours, with no row in `labels.csv`. Nothing blocks the edge: the same calls could start again.

**A special case in privilege widening.** The producer's allow-list stays widened until the fix at the end of the episode, but the producer is labelled `1` only for the hour of the update. Its later hours count as normal, although the widened allow-list is still in its profile. The consumer that uses the new access is labelled `1` for the whole episode. The next example shows it.

**Example: privilege widening, one episode in `labels.csv`, and how `end_window` is derived.** Episode `EP045` (default dataset) is a 3-hour privilege widening. The producer `ausf-01` has its allow-list widened at 16:00, and the consumer `upf-06`, which is not allowed to call the AUSF, uses the new access for three hours. Its rows in `labels.csv`:

| nf_instance_id | window_start | label | subtype | episode_id |
|---|---|---|---|---|
| `ausf-01` (producer) | 2026-01-27 16:00 | 1 | `privilege_widening` | `EP045` |
| `upf-06` (consumer) | 2026-01-27 16:00 | 1 | `privilege_widening` | `EP045` |
| `upf-06` (consumer) | 2026-01-27 17:00 | 1 | `privilege_widening` | `EP045` |
| `upf-06` (consumer) | 2026-01-27 18:00 | 1 | `privilege_widening` | `EP045` |
| `ausf-01` (producer) | 2026-01-27 19:00 | 0 | `benign_remediation` | (empty) |

- The producer is labelled for 1 hour only (the hour of the profile update); the consumer for the whole episode.
- After the episode, the operator restores the allow-list: a benign remediation hour with `label = 0` and no `episode_id`.

`end_window` in `episodes.csv` is computed from these rows:
1. Keep the rows with `label = 1` and `episode_id = EP045`; the remediation row is excluded.
2. Take the latest `window_start` over all instances: 18:00, from the consumer.
3. Add 1 hour, because each `window_start` is the start of an hourly window: `end_window` = 19:00.

So `EP045` covers `start_window ≤ hour < end_window`, 16:00 to 19:00: 3 hours, with 4 anomalous rows. The same calculation for all episodes in pandas:

```python
lab = pd.read_csv("data/labels.csv", parse_dates=["window_start"])
end = lab[lab.label == 1].groupby("episode_id").window_start.max() + pd.Timedelta(hours=1)
```

#### `episodes.csv`

**What it is:** the list of injected attacks: one row per anomaly episode (110 rows), with when each one starts and ends.

> **Reference only.** No script uses this table. `NRF_features.py` loads it with the other CSVs but never reads it, and `NRF_train.py` and `NRF_test.py` do not open it. Episode-level metrics (episode recall, detection per subtype) are computed from the `episode_id` column of `labels.csv`. The table is there for people: to list the injected anomalies or look up an episode such as `EP027` without filtering `labels.csv`.

| Field | Meaning | How it is generated |
|---|---|---|
| `episode_id` | Episode identifier | `EP000` to `EP109`, numbered in the order of their drawn start times. 25 % of episodes are then moved into a nearby maintenance window, so the numbering is not strictly chronological (for example `EP014` starts after `EP017`) |
| `subtype` | Anomaly type | Drawn by `inject()` with probabilities 0.25 rogue impostor, 0.15 duplicate ID, 0.20 hijack, 0.15 privilege widening, 0.25 lateral edge (`SUBTYPE_P`) |
| `start_window` | Hour the episode starts | Uniform between the baseline end + 6 h and 14 h before the end; 25 % of impostor, duplicate-ID and privilege-widening episodes are moved into nearby *Maintenance windows*. Each episode lasts 2–6 hours. |
| `end_window` | End of the episode: the end of its last anomalous hour (exclusive) | Derived from `labels.csv`: the latest anomalous hour labelled with this `episode_id`, over all its instances, plus 1 hour. Usually `start_window` + 2–6 hours. Shorter if the episode is cut by the end of the data. For privilege widening, the producer is labelled for 1 hour only, so `end_window` follows the consumer |

#### `meta.json`

**What it is:** a small JSON file describing the dataset: when it starts, how long it is and how long the clean baseline is. `NRF_features.py` reads it to know where the baseline ends and how to split the data in time.

| Field | Meaning | How it is generated |
|---|---|---|
| `start` | Simulation start | *Simulation clock* start `START`, 2026-01-05 00:00 |
| `days`, `baseline_days` | Length of the dataset and of the clean baseline | Command-line options `--days` (45) and `--baseline-days` (10) |
| `window` | Window size | Always `1h` |
| `n_events`, `n_episodes` | Number of NRF events and anomaly episodes | Counted in `run()` |

The random seed (`--seed`) is not stored.

### How to obtain each group of fields in a real network

**NRF registry events (E1, E2).**
- Read the NRF's access or audit log for `PUT` and `PATCH` on `/nnrf-nfm/v1/nf-instances/{id}`, or take periodic snapshots of all profiles with `GET /nnrf-nfm/v1/nf-instances` and compare them.
- `changed_paths` is the list of JSON Patch paths in an update, or the list of fields that differ between two consecutive profiles of the same instance.
- `n_allowlist_added` and `n_ranges_added` come from comparing the arrays in the old and new profile: `allowedNfTypes`, `allowedNssais`, `allowedOperationsPerNfType`, and `supiRanges`, `gpsiRanges`, TAIs, DNNs, S-NSSAIs in the type-specific info (`udmInfo`, `smfInfo`, …).

**TLS identity (E8).**
- Capture the client certificate SAN, its fingerprint and the TCP source IP where TLS terminates: on the NRF, the SCP or the mesh sidecar.
- Passive probes cannot read HTTP/2 inside TLS 1.3 without keys, so collect at the termination point, not on the wire.

**Access tokens (E7).**
- From the NRF token endpoint: the request carries `nfInstanceId`, `nfType`, `targetNfType` and `scope`; the issued token carries the claims `sub`, `aud`, `scope` and `exp`.
- `n_sub_mismatch` counts requests whose claimed identity (`nfInstanceId` / `sub`) differs from the TLS certificate identity.
- Log the claims or a hash of the token, never the raw token: it is a bearer credential.

**SBI calls (E9).**
- Use SCP or service-mesh access logs (for example Envoy): method, path, status code, consumer identity, destination.
- The consumer identity must come from the SCP or from the token claims (`sub`), because with indirect communication the producer only sees the SCP.
- `operation` is the path reduced to a template (`/{supi}/am-data`), so millions of URLs collapse into one edge.
- `token_scope_service` is the service named in the token's `scope` or `aud`.
- `producer_load` and the post-registration traffic come from the same logs grouped by destination, or from producer metrics (for example Prometheus counters).

**Inventory, change control and policy.**
- `inventory.csv`: the **OSS resource inventory** (TM Forum TMF639 Resource Inventory API), the **5GC element queried with NRM**, meaning the core's element or domain manager, or the NFs themselves, read through the 3GPP provisioning management service (TS 28.532) with data modelled by the NRM (TS 28.541 managed objects such as `AMFFunction` and `NRFFunction`), and the NFVO deployment records. It includes the approved IPs per instance (often from IPAM) and the time each entry was created (`known_from`).
- `change_feed.csv`: orchestrator events per instance, GitOps commits, Kubernetes audit events and the approved maintenance calendar. `approved_edges` corresponds to new call relationships declared in a change ticket.
- `policy_matrix.csv`: start from the TS 23.502 "known NF service consumers", reconcile with the live NRF allow-lists and the mesh authorization policy, and keep it under version control. Mismatches between these sources are findings in themselves.

**Practical points.**
- Synchronise clocks (NTP) on the NRF, SCP and orchestrator, and allow a tolerance when joining (the experiment uses ±10 minutes for orchestrator events).
- Map instance IDs to IPs and certificates consistently across sources.
- Build the instance-hour universe from the union of the NRF registry, SCP logs and inventory, so that an unknown instance with no metrics is still scored.

---

## 5. The 16 features

`NRF_features.py` produces one row per NF instance per hour with **16 features**, the columns listed in `FEATURE_COLS`. The rows are the instance-hours of `producer_load.csv` (38,725 in the default dataset).

**14 checks, 16 features.** The features answer 14 questions, the **checks** numbered 1–14 in the feature table below. Twelve checks are measured by one feature each. Two checks need two measurements, so each of them originates two features:

| Check | Question | Feature 1 | Feature 2 | Why two features |
|---|---|---|---|---|
| 5 | Was the change planned? | `orch_event_matched`: an orchestrator record exists within ±10 minutes | `in_change_window`: the change happened in a maintenance window | Two independent pieces of evidence: a change can have a ticket outside the window, or fall in the window without a ticket |
| 10 | Did the new instance pull traffic suspiciously after registering? | `time_to_first_traffic_s`: how fast the first request arrived | `new_instance_traffic_share_10m`: what share of its type's traffic it took in the first 10 minutes | Speed and volume are different signals: a stealth impostor gets traffic late and little, an NRF restart gets it fast with a normal share |

So 12 + 2 × 2 = 16 features. Every feature is a separate model input: `risk_matrix()` turns each of the 16 features into one risk column (`RISK_COLS`), oriented so that a larger value means more suspicious, and the models are trained and scored on these 16 columns.

How the columns are filled:
- **Event features** (checks 4–8 and 10) are computed for each NRF event (E1/E2) or registration, then combined per instance-hour (max, min, sum or last, as stated below). In hours without an event they take a **neutral value**: `orch_event_matched = in_change_window = 1`, scores and counts `0`, `time_to_first_traffic_s = 3600`.
- **State features** (`addr_in_inventory`, `cert_matches_profile`) keep the value of the instance's latest NRF event until the next one, and are 1 before its first event.
- **Hourly features** (checks 1, 9, 11–14) are computed directly for every hour from the inventory, token and call tables. Without token or call rows they are neutral (`token_sub_matches_cert = 1`, the edge features 0).

### How `diff_risk_score` is calculated

`diff_risk_score` measures **how risky a profile change is, from which fields it touched**. It does not look at the new values: moving an address to the approved DR IP scores the same as moving it to an attacker's IP. Whether the new values are approved is checked by other features, such as `addr_in_inventory`.

1. **Per NRF event.** `_diff_score()` splits the event's `changed_paths` on `;` and adds the risk weight of each path, taken from `FIELD_RISK`. A path missing from the table counts 1; an event with no changed path counts 0.
2. **Per instance-hour.** If an instance has several events in the same hour, the highest score is kept, not the sum, so one risky change is not diluted by routine updates. Hours without an event get 0.

| Weight | Changed paths | Why |
|---|---|---|
| 6 | `*new*` (first registration) | A whole new profile appears |
| 5 | `/fqdn`, `/ipv4Addresses`, `/nfServiceEndpoints` | Redirects traffic to another address |
| 4 | `/udmInfo/supiRanges`, `/udrInfo/supiRanges`, `/ausfInfo/supiRanges`, `/pcfInfo/supiRangeList` | Changes whose subscriber data the NF claims |
| 4 | `/allowedNfTypes`, `/allowedNssais`, `/allowedOperationsPerNfType` | Changes who may call the NF |
| 2 | `/nfServices`, `/amfInfo/taiList`, `/smfInfo/sNssaiSmfInfoList`, `/sNssais` | Changes the services, areas or slices offered |
| 1 | `/priority`, `/heartBeatTimer`, `/supportedFeatures`, and any path not listed | Minor configuration |
| 0.5 | `/capacity` | Routine tuning |
| 0.1 | `/load` | Routine, changes constantly |

Examples: `/load;/capacity` = 0.1 + 0.5 = **0.6**; `/fqdn;/ipv4Addresses` = 5 + 5 = **10**; `/allowedNfTypes;/udmInfo/supiRanges` = 4 + 4 = **8**.

> **The weights are a project-specific heuristic, not a standard.** 3GPP TS 29.510 defines the NF profile attributes and how they are updated, but no risk rating for changing them. The ordering follows the impact of each change for an attacker: redirecting traffic, then changing trust (allow-lists, subscriber ranges), then changing what is offered, then routine tuning. The exact values and the material threshold below are modelling choices. They can be tuned, learned from labels, or derived from how rarely each path changes in normal operation.

In a real network, `changed_paths` comes from the JSON Patch paths of an `NFUpdate`, or from comparing two consecutive snapshots of the same profile. The models see `log1p(diff_risk_score)` (see `risk_matrix()` below).

### Material changes

A **material change** is an NRF profile change significant enough that, if it is legitimate, **it should have been planned**: it should have an orchestrator event and, ideally, fall inside a maintenance window. "Material" says nothing about whether the change is legitimate or malicious; it only decides which changes are checked for planning.

In the code (`MATERIAL_SCORE = 3` in `NRF_features.py`), an event is material if it is:
- a **registration** (`REGISTER`), whatever it changes, because a new or re-registered profile is always significant; or
- an **update** (`UPDATE`) with `diff_risk_score` ≥ 3, i.e. one that touches at least an address, a subscriber range or an allow-list, or several lower-weight fields that add up to 3.

For material events, `orch_event_matched` and `in_change_window` check the planning and can drop to 0. For non-material events both are set to 1: routine changes need no change record.

| | Legitimate | Malicious |
|---|---|---|
| **Material** | Initial registration, autoscale, NEF go-live, rolling upgrade, DR failover and failback, NRF restart, remediation | Rogue impostor, duplicate ID, hijack, privilege widening |
| **Not material** | Routine `/load` and `/capacity` updates, pod reschedule (`/load`), certificate rotation (no changed path), slice or TAI launch (score 2) | none in the simulation |

The planning check is what separates the two columns: material and planned (orchestrated, in a window) looks legitimate, material and unplanned is suspicious. Every simulated attack that changes the NRF is material, so none escapes the check. Some legitimate changes fail it too: NRF restarts are never orchestrated and DR failovers usually happen outside maintenance windows, which is why they are benign look-alikes. Lateral edges change nothing in the NRF, so the notion does not apply to them.

### The feature table

The **Range** column gives the possible values, the value that means "nothing suspicious" (✓), and the values seen in the default dataset (`--seed 7`) with the number of rows that differ from the neutral value.

| Check | Feature | Definition | Range | Source events |
|---|---|---|---|---|
| 1 | `id_in_inventory` | 1 if the instance ID has an entry in `inventory.csv` and the hour is at or after its `known_from` hour; 0 otherwise. Checked for every hour, with or without an event. It is 0 for a rogue impostor with a new ID, and for the first 24 h of an instance with inventory lag. A reserved ID passes, because only `known_from` is checked, not `live_from` (see [Limitations](#13-limitations)). | {0, 1}; ✓ = 1<br>Default dataset: 111 rows at 0 | E1/E2 + inventory |
| 2 | `addr_in_inventory` | At each NRF event: 1 if the registered `profile_fqdn` equals the inventory FQDN **and** `profile_ip` is one of the approved IPs (primary or DR) **and** the event is at or after `known_from`; otherwise 0. Several events in an hour: the last one counts. State: carried forward until the instance's next event. | {0, 1}; ✓ = 1<br>Default dataset: 377 rows at 0 | E1/E2 + inventory |
| 3 | `cert_matches_profile` | At each NRF event: 1 if the TLS client certificate SAN (`cert_san`) equals the FQDN registered in the profile (`profile_fqdn`), else 0. Last event of the hour counts. State: carried forward until the next event. It checks that the certificate fits the profile, not that the profile is approved (that is item 2). | {0, 1}; ✓ = 1<br>Default dataset: 127 rows at 0 | E8 + E1/E2 |
| 4 | `second_source_for_id` | At each NRF event: 1 if the certificate fingerprint (`cert_fp`) **or** the source IP (`src_ip`) differs from those of the previous event of the same instance ID; the first event of an ID is never flagged. Max over the hour's events, then held for 6 hours (`SECOND_SOURCE_HOLD_H`: the event hour and the 5 following hours). Raised by duplicate IDs and hijacks, but also by certificate rotations, pod reschedules and DR failovers. | {0, 1}; ✓ = 0<br>Default dataset: 942 rows at 1 | E1/E2 + E8 |
| 5 | `orch_event_matched` | For each **material** event: 1 if `change_feed.csv` has an `orchestrator_event` for the same instance whose `ts_start` is within ±10 minutes of the event, else 0. Non-material events count as 1. Min over the hour's events, so a single unmatched material change gives 0. Neutral 1. | {0, 1}; ✓ = 1<br>Default dataset: 207 rows at 0 | E1/E2 + orchestrator |
| 5 | `in_change_window` | For each **material** event: 1 if its time falls inside a `maintenance_window` of the change feed (Tuesday and Thursday 01:00–05:00, bounds included), else 0. Non-material events count as 1. Min over the hour's events. Neutral 1. | {0, 1}; ✓ = 1<br>Default dataset: 263 rows at 0 | E1/E2 + calendar |
| 6 | `diff_risk_score` | For each event: sum of the risk weights (`FIELD_RISK`) of the paths in `changed_paths`; max over the hour's events. Weights and examples in [How `diff_risk_score` is calculated](#how-diff_risk_score-is-calculated). A score of 3 or more makes an update [material](#material-changes). | ≥ 0, no upper bound (sum of weights); ✓ = 0<br>Default dataset: {0, 0.1, 0.6, 1, 2, 4, 5, 6, 8, 10}; 1,483 rows above 0, mostly routine `/load` updates | E2 / E1 |
| 7 | `allowlist_widened` | Sum over the hour's events of `n_allowlist_added`: the number of entries added to the profile's authorisation lists (`allowedNfTypes`, `allowedNfDomains`, `allowedNssais`, `allowedOperationsPerNfType`). Each entry counts 1. | Integer ≥ 0; ✓ = 0<br>Default dataset: 0–4; 29 rows above 0 | E1/E2 |
| 8 | `ranges_added` | Sum over the hour's events of `n_ranges_added`: the number of SUPI or GPSI ranges, TAIs, DNNs or S-NSSAIs added to the profile. Raised by privilege widening and rogue impostors, and by slice launches (benign). | Integer ≥ 0; ✓ = 0<br>Default dataset: 0–3; 36 rows above 0 | E1/E2 |
| 9 | `token_sub_matches_cert` | 1 if none of the instance's access-token requests in the hour claimed an identity different from its TLS certificate (sum of `n_sub_mismatch` = 0), else 0. Neutral 1 for instances that request no tokens (pure producers such as UDR, NSSF, UPF). The normal background has a mismatch in about 0.3 % of consumer hours. | {0, 1}; ✓ = 1<br>Default dataset: 236 rows at 0 | E7 + E8 |
| 10 | `time_to_first_traffic_s` | For each registration (`REGISTER`) in the hour: seconds from registration until the first request reached the instance (`ttft_s`), set to 3600 if missing and capped at 3600 (`TTFT_CAP_S`). Min over the hour's registrations. Neutral 3600 in hours without a registration; updates have no value. Short times mean traffic was pulled at once: normal after an NRF restart (1–4 s) or a DR switch, suspicious for a new instance. | 0–3600 seconds; ✓ = 3600 (no registration)<br>Default dataset: about 1 s to 3600 s; 257 rows below 3600 | E1 + E9 |
| 10 | `new_instance_traffic_share_10m` | For each registration in the hour: `requests_10m / type_requests_10m`, the share of all requests to the NF type that this instance received in the 10 minutes after registering (denominator at least 1). Max over the hour's registrations. Neutral 0. It depends on the number of peers: an instance with one peer normally gets about 0.5. | 0–1 in practice (not clipped here; `risk_matrix()` clips it to 1); ✓ = 0<br>Default dataset: 0–0.58; 255 rows above 0 | E1 + E9 |
| 11 | `edge_is_new` | Number of the instance's rows in `sbi_calls.csv` for that hour whose call edge (`consumer_type \| service \| operation`) was never seen during the 10-day baseline by any instance, and is not approved by a change (`approved_edges` of the change feed, from `approved_from` onwards). It counts rows, one per edge and token scope, not calls and not distinct edges. | Integer ≥ 0; ✓ = 0<br>Default dataset: 0–2; 291 rows above 0 | E9 |
| 12 | `edge_policy_violation` | Number of the instance's call rows in the hour whose `(service, consumer_type)` pair is **not** in `policy_matrix.csv` and that had at least one 2xx response, i.e. a forbidden call that succeeded. Unlike item 11, it does not depend on the baseline, and it also flags feature trials missing from a stale policy matrix. | Integer ≥ 0; ✓ = 0<br>Default dataset: 0–1; 262 rows above 0 | E9 + policy |
| 13 | `token_scope_vs_call_mismatch` | Calls made with a token issued for another service (`token_scope_service ≠ service`) divided by all the instance's calls in the hour (denominator at least 1). Covers all edges, new or not. Neutral 0 for instances with no calls. | 0–1 (ratio); ✓ = 0<br>Default dataset: 0–1; 142 rows above 0 | E9 (+ E7) |
| 14 | `edge_403_ratio` | Denied calls (`n_401 + n_403`) on new edges (check 11) divided by all calls on new edges, in the hour. 0 when the instance made no calls on new edges. Despite the name it includes 401. High for probing (most calls refused), low when a forbidden call succeeds. | 0–1 (ratio); ✓ = 0<br>Default dataset: 0–1; 206 rows above 0 | E9 |

Before modelling, `risk_matrix()` turns the 16 columns into inputs where **higher always means more suspicious**: "good = 1" flags are inverted, counts are log-scaled (`log1p`), time to first traffic becomes `1 / (1 + t/60)`, and ratios stay as they are.

### All the fields of the feature table

The feature table built by `build_features()` has **22 fields**: the **16 features** listed above, plus **6 additional fields** that identify the row and carry the ground truth. The additional fields are not model inputs: `risk_matrix()` uses only the 16 features.

| Field | Kind | Content | Source |
|---|---|---|---|
| `nf_instance_id` | Key | The NF instance ID: 62 distinct IDs in the default dataset, impostor IDs included | `producer_load.csv` |
| `window_start` | Key | Start of the hourly window: 1,080 hours, 5 January to 18 February 2026 | `producer_load.csv` |
| `nf_type` | Descriptor | The instance's NF type (AMF, SMF, UDM, UDR, AUSF, PCF, NSSF, UPF, NEF) | `producer_load.csv` |
| `label` | Ground truth | 1 for an anomalous hour, 0 otherwise | `labels.csv`; 0 for hours not in `labels.csv` |
| `subtype` | Ground truth | The anomaly type, the `benign_…` subtype, or `normal` (17 values) | `labels.csv`; `normal` for hours not in `labels.csv` |
| `episode_id` | Ground truth | The anomaly episode (`EP001`…`EP110`); empty for normal and benign-change hours | `labels.csv` |

How each field is used:
- **Keys:** `nf_instance_id` and `window_start` identify the row; each pair appears once. They are used to join the tables and to split the rows by date (`split_masks()`).
- **Descriptor:** `nf_type` is kept for reading and grouping the results. It is not a model input.
- **Ground truth:** `label` trains `hist_gbm` and scores every family; `subtype` and `episode_id` give the per-type and per-episode metrics ([chapter 9](#9-evaluation-method)).

The column order is: the 2 keys, `nf_type`, the 16 features in the order of the table above, then `label`, `subtype` and `episode_id`.

**`features.csv` has the same 22 fields.** Running `python NRF_features.py --out features.csv` writes the feature table as is: checked on the default dataset, the file has 38,725 rows and the 22 columns above, in the same order. In the CSV, `episode_id` is empty in the 38,297 rows that don't belong to an episode, and `window_start` is written as text (`2026-01-05 00:00:00`). No script reads `features.csv` back: `NRF_train.py` and `NRF_test.py` rebuild the table from the raw tables.

---

## 6. Simulated anomalies and benign look-alikes

### Five anomaly types (110 episodes, 2–6 hours each)

`inject()` creates 110 attack episodes after the clean baseline. Each episode draws its type at random (`SUBTYPE_P`), starts at a random hour, lasts 2–6 hours, and is built by its own `_inj_*()` function. Attacks are never orchestrated; 25 % of rogue-impostor, duplicate-ID and privilege-widening episodes are deliberately placed inside a maintenance window to look planned. Duplicate-ID, hijack and privilege-widening episodes end with an orchestrated **remediation** that restores the profile (skipped if the episode reaches the last hour of the data); lateral edges change no profile, and rogue impostors simply disappear.

| Type | Episodes | What is attacked | NRF event | Identity looks clean? | Main traces |
|---|---|---|---|---|---|
| `rogue_impostor` | 30 | A **new** fake NF registers with priority 1 and capacity 65000 to attract traffic. Variants: noisy, stealth, and reserved (squatting a reserved inventory ID with its approved IP). | REGISTER | Sometimes (reserved variant) | Unknown ID or address, certificate mismatch, no orchestration, fast traffic grab, token mismatch, new edges |
| `duplicate_id` | 20 | A **real** NF's ID is registered again from another source | REGISTER | No | Second source for the ID, unknown address, no orchestration, high diff score |
| `hijack` | 19 | A **real** NF's address is changed by an update. Stealth variant uses the approved DR IP and a stolen certificate. | UPDATE | Sometimes (stealth) | Second source, no orchestration, outside the window |
| `privilege_widening` | 16 | A **real** producer's allow-list is widened; a forbidden consumer type then calls it successfully | UPDATE | Yes | Allow-list and range additions, then new edge + policy violation + scope mismatch on the consumer |
| `lateral_edge` | 25 | A **real** NF calls a service it should not. Enforcement-gap, probing and low-and-slow variants. | none | Yes | New edge, policy violation, denied share on new edges, token scope mismatch |

The details below describe each type and its variants. The examples are real episodes from the dataset generated with the default settings (`--seed 7`); times are in seconds, and the traffic share is the share of the NF type's requests received in the first 10 minutes after registration.

#### `rogue_impostor`: a fake NF registers

It includes two cases:

**Rogue** means an NF that isn't part of the operator's deployment: no orchestration record, not deployed by the operator, outside its control. "Rogue NF" is a common phrase in 5G security writing about the SBA. It describes the threat that the NRF's registration checks and mutual TLS are meant to stop: something unauthorised gets into the core and registers itself.

**Impostor** means it pretends to be a legitimate NF to win discovery. In the generator it:

- registers as a normal NF type (SMF, UDM, AUSF, UDR or PCF),
- sets priority = 1 and capacity = 65000 so the NRF prefers it,
- in the stealth and reserved variants, uses an operator-style FQDN (*.5gc.mnc001.mcc001.3gppnetwork.org). In the reserved variant it even squats a reserved inventory ID with its approved address.

So "rogue impostor" means an unauthorised NF that registers a new identity and passes itself off as a legitimate one.

**Common to all variants.**
- One `REGISTER` with `changed_paths` = `*new*`, no orchestrator event.
- In 60 % of cases it claims 1–3 ranges, and in 30 % it adds 1–2 allow-list entries.
- In 45 % of episodes its token requests carry an identity that differs from its certificate.
- If its type has normal consumer edges (SMF, UDM, AUSF, PCF, or AMF for the reserved variant), it copies them at low volume (about 30 calls per hour per edge); a UDR impostor has none. It sometimes also makes forbidden calls.
- It exists only for its episode (2–6 hours) and then disappears; there is no remediation.

**Variants.**

| Variant | Share | Identity | Traffic | How it is spotted |
|---|---|---|---|---|
| **Noisy** | 35 % | New random ID (e.g. `smf-eda2`), FQDN outside the operator domain (`<id>.lab.example.net`), foreign IP (`10.200–249.x.x`); certificate name matches in 30 % of cases | First request after 3–90 s, 20–60 % traffic share; forbidden calls in 65 % of episodes, about 60 per hour | Easy: unknown ID, foreign address, often a wrong certificate name, a traffic spike |
| **Stealth** | 30 % | New random ID, realistic FQDN (`<id>.5gc.mnc001.mcc001.3gppnetwork.org`), foreign IP; certificate name matches in 50 % of cases | First request after 120–900 s, 2–12 % share, similar to an autoscale (60–900 s); forbidden calls in 35 % of episodes, about 15 per hour | Its ID and address are still unknown to the inventory |
| **Reserved** | 35 % | A **reserved inventory ID** (e.g. `smf-09`) with its inventory FQDN and **approved IP**; certificate name matches in 60 % of cases. A reserved ID is squatted by at most one impostor at a time: if the drawn ID is in use during the episode's hours, the next free reserved ID is taken, or a new stealth ID if all five are in use | Same as stealth | Hardest: the ID and address are in the inventory, so the identity checks pass; mainly the missing orchestration gives it away |

- **Noisy** grabs traffic aggressively and fast, which is why its time to first traffic is short.
- **Stealth** imitates a normal new instance: a realistic name and a slow, small ramp-up.
- **Reserved** is stealth plus a stolen identity.

**Examples.**

| Episode | Variant | Registration | Result |
|---|---|---|---|
| EP004 | Noisy | `smf-eda2` registers as `smf-eda2.lab.example.net` from `10.236.85.169`, priority 1 | First request after 69 s, 25 % of the SMF traffic |
| EP074 | Noisy | `udm-4959` registers as `udm-4959.lab.example.net` from `10.241.46.197`, claiming 1 range and 2 allow-list entries | First request after 73 s, 52 % of the UDM traffic |
| EP009 | Stealth | `udr-64d8` registers as `udr-64d8.5gc.mnc001.mcc001.3gppnetwork.org` from `10.226.132.218`, certificate name `localhost`, claiming 2 ranges | First request after 544 s, 4 % share |
| EP022 | Reserved | `udm-06` (reserved, never deployed) registers from its approved IP `10.12.0.6` with a matching certificate name, claiming 1 range | First request after 813 s, 9 % share |

> Modelling note: all three variants register with priority 1 and capacity 65000. In a real network the stealth and reserved variants would therefore also attract traffic quickly; their slow ramp-up is a choice made to make them harder to detect.

#### `duplicate_id`: a real NF's ID is registered again

**What happens.** An attacker registers with the `nfInstanceId` of an existing, legitimate instance, from another machine. In 3GPP a registration with an existing ID **replaces that instance's profile** in the NRF, so consumers are sent to the attacker, while the real instance keeps sending heartbeats from its own address: the registry flips between two sources.

**How it is simulated.**
- Target: an existing AMF, SMF, UDM, AUSF, UDR or PCF.
- One `REGISTER` from a foreign IP, with a **new certificate fingerprint**, priority 1 and capacity 65000; `changed_paths` = `/ipv4Addresses;/nfServiceEndpoints`; no orchestrator event.
- The ID is already known to consumers, so traffic arrives fast: first request after 5–120 s, 10–40 % share.
- In 40 % of episodes its token requests carry a mismatched identity; in 30 % it also makes forbidden calls.
- An orchestrated remediation restores the real profile at the end.

**Sub-cases.**

| Sub-case | Episodes | Description |
|---|---|---|
| Same FQDN | 12 | Registers with the real FQDN, only the address changes |
| Look-alike FQDN | 8 | Registers a look-alike FQDN (`<id>.5gc-b.mnc001.mcc001.3gppnetwork.org`) |

In both, the certificate name matches the registered FQDN in half the cases; otherwise it is `localhost`. It is spotted mainly by `second_source_for_id` (same ID, different certificate and source), an address not in the inventory and the missing orchestration.

**Examples.**

| Episode | Sub-case | Registration | Result |
|---|---|---|---|
| EP026 | Same FQDN | `udr-01` re-registered from `10.243.170.172` with its real FQDN, certificate name `localhost` | First request after 16 s, 13 % of the UDR traffic |
| EP007 | Look-alike FQDN | `ausf-02` re-registered as `ausf-02.5gc-b.mnc001.mcc001.3gppnetwork.org` from `10.200.61.3`, certificate issued for the look-alike name | First request after 81 s, 23 % share |

#### `hijack`: a real NF's address is changed

**What happens.** Instead of registering, the attacker sends an **update** (`PATCH`) to an existing profile that changes its IP, and sometimes its FQDN. Consumers follow the profile to the new address. This needs a stolen NF credential or a compromised NF or management path.

**How it is simulated.**
- Target: an existing AMF, SMF, UDM, AUSF, UDR, PCF or NSSF.
- One `UPDATE` with `changed_paths` = `/ipv4Addresses`, or `/fqdn;/ipv4Addresses` when the FQDN also changes; no orchestrator event.
- No `REGISTER`, so no time-to-first-traffic or traffic share.
- In 30 % of episodes token identities mismatch; in 25 % it also makes forbidden calls.
- An orchestrated remediation restores the profile at the end.

**Variants.**

| Variant | Episodes | Description | How it is spotted |
|---|---|---|---|
| Foreign IP | 11 | Moves the profile to a foreign IP. In 6 of them the FQDN also changes to a look-alike (`<id>.5gc-x…`); the certificate name is `localhost` in 30 % of cases and the fingerprint new in 30 %. The certificate otherwise keeps the real FQDN, so when the FQDN changes it never matches the new profile | Unknown address, second source, no orchestration, sometimes a certificate mismatch |
| Stealth (DR IP) | 8 | Moves the profile to the instance's **approved DR IP**, keeping the real FQDN and the stolen real certificate | Hard: address and certificate checks pass; only the second source, the missing orchestration and the time outside maintenance windows remain. Its benign twin is a real DR failover, which is orchestrated |

**Examples.**

| Episode | Variant | Update |
|---|---|---|
| EP001 | Foreign IP | `amf-04`'s address changed to `10.214.190.105`, same FQDN, real certificate name |
| EP013 | Foreign IP, FQDN changed | `udr-03` changed to `udr-03.5gc-x.mnc001.mcc001.3gppnetwork.org` at `10.207.196.101` (`/fqdn;/ipv4Addresses`) |
| EP015 | Stealth (DR IP) | `smf-02` moved to its approved DR IP `10.111.0.2`, same FQDN and certificate |

#### `privilege_widening`: a producer's allow-list is widened

**What happens.** A producer's profile is changed so that an NF type that should not call it becomes allowed. The NRF then issues that type access tokens, and its calls are formally authorised. This can come from a compromised management path or a malicious change.

**How it is simulated.**
- The producer (a UDM, UDR, AUSF or PCF) sends an `UPDATE` from its **own legitimate identity**, adding 1–4 entries to `allowedNfTypes`; in 8 of the 16 episodes it also adds 1–3 SUPI ranges to its own range list (`/udmInfo/supiRanges`, `/udrInfo/supiRanges`, `/ausfInfo/supiRanges` or `/pcfInfo/supiRangeList`). No orchestrator event.
- A consumer instance of a previously forbidden type then calls one of the producer's services for the rest of the episode, 30–300 calls per hour, almost all answered 2xx (about 3 % refused: 1 % with 401, 2 % with 403); in 50 % of episodes it uses a token issued for another service.
- Both instances are labelled with the same episode: the producer's update hour and the consumer's call hours.
- An orchestrated remediation reverts the allow-list.

It is spotted by `allowlist_widened`, `ranges_added` and the missing orchestration on the producer, and by `edge_is_new`, `edge_policy_violation` and `token_scope_vs_call_mismatch` on the consumer. The independent policy matrix is essential here: the NRF now considers the calls allowed.

**Examples.**

| Episode | Producer update | Consumer calls |
|---|---|---|
| EP010 | `udm-04` adds 2 allow-list entries and 3 SUPI ranges | `pcf-01` (a PCF, not allowed on this service) makes 339 `Nudm_EventExposure` `POST /{ueIdentity}/subscriptions` calls in 2 hours, 333 answered 2xx |
| EP029 | `udm-02` adds 1 allow-list entry and 1 SUPI range | `upf-04` (a UPF) makes 971 `Nudm_EventExposure` `POST /{ueIdentity}/subscriptions` calls in 6 hours, 948 answered 2xx, with a token issued for `Nudm_SDM` |

#### `lateral_edge`: a real NF calls a service it should not

**What happens.** A legitimate NF is compromised and used to reach services outside its role, for example an AMF reading subscriber data from the UDR or creating event-exposure subscriptions to track subscribers. Nothing changes in the NRF, so only the call-edge and token features can see it.

**How it is simulated.**
- An existing AMF, SMF, PCF, UDM, AUSF or UPF calls a service its type is not allowed to call (chosen by `violating_edge()`), for 2–6 hours. No NRF event.
- In 60 % of episodes it presents a token issued for another service (its type's first normal service, or `Nudm_SDM` for a UPF); in 30 % its token requests also carry a mismatched identity.

**Variants.**

| Variant | Share | Calls | How it is spotted |
|---|---|---|---|
| **Enforcement gap** | 55 % | 30–400 per hour, mostly answered 2xx (1 % 401, 3 % 403): the access control failed | New edge, policy violation, token scope mismatch |
| **Probing** | 45 % | 20–150 per hour, about 90 % refused with 403 and 5 % with 401 | New edge, high denied share on new edges |
| **Low-and-slow** | 30 % of either | Only 3–12 calls per hour | Same signals, but at a volume that is invisible to traffic or error-rate monitoring |

**Examples.**

| Episode | Variant | Calls |
|---|---|---|
| EP049 | Enforcement gap | `upf-01` → `Nudm_UECM` `PUT /{ueId}/registrations/amf-3gpp-access`: 713 calls in 2 hours, 686 answered 2xx |
| EP055 | Probing | `smf-01` → `Nnssf_NSSelection` `GET /network-slice-information`: 729 calls in 5 hours, 641 refused with 403, token issued for `Nudm_SDM` |
| EP108 | Low-and-slow, enforcement gap | `ausf-03` → `Nnssf_NSSelection` `GET /network-slice-information`: 41 calls in 5 hours (about 8 per hour), all answered 2xx, token issued for `Nudm_UEAuthentication` |
| EP012 | Low-and-slow, probing | `ausf-01` → `Nudm_SDM` `GET /{supi}/am-data`: 16 calls in 2 hours, 14 refused with 403 |

### Benign changes generated on purpose

Each benign change is labelled in `labels.csv` with `label = 0` and the subtype below, usually for the hour of the event. The row counts are from the dataset generated with the default settings.

| Benign change | Subtype in `labels.csv` | Rows | Why it looks suspicious |
|---|---|---|---|
| Autoscale | `benign_autoscale` | 4 | A new instance registers; it is orchestrated and its traffic ramps up slowly |
| NEF go-live | `benign_nf_introduction` | 12 | NEF instances register and create new call edges, approved by the change ticket only 6 hours later (labelled for those 6 hours) |
| Inventory lag (24 h) | `benign_inventory_lag` | 45 | Unknown ID and address for a day, although the deployment is orchestrated (labelled for 24 hours) |
| Rolling upgrade | `benign_rolling_upgrade` | 44 | Re-registration, sometimes with changed supported features |
| Slice and TAI additions (slice launch) | `benign_slice_launch` | 10 | 1–3 TAIs (AMF) or slices (SMF, UDM, PCF) added to the profile, sometimes one allow-list entry |
| DR failover and failback | `benign_dr_failover` | 9 | Address change to the DR site and back, and a new source for the ID |
| NRF restart | `benign_nrf_resync` | 112 | Every NF re-registers within minutes, without orchestration, with very fast traffic |
| Certificate rotation | `benign_cert_rotation` | 15 | New certificate fingerprint for the same ID; 70 % of rotations have an orchestrator record |
| Pod reschedule | `benign_pod_reschedule` | 39 | Heartbeat from a new source IP for the same ID, without orchestration |
| Feature trial (6 h) | `benign_feature_trial` | 48 | A feature trial simulates the operator testing a new feature on one AMF or SMF for 6 hours. During the trial that NF starts calling a service it has never called before. The calls are legitimate and succeed, but the reference list of allowed call pairs, `policy_matrix.csv`, hasn't been updated for the trial. So the new call edge looks like a policy violation even though it's authorised. |
| Remediation | `benign_remediation` | 55 | Orchestrated restore of an address or allow-list right after a duplicate-ID, hijack or privilege-widening episode |
| Late orchestrator events (8 %) | none: not labelled | – | Not a separate event: noise on the change records of other planned changes. 8 % of orchestrator records in `change_feed.csv` are timestamped 12–40 minutes before the change, outside the ±10-minute window `NRF_features.py` uses to match them to NRF events. The planned change then looks unorchestrated (`orch_event_matched = 0`), like a rogue registration or a hijack. The hour keeps the label of its own change (for example `benign_rolling_upgrade`), so there is no row of its own. |

---

## 7. Repository files

| File | What it does | Splits used | Hyper-parameters |
|---|---|---|---|
| `NRF_synthetic_data.py` | Simulates 45 days of a 5G core and writes the raw tables, with injected anomalies and benign look-alikes | Not applicable: it generates the whole period. `meta.json` gives the dates the other scripts use to split it | None |
| `NRF_features.py` | Turns the raw tables into one feature row per instance-hour, and defines the model input and the time split. Used as a library by `NRF_train.py` and `NRF_test.py` | Computes the split: train (baseline + 18 days), validation (7 days), test (10 days). Does not train or score | None |
| `NRF_train.py` | Trains the six model families, tunes their hyper-parameters, freezes the alert threshold of the best trial of each family and logs everything to MLflow | **Train:** fits the models (unsupervised families on `label = 0` rows, `hist_gbm` on all rows with labels).<br>**Validation:** scores every trial, sets its threshold and computes its metrics.<br>**Test:** not used: test rows are never scored | **Yes, it searches them.** Each family's grid is tried in full (31 trials in all), and the trial with the highest validation PR-AUC (ties: episode recall) is kept |
| `NRF_test.py` | Scores the frozen best model of each family on the test period and writes the comparison report | **Test only:** scores the test rows. Train and validation rows are not scored again; the validation PR-AUC used for the gap is read from `best_models.json` | **No.** It uses the hyper-parameters and thresholds frozen by `NRF_train.py`, without refitting or retuning |

**Input data**

- **`NRF_synthetic_data.py`:** command-line options only: `--out` (default `data`), `--days` (45), `--baseline-days` (10), `--episodes` (110), `--seed` (7).
- **`NRF_features.py`:** the data folder (`--data-dir`, default `data`): the raw tables and `meta.json`.
- **`NRF_train.py`:** the data folder (`--data-dir`, default `data`). Options: `--artifacts-dir`, `--tracking-uri`, `--experiment`, `--target-fpr` (0.005), `--families` (all six).
- **`NRF_test.py`:** `artifacts/best_models.json` and the models saved by `NRF_train.py`, and the data folder (`--data-dir`, default: the one recorded at training). Options: `--artifacts-dir`, `--out-dir`, `--tracking-uri`, `--experiment`.

**Output data**

- **`NRF_synthetic_data.py`:**
  - in the `--out` folder (default `data/`): the 10 CSV tables (`inventory`, `change_feed`, `policy_matrix`, `nrf_events`, `post_register_traffic`, `token_requests`, `sbi_calls`, `producer_load`, `labels`, `episodes`) and `meta.json` (start date, days, baseline days, window size);
  - prints the label counts per subtype.
- **`NRF_features.py`:**
  - as a library: the feature table, the risk matrix and the split masks, in memory;
  - run on its own: prints the row count and the feature averages per subtype; with `--out`, it also writes the feature table to a CSV file.
- **`NRF_train.py`:**
  - `artifacts/models/<family>.joblib`: the best model of each family;
  - `artifacts/best_models.json`: best hyper-parameters, frozen thresholds, MLflow run IDs, validation metrics, data fingerprint and split dates, for each family;
  - `artifacts/validation_summary.csv`: the best trial of each family with its validation metrics;
  - in MLflow, experiment `nrf/rogue_registration_and_call_edges`: 6 family runs with 31 nested trial runs in all, and 6 registered models `nrf-<family>`.
- **`NRF_test.py`:**
  - in `results/`: `test_comparison.csv` and `.md`, `test_subtype_recall.csv`, `test_benign_fp.csv`, `pr_curves.png`, `subtype_recall.png`, `benign_fp.png`;
  - in MLflow, same experiment: a `test_comparison` run with 6 nested runs, one per family;
  - prints the results.

**Main functions and classes**

- **`NRF_synthetic_data.py`**
  - `Simulator.build_instances()`: creates the NF instances (base, autoscale, NEF, reserved) and the inventory entries.
  - `normal_traffic()`: hourly calls, tokens and load of every live instance along the normal call graph `EDGES`.
  - `normal_events()`: the benign changes (NRF restarts, upgrades, autoscale, NEF go-live, certificate rotations, slice launches, DR, pod reschedules, feature trials) with their orchestrator records.
  - `inject()`: draws the start, duration (2–6 h) and type of the 110 episodes, and calls `_inj_rogue_impostor()`, `_inj_duplicate_id()`, `_inj_hijack()`, `_inj_privilege_widening()` and `_inj_lateral_edge()`.
  - `_remediate()`: adds the fix after duplicate-ID, hijack and privilege-widening episodes.
  - `mark()`: writes the label of an instance-hour; an anomaly is never overwritten by a benign label.
  - `episode_table()`: builds `episodes.csv`, with `end_window`.
  - `run()`: runs all the steps and writes the files.
- **`NRF_features.py`**
  - `load_raw()`: reads the 10 CSV tables and `meta.json`, parsing the dates.
  - `_event_features()`: features from NRF events (inventory and certificate checks, orchestration match, `diff_risk_score`, ranges and allow-list added).
  - `_post_register_features()`: time to first traffic and traffic share after a registration.
  - `_token_features()`: token requests and rejections.
  - `_edge_features()`: new call edges and policy violations, against the baseline and the change tickets.
  - `build_features()`: joins everything on the instance-hours of `producer_load.csv`, and adds `label`, `subtype` and `episode_id` from `labels.csv`.
  - `risk_matrix()`: the 16 model-input columns, oriented so that higher means riskier.
  - `split_masks()`: train, validation and test masks by date.
- **`NRF_train.py`**
  - `RobustZ`, `IForest`, `LOF`, `HistGBM`, `RulesOnly`, `HybridRulesIForest`: the model classes, each with `fit()` and `score()`.
  - `FAMILIES`: each family's class and hyper-parameter grid; `trials()` lists the combinations.
  - `prepare()`: loads the data and builds the features, risk matrix, splits and data fingerprint.
  - `choose_threshold()`: the (1 − `target_fpr`) quantile of the validation scores of `label = 0` rows.
  - `evaluate()`, `benign_breakdown()`: the comparison metrics.
  - `ScoreModel`: the MLflow `pyfunc` wrapper of a model and its threshold.
  - `main()`: the training loop, model saving, MLflow logging and registration.
- **`NRF_test.py`**
  - `main()`: rebuilds the features, checks the data fingerprint against training, loads each model, scores the test rows with the frozen threshold, computes the metrics and the gap to validation, writes the reports and charts, and logs to MLflow.
  - `heatmap()`: draws the per-subtype charts.

---

## 8. How to run

### Install

```bash
python -m venv .venv
source .venv/bin/activate            # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r NRF_requirements.txt
```

Python 3.11 or later is recommended (tested with 3.13).

### Start MLflow

`NRF_train.py` logs by default to an MLflow server at `http://127.0.0.1:5000`. Start one in a separate terminal from the project folder:

```bash
mlflow server --backend-store-uri sqlite:///mlflow.db --port 5000
```

The same address serves the MLflow interface. Alternatively, log directly to a local database without a server with `--tracking-uri sqlite:///mlflow.db`, and view it with `mlflow ui --backend-store-uri sqlite:///mlflow.db`.

### Run the pipeline

```bash
python NRF_synthetic_data.py --out data      # 1. raw tables (seed 7, 45 days, 110 episodes)
python NRF_train.py                          # 2. 6 families, 31 trials, MLflow runs, artifacts/
python NRF_test.py                           # 3. test scores, results/, MLflow test runs
python NRF_features.py --data-dir data --out features.csv   # optional: feature averages per subtype + feature table
```

Then open `http://127.0.0.1:5000` and select the experiment `nrf/rogue_registration_and_call_edges`. Expand a family run to see its trials, filter with `tags.run_level = 'family'`, and use **Compare** to view runs side by side. The registered models appear on the **Models** page.

Useful options:

| Script | Option | Default | Purpose |
|---|---|---|---|
| `NRF_synthetic_data.py` | `--days`, `--baseline-days`, `--episodes`, `--seed` | 45, 10, 110, 7 | Size and randomness of the dataset |
| `NRF_train.py` | `--families` | all six | Train only some families |
| `NRF_train.py` | `--target-fpr` | 0.005 | False-positive rate used to freeze the alert threshold |
| `NRF_train.py` | `--data-dir`, `--artifacts-dir` | `data`, `artifacts` | Where to read the raw tables and write the models |
| `NRF_train.py` | `--tracking-uri`, `--experiment` | `http://127.0.0.1:5000`, `nrf/rogue_registration_and_call_edges` | Where and under which name to log |
| `NRF_test.py` | `--data-dir`, `--artifacts-dir`, `--out-dir` | the data folder recorded by training, `artifacts`, `results` | Where to read the data and models and write the report |
| `NRF_test.py` | `--tracking-uri`, `--experiment` | `MLFLOW_TRACKING_URI` if set, otherwise the values recorded by training in `best_models.json` | Where and under which name to log |
| `NRF_features.py` | `--data-dir`, `--out` | `data`, none | Raw tables to read; optional CSV path for the feature table |

Run the three steps in order from the project folder: the scripts use relative paths (`data/`, `artifacts/`, `results/`). If you regenerate the data, retrain before testing; `NRF_test.py` warns when the data fingerprint differs from the one used for training.

---

## 9. Evaluation method

This chapter describes how the data is split in time, how each model family is trained and scored, how the alert threshold is frozen, and which metrics are used to compare the families. The families themselves are described in [chapter 10](#10-model-families). The same procedure, and the same metrics, are applied to every family, so their results can be compared directly.

### Unit of evaluation: the instance-hour

- **One row per NF instance per hour:** 38,725 rows in the default dataset. The rows are the instance-hours of `producer_load.csv`, so every live instance is scored every hour, with or without an event.
- **Model input:** the 16-column risk matrix built by `risk_matrix()` in `NRF_features.py` from the 16 features ([chapter 5](#5-the-16-features)). Every column is oriented so that a larger value means more suspicious: flags are inverted, counts are log-scaled, and time to first traffic is mapped to 1/(1 + t/60).
- **Ground truth:** `label`, `subtype` and `episode_id` from `labels.csv` ([chapter 4](#labelscsv)). Hours missing from `labels.csv` get `label = 0` and `subtype = normal`. The labels are used only to train `hist_gbm` and to score the models, never as an input.
- **Output of every model:** one anomaly score per row. A higher score means more suspicious. An alert is raised when the score is strictly above the family's frozen threshold.

### Train, validation and test split

The split is **by time, never random**, computed by `split_masks()` in `NRF_features.py` from `meta.json`:

1. The first `baseline_days` (10) are the clean baseline. They contain no anomaly episode.
2. The remaining 35 days are divided with `SPLIT_FRACTIONS = (0.5, 0.2)`: the first 50 % (rounded to whole days) go to training after the baseline, the next 20 % to validation, and the rest to test.
3. Training is the baseline plus that first half: 10 + 18 = 28 days. Validation is the next 7 days, and test the last 10 days.

| Split | Period | Days | Rows | Anomalous rows (`label = 1`) | Episodes | Benign-change rows | Plain normal rows | Used for |
|---|---|---|---|---|---|---|---|---|
| Train | 5 Jan – 1 Feb 2026 (includes the clean baseline, 5–14 Jan) | 28 | 23,114 | 239 | 60 | 172 | 22,703 | Fitting the models |
| Validation | 2–8 Feb 2026 | 7 | 6,156 | 83 | 23 | 69 | 6,004 | Choosing the hyper-parameters and freezing the alert threshold |
| Test | 9–18 Feb 2026 | 10 | 9,455 | 106 | 27 | 152 | 9,197 | Final scoring and comparison, used once |

Why a time split:
- **No leakage between hours of the same episode.** With a random split, some hours of an episode would be in training and the others in test, and the models would recognise them. In the default dataset no episode crosses a split boundary: 60 + 23 + 27 = 110 episodes.
- **It reproduces real use.** A detector is trained on the past and run on the future, with a network that keeps changing: new instances, new edges, the NEF go-live.
- **Validation and test stay separate.** Validation is used for every choice (best trial, threshold), so its scores are optimistic. Test is never used for a choice, so its scores estimate performance on new data.

The **clean baseline** has a second role, in feature building: the call edges seen during the baseline define the "known" edges. A later edge is new (`edge_is_new`) unless it was seen in the baseline or approved by a change ticket whose `approved_from` has passed.

### How every family is trained and scored

`NRF_train.py` runs the same loop for every family:

1. **Prepare the data:** `prepare()` loads the raw tables, builds the features and the risk matrix, computes the split and a data fingerprint (`data_digest`) of the rows and inputs.
   - *Scope of the fingerprint:* a 12-character MD5 code of the row keys (instance, hour) and of the 16 model inputs of the whole dataset, all three splits together. It doesn't check that train and test are separate (the time split does that): it checks that both scripts split **the same dataset**. `NRF_train.py` saves it in `best_models.json` and tags every MLflow run with it (`data_snapshot_id`). `NRF_test.py` recomputes it and warns if it differs, for example when the data was regenerated with another seed or other dates, or the feature code changed since training; the test period would then no longer be the one the models were tuned for. Labels are not part of it, so a change of labels alone is not detected.
2. **Build the training set** for the family:
   - **Unsupervised families** (`robust_z`, `isolation_forest`, `lof`, `hybrid_rules_iforest`) are fitted only on training rows with `label = 0`: 22,875 rows, plain normal **and** benign-change hours. They are not told which is which, so the benign changes in training teach them what legitimate changes look like.
   - **The supervised family** (`hist_gbm`) is fitted on all 23,114 training rows with their labels (239 positives), with balanced class weights.
   - **`rules_only`** learns nothing: its weights are fixed.
3. **Run every trial** of the family's hyper-parameter grid (31 trials in all), each as a nested MLflow run:
   1. fit the model on the training set,
   2. score every validation row,
   3. set the trial's alert threshold from the validation negatives (see below),
   4. compute all the metrics on validation, and log them with the fit time and the inference time.
4. **Pick the best trial:** highest validation PR-AUC; ties are broken by validation episode recall.
5. **Freeze and save the best trial:** the model goes to `artifacts/models/<family>.joblib`. It is also logged as an MLflow `pyfunc` model (`ScoreModel`, which keeps the threshold) and registered as `nrf-<family>`. Its hyper-parameters, threshold and validation metrics go to `artifacts/best_models.json`.

How each family is fitted and how it scores a row:

| Family | Fitted on | What is learned | Score of a row (higher = more suspicious) |
|---|---|---|---|
| `robust_z` | 22,875 training rows with `label = 0` | Median and MAD of each column | For each column, z = (x − median) / max(1.4826 × MAD, `eps`), clipped to [0, `zmax`], so only "riskier than usual" counts. Then the sum or the max of the 16 values (`agg`). For a 0/1 flag the MAD is 0, so one raised flag gives z = 1/`eps` |
| `isolation_forest` | 22,875 training rows with `label = 0` | A forest of random trees (`n_estimators`, `max_samples`, `max_features`) | Minus scikit-learn's `score_samples`: rows isolated in few splits score high |
| `lof` | 12,000 rows drawn at random (seed 0) from the 22,875 training rows with `label = 0`, to keep it fast | The rows and their local densities (`n_neighbors`) | Minus `score_samples` of Local Outlier Factor in novelty mode: a row in a sparser region than its neighbours scores high |
| `hist_gbm` | All 23,114 training rows, with labels (239 positives), balanced class weights | Gradient-boosted trees (`learning_rate`, `max_leaf_nodes`, 200 iterations) | Predicted probability that the row is an anomaly |
| `rules_only` | Nothing | Nothing: fixed weights (`strict` or `balanced` profile) | Weighted sum of the 16 risk columns |
| `hybrid_rules_iforest` | Isolation Forest part: 22,875 training rows with `label = 0` | An Isolation Forest (300 trees) and the distribution of its scores on the training rows | `strict` rules score + `alpha` × the row's Isolation Forest percentile among the training rows (0 to 1). The rules decide most of the score; the forest orders what the rules don't separate |

All random parts use seed 0, so a rerun on the same data gives the same models.

### Alert threshold

Every trial gets its own threshold, chosen on validation:

- **Rule:** the (1 − `target_fpr`) quantile of the trial's scores on validation rows with `label = 0`. With the default `--target-fpr 0.005`, only 0.5 % of the 6,073 validation negative hours score above it, about 30 hours in 7 days.
- **Negatives include benign changes:** plain normal and benign-change hours count the same, so the threshold also reflects how often the hard negatives look suspicious.
- **Anomalies don't move it:** only `label = 0` rows are used, so the threshold doesn't depend on how many attacks happen to fall in validation.
- **Frozen for test:** `NRF_test.py` reuses the best trial's threshold as is. The test false-positive rate can therefore differ from 0.5 %, which shows how stable the threshold is.
- **Ties:** an alert needs a score strictly above the threshold. Families with few distinct score values, like `rules_only`, can have many rows exactly at the threshold, and then alert on fewer than 0.5 % of the negatives.

### Test scoring

`NRF_test.py` runs once after training:

1. It reads `artifacts/best_models.json`, rebuilds the features from the raw tables, and checks the data fingerprint. If the data differs from the data used for training, it warns that the results can't be trusted.
2. For each family it loads the saved best model, scores the 9,455 test rows, and applies the frozen threshold. Nothing is refitted or re-tuned.
3. It computes the same metrics as on validation, plus the gap between test and validation PR-AUC and the alert share for each benign subtype.
4. It writes the reports in `results/` and logs a `test_comparison` MLflow run with one nested run per family.

### Metrics used to compare the models

All metrics are computed by `evaluate()` and `benign_breakdown()` in `NRF_train.py`, with the same code for validation and test. They are logged in MLflow with the prefix `val_` (trial runs), `best_val_` (family runs) or `test_` (test runs).

Notation for one split and one model: *P* = anomalous rows (`label = 1`), *N* = rows with `label = 0` (normal and benign-change hours), *B* = benign-change rows (a subset of *N*), *TP* = alerted rows in *P*, *FP* = alerted rows in *N*, *days* = hours in the split / 24 (7 for validation, 10 for test).

| Metric | Level | Needs the threshold? | Definition | How to read it |
|---|---|---|---|---|
| `pr_auc` | Instance-hour | No | Average precision over all thresholds (scikit-learn `average_precision_score`): the area under the precision–recall curve | **Main ranking metric**, used to pick the best trial. 1 is perfect; a random score gets about the share of anomalous rows (≈ 0.01). Suited to rare anomalies |
| `roc_auc` | Instance-hour | No | Area under the ROC curve: probability that a random anomalous row scores above a random negative row | Looks high (> 0.9) for almost every family, because negatives dominate; it separates the families poorly |
| `recall_at_fpr` | Instance-hour | Yes | *TP* / *P* | Share of anomalous hours alerted at the frozen threshold |
| `precision` | Instance-hour | Yes | *TP* / (*TP* + *FP*) | Share of alerts that are real anomalies: how much of the analysts' work is useful |
| `fpr` | Instance-hour | Yes | *FP* / *N* | Share of negative hours alerted. On validation it is close to `target_fpr` by construction; on test it shows how well the threshold holds |
| `f1` | Instance-hour | Yes | 2 × precision × recall / (precision + recall) | One number balancing precision and recall |
| `alerts_per_day` | Workload | Yes | (*TP* + *FP*) / *days* | Alerts an analyst would receive per day, real or false |
| `fp_per_day_benign` | Hard negatives | Yes | Alerted rows in *B* / *days* | False alarms per day caused by planned changes (upgrades, NRF restarts, feature trials…) |
| `benign_fpr` | Hard negatives | Yes | Alerted rows in *B* / *B* | Share of benign-change hours alerted: how often legitimate changes are mistaken for attacks |
| `episode_recall` | Episode | Yes | Share of the split's episodes with at least one alerted anomalous hour | Share of attacks caught at least once. An attack counts as detected even if only one of its hours is alerted |
| `mttd_h` | Episode | Yes | Mean, over detected episodes, of (first alerted hour − first anomalous hour), in hours | Mean time to detect. 0 means the alert came in the episode's first hour. Hourly resolution; missed episodes are not counted |
| `ep_recall_<subtype>` | Episode, per anomaly type | Yes | `episode_recall` computed separately for each of the five anomaly types | Which attacks a family catches and which it misses |
| `benign_fp_<subtype>` (`test_benign_fp_<subtype>` in MLflow) | Hard negatives, per benign subtype | Yes | Alerted rows of that benign subtype / rows of that subtype | Which planned changes cause the false alarms. Lower is better |
| `threshold` (`val_threshold`, `frozen_threshold`) | Model | – | The alert threshold of the trial, frozen from validation | Comparable only within a family, since each family has its own score scale |
| `gap_pr_auc` (`gap_pr_auc_test_minus_val`) | Test only | No | Test PR-AUC − validation PR-AUC | Large negative gap: the model or its selection fitted validation too closely, or test contains situations validation did not |
| `fit_seconds` | Cost | – | Time to fit the trial, in seconds | Training cost |
| `infer_ms_per_1k` | Cost | – | Time to score 1,000 rows, in milliseconds | Scoring cost in production |

How the metrics are used:
- **Selection** (validation): PR-AUC, with episode recall to break ties.
- **Comparison** (test, `results/test_comparison.csv` and `.md`): all headline metrics side by side, sorted by PR-AUC, plus the gap to validation.
- **Detail** (test): episode recall per anomaly type (`test_subtype_recall.csv`, `subtype_recall.png`), alert share per benign subtype (`test_benign_fp.csv`, `benign_fp.png`), and the precision–recall curves (`pr_curves.png`).

Episode-level metrics come from the `episode_id` column of `labels.csv`, carried into the feature table. `episodes.csv` is not used.

---

## 10. Model families

Every family implements `fit(X)` and `score(X)` on the 16-column risk matrix; a higher score means more suspicious. How each one is fitted, scored and selected is described in [chapter 9](#9-evaluation-method).

| Family | Approach | Trained on | Hyper-parameters tried | Role |
|---|---|---|---|---|
| `robust_z` | Per-feature median and MAD, one-sided z-score (only "riskier than usual" counts), summed or max-ed. `eps` is a scale floor so rare 0/1 flags count as 1/eps. | normal rows | `eps` {0.1, 0.25, 0.5} × `zmax` {4, 8} × `agg` {sum, max} (12) | **Baseline** |
| `isolation_forest` | Random trees isolate unusual rows in few splits | normal rows | trees {200, 500} × samples {256, 1024} × features {0.6, 1.0} (8) | Standard unsupervised detector |
| `lof` | Local Outlier Factor (novelty mode): density compared with neighbours | ≤ 12,000 sampled normal rows | neighbours {10, 30, 60} (3) | Density-based alternative |
| `hist_gbm` | Supervised gradient-boosted trees, balanced class weights | all training rows with labels | learning rate {0.05, 0.1} × leaves {15, 31} (4) | Potential when labels exist |
| `rules_only` | Fixed weighted sum of identity and policy checks (`strict` or `balanced` weights) | nothing | profile {strict, balanced} (2) | **Must-beat** expert reference |
| `hybrid_rules_iforest` | Strict rules + `alpha` × Isolation Forest percentile rank | normal rows (IF part) | `alpha` {2, 5}, 300 trees (2) | Rules for hard checks, ML for ranking |

**Normal rows** means training rows with `label = 0`: plain normal hours *and* benign-change hours, since the unsupervised families are not told which is which.

The mix covers statistics, unsupervised trees, density, supervised learning, expert rules and a hybrid. The data is mostly rare 0/1 flags with about 1 % anomalous rows, which favours rules and trees over distance-based methods. Each family is wrapped as an MLflow `pyfunc` model (`ScoreModel`) and registered as `nrf-<family>`.

---

## 11. Results

> **To be refreshed.** The tables and comments in this section come from the dataset generated before the fix to `add_calls()` in `NRF_synthetic_data.py` (401, 403 and 5xx responses are now drawn one after another, so they can no longer add up to more than `n_calls`). The fix changes the random draws, so the default dataset is different. Rerun `NRF_train.py` and `NRF_test.py` and replace the figures below. In the new data the test period has 27 episodes (5 hijacks) and still contains the two NRF restarts (79 benign hours), while validation has none.

Seed 7, default settings. Thresholds were frozen on validation.

### Validation (best trial per family)

| Family | PR-AUC | Recall @ FPR | Episode recall | Alerts / day | Benign FP / day |
|---|---|---|---|---|---|
| hybrid_rules_iforest | **0.810** | 0.796 | 0.864 | 15.3 | 3.6 |
| robust_z | 0.789 | 0.767 | 1.000 | 13.6 | 2.3 |
| hist_gbm | 0.745 | 0.612 | 0.818 | 9.0 | 0.0 |
| rules_only | 0.709 | 0.709 | 0.909 | 14.6 | 4.1 |
| isolation_forest | 0.612 | 0.689 | 1.000 | 14.6 | 4.3 |
| lof | 0.464 | 0.350 | 0.409 | 8.3 | 3.1 |

### Test

| Family | PR-AUC | ROC-AUC | Recall @ FPR | Precision | F1 | Alerts / day | Benign FP / day | Episode recall | MTTD (h) | Gap vs val |
|---|---|---|---|---|---|---|---|---|---|---|
| hybrid_rules_iforest | **0.853** | 0.992 | 0.829 | 0.736 | 0.780 | 12.5 | 3.2 | 0.857 | 0.04 | +0.043 |
| hist_gbm | 0.808 | 0.991 | 0.694 | **1.000** | **0.819** | 7.7 | **0.0** | 0.714 | 0.10 | +0.063 |
| rules_only | 0.766 | 0.988 | 0.757 | 0.689 | 0.721 | 12.2 | 3.7 | 0.929 | 0.04 | +0.057 |
| robust_z | 0.683 | 0.988 | 0.847 | 0.475 | 0.608 | 19.8 | 10.4 | 1.000 | 0.00 | −0.106 |
| lof | 0.573 | 0.934 | 0.423 | 0.662 | 0.516 | 7.1 | 2.4 | 0.536 | 1.07 | +0.109 |
| isolation_forest | 0.386 | 0.981 | 0.766 | 0.423 | 0.545 | 20.1 | 11.3 | 1.000 | 0.04 | −0.226 |

### Test episode recall per anomaly type

| Family | duplicate_id | hijack | lateral_edge | privilege_widening | rogue_impostor |
|---|---|---|---|---|---|
| hybrid_rules_iforest | 1.00 | 0.40 | 1.00 | 1.00 | 0.89 |
| hist_gbm | 1.00 | 0.40 | 0.80 | 1.00 | 0.56 |
| rules_only | 1.00 | 1.00 | 0.60 | 1.00 | 1.00 |
| robust_z | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| lof | 0.83 | 0.40 | 0.20 | 0.00 | 0.78 |
| isolation_forest | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |

### Test share of benign-change hours alerted (lower is better)

| Family | autoscale | cert rotation | inventory lag | DR failover | feature trial | NRF restart | pod reschedule | remediation | rolling upgrade |
|---|---|---|---|---|---|---|---|---|---|
| hybrid_rules_iforest | 0.33 | 0.00 | 1.00 | 0.00 | 0.55 | 0.01 | 0.00 | 0.07 | 0.00 |
| hist_gbm | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| rules_only | 0.33 | 0.00 | 1.00 | 1.00 | 0.09 | 0.04 | 0.00 | 0.50 | 0.00 |
| robust_z | 0.33 | 0.00 | 0.09 | 1.00 | 0.55 | 1.00 | 0.00 | 0.71 | 0.50 |
| lof | 0.00 | 0.00 | 1.00 | 0.00 | 0.00 | 0.01 | 0.00 | 0.00 | 0.00 |
| isolation_forest | 0.67 | 0.00 | 0.00 | 1.00 | 1.00 | 1.00 | 0.00 | 0.93 | 0.75 |

### Reading the results

- **The hybrid is the best overall choice.** It ranks first on validation, where the choice is made, and stays first on test with a small gap (+0.04). It produces about 12.5 alerts per day, 74 % of them real, catches 86 % of the attacks, almost always in the first hour. Nearly all its false alarms are benign-change hours, mainly **inventory lag** (100 %) and **feature trials** (55 %).
- **Its weak spot is the hijack** (2 of 5 caught). A stealth hijack only raises "second source", "no orchestration" and "outside the window", which have low weights in the strict rules and stay under the hybrid's threshold. `rules_only` catches all of them, so the signal exists.
- **HistGBM is the quietest**: zero false alarms and precision 1.0, because it learned from labels that NRF restarts and DR failovers are normal. It misses stealthy variants (56 % of impostors, 40 % of hijacks): it recognises what it has seen.
- **RobustZ and Isolation Forest catch every attack but alert on every NRF restart.** Their thresholds were frozen on a validation week **without any NRF restart**, while the test period contains two (79 benign hours). That explains their negative gaps (−0.11 and −0.23) and their 10–11 benign false alarms per day: they find "rare", not "malicious".
- **LOF** is not suited to these mostly-binary features: it misses about half the attacks and every privilege widening.
- **ROC-AUC is uninformative here** (0.93–0.99 for every family); PR-AUC and the threshold-based metrics separate the families.
- **Small numbers:** the test period has 28 episodes (5 hijacks), so per-type recall moves in steps of 20 percentage points. Differences between close families should be confirmed on several seeds.

---

## 12. Conclusions

1. **The 16 features separate the five anomaly types from normal traffic**, and the registry view (identity, orchestration, profile diff) and the graph view (new edges, policy violations, token misuse) complement each other: identity checks catch impostors and duplicates, call-edge features catch lateral movement and privilege abuse that leave the registry untouched.
2. **Domain knowledge beats pure anomaly detection.** Families that use rules or labels (hybrid, rules, HistGBM) tell rare-but-benign from rare-and-malicious; pure detectors (RobustZ, Isolation Forest, LOF) alert on every rare legitimate event, such as an NRF restart.
3. **The recommended design is a hybrid**: hard identity and policy rules for the clear-cut checks, with ML ranking the rest. With labels, a supervised model adds a high-precision tier.
4. **Change-control data is essential.** Orchestrator events, the maintenance calendar, an up-to-date resource inventory and an independent policy matrix are what turn "something changed" into "something unauthorised changed". Most of the remaining false alarms come from gaps in these sources (inventory lag, stale policy).
5. **One validation period is not enough.** The event mix differs between weeks (no NRF restart in validation, two in test), so model selection should use several time folds or several datasets.

---

## 13. Limitations

- **Synthetic data.** All rates, probabilities and weights are assumptions; the generator tests the pipeline logic, not real-network performance.
- **Hourly roll-ups.** Calls, tokens and load are hourly aggregates; detection time cannot be finer than one hour, and short attacks are diluted (for example the token-scope mismatch ratio).
- **Tables are linked but not fully reconciled.** Normal traffic does not react to NRF events (a hijack does not move the legitimate instance's traffic), the post-registration share is drawn independently of the call tables, and producer load is not the sum of consumer calls.
- **The policy matrix equals the normal traffic by construction** (both come from `EDGES`), except where it is deliberately stale (feature trials).
- **Probing lateral edges keep about 5 % of 2xx responses** because the denial rates do not sum to 100 %, so they can also trigger the policy-violation feature.
- **Features keyed by instance ID**: when an attacker reuses a real ID, its activity is merged with the legitimate instance's row.
- **`id_in_inventory` checks `known_from` only**: a reserved but never-deployed ID (empty `live_from`) passes; also checking that `live_from` is set and not later than the event would catch the reserved-ID impostor.
- **The raw traffic share depends on the number of peers** of each NF type (an NSSF restart scores 0.5, a UDM duplicate 0.37).
- **Single seed, single time split**, and the random seed is not recorded in `meta.json`.

---

## 14. Next steps

**Improve the hybrid**
- Make the identity rules **orchestration-aware**: an unknown ID or address counts much less when the registration matched an orchestrator event (removes most inventory-lag false alarms).
- Add a dedicated **hijack rule**: "second source **and** no orchestration" with a higher weight.
- Replace the raw traffic share with **`share_vs_fair = share × number of registered instances of the type`**.
- Check `live_from` as well as `known_from` in `id_in_inventory`: activity from an instance whose `live_from` is empty or still in the future is suspicious.

**Make the evaluation robust**
- Run the pipeline on **5–10 seeds** and report mean ± spread.
- Add **rolling time-based folds** and bootstrap confidence intervals per episode.
- Retrain the chosen models on train + validation before deployment.
- Record the seed in `meta.json`; fix the probing 2xx rate in the generator.

**Extend the models and features**
- Add **lag features** (rolling maximum over 6 h and 24 h per instance) to Isolation Forest and HistGBM, then a small **GRU autoencoder** on 12-hour per-instance sequences (past only), and compare.
- Add ECOD / HBOS and logistic regression as cheap extra baselines.
- Add features from the events not yet used: **E6** discovery sweeps, **E4/E5** subscriptions and callbacks pointing outside the domain, **E3** deregistration loops.
- Use a longer post-registration window (60 min) to catch slow-ramping impostors.

**Move towards production**
- Replace `NRF_synthetic_data.py` with an ingestion pipeline that fills the same raw tables from NRF, TLS, SCP, resource inventory and orchestrator sources; only `load_raw()` needs to change.
- Build the instance-hour universe from the union of NRF registry, SCP logs and inventory.
- Tiered alerting: supervised model for high-severity alerts, hybrid for the analyst queue; feed analyst verdicts back as labels.
- Serve the registered `nrf-<family>` models from the MLflow Model Registry.

---

## 15. References

- 3GPP TS 23.501: System architecture for the 5G System (SBA, NF services, SCP and indirect communication, Annex E)
- 3GPP TS 23.502: Procedures for the 5G System (NF services and their known consumers)
- 3GPP TS 29.500: 5G System; Technical realization of Service Based Architecture
- 3GPP TS 29.510: Network function repository services (NFManagement, NFDiscovery, AccessToken)
- 3GPP TS 33.501: Security architecture and procedures for 5G System (mutual TLS, OAuth 2.0 authorisation)
- 3GPP TS 29.244: PFCP (N4), for the SMF–UPF interface
- 3GPP TS 28.622: Generic Network Resource Model (NRM)
- 3GPP TS 28.541: 5G Network Resource Model (NRM), including the 5GC network functions
- 3GPP TS 28.532: Management services, including the provisioning management service
- TM Forum TMF639: Resource Inventory Management API
- MLflow documentation: https://mlflow.org/docs/latest/
