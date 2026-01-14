# Project Glossary & Network Topology

To ensure clarity, this document defines the shared vocabulary and visualizes the network architecture.

## 1. Network Topology Diagram

The architecture follows the standard **Cobalt Strike External C2** specification.

-   **Staged**: A small "Stager" shellcode runs first, downloads the full Unified Beacon from the Controller (via Cloud), and executes it in memory.
-   **Stageless**: The full Unified Beacon binary is executed directly on the host.

```mermaid
graph TD
    %% Zones defined with IDs to ensure rendering compatibility
    
    %% 1. Operator on VPN
    subgraph Operator_Zone ["Zone 1: Operator Network"]
        Client["CS Client (GUI)"]
    end

    %% 2. C2 Infrastructure (The "Box")
    subgraph Infra_Zone ["Zone 2: C2 Infrastructure (VPS)"]
        direction TB
        TS["CS Team Server"]
        UC["Unified Controller (Python)"]
        
        TS <-->|"Localhost (ExC2 Proto)"| UC
    end

    %% 3. Cloud Redirectors
    subgraph Cloud_Zone ["Zone 3: Cloud / Internet"]
        GH["GitHub API"]
        O365["O365 Graph API"]
    end

    %% 4. Victim Network
    subgraph Victim_Zone ["Zone 4: Victim Network"]
        Target["Compromised Host"]
        
        %% Flow 1: Staged Loading
        subgraph Staged_Flow ["Option A: Staged Loading"]
            Stager["Stager Shellcode"]
            Stager_Mem["Allocated Memory"]
        end

        %% Flow 2: Stageless Execution
        subgraph Stageless_Flow ["Option B: Stageless Execution"]
            Full_Bin["Unified Beacon (.EXE / .DLL)"]
        end
        
        %% The active payload
        Active_Beacon["Running Unified Beacon"]
    end

    %% VPN Connection
    Client <-->|"VPN Tunnel (Tasking)"| TS

    %% Controller to Cloud
    UC <-->|"HTTPS (API Requests)"| GH
    UC <-->|"HTTPS (API Requests)"| O365

    %% Cloud to Beacon
    GH <-->|"C2 Traffic (Tasks/Output)"| Active_Beacon
    O365 <-->|"C2 Traffic (Failover)"| Active_Beacon

    %% Staging Logic
    Stager -.->|"1. Download Stage"| GH
    GH -.->|"2. Return Unified Beacon (Shellcode)"| Stager
    Stager -->|"3. Reflective Load"| Stager_Mem
    Stager_Mem -->|"4. Execute"| Active_Beacon
    
    Full_Bin -->|"Direct Execution"| Active_Beacon

    %% Styling
    style Client fill:#fff,stroke:#333,color:#000
    style TS fill:#f9f,stroke:#333,color:#000
    style UC fill:#bbf,stroke:#333,color:#000
    style Active_Beacon fill:#bfb,stroke:#333,color:#000
```

---

## 2. Shared Vocabulary

### Infrastructure Components

**Team Server (TS)**
The core Cobalt Strike server. It manages the cryptographic keys, listeners, and beacon sessions. It provides the "External C2" interface (default port 2222) which the Controller connects to.

**Unified Controller**
The custom Python application running on the attacker's side.
-   **Role**: Translator / Bridge.
-   **Protocol**: Speaks "External C2 Protocol" (custom binary format) to the Team Server, and legitimate HTTPS API calls to Microsoft/GitHub.
-   **Responsibility**: Polling the cloud providers, fetching new tasks from TS, and posting them to the cloud.

### Victim Components

**Unified Beacon (The Implant)**
The custom C/C++ payload (Artifact).
-   **Role**: The actual Remote Access Trojan (RAT).
-   **Behavior**: It does NOT talk to the Team Server directly. It only talks to GitHub or O365. It mimics the "Beacon" behavior expected by Cobalt Strike.
-   **Stageless**: The full artifact (`.exe`, `.dll`) containing all logic.
-   **Staged**: A tiny piece of shellcode that fetches the Unified Beacon from the cloud and runs it.

**Channels**
-   **Primary (GitHub)**: Uses Repository Comments/Files to transport data.
-   **Failover (O365)**: Uses Outlook Drafts to transport data if GitHub is blocked.

