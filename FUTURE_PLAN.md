# Unified External C2 & BOF Integration Plan

## Goal Description
Create a unified Command and Control suite that integrates both GitHub and Office 365 channels into a single Beacon and Controller. The system will support automatic failover (GitHub → O365) and manual channel switching. Additionally, a Cobalt Strike Beacon Object File (BOF) will be developed to allow operators to control these settings (switch channels, update tokens) directly from a standard Cobalt Strike beacon session.

## User Review Required
> [!IMPORTANT]
> **Architecture Topology**:
> - **Attacker Infrastructure**: Cobalt Strike TeamServer AND Unified Controller run here (co-located).
> - **Victim Machine**: Unified Beacon runs here. The BOF also runs here (injected into a separate CS Beacon process) to provide local control via IPC.

## Proposed Changes

### 1. Unified Beacon (`unified_beacon.c`)
- **Structure**:
    - Modular design: `channel_github.c`, `channel_o365.c`, `transport_manager.c`.
    - **Control Listener**: A separate thread listening on a specific Named Pipe (e.g., `\\.\pipe\exc2_control`) for IPC commands.
- **Logic**:
    - **State Machine**: `STATE_GITHUB` (Primary) -> `STATE_O365` (Failover).
    - **Failover**: If `github_read` fails X times consecutive, switch state to `STATE_O365`.
    - **Command Interception**: Inspects incoming C2 tasks for special commands (e.g., `!switch o365`).
    - **Shared Config**: Struct containing tokens for both services.

### 2. Unified Controller (`unified_controller.py`)
- **Location**: Runs on the **TeamServer**.
- **Features**:
    - Manages multiple channels (GitHub/O365).
    - Polling Loop: Checks all enabled channels or follows session state.
    - CLI Interface: Accepts input for manual control if needed.

### 3. Cobalt Strike BOF (`exc2_control.c`)
- **Location**: Runs on the **Victim Machine** (Target), executed via `inline-execute` from a standard Beacon (e.g., SMB/TCP).
- **Purpose**: Local "Out-of-Band" management. If the External C2 channel is blocked, use another Beacon (lateral movement/persistence) to reconfigure the External C2 Beacon.
- **Functionality**:
    - Connects to the External C2 Beacon's Control Pipe.
    - Sends binary structs to trigger actions:
        - `CMD_STATUS`: Get current channel/health.
        - `CMD_SWITCH`: Force channel switch (GitHub <-> O365).
        - `CMD_UPDATE_TOKEN`: Update burned credentials.

## Architecture Diagram
```mermaid
graph TD
    subgraph "Attacker Infrastructure"
        TS[CS Team Server]
        UC[Unified Controller]
        TS <--> UC
    end

    subgraph "Internet / Cloud"
        GH[GitHub]
        O365[Office 365]
        UC <--> GH
        UC <--> O365
    end

    subgraph "Victim Network"
        UB[Unified Beacon]
        SMB[SMB Beacon]
        
        GH <--> UB
        O365 <--> UB
        
        Operator -->|Task BOF| SMB
        SMB -->|BOF (Named Pipe)| UB
    end
```

## Detailed Implementation Steps

### Phase 1: Unified Beacon Core
1.  Refactor `github_beacon.c` and `o365_beacon.c` into modules.
2.  Implement `transport_interface` (read, write, auth).
3.  Implement the Failover Loop.
4.  Implement Control Pipe Listener (threaded).

### Phase 2: Unified Controller
1.  Refactor Python scripts into classes.
2.  Implement the polling manager.

### Phase 3: BOF & Control Interface
1.  Develop `exc2_control.c` BOF.
2.  Implement `BeaconPrintf` output for operator feedback.

## Verification Plan
1.  **Topology Check**: Ensure Controller runs on TS, Beacon on Victim.
2.  **Failover Test**: Block GitHub on Victim. Verify Beacon switches to O365.
3.  **BOF Test**: From a separate Beacon on Victim, run `inline-execute exc2_switch o365`. Verify Unified Beacon switches channel immediately.
