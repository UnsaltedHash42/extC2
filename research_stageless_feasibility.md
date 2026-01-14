# Stageless Beacon over External C2: Research & Implementation Plan

## Executive Summary
**Verdict:** **FEASIBLE**.

Running a stageless beacon with the current External C2 setup is entirely possible. While the Cobalt Strike External C2 specification defines a staging process (handshake -> download stage -> execute), the Team Server (TS) does not cryptographically bind the session to the act of downloading the stage. 

We can "pre-stage" the beacon by embedding the payload directly into the client loader. We simply need to modify the Controller to perform a "Dummy Handshake" to satisfy the Team Server's state machine, while the Client skips the download and executes the embedded payload immediately.

## Traffic Analysis & Protocol Mechanics

### Current Flow (Staged)
1.  **Controller** connects to TS.
2.  **Controller** sends: `arch=x64`, `pipename=...`, `block=100`, `go`.
3.  **TS** sends: `[STAGE_DATA]` (Beacon Reflective DLL).
4.  **Controller** relays `[STAGE_DATA]` to **Client** via GitHub.
5.  **Client** executes `[STAGE_DATA]`.
6.  **Client** connects to pipe and sends `[METADATA]`.
7.  **Controller** relays `[METADATA]` to **TS**.
8.  **TS** registers session.

### Proposed Flow (Stageless)
1.  **Client** starts. It already contains `[STAGE_DATA]`.
2.  **Client** executes embedded `[STAGE_DATA]` immediately.
3.  **Client** connects to pipe and sends `[METADATA]`.
4.  **Controller** receives `[METADATA]` from Client.
5.  **Controller** connects to TS (detects new session).
6.  **Controller** sends: `arch=x64`, `pipename=...`, `block=100`, `go` (The "Dummy Handshake").
7.  **TS** moves to `STAGED` state and sends `[STAGE_DATA]`.
8.  **Controller** receives `[STAGE_DATA]` but **DISCARDS** it (Sinkhole).
9.  **Controller** sends `[METADATA]` to **TS**.
10. **TS** registers session.

## Requirements

1.  **Stage Capture**: We must capture the raw Beacon DLL (Stage) from the Team Server once. This payload is generic for a given listener configuration (pipe name).
2.  **Payload Embedding**: A method to convert the binary payload into a C byte array for the loader.
3.  **Controller Modification**: Update `python_c2ex.py` to support "Sinkhole Staging" (perform handshake, discard result).
4.  **Beacon Modification**: Update `github_beacon.c` to remove the download loop and use the embedded payload.

## Implementation Plan

### Step 1: Capture the Stage
We will use the existing controller to "steal" the valid stage from the TS.

**Action**:
- Run a modified snippet of `python_c2ex.py` that connects to the TS, performs the handshake, and saves the received bytes to `beacon.bin`.
- Ensure the `pipename` used in the handshake matches exactly what is hardcoded in `github_beacon.c` (`\\\\.\\pipe\\srvsvc-1-5-5-04843`).

### Step 2: Protocol Recreation (Controller)
Modify `server/python_c2ex.py` to handle the stageless flow.

**Changes**:
- Logic to detect if a session is "Stageless" (or global flag).
- In `getStage()`:
    - Perform the send `arch/pipename/go`.
    - `recv_frame` the stager.
    - **Do NOT** return the stager or write it to GitHub.
    - Just return `True` (success).
- In main loop:
    - If `getStage` returns success (but no data), proceed immediately to `state=2` (Ready for check-in) and begin relaying frames.

### Step 3: Beacon Hardening (Client)
Modify `beacon/beacon_c/github_beacon.c` to become a stageless artifact.

**Changes**:
- **Embed Payload**: Include `beacon_payload.h` containing `unsigned char beacon_payload[] = { ... };`.
- **Remove Download**: Delete `github_read` calls that poll for `.beb` stager files.
- **Direct Injection**: Change `inject_stager` to accept the `beacon_payload` pointer directly.
- **Bootstrapping**: Call `inject_stager` immediately upon startup.

## Risks & Mitigations

| Risk | Mitigation |
|------|------------|
| **Payload Expiry** | CS Stagers typically do not expire. However, if the TS is restarted with different keys, the payload might be invalid. **Fix**: Re-capture stage if TS is rebuilt. |
| **Pipe Name Mismatch** | The payload expects a specific pipe name. **Fix**: Ensure the Controller handshake and the Client hardcoded pipe name match exactly. |
| **Anti-Replay** | TS might reject multiple connections with the same metadata? **No**, CS handles this fine (beacon re-staging). |

## Next Steps
If you approve, I will:
1.  Create a `dump_stage.py` script to capture the payload.
2.  Convert the payload to a C header.
3.  Refactor the Controller and Beacon code to implement the Stageless logic described above.
