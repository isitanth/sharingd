# sharingd / AirDrop-over-AWDL recon — measured on this machine

Host: macOS 26.5.2 (25F84), arm64. All facts below were **measured**, not recalled.
Method: live process/socket inspection + string extraction from the dyld shared cache
(`/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e.01`),
because `/System/Library/PrivateFrameworks/Sharing.framework/Sharing` has no on-disk
Mach-O — it exists only inside the shared cache.

## 1. Daemon state

| Fact | Value |
|---|---|
| Binary | `/usr/libexec/sharingd` (19 MB, root:wheel) |
| Runs as | the **user** (uid 501), not root |
| launchd job | `gui/501/com.apple.sharingd` (LaunchAgent) |
| Job plist | `/System/Library/LaunchAgents/com.apple.sharingd.plist` |
| Restart verb | `launchctl kickstart -k gui/501/com.apple.sharingd` (no sudo; `unload` is SIP-blocked) |
| `DiscoverableMode` | `Everyone` |
| awdl0 | UP/RUNNING, link-local `fe80::…%awdl0`, **scopeid 0x14 (20)** |

### The central finding

With AirDrop set to **Everyone** and **awdl0 already up**, `sharingd` still has **no TCP
listener on 8770**. Verified two independent ways:

```bash
lsof -nP -i :8770          # -> empty
netstat -an -p tcp | grep 8770   # -> empty
```

Its only sockets are UDP (`*:*` and `*:53022`). So the 8770 HTTPS listener is created
**lazily**, not at daemon start. Finding that trigger is the point of the harness.

### Entitlements we do NOT have

`codesign -d --entitlements - /usr/libexec/sharingd` shows sharingd holds:

- `com.apple.wifi.awdl`
- `com.apple.private.network.socket-delegate`
- `com.apple.networkd_privileged`
- `com.apple.security.network.server` / `.client`

Any harness we write is unentitled. The open question this forces: does `com.apple.wifi.awdl`
gate **bringing AWDL up**, or **using an already-up awdl0**? If the former, we can piggyback
on the currently-active interface.

## 2. Architecture: AirDrop's HTTP server is private CFHTTPServer

The AirDrop receiver is **not** a hand-rolled socket server. The cache contains Apple's
private CFNetwork server API, and its key set maps 1:1 onto everything AirDrop needs:

| Key | What it means for AirDrop |
|---|---|
| `kCFHTTPServerBoundInterfaceIdentifier` | binds the listener to one interface — this is the `awdl0` pin |
| `kCFHTTPServerServicePort` | the port (8770) |
| `kCFHTTPServerServiceType` | registers Bonjour directly (`_airdrop._tcp`) |
| `kCFHTTPServerSSLSettings` | TLS identity + config |
| `kCFHTTPServerConnectionClientTrust` | **the server evaluates a client `SecTrust`** |
| `kCFHTTPServerConnectionPeerCerts` | **the server reads the peer's certificate chain** |
| `kCFHTTPServerReuseLocalAddress` | `SO_REUSEADDR` |
| `kCFHTTPServerRequestMethod` / `…RequestPath` / `…RequestHeaders` | plain HTTP/1.1 routing |
| `kCFHTTPServerIdleTimeout` / `…WatchdogTimeout` | connections are reaped |

The two `…ClientTrust` / `…PeerCerts` keys are the important ones: **AirDrop is mutual TLS.**
The receiver asks for and evaluates the sender's certificate. This is the wall a self-signed
harness will hit, and how it fails (TLS alert vs. accepted-but-downgraded-to-unknown-sender)
is the single most informative thing to measure.

`Sharing.framework` also has a `HTTPServerConnection` symbol, tying it together.

## 3. Bonjour service types

Confirmed present in Sharing.framework's string table, listed adjacently:

```
_airdrop._tcp.
_airdrop-alt._tcp.      <-- variant, not in the public literature
_airdrop-%@._tcp.       <-- format string: a parameterised per-something variant
_continuity._tcp.
```

`_airdrop._tcp` also appears in a **CoreUtils `BonjourBrowser`** context alongside
`_airplay-p2p._tcp.` and a `CUNANEndpoint` type with `NAN subscriber start:` logging —
i.e. discovery can run over Wi-Fi Aware / NAN as well as classic mDNS-over-AWDL.

Adjacent MDM/behaviour toggles worth knowing (`com.apple.NetworkBrowser` domain):
`DisableAirDrop`, `DisableContinuity`, `EnableDirectIP`, `ForceOldMode`, `AlternateService`,
`EnableSimulator`. **`EnableDirectIP`** implies AirDrop can be driven over ordinary IP rather
than AWDL — potentially a much easier test path than AWDL, and worth trying.

## 4. Complete AirDrop payload key inventory

Extracted verbatim from Sharing.framework's string table (one contiguous run — this is the
real, current key set on macOS 26, superseding older reverse-engineering write-ups):

**Sender identity**
`SenderID` `SenderIsMe` `SenderIcon` `SenderNode` `SenderEmail` `SenderIconHash`
`SenderFirstName` `SenderLastName` `SenderCompositeName` `SenderEmailHash` `SenderPhoneHash`
`SenderModelName` `SenderRecordData` `SenderComputerName` `SendersKnownAlias`

**Receiver identity**
`ReceiverID` `ReceiverIcon` `ReceiverEmail` `ReceiverIconHash` `ReceiverFirstName`
`ReceiverLastName` `ReceiverCompositeName` `ReceiverEmailHash` `ReceiverPhoneHash`
`ReceiverModelName` `ReceiverRecordData` `ReceiverComputerName` `ReceiverMediaCapabilities`
`ReceiverDeviceIRKData` `ReceiverEdPKData` `ReceiverIDSDeviceID`

> `ReceiverEdPKData` (Ed25519 public key) and `ReceiverDeviceIRKData` (Identity Resolving Key)
> are the modern crypto identity path — newer than the email/phone-hash scheme.

**File metadata** (the `Files` array)
`Files` `FileName` `FileType` `FileSubType` `FileSize` `FileBomPath` `FileIsDirectory`

**Transfer / progress**
`TotalBytes` `FilesCopied` `BytesCopied` `TimeRemaining` `PercentConverted`

**Transfer options**
`UsePKZip` `AutoAccept` `HideProgress` `ConvertMediaFormats` `ExtractLivePhotoImages`
`ExtractPhotosBundleMedia` `DestinationURL` `SessionID` `FromShareSheet` `ContactsOnly`

> **`UsePKZip`** — the archive format is negotiable, not always cpio.
> **`FileBomPath`** — "BOM" = Apple's Bill-Of-Materials, consistent with a cpio/BOM archive.

**Validation / capability**
`ValidatedEmailHashes` `ValidatedPhoneHashes` `VerifiableIdentity` `AirDropEnabled`
`WirelessEnabled` `BluetoothEnabled` `AirplaneModeEnabled` `DeviceSupportsWAPI`
`ComputerToComputer` `WirelessAccessPoint` `WirelessCarPlay` `LegacyDevice`
`LegacyModeEnabled` `LegacyModeSettable` `AirDropMDMRestricted`

**Blocker (rejection path)**
`BlockerFirstName` `BlockerLastName` `BlockerCompositeName` `BlockerComputerName`

## 5. What could NOT be recovered, and why

The endpoint paths `/Discover`, `/Ask`, `/Upload` are **absent** from the cache cstrings, and
so is any `8770` literal near AirDrop code. Both absences are explained, not mysterious:

- **Port 8770** is an integer constant in code, so it was never a string. (The one `8770`
  hit in the cache is a false positive inside a numeric-formatting lookup table.)
- **The paths are Swift literals.** Sharing.framework is now substantially Swift —
  `Sharing/Framework/SFAirDropClient.swift`, `Sharing/AskToAirDropManager.swift`, and a
  Swift XPC layer (`SFXPCConnection.swift`, `SFXPCListener.swift`) are all referenced. Short
  Swift string literals are stored inline in code (small-string form), not as separate
  null-terminated cstrings, so `strings` cannot see them.

Absence of these strings is therefore **not** evidence against the `/Discover` `/Ask`
`/Upload` endpoint set. It must be confirmed on the wire instead — which is what the harness
is for.

## 6. The AirDrop transfer state machine (macOS 26)

Recovered by demangling exported Swift symbols — `strings` cannot see these, but
`dyld_info -exports` can:

```bash
dyld_info -exports /System/Library/PrivateFrameworks/Sharing.framework/Versions/A/Sharing \
  | grep -oE '_\$s7Sharing13SFAirDropSendO8TransferV5StateO[A-Za-z0-9_]*'
```

`SFAirDropSend.Transfer.State` cases, in rough protocol order:

| Case | Associated values |
|---|---|
| `created` | — |
| `waitingForAskResponse` | — |
| `waitingForPin` | `PinRequest<String>` |
| `pinFailure` | `PinRequest<String>`, `Int` |
| `exchanging` | `ContactRequest` |
| `waitingForImportContactResponse` | `Info`, `PermissionRequest<Bool>` |
| `waitingForShareContactPermissionResponse` | `Info`, `Request<…>` |
| `waitingForSensitiveContentResponse` | `[URL]`, `PermissionRequest<SFIntervention>` |
| `analyzingFullContent` | `[URL]`, `Double`, `DeclineAction` |
| `transferring` | `String`, `Progress`, `String?`, `DeclineAction` |
| `completedSuccessfully` | `Metrics`, `String?` |
| `transferFailed` | `Metrics`, `Failure` |

**`waitingForAskResponse` independently corroborates the `/Ask` step** that the
public reverse-engineering literature describes — the first confirmation of that
endpoint's existence on macOS 26 obtained here.

Genuinely new versus the OpenDrop-era understanding:

- **A PIN pairing flow exists** (`waitingForPin`, `pinFailure`), matching the
  `pairingPin` field on `SFAirDropSend.Request`.
- **Sensitive-content scanning gates transfers** (`waitingForSensitiveContentResponse`
  carrying an `SFIntervention`), as does `analyzingFullContent` — content is
  analysed locally before it leaves.
- **Contact exchange is a protocol phase** (`exchanging(ContactRequest)`,
  `waitingForImportContactResponse`).

`SFAirDropSend.Request` fields: `id` `type` `urls` `urlsMetadata` `urlsPromise`
`endpointID` `itemDescription` `requestSource` `customPayload` `pairingPin`
**`senderIdentityAuthTag`**. That last one is the sender authentication token —
the thing a self-signed harness cannot forge.

A parallel `SFAirDropReceive` enum exists and has not yet been mined; it should
yield the **receiver** state machine, which is the side this harness impersonates.

Useful stringifiers for log correlation: `SFAirDropTransferStateToString`,
`SFAirDropTransferUserResponseToString`, `SFAirDropTransferFailureReasonToString`.

## 7. The receive side — `SFAirDropReceive`

Same technique as section 6, against the receiver half. 392 exported symbols.

```bash
dyld_info -exports /System/Library/PrivateFrameworks/Sharing.framework/Versions/A/Sharing \
  | grep -oE '_\$s7Sharing16SFAirDropReceiveO[A-Za-z0-9_]*'
```

Nested types: `AskRequest` · `AskResponse` · `AcceptContext` · `Transfer` ·
`FileInfo` · `ItemDestination` · `UserInteractionHandler` · `Failure` ·
**`PeerPayment`**

> The existence of an **`AskRequest`/`AskResponse` pair on the receiving side** is
> the strongest confirmation yet that **`/Ask` is a real endpoint** — stronger
> than the `waitingForAskResponse` state alone, because this is the receiver's
> own request/response model for it. `/Discover` and `/Upload` remain
> uncorroborated by symbols.
>
> `PeerPayment` indicates the AirDrop transport also carries Apple Pay
> person-to-person payments.

### `SFAirDropReceive.AskRequest` — the complete `/Ask` request

Recovered from the property accessors, so the types are exact:

| Field | Type |
|---|---|
| `id` | `TransferIdentifier` |
| `type` | `TransferType` |
| `transferTypes` | `Int64` (bitfield) |
| `canAutoAccept` | `Bool` |
| `verifiableIdentity` | `Bool` |
| `senderIsMe` | `Bool` |
| `senderID` | `String` |
| `senderBundleID` | `String` |
| `senderComputerName` | `String` |
| `senderModelName` | `String` |
| `senderDisplayName` | `String` |
| `senderCompositeName` | `String?` |
| `senderFirstName` / `senderLastName` | `String?` |
| `senderEmail` / `senderEmailHash` | `String?` |
| `contactIdentifier` | `String?` |
| `senderIcon` | `CGImageRef?` |
| `previewImage` / `smallPreviewImage` | `CGImageRef?` |
| `itemsDescription` | `String?` |
| `itemsDescriptionAdvanced` | `ItemsDescription?` |
| `files` / `items` | `[ItemInfo]` |
| `urlItems` | `[URL]` |
| `customPayload` | `Data?` |
| `pairingPin` | `String?` |
| `senderIdentityAuthTag` | `Data?` |

Two fields carry most of the security weight: **`verifiableIdentity`** (a Bool —
whether the sender's identity was cryptographically verified, which is what
separates a named contact from "unknown sender") and **`senderIdentityAuthTag`**
(the authentication token itself). A self-signed harness can populate every other
field but cannot produce a valid `senderIdentityAuthTag`.

Note that preview images travel **in the Ask request**, before acceptance — which
is how the receiver renders a thumbnail in the accept/decline prompt.

## 8. Toolchain available

Swift 6.3.3 (full toolchain), Python 3.14.6, Node 22.23.1, OpenSSL 3.6.3.
No Go, no Rust. **No GNU `timeout`** — use `perl -e 'alarm N; exec @ARGV' -- …` or
background-and-kill.
