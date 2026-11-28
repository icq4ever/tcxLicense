# tcxLicense

Offline, machine-bound licenses for [TrussC](https://github.com/TrussC-org/TrussC) apps.

- **Ed25519 signatures** ([Monocypher](https://monocypher.org), vendored unchanged in
  `libs/monocypher/`). The app embeds only a **public** key, so the shipped binary
  cannot be used to make keys.
- **Machine binding**: a key works on the computer it was issued for
  (Windows SMBIOS board serial + system UUID, macOS IOPlatformUUID/serial,
  Linux machine-id / devicetree serial).
- **Feature flags**: `license.hasFeature("pro")` turns parts of the app on.
- **Grace period**: without a valid license the app runs normally for 5 minutes
  (configurable), then a warning overlay appears and `onLocked` fires.
- **No server**: the key is one line of text, as a file or pasted from an email.

## How it works

```
customer's PC                         issuer (you)
─────────────                         ────────────
app shows Machine ID  ── email ──▶   license-keygen issue  (private key)
                                              │
app.install(key) / license.lic  ◀── email ───┘
app verifies with the PUBLIC key, checks product, machine, expiry
```

A key looks like `TCXL1.<base64 payload>.<base64 signature>`. The payload is JSON:
product, licensee, binding (`{"type":"machine","id":"A3F9-..."}`), features,
issued, expires (`YYYY-MM-DD` or empty), note. See `src/tcxLicenseKey.h`.

## Names: product vs. file name

One string has to match between issuing and the app: the **product**. Everything else
is free.

| Name | Set where | Must match | Used for |
|---|---|---|---|
| **product** | `keypair --name` (or `--product` to differ from the file name) | **the app's `setProduct()`** | checked against every license; mixed into the machine ID |
| file name | `keypair --name` | nothing | `myApp.key`, `myApp.pub.hex` |
| executable / window title | your app | nothing | not used |

- The product is chosen **once**, when the key pair is made, and stored in the key file.
  `issue` reads it from there and has no `--product` option.
- **Never change it** after shipping: the machine ID is derived from it, so every
  customer's ID would change and their licenses would stop matching.
- Usually the file name and the product are the same (`--name myApp`). Give `--product`
  only when you want a different file name, e.g. a second key file for the same product
  (`--name myApp-2026 --product myApp`).

## 1. Make a key pair (once per app)

Build the tool in `tools/license-keygen/` (`trusscli update && trusscli build`), then:

```
license-keygen keypair --out ~/keys/myApp --name myApp
```

`--name` names the files (`myApp.key`, `myApp.pub.hex`) and is also the **product
name**, unless you give a different one with `--product`:

```
license-keygen keypair --out ~/keys --name myApp-2026 --product myApp
```

The product is chosen once: the app passes the same string to `setProduct()`, and it is
mixed into every customer's machine ID, so changing it later breaks existing licenses.
It is stored in the key file (`# product: myApp`), `issue` always reads it from there,
and the tool prints the two lines to paste into the app:

```cpp
license.setProduct("myApp");
license.setPublicKey("9f2c...");
```

`setPublicKey()` takes the 64 hex characters themselves (the second line of
`myApp.pub.hex`), not the path to the file. Lost the output? `license-keygen pubkey
--key myApp.key` prints it again, or copy the line from `myApp.pub.hex`.

- `myApp.key`: **the private key, encrypted with a password you choose** (asked twice,
  12+ characters). Never ship it. Anyone who has it and its password can issue licenses
  for your app. Back up both the file and the password: lose either and you cannot
  issue keys that existing builds accept.
- `myApp.pub.hex`: goes into the app (the tool prints the `setPublicKey(...)` line).

Use one key pair per app. Do not reuse `example-license/keys/`: that pair is public
(and stored unencrypted on purpose, so the example runs without a password).

### Private key file

```
# tcxLicense private key for 'myApp' (encrypted). Do not ship.
TCXK1.65536.3.<base64 salt | nonce | mac | key>
```

Argon2id (64 MiB, 3 passes) derives a key from the password; XChaCha20-Poly1305
encrypts the 32-byte Ed25519 seed and authenticates the `TCXK1.65536.3` header. The plain
key only ever exists in memory. Unlocking takes about half a second on purpose.

| Command | |
|---|---|
| `license-keygen passwd --key myApp.key` | change the password |
| `license-keygen passwd --key old.priv.hex` | encrypt an unencrypted key (writes `old.key`, deletes the plain file) |
| `license-keygen pubkey --key myApp.key` | print the public key again |

The tool asks for the password on the terminal. Scripts set `TCXLICENSE_PASSWORD`
(and `TCXLICENSE_NEW_PASSWORD` for `passwd`); without a terminal and without the
variable, it fails instead of waiting. In code: `src/tcxLicenseKeyFile.h`.

## 2. Use it in the app

Add `tcxLicense` to `addons.make`.

```cpp
#include "tcxLicense.h"

tcx::License license;

void tcApp::setup() {
    license.setProduct("myApp");                 // the product of the key pair
    license.setPublicKey("9f2c...64 hex...");
    license.setGracePeriod(5 * 60);              // seconds (default 300)
    license.load();   // first valid of: user data folder, data folder (see below)
}

void tcApp::update() { license.update(); }

void tcApp::draw() {
    if (license.hasFeature("export")) { /* ... */ }
    license.drawWarning();                       // only once Locked
}
```

| Call | |
|---|---|
| `getState()` | `Licensed`, `Grace` (unlicensed, inside the grace period), `Locked` |
| `getStatus()` / `toString(status)` | why: `Missing`, `BadSignature`, `WrongBinding`, `Expired`, ... |
| `hasFeature(name)` | true only with a valid license listing `name` |
| `getRequestId()` | the Machine ID to show the customer |
| `install(keyText)` | verify a pasted key and save it to the user data folder |
| `getGraceRemaining()` | seconds until Locked |
| `onLocked` | `tc::Event<void>`, fires once when the grace period runs out |
| `getWarningText()` | the overlay text, to draw your own UI |

What happens after `Locked` beyond the overlay (stop output, watermark, quit) is up to
the app.

### Where the license is read from

`load()` checks two files and uses **the first one that is valid**:

1. `getUserDataPath("license.lic")`: where `install()` saves a pasted key
   (Windows `%LOCALAPPDATA%\<app>\license.lic`, macOS `~/Library/Application Support/<id>/`)
2. `getDataPath("license.lic")`: `data/` next to the app, for a license shipped with an installer

An expired or wrong file in one place does not hide a valid one in the other. If neither
is valid, the reported status is the user-folder file's when it exists, otherwise the
data-folder file's, otherwise `Missing`. A missing folder or file is not an error.
Other locations: `loadFirstValid({path1, path2, ...})`, or `loadFile(path)` for one file.

## 3. Issue a license

```
license-keygen issue --key ~/keys/myApp/myApp.key \
    --machine 1B15-145F-865F-2F47-7E43-650E --licensee "studio42" \
    --features export,pro --expires 2027-12-31 --out license.lic
```

`issue` has no `--product`: the product always comes from the key file, so a license
cannot be issued for a name the app does not check. A key file made before product
names were stored is refused; make a new key pair.

```
license-keygen verify --pub ~/keys/myApp/myApp.pub.hex --license license.lic
license-keygen machine-id --product myApp   # this computer's ID for myApp, for testing
```

The customer either places `license.lic` in the app's user data folder or pastes the
key into a field that calls `install()`.

## license-keygen reference

| Command | Does |
|---|---|
| `keypair --out <dir> --name <name> [--product <product>] [--no-password]` | New key pair: `<name>.key` (encrypted) + `<name>.pub.hex`. Product = `--name` unless `--product`. Refuses to overwrite existing keys. Prints the `setProduct` / `setPublicKey` lines. |
| `issue --key <app.key> --machine <ID> [--licensee <who>] [--features a,b] [--expires YYYY-MM-DD] [--note <text>] [--out <file>]` | Signs a license. Product from the key file. Without `--out`, prints the key. `--out` overwrites an existing file. |
| `verify --pub <hex \| app.pub.hex> --license <file \| key>` | Checks the signature and prints the contents. |
| `passwd --key <app.key>` | Changes the password; on a plain `*.priv.hex`, encrypts it to `*.key` and deletes the plain file. |
| `pubkey --key <app.key>` | Prints the public key from the private key. |
| `machine-id --product <product>` or `--key <app.key>` | This computer's machine ID for that product (same as the app shows). |

Passwords are asked on the terminal (hidden). Scripts: `TCXLICENSE_PASSWORD`, and
`TCXLICENSE_NEW_PASSWORD` for `passwd`. Without a terminal and without the variable, the
tool exits with an error instead of waiting.

## Machine ID

`computeMachineId(salt)` hashes (BLAKE2b) the hardware values with a per-app salt
(the product name by default), so raw serials are never shown and two apps on one
computer get different IDs.

| OS | Sources | Changes when |
|---|---|---|
| Windows | SMBIOS board manufacturer/product/serial, system UUID (no admin needed) | motherboard replaced |
| macOS | IOPlatformUUID, IOPlatformSerialNumber | logic board replaced |
| Linux | devicetree serial (Pi, Jetson), `/etc/machine-id`, DMI board/product names | OS reinstalled (x86) |

Placeholder values ("To be filled by O.E.M.", all-zero UUIDs, ...) are ignored. On
Linux only world-readable files are used, so the ID is the same with and without root;
the DMI board serial needs root and is not used. Dual-boot gives one ID per OS. Virtual
machines can clone their IDs: machine binding is weak there.

## What this protects against

It stops a licensed app from being copied to another computer and used as is. It does
not stop someone who patches the binary: any client-side check can be removed. To make
that less useful, read license values (features, limits) in several places rather than
one `if`, and tie some app data to them.

## Layout

```
src/tcxLicense.h            License, Binding, MachineBinding (header-only)
src/tcxLicenseKey.*         payload, issueKey(), readKey()
src/tcxLicenseKeyFile.*     password-encrypted private key files
src/tcxLicenseCrypto.*      Monocypher wrapper (Ed25519, BLAKE2b, OS random)
src/tcxLicenseMachineId.*   per-platform machine ID
tools/license-keygen/       issuer CLI
example-license/            demo app (G issues a demo license with the example key)
```

`Binding` is the extension point for other anchors (a USB dongle): implement `type()`,
`requestId()`, `check()`, and `recheckInterval()` for removable hardware.

## License

MIT — see [LICENSES.md](LICENSES.md) for the addon and the bundled Monocypher
license (BSD-2-Clause / CC0-1.0, full text in
[libs/monocypher/LICENCE.md](libs/monocypher/LICENCE.md)).
