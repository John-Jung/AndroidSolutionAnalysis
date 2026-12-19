# Commercial RASP (XShield) + Triple SSL Pinning: App Security Architecture and the `capture_v19.js` Bypass

> This document is a technical analysis with target app and company identifiers masked. App name, package, hosts, pin values, error codes, IPs, etc. are replaced with the tokens below.
>
> | Token | Meaning |
> |---|---|
> | `[TARGET_APP]` / `[PACKAGE_NAME]` / `[APP_VERSION]` | Target app name / package name / version |
> | `[APP_NS]` / `[SDK_NS]` | Java package prefix of the app's own code / of the connected-car SDK bundled in the app |
> | `[HOST_*]` / `[API_IP]` | Target company's server hosts / their IP |
> | `[PIN_*]` | SPKI pin values |
> | `[ERROR_CODE]` | The app's own TLS-failure error code |
> | `[DEVICE]` / `[PHONE_IP]` / `[PROXY_IP]` / `[OLD_PROXY_IP]` | Test device / phone IP / proxy PC IP / previous proxy IP |
> | `[MASKED]` | Binary hashes and other identifying values |

Date: 2026-12-19
Scope: from the first analysis (2026-12-11) to the point where `capture_v19.js` bypassed everything, SSL pinning included
Predecessor: `[PREV_DOC].md` (2026-12-12, up to v12). This document keeps that content and adds the network layer (v13–v19) and a walkthrough of the v19 code.
Sources: `notes.md` (hypothesis/verification log), each script's source, static analysis of `apk/base.apk`, decompilation of `live/libdxbase_live.so`, device run logs supplied by the analyst

### Evidence labels
- **[Device-verified]** Run on the real phone and confirmed on screen or in logs
- **[Static]** Derived only from Ghidra decompilation/disassembly/emulation or reading APK resources/DEX
- **[Inferred]** Judged from general AOSP/Chromium knowledge or indirect evidence; not directly observed in this app
- **[Unverified]** Not yet checked

---

## 0. One-page Summary

[TARGET_APP] stacks its security in **two layers**.

1. **Device/runtime protection = XShield (NSHC) 6.11.4.6, native core `libdxbase.so`**
   Native threads check for root, frida, hooking, USB debugging, VMs, macros, etc., and raise verdicts to a Java callback the app registers, `[APP_NS].security.b.Scanrisk(...)`. The app receives this callback and shows a Compose alert ("ROOTED" + "OK" → exit). It catches hooks on its own code even when they are read-only (APIHOOK), and hinders analysis with function-pointer XOR, string encryption, direct svc that bypasses libc, a watchdog, and crash-disguised termination.
2. **Network protection = triple certificate validation**
   - `network_security_config.xml`: user CAs not trusted + **pin-set (Amazon root family)** on four target API hosts
   - The app's own OkHttp pins (`assets/ccs_ssl_pinning_keys.json`, R8 name `okhttp3.l`)
   - The certificate-verification callback of **Cronet**, loaded dynamically from Google Play services (GMS)

`capture_v19.js` **does not touch a single byte of libdxbase.so**. Everything happens at the Java (ART) level:
- it swallows `Scanrisk`, the last gate through which XShield verdicts reach the app;
- it neutralizes chain validation in the three platform TrustManagers (`RootTrustManager` → `NetworkSecurityTrustManager` → Conscrypt `TrustManagerImpl`) and the **NSC pin check `checkPins`** (per the actual log, the decisive hook is the single outermost `RootTrustManager.checkServerTrusted`; all OkHttp and WebView traffic is accepted there);
- it turns the app's OkHttp pinner `okhttp3.l.a(...)` into a no-op;
- it forces Cronet's `verifyServerCertificates`, hidden inside the GMS class loader, to always return OK (in this run, only mapbox hit it);
- and it logs TLS plaintext from Conscrypt socket streams.

On top of this, an **environment setup** (trace-free custom frida-server `bserver`, Magisk Zygisk + DenyList + Shamiko, USB debugging OFF) must be in place. The script alone does not stop all of XShield's native detection.

Final result, confirmed by the analyst: **with v19 the app runs normally with no root alert, and HTTPS including the target API is captured in plaintext by the proxy (Caido).** [Device-verified]

Decisive facts from the `cap19.txt` log (2026-12-19, ~2 hour run) [Device-verified]:
- What let the target hosts through ([HOST_WEB], [HOST_API], [HOST_ACCOUNT], [HOST_IDP], [HOST_NOTICE_API], the awswaf token host, etc.) is the **`RootTrustManager.checkServerTrusted` hook**. All 398 `[TM accept]` lines are this class; lines for the inner `NetworkSecurityTrustManager`, `TrustManagerImpl` and `checkPins` (`[Pin ignored]`) number **zero**. Because the outer gate accepts immediately without calling the original, the inner checks (pins included) never run.
- `[Cronet verify→OK]` fired only once, for `config.mapbox.com`. Cronet did not carry the target traffic.
- The app's OkHttp pinner `okhttp3.l.a` fired on real app hosts: [HOST_API] (many times), [HOST_DOWNLOAD], [HOST_WWW], browser-intake-datadoghq.com.
- `[★EXC]` zero times. No certificate exception was ever created.
- `Scanrisk` suppression caught **two verdicts**: `(1 ¦ 00000800 ¦ USBDEBUG ¦ USB Debugging ¦ 6.11.7.9)` and `(1 ¦ 00004000 ¦ ROOTED ¦ com.topjohnwu.magisk ¦ 6.11.7.9)`.
- **XShield moved to 6.11.7.9** (app update). Static analysis is based on 6.11.4.6, so the function offsets in 2-A may differ from the currently installed build. The `Scanrisk`-based bypass, however, kept working after the update.

---

## 1. Target and Environment

| Item | Value |
|---|---|
| App | [TARGET_APP] [APP_VERSION], package `[PACKAGE_NAME]` [Static] |
| SDK | minSdk 29, **targetSdk 37**, no `android:debuggable` [Static] |
| Launcher / Application | `[APP_NS].main.MainActivity` / `[APP_NS].[APP_CLASS]Application` |
| App code | R8-obfuscated (okhttp3 → `okhttp3.a…z1`, retrofit2, io.ktor, etc. with shortened names); UI is Jetpack Compose |
| Protection | **XShield (NSHC)**, native core `libdxbase.so` |
| Current XShield version | **6.11.7.9** (confirmed 2026-12-19 from `Scanrisk` arguments after an app update; binary not yet obtained) [Device-verified] |
| Statically analyzed libdxbase.so | XShield **6.11.4.6** (installed build as of 2026-12-12), sha256 `[MASKED]`, 520116 B → `live/libdxbase_live.so` |
| First analyzed copy | XShield 6.9.20.31, sha256 `[MASKED]`, 515332 B (older APK on the PC; **a different build from the one on the device**) |
| Native layout | `extractNativeLibs=false`, split APK (`requiredSplitTypes=base__abi,base__density`). Every .so is mmapped directly from inside `split_config.arm64_v8a.apk`; `/data/app/<pkg>/lib/arm64/` is empty [Device-verified + Static] |
| base.apk | sha256 `[MASKED]`, ~110 MB → `apk/base.apk` |

Test device: [DEVICE], Android 10, arm64, Magisk-rooted, phone IP `[PHONE_IP]`.
Proxy: **Caido**, Windows PC `[PROXY_IP]:9999` (as of the 2026-12-19 v19 run; on 12-13 it was `[OLD_PROXY_IP]` because the PC IP changed via DHCP. Not Burp, not 8080).

---

## 2. The Security [TARGET_APP] Builds — Layer by Layer

Big picture:

```
┌────────────────────────── App process [PACKAGE_NAME] ─────────────────────────────┐
│                                                                                   │
│  [A] XShield libdxbase.so (native)                                                │
│      Detection threads: root / frida / hooking / USB / VM / macro / mirroring / VPN│
│        │                                                                          │
│        ▼ reporter FUN_0011bf60 → sink FUN_0011fe8c (policy mask & category)       │
│        │        └→ response thread → (depending on environment) native self-kill  │
│        ▼ JNI NewStringUTF                                                         │
│  [B] com.xshield.f.run()  ── reflection ──▶ [APP_NS].security.b.Scanrisk(...)     │
│                                              ▼                                    │
│                              App Compose alert "ROOTED" → OK → exit               │
│                                                                                   │
│  [C] Network                                                                      │
│      OkHttp (obfuscated) / HttpURLConnection ─▶ Conscrypt ─▶ NSC(RootTM →         │
│                     NetworkSecurityTM ─▶ checkPins + TrustManagerImpl)            │
│      + app's own pins okhttp3.l (ccs_ssl_pinning_keys.json)                       │
│      Cronet (GMS dynamic load) ─▶ AndroidNetworkLibrary.verifyServerCertificates  │
│      On failure, the app's own error dialog "cannot trust certificate ([ERROR_CODE])"│
└───────────────────────────────────────────────────────────────────────────────────┘
```

### 2-A. XShield Native Detection Layer (`libdxbase.so`)

#### 2-A-1. Detection → response pipeline [Static; prologue bytes matched against device memory]
Based on the live build (6.11.4.6); runtime offset = Ghidra address − 0x100000.

| Role | Function | Runtime offset |
|---|---|---|
| Detection reporter (convergence point of all detections) | FUN_0011bf60 (`cmp w1,#0x40000`) | +0x1bf60, bytes `ff8307d1fd7b19a9` |
| Detection sink (decides response) | FUN_0011fe8c | +0x1fe8c, bytes `fd7bbaa9fc0b00f9` |
| Response handler | FUN_0011f80c (pointer DAT_00188d50 = 0xdfd8ec9f ^ 0xdfc91493) | +0x1f80c |
| frida thread-name watchdog | FUN_00142140 → FUN_001422f0 | +0x42140 |
| Response threads | FUN_0012127c / 00121b14 / 00122474 / 00123498 / 0012362c | |
| String decryptor | FUN_00125294 (older build FUN_00124124) | |
| Policy mask / sticky mask | DAT_00187ad0 / DAT_00187ae8 | +0x87ad0 / +0x87ae8 |

- Detection functions only "check, then call the reporter". The reporter sets a bit in the sticky mask, and only when `policy mask & category` matches does the sink build the report string ("O3,%4.4X,%8.8x,%s,...,version") and start a response thread.
- The verdict is passed to Java as a string via JNI `NewStringUTF` (JNIEnv+0x538).

#### 2-A-2. Detection category bits [Static; ROOTED=0x4000 confirmed from device Scanrisk arguments]

| bit | name | bit | name | bit | name |
|---|---|---|---|---|---|
| 0x20 | VPN | 0x800 | USBDEBUG | 0x40000 | APIHOOK |
| 0x40 | ODEX | 0x1000 | VM | 0x100000 | MEM |
| 0x100 | HACKTOOL | 0x4000 | **ROOTED** | 0x200000 | ATRACE |
| 0x200 | MACRO | 0x10000 | LIBMOD | 0x1000000 | MIRRORING |
| 0x400 | RISKWARE | 0x20000 | LOCATION | 0x10000000 | APKMOD |

#### 2-A-3. Root detection
- **What actually triggered** [Device-verified]: `Scanrisk(1, "00004000", "ROOTED", "com.topjohnwu.magisk", "6.11.4.6")` — it found the installed **Magisk manager app package** via PackageManager. Because this is not a su binary, mount or property check, DenyList and Shamiko (file/mount hiding) did not make this detection go away.
- Other indicators the library carries [Static, decrypted strings of the older build `decrypted_strings.txt`]: `/sbin/.magisk`, `/sbin/magisk`, `/sbin/magisk.hide`, `libmagisk*.so`, `io.github.huskydg.magisk` (Kitsune), many `su` paths, and a file-existence thread using seven methods (fopen/open/stat/lstat/access/glob, etc.). In this environment none of these surfaced through Scanrisk [Device-verified].

#### 2-A-4. frida / hooking detection
- **Thread names** [Static, disassembly]: compares the Name in `/proc/self/task/<tid>/status` against `gmain`, `gdbus`, `pool-frida`. On a hit it stops refreshing the watchdog token (`DAT ^ 0x40000`), and the watchdog terminates via svc.
- **maps strings** [Static]: strstr for `frida-agent`, `.frida.server`, `libxposed_`, `XposedBridge` in `/proc/self/maps`.
- **unix sockets** [Static]: frida sockets in `/proc/self/net/unix`.
- **File scan** [Static]: `/data/local/tmp/frida-server`, `/data/local/tmp/re.frida.server/frida-agent-32.so`.
- **APIHOOK — detection of hooks on its own code** [Device-verified]: putting `Interceptor.attach` on libdxbase's reporter/sink killed the process within 0.4–1.2 s even when read-only, without changing arguments (`bypass_v5.js`, `diag_v6.js`, `bypass_v7.js`). The mere presence of a trampoline is detected.
- **Timing check** [Static]: reads `cntvct_el0` before and after an inline svc `openat(/proc/...)`; more than `0x465000` ticks (~240 ms at 19.2 MHz) counts as detection. 5 sites in the older build, 9 in the live one. Interceptor does not slow down raw svc, so it is unaffected; the check targets large delays like Stalker, single-stepping or ptrace.

#### 2-A-5. USB debugging detection [Device-verified]
- `com.xshield.h.a(String)` (the Java-side string decryptor) decrypts `"adb_enabled"` about every 7 s → polls Settings.
- With USB debugging ON, XShield's own "USB debugger detected" dialog freezes the app.
- This verdict also surfaces through `Scanrisk`: v19 log `Scanrisk(1, "00000800", "USBDEBUG", "USB Debugging", "6.11.7.9")` [Device-verified]. Whether USB debugging was actually on during this run was not checked [Unverified]. Either way v19 swallows this verdict too, so it also blocks the USB gate.

#### 2-A-6. Integrity checks [Static]
- **FUN_00133594 — key from the APK central directory**: parses the APK zip central directory directly and XOR-accumulates `CRC32 ^ size` per entry, separately for dex / `lib/arm64-v8a/*` (including itself) / `assets/*`, to build a key. That key decrypts the XShield config blob (LCG `x*0x343fd+0x269ec3` XOR) at offset 0x220 of the highest-numbered classesN.dex, yielding the policy mask. On a mismatch it returns -128 to Java.
  → **This is not a hash of code in memory.** It breaks if the APK file changes, but runtime hooking does not trip it.
- **FUN_0013f518 (LIBMOD 0x583)**: compares the size and CRC32 of each .so in the extracted lib directory against the table above. With `extractNativeLibs=false` the directory is empty, so it **effectively always passes**.
- **Policy-mask self-repair**: FUN_00120cdc, called by the sink, restores `DAT_00187ad0` if it differs from the configured value and calls the tamper response `FUN_0012285c(1)` → in-memory data patches are blocked too.

#### 2-A-7. Anti-analysis measures [Static]
- **String encryption**: zero plaintext detection strings. About 570 recovered by emulating the decryptor FUN_00124124 (older build) with unicorn.
- **Function-pointer XOR**: the response handler address is stored XORed with a constant and restored at runtime.
- **Direct svc bypassing libc**: openat/getdents64/exit_group etc. are called with inline `svc #0` → invisible to libc hooks.
- **Crash-disguised termination**: all four branches of the response handler (older build 0x11e6e8) terminate. Three set LR to a misaligned address inside libc such as `GOT[malloc]+5` and `ret` → a crash that looks like a libc bug; one calls exit_group. The early note's "terminates with 1/4 probability" was a Ghidra decompilation error.
- **Watchdog + self-respawn**: verifies in reverse that the detection thread changed the token as expected, respawning up to 3 times → bypasses that only kill threads do not work.
- **x30 manipulation right before svc**: Ghidra decompilation often truncates the latter half of functions. Key functions must be checked in disassembly.

#### 2-A-8. Other
- `DAT_00185328` / `FUN_0011a370` CRC32 = not integrity but **MACRO (0x200) auto-click detection** (CRC ring buffer of coordinate strings) [Static].
- libdxbase resolves `xo.fxshield.co.kr` twice within 3 s of app start — phone-home to the XShield server [Device-verified, `webview_probe_v15b.js` getaddrinfo log]. Effect of blocking it is unverified.

### 2-B. Verdict Delivery Layer (Java) [Device-verified]
- During app init, the config string returned by native `com.xshield.da.d` (19 arguments) contains the **callback class registered by the app, `[APP_NS].security.b`** (`verdict_hunt_v9.js`).
- At ~3.0 s, `com.xshield.f.run()` runs on the main Handler and calls via reflection `[APP_NS].security.b.Scanrisk(int count, String categoryHex, String categoryName, String detail, String xshieldVersion)` (`security_recon_v10.js`).
- Inside `Scanrisk`: `security.c.a(String)` → `FxShieldDetectionType` enum mapping → app Compose state change → at ~3.9 s a Compose AlertDialog (title = raw category name "ROOTED", Korean body "security threat detected…", button "OK"). Pressing "OK" exits the app.
- The alert is **the app's own UI**, not an XShield helper (in `dialog_bypass_v8.js`, com.xshield dialog methods were never called).
- Weakness of this design: every native XShield verdict ultimately passes through **one method in app code**. That method is excluded from R8 and keeps its name (`Scanrisk`), since it is called by reflection and cannot be renamed [Inferred].

### 2-C. Network Security Layer

#### 2-C-1. Network Security Config [Static, verbatim res/xml/network_security_config.xml from base.apk, values masked]
```xml
<network-security-config>
  <debug-overrides>
    <trust-anchors><certificates src="user"/></trust-anchors>
  </debug-overrides>
  <base-config cleartextTrafficPermitted="true"/>
  <domain-config cleartextTrafficPermitted="false">
    <domain includeSubdomains="false">[HOST_WEB]</domain>
    <domain includeSubdomains="false">[HOST_WEB_STG]</domain>
    <domain includeSubdomains="false">[HOST_API]</domain>
    <domain includeSubdomains="false">[HOST_API_STG]</domain>
    <pin-set>
      <pin digest="SHA-256">[PIN_1]</pin>
      <pin digest="SHA-256">[PIN_2]</pin>
      <pin digest="SHA-256">[PIN_3]</pin>
      <pin digest="SHA-256">[PIN_4]</pin>
      <pin digest="SHA-256">[PIN_5]</pin>
    </pin-set>
  </domain-config>
</network-security-config>
```
Meaning:
1. **User CAs not trusted**: user-CA trust exists only inside `debug-overrides`, which is ignored because the APK is not debuggable. `base-config` has no trust-anchors and targetSdk ≥ 24 → only system CAs are trusted. So the Caido CA the analyst installed as a "user certificate" never had any effect [Static + Device-verified (nothing reached Caido)].
2. **pin-set**: five SPKI pins on the four target API hosts (subdomains excluded), no `expiration`, no `overridePins`. The pin values match the well-known Amazon Root CA 1–4 + Starfield Services Root G2 [Inferred, not recomputed from certificates]. Therefore **even with the Caido CA in the system store, these four hosts fail the pin check**.
3. Cleartext is allowed globally and forbidden only for the four hosts above.

#### 2-C-2. App's own OkHttp pins [Static]
- `assets/ccs_ssl_pinning_keys.json`: two pins, `sha256/[PIN_A]` and `sha256/[PIN_B]`, for `(prd|stg).[HOST_CCAPI]`, `(stg-)[HOST_MQTT]` (MQTT), `(m|m2).[HOST_LOCSHARE]`.
- Loader `[SDK_NS].data.di.b.b(Context)` → `SslCertificateConfig`. Used by: interceptor `[SDK_NS].data.common.interceptor.h.a(...)` (inspects the handshake certificates of the response connection directly) and `MQTTUseCase.connectWithSubscribe`.
- R8 names: `okhttp3.k` = `CertificatePinner.Pin`, **`okhttp3.l` = `CertificatePinner`**, check method = `okhttp3.l.a(String, kotlin.jvm.functions.a)` (originally `check$okhttp(hostname, Function0)`).
- In v18 it fired only for `host="localhost"`, but in v19's long run it **fired on real app hosts**: [HOST_API] (16 times), [HOST_DOWNLOAD], [HOST_WWW], browser-intake-datadoghq.com [Device-verified]. So this pin layer is really in use, and without blocking it [HOST_API] requests would be cut at the OkHttp level [Inferred]. (The v18 "localhost only" observation was an artifact of a short run and is superseded.)

#### 2-C-3. Cronet (Google Play services build) [Device-verified + Static]
- The app DEX contains only 55 `org.chromium.net` API shells with no implementation [Static]. GMS supplies the implementation at runtime: `dalvik.system.DelegateLastClassLoader` over `/data/user_de/0/com.google.android.gms/app_chimera/m/0000016d/CronetDynamite.uncompressed.apk` [Device-verified].
- The native `libcronet.157.0.8103.14.so` follows the Wi-Fi proxy correctly and connects to `[OLD_PROXY_IP]:9999` [Device-verified, v15b].
- Certificate verification: native (BoringSSL) calls via JNI the Java callback `org.chromium.net.AndroidNetworkLibrary.verifyServerCertificates([[B, String, String, [B, [B) → AndroidCertVerifyResult` [Device-verified, fired in v17]. Internally this callback goes through the platform NSC (pins included) via `X509TrustManagerExtensions.checkServerTrusted(chain, authType, host)` [Inferred, Chromium source knowledge].
- These classes are invisible to the default class loader → name-based `Java.use` gives ClassNotFound (cause of the v16 failure).

#### 2-C-4. App's own TLS failure reporting [Device-verified]
- On trust failure the app itself shows the dialog "the certificate information of the currently connected network cannot be trusted … (error code: [ERROR_CODE])" (observed during the v18 run). Only the pinned target hosts were blocked; Firebase/GTM/Airbridge got through.

#### 2-C-5. lib[XXXX]-cipher.so — not body encryption [Static]
- Its only JNI: `[SDK_NS].data.common.header.RequestHeader.encryptFromJNI(boolean isProduction, int whiteboxCode, String)` → byte[] → base64 → **`Stamp` request header**. Input = `"<value>:<unix seconds>:<ccs userId>"`. White-box crypto.
- Code skips loading it entirely when `Area == KR` → domestic traffic likely carries no Stamp [Static, not verified on device].
- The early document's assumption of "request body encryption" was **wrong**.

---

## 3. The Foundation of the Bypass: Environment Setup (outside the script)

`capture_v19.js` only makes sense on top of the environment below. Each row lists the XShield layer it blocks.

| Setup | What it blocks | Status |
|---|---|---|
| Self-built frida 17.31.1 `bserver` (port 21534, server dir `com.android.jit`, memfd `jit-cache-<arch>.so`) | File scan, `re.frida.server`, port 27042, `frida-agent` in maps (2-A-4) | [Device-verified] |
| Same-length replacement of GLib thread names `gmain`/`gdbus`/`pool-spawner` | Thread-name watchdog (2-A-4) | [Device-verified] |
| zymbiote socket `@/frida-zymbiote-*` → `@/jit-cache-sync-*` | `/proc/self/net/unix` check | [Device-verified] |
| v3: mprotect RWX on zymbiote entry / v4: backtracer reads XOM pages via `/proc/self/mem` | The problem of frida crashing every app and agent on the device because of this firmware's execute-only .text (not a security feature, a firmware trait) | [Device-verified] |
| Network attach `-H [PHONE_IP]:21534` + **USB debugging OFF**, server started at boot by `/data/adb/service.d/bserver.sh` | USB debugging detection (2-A-5). Turning USB off kills the server along with adbd, hence the boot script | [Device-verified] |
| Magisk: Zygisk ON, app (incl. child processes) on DenyList, **Shamiko** installed, "Enforce DenyList" off, LSPosed disabled, reboot | File/mount root indicators and, above all, **the native self-kill disappears** — afterwards the only thing ending the app is the "OK" button on the app's Java alert | [Device-verified] |
| No contact with libdxbase .text, no Stalker | APIHOOK (self-code hook detection), timing check (2-A-4) | Principle |

Exactly why the native self-kill disappeared under Shamiko (which check stopped starting response threads) was not pinned down [Unverified]. The observed fact is that "if the alert stays up and 'OK' is not pressed, the app lives indefinitely" [Device-verified].

---

## 4. Dissecting `capture_v19.js` — What Each Block Neutralizes and How

Run:
```
frida -H [PHONE_IP]:21534 -f [PACKAGE_NAME] -l capture_v19.js
```
Read the log (root shell on the phone):
```
su -c "cat /data/data/[PACKAGE_NAME]/files/cap19.txt"
```

### 4-0. Log file and helpers
```js
var PKG="[PACKAGE_NAME]";
var LOG="/data/data/"+PKG+"/files/cap19.txt";
try{ F=new File(LOG,"w"); }catch(e){ ... }
function L(s){ ... F.write(l+"\n"); F.flush(); ... console.log(l); }
```
- Logs go to the app's own `files` directory. `/data/local/tmp` is owned by shell, so the app uid (10270) cannot write there; that is why logs were empty up to v7 [Device-verified].
- `flush()` per line → even if the app dies suddenly, the last line survives.
- `printablePct` / `snip`: in TLS plaintext capture, only buffers with more than 60% printable bytes are logged as strings (filters out binary/compressed responses).
- `tryHook(label, fn)`: leaves `[HOOK OK]` / `[HOOK failed]` for each hook so the log alone shows which hooks actually took. This guards against the v12 mistake of "thought it hooked, but it was ClassNotFound".

### 4-1. Blocking XShield verdicts — suppress `Scanrisk` → neutralizes layer 2-B
```js
var B=Java.use("[APP_NS].security.b");
B.Scanrisk.overloads.forEach(function(ov){
  ov.implementation=function(){
    L("[Scanrisk suppressed] ("+args+")");
    return;                       // never call the original
  };
});
```
- **What it blocks**: the only path by which any verdict from XShield native code (ROOTED included, regardless of category) reaches the app UI. Since the original is never called, neither the `FxShieldDetectionType` mapping nor the Compose state change happens → **the alert is never created** [Device-verified, since v11].
- **Why here**:
  - Inside libdxbase (reporter/sink), hooking itself is detected as APIHOOK (2-A-4).
  - Policy-mask data patches self-repair (2-A-6).
  - `Scanrisk` is app code, and since XShield calls it by reflection, R8 cannot rename it.
  - Blocking XShield's Java-side dialog methods (v8) was a miss — the app draws the alert.
- **Safety net**: all arguments are logged. If a category other than ROOTED (APIHOOK, USBDEBUG, HACKTOOL …) newly appears, it shows up immediately as a `[Scanrisk suppressed] (…)` line. v11 saw one ROOTED; in v19 (XShield 6.11.7.9) **two, USBDEBUG (0x800) + ROOTED (0x4000)**, came up together at 3610 ms and both were suppressed [Device-verified].
- v19 installs this hook immediately on entering `Java.perform`. v11 retried every 20 ms due to a class-loading race, but under `-f` spawn the app classes are already loadable at this point, so it takes in one shot [Inferred; `[HOOK OK] Scanrisk suppressed` normal in v18/v19].

### 4-2. ★ Neutralizing platform TrustManagers + NSC pins — `neutralizeTM()` → neutralizes layer 2-C-1
This is the key block where v19 differs from v18.

Background (TLS trust structure on Android 10) [Inferred, AOSP knowledge]:
```
SSLContext default TrustManager
  = android.security.net.config.RootTrustManager           ← picks domain-config by hostname
      └→ android.security.net.config.NetworkSecurityTrustManager  ← NSC policy for that domain
            ├→ com.android.org.conscrypt.TrustManagerImpl   ← chain building/validation (trust-anchors)
            └→ checkPins(chain)                             ← pin-set comparison, CertificateException on mismatch
```
v18 bypassed only the innermost `TrustManagerImpl`. So even when the Caido CA chain passed as "trusted", the outer `NetworkSecurityTrustManager.checkPins` threw because it did not match the Amazon root pins, and the app showed the [ERROR_CODE] error dialog [Device-verified (dialog) + Inferred (where it was thrown)].

```js
function chainToList(chain){ var AL=ArrayList.$new(); for(...) AL.add(chain[i]); return AL; }
function neutralizeTM(cn){
  ["checkServerTrusted","checkTrustedRecursive","checkTrusted"].forEach(function(mn){
    C[mn].overloads.forEach(function(ov){
      var rt=ov.returnType.className;
      ov.implementation=function(){
        L("[TM accept] "+cn+"."+mn+" (host=...)");
        if(rt==="java.util.List") return chainToList(arguments[0]);   // return the received chain as the 'validated chain'
        return;                                                        // void: return without throwing = accept
      };
    });
  });
  if(C.checkPins) C.checkPins.overloads.forEach(function(ov){
    ov.implementation=function(){ L("[Pin ignored] "+cn+".checkPins"); return; };   // skip pin comparison
  });
}
neutralizeTM("android.security.net.config.NetworkSecurityTrustManager");
neutralizeTM("android.security.net.config.RootTrustManager");
neutralizeTM("com.android.org.conscrypt.TrustManagerImpl"); + T.verifyChain = c => c;
```
Line by line:
- **`checkServerTrusted` (all three classes, every overload)**: the standard X509TrustManager entry point. The `(chain, authType)` form is void; the `(chain, authType, host)` form returns `List<X509Certificate>`. Returning without throwing = "trusted".
- **Return-type branch `chainToList`**: giving `undefined` to an overload that must return a List makes the caller (Conscrypt, `X509TrustManagerExtensions`, OkHttp's chain cleaner) die with an NPE. The chain the server sent is wrapped as-is in an ArrayList and returned as if it were the "validated chain".
- **`checkTrustedRecursive` / `checkTrusted`**: `TrustManagerImpl`'s internal chain builders. Prevents chain-building failure even when the proxy CA is not in the system store.
- **`checkPins` no-op**: this is the actual enforcement point of NSC `<pin-set>`. Emptying it removes the Amazon root pin comparison for the four hosts such as [HOST_WEB].
- **`verifyChain` → return the received chain**: passes Conscrypt's final chain validation (including CT, etc.).
- **Why hook all three classes**: we do not know which layer the app or a library holds directly. For example, OkHttp uses the `SSLContext` default TM (= RootTM), and Cronet reaches the same RootTM via `X509TrustManagerExtensions`. Blocking only the outside leaves direct inner calls; blocking only the inside (v18) leaves the outer pins.
- This block **neutralizes user-CA distrust (2-C-1 ①) and pin-set (2-C-1 ②) at once**, so there is no need to put the Caido CA in the system store.

**What actually fired — reading `cap19.txt`** [Device-verified]
```
[12822ms] [TM accept] android.security.net.config.RootTrustManager.checkServerTrusted (host=[HOST_WEB])
[2975ms]  [TM accept] android.security.net.config.RootTrustManager.checkServerTrusted (host=SSL socket over Socket[address=[HOST_API]/[API_IP],port=443,…)
[2978ms]  [Pin passed] okhttp3.l.a([HOST_API])
```
- **All** 398 `[TM accept]` lines are `RootTrustManager.checkServerTrusted`. `[TM accept]` and `[Pin ignored]` for `NetworkSecurityTrustManager` and `TrustManagerImpl`: **zero**.
- Reason: v19's replacement returns immediately without calling the original. Accepting at the outermost `RootTrustManager` means the calls below it, `NetworkSecurityTrustManager` → `checkPins` → `TrustManagerImpl`, never happen. The inner hooks are "installed but never reached backup lines".
- So **the one line that actually broke the NSC pin-set and user-CA distrust is the `RootTrustManager.checkServerTrusted` replacement**. This matches exactly why v18 failed (touched only the inner `TrustManagerImpl` → outer NSC still checked pins).
- `RootTrustManager` is not a subclass of `NetworkSecurityTrustManager`; it is an outer dispatcher that picks the per-domain `NetworkSecurityTrustManager` by hostname and delegates [Inferred, AOSP knowledge].
- Two forms of host in the log [Inferred]:
  - `host=SSL socket over Socket[address=…]` → the `checkServerTrusted(chain, authType, Socket)` overload, the path Conscrypt sockets (app OkHttp, Firebase, etc.) call. [HOST_API], [HOST_DOWNLOAD], Firebase and Airbridge go here.
  - `host=<hostname>` → the `checkServerTrusted(chain, authType, String host)` overload, i.e. via `X509TrustManagerExtensions`. This is the path **WebView (Chromium)** uses when it hands certificate verification to Java. [HOST_WEB] (search-screen WebView), [HOST_WWW], [HOST_ACCOUNT], [HOST_IDP], [HOST_STATIC_ACCOUNT], [HOST_NOTICE] and ad/analytics trackers go here.
  - This shows that the v13 judgment "WebView is verified by native Chromium, so Java cannot touch it" was **wrong**. WebView also leaves the final trust decision to the platform RootTrustManager.
- Target-company hosts confirmed to pass: [HOST_WEB], [HOST_API], [HOST_ACCOUNT], [HOST_IDP], [HOST_NOTICE_API], [HOST_NOTICE], [HOST_WWW], [HOST_STATIC_ACCOUNT], [HOST_DOWNLOAD], `*.ap-northeast-2.token.awswaf.com` (AWS WAF token).
- The proxy's own connection (`Socket[address=/[PROXY_IP],port=9999]`) is also logged as `[TM accept]` — the trace of TLS through Caido being accepted at this hook.

### 4-3. Diagnostics — record the stack where certificate exceptions are thrown (not a bypass)
```js
["java.security.cert.CertificateException",
 "java.security.cert.CertPathValidatorException",
 "javax.net.ssl.SSLPeerUnverifiedException",
 "javax.net.ssl.SSLHandshakeException"].forEach(function(cn){
  E.$init.overloads.forEach(function(ov){ ov.implementation=function(){
    if(excLogged<15){ ... Thread.currentThread().getStackTrace() ... L("[★EXC "+cn+"] ..."); }
    return this.$init.apply(this,arguments);   // exception creation itself is unchanged
  }; });
});
```
- Hooks exception constructors and logs, up to 15 times, the stack (max 20 frames, dalvik/reflect excluded) of whoever created a certificate exception.
- No bypass effect. It is insurance so that, if 4-2 still failed, **the name of an app-specific custom TrustManager or interceptor class** would surface here. It does not swallow exceptions, so behavior is unchanged.
- In the v19 run log, `[★EXC]` appeared **zero times** [Device-verified]. No certificate exception was ever created = there was no hidden verification layer such as an app-specific custom TrustManager.

### 4-4. Neutralizing the app's OkHttp pinner `okhttp3.l` → layer 2-C-2
```js
var C=Java.use("okhttp3.l");
C.class.getDeclaredMethods().forEach(function(m){
  if(m.getName()==="a") L("[okhttp3.l method] a("+params+") -> "+returnType);   // evidence dump
  if(m.getName()==="a" && first arg == java.lang.String && args >= 2){
    C.a.overload.apply(C.a, paramTypes).implementation=function(){
      L("[Pin passed] okhttp3.l.a("+host+")"); return;                         // skip check()
    };
  }
});
```
- R8 turned `CertificatePinner` → `okhttp3.l` and `check$okhttp(String, Function0)` → `a(String, kotlin.jvm.functions.a)` [Static].
- Overloads are chosen by **shape (first arg String, 2+ args, name a)** rather than by name, and all made no-ops → neutralizes the `ccs_ssl_pinning_keys.json` pins ([HOST_CCAPI], [HOST_LOCSHARE], etc.).
- The signature is logged first, so a shape change after an app update is noticed immediately.
- v14 searched for a `(String, List)` shape and missed it. This block took effect from v18. In the v19 log, `[Pin passed] okhttp3.l.a([HOST_API])` 16 times, `[HOST_DOWNLOAD]`, `[HOST_WWW]` twice, `browser-intake-datadoghq.com` [Device-verified]. It always appears right after (~3–5 ms) the `RootTrustManager` accept for the same connection → the order is "platform TLS trust → OkHttp pin check", and **both layers must be blocked** for [HOST_API] requests to go out.
- The MQTT ([HOST_MQTT]) path may use a separate SSLSocketFactory instead of OkHttp. Even then, the platform TM neutralization in 4-2 should cover it [Inferred, Unverified].

### 4-5. TLS plaintext capture — Conscrypt socket streams
```js
ConscryptEngineSocket$SSLOutputStream.write([B,int,int)         → [TLS-OUT ▶] plaintext request
ConscryptFileDescriptorSocket$SSLOutputStream.write([B,int,int)
ConscryptEngineSocket$SSLInputStream.read([B,int,int)           → [TLS-IN ◀] plaintext response
ConscryptFileDescriptorSocket$SSLInputStream.read([B,int,int)
```
- Reads buffers right before encryption / right after decryption. Even though the app's OkHttp is obfuscated, Android framework Conscrypt class names do not change, so this is a stable point.
- A second path that shows the start of requests/responses (up to 600 chars) in the log even without a proxy (Caido). Plaintext capture of Firebase/GTM/Airbridge was confirmed in v18 [Device-verified].
- Limitation: Cronet (BoringSSL) traffic does not go through Conscrypt and is not logged here. Cronet plaintext is seen in Caido.

### 4-6. Forcing Cronet certificate verification to OK — searching GMS class loaders → layer 2-C-3
```js
function hookCronet(factory, via){
  R = factory.use("org.chromium.net.AndroidCertVerifyResult");
  mkOK = () => R.$new(0) || R.$new(false, ArrayList.$new()) || R.$new(0,false,ArrayList.$new());
  ["org.chromium.net.AndroidNetworkLibrary","org.chromium.net.X509Util"].forEach(function(cn){
    factory.use(cn).verifyServerCertificates.overloads.forEach(function(ov){
      ov.implementation=function(){ ... L("[Cronet verify→OK] host="+host); return mkOK(); };
    });
  });
}
function findCronet(){
  if(hookCronet(Java,"default")) return;                  // directly if it is in the app loader
  Java.enumerateClassLoaders({onMatch:function(loader){
    loader.loadClass("org.chromium.net.AndroidNetworkLibrary");  // is it in this loader?
    hookCronet(Java.ClassFactory.get(loader), "GMS loader");     // hook with that loader's own factory
  }});
}
```
- GMS attaches the Cronet implementation at runtime with a `DelegateLastClassLoader`. The default `Java.use` only sees the app loader, hence ClassNotFound (v16 failure). It walks every class loader, finds the one holding `AndroidNetworkLibrary`, and hooks through `Java.ClassFactory.get(loader)` [Device-verified, v17].
- `verifyServerCertificates` is called **by name** from native BoringSSL via JNI, so it is not subject to obfuscation.
- Return value `AndroidCertVerifyResult(0)` = `CertVerifyStatusAndroid.OK`. Since the constructor shape may vary by GMS version, it tries `(int)`, `(boolean, List)`, `(int, boolean, List)` in order, and if all fail it calls the original so the app does not break.
- This hook skips Chromium's entire Java verification step, so it also skips the platform NSC pin check that would have been called inside it [Inferred]. Double coverage overlapping with 4-2.
- In the v19 run, `[Cronet verify→OK]` fired **only once, for `config.mapbox.com`** [Device-verified]. Target API traffic went out through OkHttp (Conscrypt) and WebView, not Cronet, and the RootTrustManager hook in 4-2 handled both. This block stays for map (Mapbox) traffic. The possibility that Cronet calls target hosts on other screens (e.g. vehicle control, map routes) was not ruled out [Unverified].

### 4-7. Native `connect` logging
```js
Interceptor.attach(libc connect, { onEnter: parse sockaddr_in → if port 443/80 or proxy IP, log [connect] ip:port });
```
- It hooks a **libc** export, not libdxbase .text. XShield inspects trampolines in its own code; it has never killed the app for libc hooks [Device-verified, survived with the same hook since v15b].
- The filter's proxy IP is hardcoded to `[OLD_PROXY_IP]`. The current PC is `[PROXY_IP]`, so proxy connections are not caught by this filter and only direct 443/80 connections are logged. It is a logging issue unrelated to the bypass and was left as is; if needed, change `"[OLD_PROXY_IP]"` in the script to `"[PROXY_IP]"`.
- The purpose is visibility into "which connection goes to the proxy". In v15b this log established that Cronet properly uses the proxy (`[OLD_PROXY_IP]:9999 by libcronet...`) [Device-verified].
- No bypass function.

### 4-8. Background worker `com.recon3.T9`
```js
var Runnable=Java.registerClass({name:"com.recon3.T9", implements:[java.lang.Runnable], methods:{ run:function(){
  findCronet() every 500 ms for 10 s      // the GMS Cronet loader appears late, at first network use
  then every 20 s: heartbeat + retry findCronet() if not yet found, forever
}}});
Thread.$new(Runnable.$new()).start();
```
- The Cronet loader does not exist right after app start and appears on first use, so repeated searching is needed.
- **Why run it on a Java thread**: in `app_recon2.js`, heavy work like `Java.enumerateLoadedClasses` blocked the frida JS thread and starved timers [Device-verified]. Running on a real Java thread blocks neither the frida JS loop nor the app main thread.
- The heartbeat log is both a sign the script is alive and a test prompt ("try pressing search").

---

## 5. Security Layer ↔ Bypass Mapping

| # | [TARGET_APP]/XShield security layer | Neutralization | Where | Confidence |
|---|---|---|---|---|
| 1 | frida server file/port/maps strings | Custom build `bserver`, port 21534, renamed memfd | Environment | Device-verified |
| 2 | frida thread-name (gmain/gdbus/pool-frida) watchdog | Binary replacement of GLib thread names | Environment | Device-verified |
| 3 | frida unix socket | Renamed zymbiote socket | Environment | Device-verified |
| 4 | USB debugging (`adb_enabled` polled every 7 s) | USB debugging OFF, `-H` attach, boot-script start | Environment | Device-verified |
| 5 | Root file/mount indicators + native self-kill | Zygisk + DenyList + Shamiko (Enforce off) | Environment | Device-verified |
| 6 | Root — Magisk manager package → ROOTED verdict | Suppress `Scanrisk` (all categories) | v19 §4-1 | Device-verified |
| 6b | USBDEBUG (0x800) verdict | Same `Scanrisk` suppression | v19 §4-1 | Device-verified (v19 log) |
| 7 | APIHOOK (self-code hook detection) | Never touch libdxbase | Design | Device-verified (instant death if violated) |
| 8 | Timing check 0x465000 | No Stalker/single-step | Design | Static |
| 9 | APK CD CRC key / LIBMOD | Do not modify APK or .so (runtime Java hooks only) / auto-pass due to extractNativeLibs=false | Design | Static |
| 10 | Policy-mask self-repair | No data patching | Design | Static |
| 11 | NSC: user CAs not trusted | **Accept in `RootTrustManager.checkServerTrusted`** (inner TM hooks are backups, never reached) | v19 §4-2 | Device-verified (all 398 `[TM accept]` lines are RootTM) |
| 12 | NSC: pin-set on 4 target API hosts | The same RootTM hook never calls the original, so `checkPins` never runs (`checkPins` no-op is a backup) | v19 §4-2 | Device-verified ([HOST_WEB], [HOST_API] passed, `[Pin ignored]` zero) |
| 13 | App OkHttp pins (`okhttp3.l`, ccs json) | `okhttp3.l.a(String, …)` no-op | v19 §4-4 | Device-verified ([HOST_API] 16 times, [HOST_DOWNLOAD], [HOST_WWW], datadog) |
| 14 | GMS Cronet certificate verification | Search GMS loader → `verifyServerCertificates` → OK | v19 §4-6 | Device-verified, but mapbox only (target traffic does not use Cronet) |
| 15 | App [ERROR_CODE] trust-failure dialog | Does not occur as a result of 11 and 12 | — | Device-verified |
| 16 | `Stamp` header (lib[XXXX]-cipher white-box) | N/A (does not block capture; presumed not loaded in KR) | — | Static |
| 17 | MACRO auto-click detection | N/A (unrelated to traffic analysis) | — | Static |

---

## 6. Why the Network Bypass Took v12 → v19

| Version | Assumption | Result | Lesson |
|---|---|---|---|
| `ssl_bypass_v12.js` | Standard OkHttp + Conscrypt | No effect on app traffic | `okhttp3.OkHttpClient`/`CertificatePinner` ClassNotFound — renamed by R8 [Device-verified, v13] |
| `traffic_logger_v13.js` | Log every framework layer | App stack = obfuscated okhttp + retrofit + ktor + **Cronet**; search screen = WebView | Name-based hooks do not work on app code |
| `traffic_logger_v14.js` | Look for the pinner as `(String,List)`, proceed on WebView SslError | Pinner not found, SslError never fired | The shape guess was wrong, and the failure was not a WebView TLS error |
| `webview_probe_v15/v15b.js` | Proxy bypassed? Blocked? | libc connect shows **Cronet uses the proxy correctly**; the failure is the TLS handshake at the proxy | "Nothing in Caido" = handshake failure, not requests failing to arrive |
| `cronet_unpin_v16.js` | Hook Cronet's Java verification callback (default loader) | ClassNotFound | Cronet lives in the GMS dynamic loader |
| `cronet_unpin_v17.js` | Search class loaders, then hook | `[Cronet verify→OK] config.mapbox.com` fired | Cronet verification bypass path confirmed |
| base.apk static analysis | — | NSC user-CA distrust + pin-set, found `okhttp3.l.a(String, Function0)` | Installing a CA alone can never work |
| `capture_v18.js` | v17 + okhttp3.l + Conscrypt TMI | Firebase etc. OK in plaintext, **only target hosts get the [ERROR_CODE] error** | Touched only the inner TMI and missed the outer NSC `checkPins` |
| **`capture_v19.js`** | All three TM layers including outer NSC TM + exception diagnostics | **Full bypass** [Device-verified]. What fired: RootTrustManager (all OkHttp + WebView) + okhttp3.l; Cronet only for mapbox | Catching the single outermost entry of the trust decision (RootTrustManager) skips the NSC, CA and pin checks altogether |

---

## 7. Dead Ends (device/analysis stage) — kept from the predecessor

| Attempt | Script | Result | Cause / lesson |
|---|---|---|---|
| Block Java exit paths | `bypass_v1.js` | 0 blocks, still died [Device-verified] | At the time (pre-Shamiko) termination was a native direct syscall |
| Reporter category=0 | `bypass_v2.js`, `bypass_v2b.js` | Meaningless | Analyzed build (6.9.20.31) ≠ installed build (6.11.4.6). **Obtain the .so mapped on the device first** |
| Neutralize live addresses / read-only hooks | `bypass_v5.js`, `diag_v6.js`, `bypass_v7.js` | Died in 0.4–1.2 s [Device-verified] | APIHOOK. All hooking of libdxbase .text abandoned |
| Policy-mask data patch | — | Abandoned | Self-repair |
| Replace extracted .so + forge CRC (`tools/crc_forge.py`) | — | Impossible | extractNativeLibs=false, nothing to replace. Modifying the split APK needs re-signing |
| Suppress XShield dialog methods | `dialog_bypass_v8.js` | Called 0 times [Device-verified] | The alert is drawn by the app's Compose |
| "Elapsed time = passed" | `survive_check.js` | Misjudged | Judge only by the alert / detection reports |
| Install Caido CA in the user store | — | No effect [Device-verified] | NSC trusts user CAs only in debug |

---

## 8. Limitations and Cautions

1. **Suppressing `Scanrisk` only makes it "invisible"; it does not stop detection.** XShield keeps checking, recording in the sticky mask, and may report to `xo.fxshield.co.kr` [Inferred]. Whether the server classifies this device as risky is unknown [Unverified]. Keep this in mind if server responses look odd in a bug bounty report.
2. **If the environment changes, the native self-kill can come back.** Shamiko/DenyList settings and the bserver version are prerequisites. E.g. returning to the stock frida server or re-enabling LSPosed will kill the app natively regardless of `Scanrisk`.
3. **Put no hooks inside libdxbase** (read-only included). Do not use Stalker. Keep USB debugging OFF.
4. Things that may change with an app update: R8 names such as `okhttp3.l` (check the `[okhttp3.l method]` log line), the GMS Cronet `AndroidCertVerifyResult` constructor shape, the XShield version (currently 6.11.4.6). `Scanrisk` and `verifyServerCertificates` have names fixed by reflection/JNI and are relatively stable [Inferred].
5. The TM neutralization in 4-2 disables certificate validation for **the whole app**. Test devices only.

---

## 9. Remaining Work / Worth Checking

1. ~~Find the lines in `cap19.txt` that let target hosts through~~ → done 2026-12-19: RootTrustManager hook + okhttp3.l (§4-2, §4-4).
1-1. XShield moved to 6.11.7.9. Updating the static analysis (2-A offsets) requires extracting libdxbase.so again from the new `split_config.arm64_v8a.apk`. Not needed for the bypass.
2. During long use, keep watching whether `[Scanrisk suppressed]` shows categories other than ROOTED.
3. Whether ROOTED disappears even without frida after Magisk app → Settings → "Hide the Magisk app" (repackaging the manager under a random package name) [Unverified].
4. Check in Caido whether domestic requests carry the `Stamp` header, and on the phone whether it is loaded with `Process.findModuleByName('lib[XXXX]-cipher.so')`.
5. Whether the MQTT ([HOST_MQTT]) connection is captured by Caido (as TCP MQTT over TLS it may not use the HTTP proxy) [Unverified].

---

## Appendix A. File List (project `libdxbase-analysis/` and PC `frida_new\`)

| File | Purpose | Result |
|---|---|---|
| `bypass_v1.js` | Block Java exit paths | Failed (native termination) |
| `bypass_v2.js`, `bypass_v2b.js` | Reporter category=0 | Ineffective (different build) |
| `recon_v3.js`, `memdump.js` | Recon, .text dump | Found build mismatch |
| `bypass_v5.js`, `diag_v6.js`, `bypass_v7.js` | Hook libdxbase live addresses | Instant death → APIHOOK confirmed |
| `survive_check.js` | No-contact survival check | Self-kill gone under Shamiko |
| `app_recon.js` / `2` / `3` | Alert/class/window recon | Compose alert, class-loader structure |
| `dialog_bypass_v8.js` | Suppress XShield dialog | Never called |
| `verdict_hunt_v9.js` | Observe all of com.xshield | Found callback `security.b` |
| `security_recon_v10.js` | Observe app security callback | Confirmed `Scanrisk` + Magisk package as cause |
| `bypass_scanrisk_v11.js` | Suppress Scanrisk | **Success (root)** |
| `ssl_unpin_v1.js`, `ssl_bypass_v12.js` | Name-based SSL bypass | Not applied to app traffic |
| `traffic_logger_v13.js`, `traffic_logger_v14.js` | All-layer traffic logging | Confirmed obfuscated okhttp, Cronet, WebView |
| `webview_probe_v15.js`, `webview_probe_v15b.js` | Native connect/DNS probe | Confirmed Cronet via proxy + handshake failure |
| `cronet_unpin_v16.js` | Cronet verification (default loader) | ClassNotFound |
| `cronet_unpin_v17.js` | Cronet verification (GMS loader) | Success (mapbox) |
| `capture_v18.js` | Integrated capture | Only target hosts fail with [ERROR_CODE] |
| **`capture_v19.js`** | Integrated + NSC pin neutralization + exception diagnostics | **Full success** |
| `[PREV_DOC].md` | Summary as of v12 | Predecessor of this document |
| `notes.md` | Full hypothesis/verification log | |
| `decrypted_strings.txt` | ~570 decrypted strings from the older libdxbase | |
| `live/libdxbase_live.so`, `live/ghidra_decomp_live_base0x100000.c` | Installed binary and its decompilation | |
| `apk/base.apk` | [APP_VERSION] base APK (split .so APK not copied) | |
| `tools/emu.py`, `tools/decall.py`, `tools/crc_forge.py` | String-decryption emulation, CRC forging | |
| `../frida-renamed-17.31.1/` | bserver build outputs, patches, README | |

Of these, only `capture_v19.js`, `cronet_unpin_v17.js` and `bypass_scanrisk_v11.js` (masked) are included in this repository.
