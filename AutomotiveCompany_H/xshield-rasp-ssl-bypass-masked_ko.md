# 상용 RASP(XShield) + 3중 SSL 피닝 앱 보안 구조와 `capture_v19.js` 우회 해설

> 본 문서는 대상 앱·기업 식별 정보를 마스킹한 기술 분석 자료임. 앱명·패키지·호스트·핀 값·오류 코드·IP 등은 아래 토큰으로 대체함.
>
> | 토큰 | 의미 |
> |---|---|
> | `[TARGET_APP]` / `[PACKAGE_NAME]` / `[APP_VERSION]` | 대상 앱 이름 / 패키지명 / 버전 |
> | `[APP_NS]` / `[SDK_NS]` | 앱 자체 코드 / 앱 내 커넥티드카 SDK 의 Java 패키지 접두사 |
> | `[HOST_*]` / `[API_IP]` | 대상사 서버 호스트 / 그 IP |
> | `[PIN_*]` | SPKI 핀 값 |
> | `[ERROR_CODE]` | 앱 자체 TLS 실패 오류 코드 |
> | `[DEVICE]` / `[PHONE_IP]` / `[PROXY_IP]` / `[OLD_PROXY_IP]` | 테스트 기기 / 폰 IP / 프록시 PC IP / 이전 프록시 IP |
> | `[MASKED]` | 바이너리 해시 등 식별 가능한 값 |

작성일: 2026-12-19
범위: 첫 분석(2026-12-11)부터 `capture_v19.js` 로 SSL 피닝까지 전부 우회된 시점까지
선행 문서: `[PREV_DOC].md` (2026-12-12, v12 시점까지). 이 문서는 그 내용을 유지하면서 네트워크 계층(v13~v19)과 v19 코드 해설을 더한 완결판이다.
근거 자료: `notes.md`(가설/검증 로그), 각 스크립트 원본, `apk/base.apk` 정적 분석, `live/libdxbase_live.so` 디컴파일, 분석자가 붙여 준 기기 실행 로그

### 표기 규칙
- **[기기 확인]** 실제 폰에서 실행해 결과를 화면이나 로그로 확인한 사실
- **[정적 분석]** Ghidra 디컴파일·디스어셈블리·에뮬레이션, APK 리소스/DEX 읽기로만 도출한 내용
- **[추론]** AOSP·Chromium 의 일반 동작 지식이나 간접 증거로 판단한 것. 이 앱에서 직접 관찰하지는 않음
- **[미검증]** 아직 확인하지 않은 것

---

## 0. 한 장 요약

[TARGET_APP]는 보안을 **두 층**으로 쌓았다.

1. **기기/런타임 보호 = XShield (NSHC) 6.11.4.6, 네이티브 코어 `libdxbase.so`**
   루팅·frida·후킹·USB 디버깅·VM·매크로 등을 네이티브 스레드로 검사하고, 판정을 앱이 등록한 Java 콜백 `[APP_NS].security.b.Scanrisk(...)` 으로 올린다. 앱은 이 콜백을 받아 Compose 알림창("ROOTED" + "확인" → 종료)을 띄운다. 자기 코드 후킹은 읽기 전용이라도 잡아내고(APIHOOK), 함수 포인터 XOR, 문자열 암호화, libc 우회 직접 svc, 워치독, 크래시 위장 종료로 분석을 방해한다.
2. **네트워크 보호 = 3중 인증서 검증**
   - `network_security_config.xml`: 사용자 CA 불신 + 대상 API 호스트 4개에 **pin-set (Amazon 루트 계열)**
   - 앱 자체 OkHttp 핀(`assets/ccs_ssl_pinning_keys.json`, R8 이름 `okhttp3.l`)
   - Google Play 서비스(GMS)에서 동적으로 받아오는 **Cronet** 의 인증서 검증 콜백

`capture_v19.js` 는 **libdxbase.so 를 한 바이트도 건드리지 않고**, 모두 Java(ART) 레벨에서:
- XShield 판정이 앱에 도달하는 마지막 관문 `Scanrisk` 를 삼키고,
- 플랫폼 TrustManager 3종(`RootTrustManager` → `NetworkSecurityTrustManager` → Conscrypt `TrustManagerImpl`)의 체인 검증과 **NSC 핀 검사 `checkPins`** 를 무력화하고 (실제 로그상 결정타는 맨 바깥 `RootTrustManager.checkServerTrusted` 하나 — OkHttp 와 WebView 트래픽 전부가 여기서 수락됨),
- 앱 OkHttp 핀너 `okhttp3.l.a(...)` 를 no-op 으로 바꾸고,
- GMS 클래스로더 안에 숨은 Cronet `verifyServerCertificates` 를 항상 OK 로 만들고 (이번 실행에선 mapbox 만 해당),
- Conscrypt 소켓 스트림에서 TLS 평문을 함께 기록한다.

여기에 **환경 준비**(흔적 지운 커스텀 frida-server `bserver`, Magisk Zygisk+DenyList+Shamiko, USB 디버깅 OFF)가 깔려 있어야 동작한다. 스크립트 혼자서 XShield 의 네이티브 탐지를 다 막는 것이 아니다.

최종 결과: 분석자 확인 — **v19 로 루팅 알림창 없이 앱을 정상 사용하고, 대상 API 를 포함한 HTTPS 가 프록시(Caido)에 평문으로 잡힌다.** [기기 확인]

`cap19.txt` 로그(2026-12-19, 약 2시간 실행)로 확인한 결정적 사실 [기기 확인]:
- 대상 호스트([HOST_WEB], [HOST_API], [HOST_ACCOUNT], [HOST_IDP], [HOST_NOTICE_API], awswaf 토큰 호스트 등)를 통과시킨 것은 **`RootTrustManager.checkServerTrusted` 훅**이다. `[TM 수락]` 398줄이 전부 이 클래스이고, 안쪽 `NetworkSecurityTrustManager`·`TrustManagerImpl`·`checkPins`(`[Pin 무시]`) 줄은 **0건**이다. 바깥 관문에서 바로 수락하고 원본을 호출하지 않기 때문에 안쪽 검사(핀 포함)가 아예 실행되지 않는다.
- `[Cronet verify→OK]` 는 `config.mapbox.com` 1건뿐이다. 대상 트래픽을 나른 것은 Cronet 이 아니다.
- 앱 OkHttp 핀너 `okhttp3.l.a` 는 실제 앱 호스트에서 발화했다: [HOST_API](다수), [HOST_DOWNLOAD], [HOST_WWW], browser-intake-datadoghq.com.
- `[★EXC]` 0건. 어떤 인증서 예외도 생성되지 않았다.
- `Scanrisk` 억제가 **두 판정**을 잡았다: `(1 ¦ 00000800 ¦ USBDEBUG ¦ USB Debugging ¦ 6.11.7.9)`, `(1 ¦ 00004000 ¦ ROOTED ¦ com.topjohnwu.magisk ¦ 6.11.7.9)`.
- **XShield 버전이 6.11.7.9 로 바뀌었다** (앱 업데이트). 정적 분석은 6.11.4.6 기준이므로 2-A 의 함수 오프셋은 현재 설치본과 다를 수 있다. 반면 `Scanrisk` 기반 우회는 업데이트 후에도 그대로 동작했다.

---

## 1. 대상과 환경

| 항목 | 값 |
|---|---|
| 앱 | [TARGET_APP] [APP_VERSION], 패키지 `[PACKAGE_NAME]` [정적 분석] |
| SDK | minSdk 29, **targetSdk 37**, `android:debuggable` 없음 [정적 분석] |
| 런처 / Application | `[APP_NS].main.MainActivity` / `[APP_NS].[APP_CLASS]Application` |
| 앱 코드 | R8 난독화 (okhttp3 → `okhttp3.a…z1`, retrofit2, io.ktor 등 이름 축약), UI 는 Jetpack Compose |
| 보호 솔루션 | **XShield (NSHC)**, 네이티브 코어 `libdxbase.so` |
| 현재 XShield 버전 | **6.11.7.9** (2026-12-19 `Scanrisk` 인자로 확인, 앱 업데이트됨. 바이너리는 아직 확보 안 함) [기기 확인] |
| 정적 분석한 libdxbase.so | XShield **6.11.4.6** (2026-12-12 당시 설치본), sha256 `[MASKED]`, 520116 B → `live/libdxbase_live.so` |
| 처음 분석한 사본 | XShield 6.9.20.31, sha256 `[MASKED]`, 515332 B (PC 의 구버전 APK. **기기 설치본과 다른 빌드**) |
| 네이티브 배치 | `extractNativeLibs=false`, split APK(`requiredSplitTypes=base__abi,base__density`). 모든 .so 는 `split_config.arm64_v8a.apk` 안에서 직접 mmap, `/data/app/<pkg>/lib/arm64/` 는 비어 있음 [기기 확인 + 정적 분석] |
| base.apk | sha256 `[MASKED]`, 약 110 MB → `apk/base.apk` |

테스트 기기: [DEVICE], Android 10, arm64, Magisk 루팅, 폰 IP `[PHONE_IP]`.
프록시: **Caido**, Windows PC `[PROXY_IP]:9999` (2026-12-19 v19 실행 기준. 12-13 에는 `[OLD_PROXY_IP]` 였음 — PC IP 가 DHCP 로 바뀜. Burp 아님, 8080 아님).

---

## 2. [TARGET_APP]가 쌓은 보안 — 계층별

전체 그림:

```
┌──────────────────────── 앱 프로세스 [PACKAGE_NAME] ────────────────────────┐
│                                                                                   │
│  [A] XShield libdxbase.so (네이티브)                                               │
│      탐지 스레드들: 루팅 / frida / 후킹 / USB / VM / 매크로 / 미러링 / VPN ...      │
│        │                                                                          │
│        ▼ 리포터 FUN_0011bf60 → 싱크 FUN_0011fe8c (정책마스크 & 카테고리)            │
│        │        └→ 대응 스레드 → (환경에 따라) 네이티브 직접 종료                     │
│        ▼ JNI NewStringUTF                                                         │
│  [B] com.xshield.f.run()  ── 리플렉션 ──▶ [APP_NS].security.b.Scanrisk(...)   │
│                                              ▼                                    │
│                                    앱 Compose 알림창 "ROOTED" → 확인 → 종료         │
│                                                                                   │
│  [C] 네트워크                                                                      │
│      OkHttp(난독) / HttpURLConnection ─▶ Conscrypt ─▶ NSC(RootTM→NetworkSecurityTM │
│                                                     ─▶ checkPins + TrustManagerImpl)│
│      + 앱 자체 핀 okhttp3.l (ccs_ssl_pinning_keys.json)                             │
│      Cronet(GMS 동적 로드) ─▶ AndroidNetworkLibrary.verifyServerCertificates (Java)  │
│      실패 시 앱 자체 오류창 "네트워크 인증서 정보를 신뢰할 수 없습니다 ([ERROR_CODE])" │
└───────────────────────────────────────────────────────────────────────────────────┘
```

### 2-A. XShield 네이티브 탐지 계층 (`libdxbase.so`)

#### 2-A-1. 탐지 → 대응 파이프라인 [정적 분석, 프롤로그 바이트는 기기 메모리와 일치 확인]
라이브 빌드(6.11.4.6) 기준, 런타임 오프셋 = Ghidra 주소 − 0x100000.

| 역할 | 함수 | 런타임 오프셋 |
|---|---|---|
| 탐지 리포터(모든 탐지의 수렴점) | FUN_0011bf60 (`cmp w1,#0x40000`) | +0x1bf60, 바이트 `ff8307d1fd7b19a9` |
| 탐지 싱크(대응 결정) | FUN_0011fe8c | +0x1fe8c, 바이트 `fd7bbaa9fc0b00f9` |
| 응답 핸들러 | FUN_0011f80c (포인터 DAT_00188d50 = 0xdfd8ec9f ^ 0xdfc91493) | +0x1f80c |
| frida 스레드명 워치독 | FUN_00142140 → FUN_001422f0 | +0x42140 |
| 대응 스레드 | FUN_0012127c / 00121b14 / 00122474 / 00123498 / 0012362c | |
| 문자열 복호화기 | FUN_00125294 (구버전 FUN_00124124) | |
| 정책 마스크 / sticky 마스크 | DAT_00187ad0 / DAT_00187ae8 | +0x87ad0 / +0x87ae8 |

- 탐지 함수는 "검사 후 리포터 호출"만 한다. 리포터가 sticky 마스크에 비트를 세우고, 싱크가 `정책 마스크 & 카테고리` 일 때만 보고 문자열("O3,%4.4X,%8.8x,%s,...,버전")을 만들고 대응 스레드를 띄운다.
- 판정은 JNI `NewStringUTF`(JNIEnv+0x538)로 Java 에 문자열로 넘어간다.

#### 2-A-2. 탐지 카테고리 비트 [정적 분석, ROOTED=0x4000 은 기기 Scanrisk 인자로 확인]

| bit | 이름 | bit | 이름 | bit | 이름 |
|---|---|---|---|---|---|
| 0x20 | VPN | 0x800 | USBDEBUG | 0x40000 | APIHOOK |
| 0x40 | ODEX | 0x1000 | VM | 0x100000 | MEM |
| 0x100 | HACKTOOL | 0x4000 | **ROOTED** | 0x200000 | ATRACE |
| 0x200 | MACRO | 0x10000 | LIBMOD | 0x1000000 | MIRRORING |
| 0x400 | RISKWARE | 0x20000 | LOCATION | 0x10000000 | APKMOD |

#### 2-A-3. 루팅 탐지
- **실제로 걸린 원인** [기기 확인]: `Scanrisk(1, "00004000", "ROOTED", "com.topjohnwu.magisk", "6.11.4.6")` — 설치된 **Magisk 매니저 앱 패키지**를 PackageManager 로 찾아냈다. su 바이너리·마운트·프로퍼티가 아니므로 DenyList·Shamiko(파일/마운트 은폐)로는 이 탐지가 사라지지 않았다.
- 그 밖에 라이브러리가 가진 지표 [정적 분석, 구버전 복호 문자열 `decrypted_strings.txt`]: `/sbin/.magisk`, `/sbin/magisk`, `/sbin/magisk.hide`, `libmagisk*.so`, `io.github.huskydg.magisk`(Kitsune), 다수의 `su` 경로, 7가지 방식(fopen/open/stat/lstat/access/glob 등)의 파일 존재 검사 스레드. 이 환경에서는 이들 중 어느 것도 Scanrisk 로 올라오지 않았다 [기기 확인].

#### 2-A-4. frida / 후킹 탐지
- **스레드명** [정적 분석, 디스어셈블리]: `/proc/self/task/<tid>/status` 의 Name 을 `gmain`, `gdbus`, `pool-frida` 와 비교. 발견하면 워치독 토큰(`DAT ^ 0x40000`)을 갱신하지 않아 워치독이 svc 로 종료.
- **maps 문자열** [정적 분석]: `/proc/self/maps` 에서 `frida-agent`, `.frida.server`, `libxposed_`, `XposedBridge` strstr.
- **unix 소켓** [정적 분석]: `/proc/self/net/unix` 의 frida 소켓.
- **파일 스캔** [정적 분석]: `/data/local/tmp/frida-server`, `/data/local/tmp/re.frida.server/frida-agent-32.so`.
- **APIHOOK — 자기 코드 후킹 탐지** [기기 확인]: libdxbase 의 리포터/싱크에 `Interceptor.attach` 를 걸면 인자를 바꾸지 않는 읽기 전용이라도 0.4~1.2초 만에 프로세스가 죽었다 (`bypass_v5.js`, `diag_v6.js`, `bypass_v7.js`). 트램폴린의 존재 자체가 탐지된다.
- **타이밍 검사** [정적 분석]: 인라인 svc `openat(/proc/...)` 전후로 `cntvct_el0` 를 읽어 `0x465000` tick(19.2MHz 기준 약 240ms) 초과면 탐지. 구버전 5곳, 라이브 9곳. Interceptor 는 raw svc 를 느리게 하지 않으므로 무관하고, Stalker·single-step·ptrace 처럼 큰 지연을 잡는 용도다.

#### 2-A-5. USB 디버깅 탐지 [기기 확인]
- `com.xshield.h.a(String)`(Java 측 문자열 복호기)가 약 7초마다 `"adb_enabled"` 를 복호 → Settings 폴링.
- USB 디버깅 ON 이면 XShield 자체 "USB debugger detected" 다이얼로그로 앱이 멈춘다.
- 이 판정도 `Scanrisk` 로 올라온다: v19 로그 `Scanrisk(1, "00000800", "USBDEBUG", "USB Debugging", "6.11.7.9")` [기기 확인]. 이번 실행 때 USB 디버깅이 실제로 켜져 있었는지는 확인하지 않았다 [미검증]. 어쨌든 v19 는 이 판정도 삼키므로 USB 게이트도 함께 막는다.

#### 2-A-6. 무결성 검사 [정적 분석]
- **FUN_00133594 — APK 중앙 디렉터리 기반 키**: APK zip 의 central directory 를 직접 파싱, 엔트리마다 `CRC32 ^ size` 를 dex / `lib/arm64-v8a/*`(자기 자신 포함) / `assets/*` 별로 XOR 누적해 키를 만든다. 이 키로 가장 큰 번호 classesN.dex 의 오프셋 0x220 에 있는 XShield 설정 블롭(LCG `x*0x343fd+0x269ec3` XOR)을 풀어 정책 마스크를 얻는다. 검증값이 틀리면 -128 을 Java 로 반환.
  → **메모리의 코드 해시가 아니다.** APK 파일이 바뀌면 깨지지만, 런타임 후킹은 이 검사에 걸리지 않는다.
- **FUN_0013f518 (LIBMOD 0x583)**: 추출된 lib 디렉터리의 각 .so 크기·CRC32 를 위 테이블과 비교. `extractNativeLibs=false` 라 디렉터리가 비어 있어 **사실상 항상 통과**.
- **정책 마스크 자가복구**: 싱크가 부르는 FUN_00120cdc 가 `DAT_00187ad0` 이 설정값과 다르면 되돌리고 변조 대응 `FUN_0012285c(1)` 을 호출 → 메모리 데이터 패치도 막힌다.

#### 2-A-7. 분석 방해 장치 [정적 분석]
- **문자열 암호화**: 탐지 문자열 평문 0개. 복호기 FUN_00124124(구버전) 를 unicorn 으로 에뮬레이션해 약 570개 복구.
- **함수 포인터 XOR**: 응답 핸들러 주소를 상수 XOR 로 저장, 런타임에 복원.
- **libc 우회 직접 svc**: openat/getdents64/exit_group 등을 인라인 `svc #0` 로 호출 → libc 후킹으로는 보이지 않는다.
- **크래시 위장 종료**: 응답 핸들러(구버전 0x11e6e8) 4갈래 모두 종료. 3갈래는 LR 을 `GOT[malloc]+5` 같은 libc 내부 비정렬 주소로 바꿔 ret → libc 버그처럼 보이는 크래시, 1갈래는 exit_group. 처음 노트의 "1/4 확률 종료"는 Ghidra 디컴파일 오류였다.
- **워치독 + 자가 재생성**: 탐지 스레드가 토큰을 예상대로 바꿨는지 역검증, 최대 3회 재생성 → 스레드만 죽이는 우회가 안 통한다.
- **svc 직전 x30 조작**: Ghidra 디컴파일이 함수 후반부를 자주 잘라먹는다. 핵심 함수는 디스어셈블리로 확인해야 한다.

#### 2-A-8. 기타
- `DAT_00185328` / `FUN_0011a370` CRC32 = 무결성이 아니라 **MACRO(0x200) 자동클릭 탐지**(좌표 문자열 CRC 링버퍼) [정적 분석].
- libdxbase 가 앱 시작 3초 안에 `xo.fxshield.co.kr` 를 두 번 resolve — XShield 서버로 phone-home [기기 확인, `webview_probe_v15b.js` getaddrinfo 로그]. 차단 시 영향은 미검증.

### 2-B. 판정 전달 계층 (Java) [기기 확인]
- 앱 초기화 때 네이티브 `com.xshield.da.d`(인자 19개) 가 반환하는 설정 문자열에 **앱이 등록한 콜백 클래스 `[APP_NS].security.b`** 가 들어 있다 (`verdict_hunt_v9.js`).
- 약 3.0초에 `com.xshield.f.run()` 이 메인 Handler 에서 실행되며 리플렉션으로 `[APP_NS].security.b.Scanrisk(int 건수, String 카테고리hex, String 카테고리명, String 상세, String XShield버전)` 를 부른다 (`security_recon_v10.js`).
- `Scanrisk` 내부에서 `security.c.a(String)` → `FxShieldDetectionType` enum 매핑 → 앱 Compose 상태 변경 → 약 3.9초에 Compose AlertDialog (제목 = 카테고리명 원문 "ROOTED", 본문 한국어 "보안 위협 감지…", 버튼 "확인"). "확인"을 누르면 앱이 종료.
- 알림창은 XShield 헬퍼가 아니라 **앱 자체 UI** 다 (`dialog_bypass_v8.js` 에서 com.xshield 다이얼로그 메서드는 한 번도 불리지 않음).
- 이 설계의 약점: XShield 의 모든 네이티브 판정이 결국 **앱 코드의 메서드 하나**를 지나간다. 그 메서드는 R8 대상이 아니라 이름(`Scanrisk`)이 그대로 남아 있다 (리플렉션으로 불리므로 이름을 바꿀 수 없음) [추론].

### 2-C. 네트워크 보안 계층

#### 2-C-1. Network Security Config [정적 분석, base.apk 의 res/xml/network_security_config.xml 원문]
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
의미:
1. **사용자 CA 불신**: user CA 신뢰는 `debug-overrides` 안에만 있고 APK 는 debuggable 이 아니라 무시된다. `base-config` 에 trust-anchors 가 없고 targetSdk ≥ 24 → 시스템 CA 만 신뢰. 그래서 분석자가 "사용자 인증서"로 넣은 Caido CA 는 처음부터 효과가 없었다 [정적 분석 + 기기 확인(Caido 미수신)].
2. **pin-set**: 대상 API 호스트 4개(서브도메인 제외)에 SPKI 핀 5개, `expiration` 없음, `overridePins` 없음. 핀 값은 Amazon Root CA 1~4 + Starfield Services Root G2 로 알려진 값이다 [추론, 인증서로 재계산하지 않음]. 따라서 **Caido CA 를 시스템 저장소에 넣어도 이 4개 호스트는 핀 검사에서 실패**한다.
3. cleartext 는 전역 허용, 위 4개만 금지.

#### 2-C-2. 앱 자체 OkHttp 핀 [정적 분석]
- `assets/ccs_ssl_pinning_keys.json`: `(prd|stg).[HOST_CCAPI]`, `(stg-)[HOST_MQTT]`(MQTT), `(m|m2).[HOST_LOCSHARE]` 에 대해 `sha256/[PIN_A]`, `sha256/[PIN_B]` 두 핀.
- 로더 `[SDK_NS].data.di.b.b(Context)` → `SslCertificateConfig`. 사용처: 인터셉터 `[SDK_NS].data.common.interceptor.h.a(...)`(응답 연결의 handshake 인증서 직접 검사), `MQTTUseCase.connectWithSubscribe`.
- R8 이름: `okhttp3.k` = `CertificatePinner.Pin`, **`okhttp3.l` = `CertificatePinner`**, 검사 메서드 = `okhttp3.l.a(String, kotlin.jvm.functions.a)` (원본 `check$okhttp(hostname, Function0)`).
- v18 에서는 `host="localhost"` 에서만 발화했지만, v19 의 긴 실행에서는 **실제 앱 호스트에서 발화**했다: [HOST_API](16회), [HOST_DOWNLOAD], [HOST_WWW], browser-intake-datadoghq.com [기기 확인]. 즉 이 핀 계층은 실제로 쓰이고 있고, 막지 않으면 [HOST_API] 요청이 OkHttp 레벨에서 끊긴다 [추론]. (v18 의 "localhost 만" 관찰은 짧은 실행이라 생긴 것으로 대체한다.)

#### 2-C-3. Cronet (Google Play 서비스판) [기기 확인 + 정적 분석]
- 앱 DEX 에는 `org.chromium.net` API 껍데기 55개뿐이고 구현이 없다 [정적 분석]. 구현은 런타임에 GMS 가 내려준다: `dalvik.system.DelegateLastClassLoader` over `/data/user_de/0/com.google.android.gms/app_chimera/m/0000016d/CronetDynamite.uncompressed.apk` [기기 확인].
- 네이티브 `libcronet.157.0.8103.14.so` 가 Wi-Fi 프록시를 정상적으로 따라 `[OLD_PROXY_IP]:9999` 로 접속한다 [기기 확인, v15b].
- 인증서 검증은 네이티브(BoringSSL)가 JNI 로 Java 콜백 `org.chromium.net.AndroidNetworkLibrary.verifyServerCertificates([[B, String, String, [B, [B) → AndroidCertVerifyResult` 를 부른다 [기기 확인, v17 발화]. 이 콜백은 내부에서 `X509TrustManagerExtensions.checkServerTrusted(chain, authType, host)` 로 플랫폼 NSC(핀 포함)를 탄다 [추론, Chromium 소스 지식].
- 기본 클래스로더로는 이 클래스들이 보이지 않는다 → 이름 기반 `Java.use` 가 ClassNotFound (v16 실패 원인).

#### 2-C-4. 앱 자체 TLS 실패 보고 [기기 확인]
- 신뢰 실패 시 앱이 직접 "현재 연결된 네트워크 인증서 정보를 신뢰할 수 없습니다 … (오류 코드: [ERROR_CODE])" 다이얼로그를 띄운다 (v18 실행 시 관찰). 핀 걸린 대상 호스트만 막히고 Firebase/GTM/Airbridge 는 통과했다.

#### 2-C-5. lib[XXXX]-cipher.so — 본문 암호화 아님 [정적 분석]
- 유일한 JNI: `[SDK_NS].data.common.header.RequestHeader.encryptFromJNI(boolean isProduction, int whiteboxCode, String)` → byte[] → base64 → **`Stamp` 요청 헤더**. 입력 = `"<값>:<unix초>:<ccs userId>"`. 화이트박스 암호.
- `Area == KR` 이면 로드 자체를 건너뛰는 코드 → 국내 트래픽에는 Stamp 가 안 붙을 가능성이 크다 [정적 분석, 기기 미검증].
- 초기 문서의 "요청 본문 암호화" 가정은 **틀렸다**.

---

## 3. 우회의 바닥: 환경 준비 (스크립트 밖)

`capture_v19.js` 는 아래 환경 위에서만 의미가 있다. 각 항목이 막는 XShield 계층을 같이 적는다.

| 준비 | 무엇을 막나 | 상태 |
|---|---|---|
| frida 17.31.1 직접 빌드 `bserver` (포트 21534, 서버 디렉터리 `com.android.jit`, memfd `jit-cache-<arch>.so`) | 파일 스캔, `re.frida.server`, 27042 포트, maps 의 `frida-agent` (2-A-4) | [기기 확인] |
| GLib 스레드명 `gmain`/`gdbus`/`pool-spawner` 같은 길이 치환 | 스레드명 워치독 (2-A-4) | [기기 확인] |
| zymbiote 소켓 `@/frida-zymbiote-*` → `@/jit-cache-sync-*` | `/proc/self/net/unix` 검사 | [기기 확인] |
| v3: zymbiote 진입점 mprotect RWX / v4: backtracer 가 XOM 페이지를 `/proc/self/mem` 으로 읽음 | 이 기기 펌웨어의 execute-only .text 때문에 frida 가 기기 전체 앱·agent 를 크래시시키던 문제 (보안 기능 아님, 펌웨어 특성) | [기기 확인] |
| `-H [PHONE_IP]:21534` 네트워크 접속 + **USB 디버깅 OFF**, 서버는 `/data/adb/service.d/bserver.sh` 로 부팅 시 기동 | USB 디버깅 탐지 (2-A-5). USB 를 끄면 adbd 와 함께 서버가 죽으므로 부팅 스크립트 사용 | [기기 확인] |
| Magisk: Zygisk ON, DenyList 에 앱(자식 프로세스 포함), **Shamiko** 설치, "Enforce DenyList" 해제, LSPosed 비활성화, 재부팅 | 파일/마운트 기반 루팅 지표, 그리고 무엇보다 **네이티브 self-kill 이 사라짐** — 이후 앱을 끝내는 것은 앱 Java 알림창의 "확인" 버튼뿐 | [기기 확인] |
| libdxbase .text 무접촉, Stalker 미사용 | APIHOOK(자기 코드 후킹 탐지), 타이밍 검사 (2-A-4) | 원칙 |

Shamiko 환경에서 네이티브 self-kill 이 사라진 정확한 이유(어느 검사가 더 이상 대응 스레드를 띄우지 않게 됐는지)는 특정하지 않았다 [미검증]. 관찰된 사실은 "알림창이 뜬 채 '확인'을 누르지 않으면 앱이 무한정 산다"는 것이다 [기기 확인].

---

## 4. `capture_v19.js` 해부 — 블록별로 무엇을 어떻게 무력화하나

실행:
```
frida -H [PHONE_IP]:21534 -f [PACKAGE_NAME] -l capture_v19.js
```
로그 확인 (폰 루트 셸):
```
su -c "cat /data/data/[PACKAGE_NAME]/files/cap19.txt"
```

### 4-0. 로그 파일과 헬퍼
```js
var PKG="[PACKAGE_NAME]";
var LOG="/data/data/"+PKG+"/files/cap19.txt";
try{ F=new File(LOG,"w"); }catch(e){ ... }
function L(s){ ... F.write(l+"\n"); F.flush(); ... console.log(l); }
```
- 로그를 앱 자신의 `files` 디렉터리에 쓴다. `/data/local/tmp` 는 shell 소유라 앱 uid(10270)가 쓰지 못해 v7 까지 로그가 비어 있었다 [기기 확인].
- 줄마다 `flush()` → 앱이 갑자기 죽어도 마지막 줄까지 남는다.
- `printablePct` / `snip`: TLS 평문 캡처에서 출력 가능한 바이트 비율이 60% 넘는 버퍼만 문자열로 기록 (바이너리/압축 응답 걸러냄).
- `tryHook(label, fn)`: 훅마다 `[HOOK OK]` / `[HOOK 실패]` 를 남겨, 어떤 훅이 실제로 걸렸는지 로그만으로 판단할 수 있게 한다. v12 에서 "걸린 줄 알았는데 ClassNotFound 였던" 실수를 막는 장치다.

### 4-1. XShield 판정 차단 — `Scanrisk` 억제 → 2-B 계층 무력화
```js
var B=Java.use("[APP_NS].security.b");
B.Scanrisk.overloads.forEach(function(ov){
  ov.implementation=function(){
    L("[Scanrisk 억제] ("+인자들+")");
    return;                       // 원본을 호출하지 않음
  };
});
```
- **무엇을 막나**: XShield 네이티브가 내린 모든 판정(ROOTED 포함, 카테고리 무관)이 앱 UI 에 닿는 유일한 경로. 원본을 부르지 않으므로 `FxShieldDetectionType` 매핑도 Compose 상태 변경도 일어나지 않고 → **알림창이 아예 생기지 않는다** [기기 확인, v11 부터].
- **왜 여기인가**:
  - libdxbase 안(리포터/싱크)은 후킹 자체가 APIHOOK 으로 탐지된다 (2-A-4).
  - 정책 마스크 데이터 패치는 자가복구된다 (2-A-6).
  - `Scanrisk` 는 앱 코드이고, XShield 가 리플렉션으로 부르므로 R8 이 이름을 바꿀 수 없다.
  - XShield 의 Java 측 다이얼로그 메서드를 막는 방식(v8)은 헛방이었다 — 알림창은 앱이 띄운다.
- **안전장치**: 인자를 전부 기록한다. ROOTED 말고 다른 카테고리(APIHOOK, USBDEBUG, HACKTOOL …)가 새로 올라오면 `[Scanrisk 억제] (…)` 줄로 바로 드러난다. v11 때는 ROOTED 1건이었고, v19(XShield 6.11.7.9)에서는 3610ms 에 **USBDEBUG(0x800) + ROOTED(0x4000) 2건**이 함께 올라와 둘 다 억제됐다 [기기 확인].
- v19 는 `Java.perform` 진입 즉시 이 훅을 건다. v11 은 클래스 로딩 경쟁 때문에 20ms 간격 재시도를 했지만 `-f` spawn 에서는 앱 클래스가 이 시점에 이미 로드 가능해 한 번에 걸린다 [추론, v18/v19 에서 `[HOOK OK] Scanrisk 억제` 정상].

### 4-2. ★ 플랫폼 TrustManager + NSC 핀 무력화 — `neutralizeTM()` → 2-C-1 계층 무력화
v19 가 v18 과 다른 핵심 블록이다.

배경 (Android 10 의 TLS 신뢰 구조) [추론, AOSP 지식]:
```
SSLContext 기본 TrustManager
  = android.security.net.config.RootTrustManager           ← 호스트명으로 domain-config 선택
      └→ android.security.net.config.NetworkSecurityTrustManager  ← 그 도메인의 NSC 정책
            ├→ com.android.org.conscrypt.TrustManagerImpl   ← 체인 구축·검증 (trust-anchors)
            └→ checkPins(체인)                              ← pin-set 비교, 불일치면 CertificateException
```
v18 은 맨 안쪽 `TrustManagerImpl` 만 우회했다. 그래서 Caido CA 체인이 "신뢰됨"으로 통과해도, 바깥 `NetworkSecurityTrustManager.checkPins` 가 Amazon 루트 핀과 맞지 않아 예외를 던졌고, 앱이 [ERROR_CODE] 오류창을 띄웠다 [기기 확인(오류창) + 추론(던진 위치)].

```js
function chainToList(chain){ var AL=ArrayList.$new(); for(...) AL.add(chain[i]); return AL; }
function neutralizeTM(cn){
  ["checkServerTrusted","checkTrustedRecursive","checkTrusted"].forEach(function(mn){
    C[mn].overloads.forEach(function(ov){
      var rt=ov.returnType.className;
      ov.implementation=function(){
        L("[TM 수락] "+cn+"."+mn+" (host=...)");
        if(rt==="java.util.List") return chainToList(arguments[0]);   // 받은 체인을 그대로 '검증된 체인'으로
        return;                                                        // void 형은 예외 없이 리턴 = 수락
      };
    });
  });
  if(C.checkPins) C.checkPins.overloads.forEach(function(ov){
    ov.implementation=function(){ L("[Pin 무시] "+cn+".checkPins"); return; };   // 핀 비교 생략
  });
}
neutralizeTM("android.security.net.config.NetworkSecurityTrustManager");
neutralizeTM("android.security.net.config.RootTrustManager");
neutralizeTM("com.android.org.conscrypt.TrustManagerImpl"); + T.verifyChain = c => c;
```
줄별 의미:
- **`checkServerTrusted` (3 클래스 전부, 모든 오버로드)**: X509TrustManager 표준 진입점. `(chain, authType)` 형은 void, `(chain, authType, host)` 형은 `List<X509Certificate>` 를 돌려준다. 예외를 던지지 않고 리턴 = "신뢰함".
- **반환형 분기 `chainToList`**: List 를 돌려줘야 하는 오버로드에 `undefined` 를 주면 호출자(Conscrypt, `X509TrustManagerExtensions`, OkHttp 의 체인 정리기)가 NPE 로 죽는다. 서버가 보낸 체인을 그대로 ArrayList 로 감싸 "검증된 체인"인 척 돌려준다.
- **`checkTrustedRecursive` / `checkTrusted`**: `TrustManagerImpl` 의 내부 체인 구축 함수. 프록시 CA 가 시스템 저장소에 없어도 체인 구축 실패가 나지 않게 한다.
- **`checkPins` no-op**: 이것이 NSC `<pin-set>` 의 실제 집행 지점이다. 비우면 [HOST_WEB] 등 4개 호스트의 Amazon 루트 핀 비교가 사라진다.
- **`verifyChain` → 받은 체인 반환**: Conscrypt 의 마지막 체인 검증(CT 등 포함)을 통과시킨다.
- **세 클래스를 모두 거는 이유**: 앱/라이브러리가 어느 층을 직접 쥐고 있을지 모르기 때문이다. 예를 들어 OkHttp 는 `SSLContext` 기본 TM(=RootTM) 을, Cronet 은 `X509TrustManagerExtensions` 를 통해 같은 RootTM 을 탄다. 바깥만 막으면 안쪽 직접 호출이 남고, 안쪽만 막으면(v18) 바깥 핀이 남는다.
- 이 블록은 **사용자 CA 불신(2-C-1 ①)과 pin-set(2-C-1 ②)을 동시에 무력화**한다. 그래서 Caido CA 를 시스템 저장소에 넣는 작업이 필요 없다.

**실제로 무엇이 발화했나 — `cap19.txt` 판독** [기기 확인]
```
[12822ms] [TM 수락] android.security.net.config.RootTrustManager.checkServerTrusted (host=[HOST_WEB])
[2975ms]  [TM 수락] android.security.net.config.RootTrustManager.checkServerTrusted (host=SSL socket over Socket[address=[HOST_API]/[API_IP],port=443,…)
[2978ms]  [Pin 통과] okhttp3.l.a([HOST_API])
```
- `[TM 수락]` 398줄 **전부** `RootTrustManager.checkServerTrusted`. `NetworkSecurityTrustManager`·`TrustManagerImpl` 의 `[TM 수락]` 과 `[Pin 무시]` 는 **0건**.
- 이유: v19 의 대체 구현은 원본을 호출하지 않고 바로 리턴한다. 맨 바깥 `RootTrustManager` 에서 수락하면 그 아래 `NetworkSecurityTrustManager` → `checkPins` → `TrustManagerImpl` 호출이 아예 일어나지 않는다. 안쪽 훅들은 "설치돼 있지만 도달하지 않는 예비 방어선"이다.
- 따라서 **NSC pin-set 과 사용자 CA 불신을 실제로 무너뜨린 한 줄은 `RootTrustManager.checkServerTrusted` 대체**다. v18 이 실패한 이유(안쪽 `TrustManagerImpl` 만 건드림 → 바깥 NSC 가 그대로 핀 검사)와 정확히 맞는다.
- `RootTrustManager` 는 `NetworkSecurityTrustManager` 의 하위 클래스가 아니라, 호스트명으로 도메인별 `NetworkSecurityTrustManager` 를 골라 위임하는 바깥 디스패처다 [추론, AOSP 지식].
- 로그의 host 표기 두 종류 [추론]:
  - `host=SSL socket over Socket[address=…]` → `checkServerTrusted(chain, authType, Socket)` 오버로드. Conscrypt 소켓(앱 OkHttp, Firebase 등)이 부르는 경로. [HOST_API], [HOST_DOWNLOAD], Firebase, Airbridge 가 여기.
  - `host=<호스트명>` → `checkServerTrusted(chain, authType, String host)` 오버로드 = `X509TrustManagerExtensions` 경유. **WebView(Chromium)** 가 인증서 검증을 Java 로 넘길 때 쓰는 경로다. [HOST_WEB](검색 화면 WebView), [HOST_WWW], [HOST_ACCOUNT], [HOST_IDP], [HOST_STATIC_ACCOUNT], [HOST_NOTICE], 광고/분석 트래커들이 여기.
  - 이로써 v13 때의 "WebView 는 네이티브 Chromium 이 검증하므로 Java 에서 손댈 수 없다"는 판단은 **틀렸다**. WebView 도 최종 신뢰 판단은 플랫폼 RootTrustManager 에 맡긴다.
- 통과가 확인된 대상사 호스트: [HOST_WEB], [HOST_API], [HOST_ACCOUNT], [HOST_IDP], [HOST_NOTICE_API], [HOST_NOTICE], [HOST_WWW], [HOST_STATIC_ACCOUNT], [HOST_DOWNLOAD], `*.ap-northeast-2.token.awswaf.com` (AWS WAF 토큰).
- 프록시 자기 연결(`Socket[address=/[PROXY_IP],port=9999]`)도 `[TM 수락]` 으로 찍힌다 — Caido 를 거친 TLS 가 이 훅에서 수락된 흔적이다.

### 4-3. 진단 — 인증서 예외가 어디서 터지는지 스택 기록 (우회 아님)
```js
["java.security.cert.CertificateException",
 "java.security.cert.CertPathValidatorException",
 "javax.net.ssl.SSLPeerUnverifiedException",
 "javax.net.ssl.SSLHandshakeException"].forEach(function(cn){
  E.$init.overloads.forEach(function(ov){ ov.implementation=function(){
    if(excLogged<15){ ... Thread.currentThread().getStackTrace() ... L("[★EXC "+cn+"] ..."); }
    return this.$init.apply(this,arguments);   // 예외 생성 자체는 그대로
  }; });
});
```
- 예외 생성자를 후킹해, 누가 인증서 예외를 만들었는지 스택(최대 20프레임, dalvik/reflect 제외)으로 15회까지 기록한다.
- 우회 효과는 없다. 4-2 로도 실패하면 **앱 자체 커스텀 TrustManager 나 인터셉터 클래스 이름**이 여기서 드러나도록 넣은 보험이다. 예외를 삼키지 않으므로 동작을 바꾸지 않는다.
- v19 실행 로그에서 `[★EXC]` 는 **0건**이었다 [기기 확인]. 인증서 예외가 한 번도 생성되지 않았다 = 앱 자체 커스텀 TrustManager 같은 숨은 검증 계층은 없었다.

### 4-4. 앱 OkHttp 핀너 `okhttp3.l` 무력화 → 2-C-2 계층
```js
var C=Java.use("okhttp3.l");
C.class.getDeclaredMethods().forEach(function(m){
  if(m.getName()==="a") L("[okhttp3.l 메서드] a("+파라미터+") -> "+반환형);      // 증거 덤프
  if(m.getName()==="a" && 첫 인자 == java.lang.String && 인자 ≥ 2){
    C.a.overload.apply(C.a, 파라미터타입).implementation=function(){
      L("[Pin 통과] okhttp3.l.a("+host+")"); return;                         // check() 생략
    };
  }
});
```
- R8 로 `CertificatePinner` → `okhttp3.l`, `check$okhttp(String, Function0)` → `a(String, kotlin.jvm.functions.a)` 가 됐다 [정적 분석].
- 이름 대신 **모양(첫 인자 String, 인자 2개 이상, 이름 a)** 으로 오버로드를 골라 전부 no-op 처리 → `ccs_ssl_pinning_keys.json` 핀([HOST_CCAPI], [HOST_LOCSHARE] 등) 무력화.
- 시그니처를 먼저 로그로 남기므로 앱 업데이트로 모양이 바뀌면 바로 알 수 있다.
- v14 는 `(String, List)` 모양으로 찾아서 놓쳤다. v18 부터 이 블록이 걸렸다. v19 로그에서 `[Pin 통과] okhttp3.l.a([HOST_API])` 16회, `[HOST_DOWNLOAD]`, `[HOST_WWW]` 2회, `browser-intake-datadoghq.com` 발화 [기기 확인]. 항상 같은 연결의 `RootTrustManager` 수락 직후(약 3~5ms 뒤)에 찍힌다 → 순서는 "플랫폼 TLS 신뢰 → OkHttp 핀 검사"이고, **두 층을 모두 막아야** [HOST_API] 요청이 나간다.
- MQTT([HOST_MQTT]) 경로는 OkHttp 가 아니라 별도 SSLSocketFactory 를 쓸 수 있다. 그 경우에도 4-2 의 플랫폼 TM 무력화가 덮는다고 본다 [추론, 미검증].

### 4-5. TLS 평문 캡처 — Conscrypt 소켓 스트림
```js
ConscryptEngineSocket$SSLOutputStream.write([B,int,int)         → [TLS-OUT ▶] 평문 요청
ConscryptFileDescriptorSocket$SSLOutputStream.write([B,int,int)
ConscryptEngineSocket$SSLInputStream.read([B,int,int)           → [TLS-IN ◀] 평문 응답
ConscryptFileDescriptorSocket$SSLInputStream.read([B,int,int)
```
- 암호화 직전/복호 직후 버퍼를 읽는다. 앱 OkHttp 가 난독화돼 있어도 Android 프레임워크의 Conscrypt 클래스 이름은 바뀌지 않으므로 안정적인 지점이다.
- 프록시(Caido) 없이도 요청/응답 앞부분(최대 600자)을 로그로 볼 수 있는 이중 경로. Firebase/GTM/Airbridge 평문 캡처는 v18 에서 확인됐다 [기기 확인].
- 한계: Cronet(BoringSSL) 트래픽은 Conscrypt 를 거치지 않아 여기 안 찍힌다. Cronet 평문은 Caido 쪽에서 본다.

### 4-6. Cronet 인증서 검증 강제 OK — GMS 클래스로더 탐색 → 2-C-3 계층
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
  if(hookCronet(Java,"default")) return;                  // 앱 로더에 있으면 바로
  Java.enumerateClassLoaders({onMatch:function(loader){
    loader.loadClass("org.chromium.net.AndroidNetworkLibrary");  // 이 로더에 있나?
    hookCronet(Java.ClassFactory.get(loader), "GMS loader");     // 그 로더 전용 팩토리로 후킹
  }});
}
```
- Cronet 구현은 GMS 가 런타임에 `DelegateLastClassLoader` 로 붙인다. 기본 `Java.use` 는 앱 로더만 보므로 ClassNotFound(v16 실패). 모든 클래스로더를 돌며 `AndroidNetworkLibrary` 를 가진 로더를 찾아 `Java.ClassFactory.get(loader)` 로 후킹한다 [기기 확인, v17].
- `verifyServerCertificates` 는 네이티브 BoringSSL 이 JNI 로 **이름 그대로** 부르는 메서드라 난독화 대상이 아니다.
- 반환값 `AndroidCertVerifyResult(0)` = `CertVerifyStatusAndroid.OK`. 생성자 모양이 GMS 버전에 따라 다를 수 있어 `(int)`, `(boolean, List)`, `(int, boolean, List)` 순서로 시도하고, 다 실패하면 원본을 호출해 앱을 깨뜨리지 않는다.
- 이 훅은 Chromium 의 Java 검증 단계 전체를 건너뛰므로, 그 안에서 호출됐을 플랫폼 NSC 핀 검사도 함께 건너뛴다 [추론]. 4-2 와 겹치는 이중 방어다.
- v19 실행에서 `[Cronet verify→OK]` 는 **`config.mapbox.com` 1건뿐**이다 [기기 확인]. 대상 API 트래픽은 Cronet 이 아니라 OkHttp(Conscrypt)와 WebView 로 나갔고, 이 둘은 4-2 의 RootTrustManager 훅이 처리했다. 이 블록은 지도(Mapbox) 트래픽용으로 남겨 둔다. 다른 화면(예: 차량 제어, 지도 경로)에서 Cronet 이 대상 호스트를 부를 가능성은 배제하지 않았다 [미검증].

### 4-7. 네이티브 `connect` 로깅
```js
Interceptor.attach(libc connect, { onEnter: sockaddr_in 파싱 → 포트 443/80 이거나 프록시 IP 면 [connect] ip:port });
```
- **libc** 의 export 에 거는 것이고 libdxbase .text 가 아니다. XShield 는 자기 코드의 트램폴린을 검사하지, libc 후킹으로 죽은 적은 없다 [기기 확인, v15b 이후 동일 훅으로 생존].
- 필터의 프록시 IP 가 `[OLD_PROXY_IP]` 로 하드코딩돼 있다. 현재 PC 는 `[PROXY_IP]` 이므로 프록시 연결은 이 필터에 안 걸리고 443/80 직접 연결만 찍힌다. 우회와 무관한 로깅 문제라 그대로 두었다; 필요하면 스크립트의 `"[OLD_PROXY_IP]"` 를 `"[PROXY_IP]"` 으로 바꾸면 된다.
- 목적은 "어느 연결이 프록시로 가는가"의 가시화다. v15b 에서 이 로그로 Cronet 이 프록시를 정상적으로 탄다는 것(`[OLD_PROXY_IP]:9999 by libcronet...`)을 확정했다 [기기 확인].
- 우회 기능은 없다.

### 4-8. 백그라운드 워커 `com.recon3.T9`
```js
var Runnable=Java.registerClass({name:"com.recon3.T9", implements:[java.lang.Runnable], methods:{ run:function(){
  10초 동안 500ms 간격으로 findCronet()      // GMS Cronet 로더는 첫 네트워크 시점에 늦게 생김
  이후 20초마다 heartbeat + (아직이면) findCronet() 재시도, 무한
}}});
Thread.$new(Runnable.$new()).start();
```
- Cronet 로더는 앱 시작 직후엔 없고 처음 쓰일 때 생기므로 반복 탐색이 필요하다.
- **Java 스레드에서 돌리는 이유**: `app_recon2.js` 에서 `Java.enumerateLoadedClasses` 같은 무거운 작업이 frida JS 스레드를 막아 타이머가 굶었다 [기기 확인]. 실제 Java 스레드에서 돌리면 frida JS 루프와 앱 메인 스레드를 막지 않는다.
- 하트비트 로그는 스크립트가 살아 있다는 표시이자 "검색을 눌러보세요"라는 테스트 유도 문구다.

---

## 5. 보안 계층 ↔ 우회 수단 대응표

| # | [TARGET_APP]/XShield 보안 계층 | 무력화 수단 | 위치 | 확인 수준 |
|---|---|---|---|---|
| 1 | frida 서버 파일/포트/maps 문자열 | 커스텀 빌드 `bserver`, 포트 21534, memfd 이름 변경 | 환경 | 기기 확인 |
| 2 | frida 스레드명 (gmain/gdbus/pool-frida) 워치독 | GLib 스레드명 바이너리 치환 | 환경 | 기기 확인 |
| 3 | frida unix 소켓 | zymbiote 소켓명 변경 | 환경 | 기기 확인 |
| 4 | USB 디버깅(`adb_enabled` 7초 폴링) | USB 디버깅 OFF, `-H` 접속, 부팅 스크립트 기동 | 환경 | 기기 확인 |
| 5 | 루팅 파일/마운트 지표 + 네이티브 self-kill | Zygisk + DenyList + Shamiko (Enforce 해제) | 환경 | 기기 확인 |
| 6 | 루팅 — Magisk 매니저 패키지 → ROOTED 판정 | `Scanrisk` 억제 (모든 카테고리) | v19 §4-1 | 기기 확인 |
| 6b | USBDEBUG(0x800) 판정 | 같은 `Scanrisk` 억제 | v19 §4-1 | 기기 확인 (v19 로그) |
| 7 | APIHOOK (자기 코드 후킹 탐지) | libdxbase 무접촉 원칙 | 설계 | 기기 확인 (어기면 즉사) |
| 8 | 타이밍 검사 0x465000 | Stalker/단일 스텝 미사용 | 설계 | 정적 분석 |
| 9 | APK CD CRC 키 / LIBMOD | APK·.so 를 바꾸지 않음 (런타임 Java 훅만) / extractNativeLibs=false 로 자동 통과 | 설계 | 정적 분석 |
| 10 | 정책 마스크 자가복구 | 데이터 패치 안 함 | 설계 | 정적 분석 |
| 11 | NSC: 사용자 CA 불신 | **`RootTrustManager.checkServerTrusted` 수락** (안쪽 TM 훅은 예비, 미도달) | v19 §4-2 | 기기 확인 (`[TM 수락]` 398줄 전부 RootTM) |
| 12 | NSC: 대상 API 4호스트 pin-set | 같은 RootTM 훅이 원본을 안 불러 `checkPins` 자체가 실행 안 됨 (`checkPins` no-op 은 예비) | v19 §4-2 | 기기 확인 ([HOST_WEB], [HOST_API] 통과, `[Pin 무시]` 0건) |
| 13 | 앱 OkHttp 핀 (`okhttp3.l`, ccs json) | `okhttp3.l.a(String, …)` no-op | v19 §4-4 | 기기 확인 ([HOST_API] 16회, [HOST_DOWNLOAD], [HOST_WWW], datadog) |
| 14 | GMS Cronet 인증서 검증 | GMS 로더 탐색 → `verifyServerCertificates` → OK | v19 §4-6 | 기기 확인, 단 mapbox 만 (대상 트래픽은 Cronet 미사용) |
| 15 | 앱 [ERROR_CODE] 신뢰 실패 오류창 | 11·12 의 결과로 발생하지 않음 | — | 기기 확인 |
| 16 | `Stamp` 헤더 (lib[XXXX]-cipher 화이트박스) | 해당 없음 (캡처를 막지 않음, KR 에선 미로드 추정) | — | 정적 분석 |
| 17 | MACRO 자동클릭 탐지 | 해당 없음 (트래픽 분석과 무관) | — | 정적 분석 |

---

## 6. 네트워크 우회가 v12 → v19 까지 걸린 이유

| 버전 | 가정 | 결과 | 배운 것 |
|---|---|---|---|
| `ssl_bypass_v12.js` | 표준 OkHttp + Conscrypt | 앱 트래픽에 효과 없음 | `okhttp3.OkHttpClient`/`CertificatePinner` 가 ClassNotFound — R8 로 이름이 바뀜 [기기 확인, v13] |
| `traffic_logger_v13.js` | 프레임워크 계층 전부 로깅 | 앱 스택 = 난독 okhttp + retrofit + ktor + **Cronet** 확인, 검색 화면 = WebView | 이름 기반 훅은 앱 코드에 안 먹는다 |
| `traffic_logger_v14.js` | 핀너를 `(String,List)` 모양으로 탐색, WebView SslError proceed | 핀너 못 찾음, SslError 미발화 | 모양 추측이 틀렸고, 실패는 WebView TLS 오류가 아니었다 |
| `webview_probe_v15/v15b.js` | 프록시 우회? 차단? | libc connect 로 **Cronet 이 프록시를 정상적으로 탄다** 확인, 실패는 프록시에서의 TLS 핸드셰이크 | "Caido 기록 없음" = 요청 미도달이 아니라 핸드셰이크 실패 |
| `cronet_unpin_v16.js` | Cronet 검증 Java 콜백 후킹 (기본 로더) | ClassNotFound | Cronet 은 GMS 동적 로더에 있다 |
| `cronet_unpin_v17.js` | 클래스로더 탐색 후 후킹 | `[Cronet verify→OK] config.mapbox.com` 발화 | Cronet 검증 우회 경로 확정 |
| base.apk 정적 분석 | — | NSC user CA 불신 + pin-set, `okhttp3.l.a(String, Function0)` 발견 | CA 설치만으로는 절대 안 된다 |
| `capture_v18.js` | v17 + okhttp3.l + Conscrypt TMI | Firebase 등은 평문 OK, **대상 호스트만 [ERROR_CODE] 오류** | 안쪽 TMI 만 건드리고 바깥 NSC `checkPins` 를 놓쳤다 |
| **`capture_v19.js`** | 바깥 NSC TM 까지 3층 전부 + 예외 진단 | **전부 우회 성공** [기기 확인]. 발화한 것은 RootTrustManager(OkHttp+WebView 전부) + okhttp3.l, Cronet 은 mapbox 만 | 신뢰 판단의 맨 바깥 입구(RootTrustManager) 하나를 잡으면 NSC·CA·핀 검사가 모두 건너뛰어진다 |

---

## 7. 막다른 길 (기기/분석 단계) — 선행 문서에서 유지

| 시도 | 스크립트 | 결과 | 원인 / 교훈 |
|---|---|---|---|
| Java 종료 경로 차단 | `bypass_v1.js` | 차단 0건, 그래도 사망 [기기 확인] | 당시(Shamiko 이전) 종료는 네이티브 직접 syscall |
| 리포터 category=0 | `bypass_v2.js`, `bypass_v2b.js` | 무의미 | 분석본(6.9.20.31) ≠ 설치본(6.11.4.6). **기기에 매핑된 .so 를 먼저 확보할 것** |
| 라이브 주소 중화 / 읽기 전용 후킹 | `bypass_v5.js`, `diag_v6.js`, `bypass_v7.js` | 0.4~1.2초 사망 [기기 확인] | APIHOOK. libdxbase .text 후킹 전면 폐기 |
| 정책 마스크 데이터 패치 | — | 폐기 | 자가복구 |
| 추출 .so 교체 + CRC 위조 (`tools/crc_forge.py`) | — | 불가 | extractNativeLibs=false, 교체할 파일 없음. split APK 수정은 재서명 필요 |
| XShield 다이얼로그 메서드 억제 | `dialog_bypass_v8.js` | 호출 0회 [기기 확인] | 알림창은 앱 Compose 가 띄움 |
| "경과 시간 = 통과" | `survive_check.js` | 오판 | 판단은 알림창/탐지 보고로만 |
| Caido CA 사용자 저장소 설치 | — | 효과 없음 [기기 확인] | NSC 가 user CA 를 debug 에서만 신뢰 |

---

## 8. 한계와 주의

1. **`Scanrisk` 억제는 "보이지 않게" 할 뿐 탐지를 멈추지 않는다.** XShield 는 계속 검사하고, sticky 마스크에 기록하고, `xo.fxshield.co.kr` 로 보고할 수 있다 [추론]. 서버 측에서 이 기기를 위험 기기로 분류하는지는 모른다 [미검증]. 버그바운티 보고서에서 서버 응답이 이상하면 이 점을 고려할 것.
2. **환경이 바뀌면 네이티브 self-kill 이 돌아올 수 있다.** Shamiko/DenyList 설정, bserver 버전이 전제다. 예: frida 기본 서버로 돌아가거나 LSPosed 를 다시 켜면 `Scanrisk` 와 무관하게 네이티브에서 죽는다.
3. **libdxbase 안에는 어떤 후킹도 넣지 않는다**(읽기 전용 포함). Stalker 를 쓰지 않는다. USB 디버깅은 OFF 유지.
4. 앱 업데이트 시 바뀔 수 있는 것: `okhttp3.l` 같은 R8 이름(로그의 `[okhttp3.l 메서드]` 줄로 확인), GMS Cronet 의 `AndroidCertVerifyResult` 생성자 모양, XShield 버전(현재 6.11.4.6). `Scanrisk` 와 `verifyServerCertificates` 는 리플렉션/JNI 로 이름이 고정이라 상대적으로 안정적이다 [추론].
5. 4-2 의 TM 무력화는 **앱 전체**의 인증서 검증을 끈다. 테스트 기기 전용이다.

---

## 9. 남은 일 / 확인하면 좋은 것

1. ~~`cap19.txt` 에서 대상 호스트를 통과시킨 줄 확인~~ → 2026-12-19 완료: RootTrustManager 훅 + okhttp3.l (§4-2, §4-4).
1-1. XShield 가 6.11.7.9 로 올라갔다. 정적 분석(2-A 오프셋)을 갱신하려면 새 `split_config.arm64_v8a.apk` 에서 libdxbase.so 를 다시 꺼내야 한다. 우회에는 필요 없다.
2. 장기 사용 시 `[Scanrisk 억제]` 에 ROOTED 이외 카테고리가 찍히는지 계속 본다.
3. Magisk 앱 → 설정 → "Magisk 앱 숨기기"(매니저를 무작위 패키지명으로 재패키징) 적용 시 frida 없이도 ROOTED 가 사라지는지 [미검증].
4. 국내 요청에 `Stamp` 헤더가 붙는지 Caido 에서 확인, 폰에서 `Process.findModuleByName('lib[XXXX]-cipher.so')` 로 로드 여부 확인.
5. MQTT([HOST_MQTT]) 연결이 Caido 에 잡히는지 (TCP MQTT over TLS 라 HTTP 프록시를 타지 않을 수 있음) [미검증].

---

## 부록 A. 파일 목록 (프로젝트 `libdxbase-analysis/` 및 PC `frida_new\`)

| 파일 | 용도 | 결과 |
|---|---|---|
| `bypass_v1.js` | Java 종료 경로 차단 | 실패 (네이티브 종료) |
| `bypass_v2.js`, `bypass_v2b.js` | 리포터 category=0 | 무효 (다른 빌드) |
| `recon_v3.js`, `memdump.js` | 정찰, .text 덤프 | 빌드 불일치 발견 |
| `bypass_v5.js`, `diag_v6.js`, `bypass_v7.js` | libdxbase 라이브 주소 후킹 | 즉사 → APIHOOK 확정 |
| `survive_check.js` | 무접촉 생존 확인 | Shamiko 환경에서 self-kill 사라짐 |
| `app_recon.js` / `2` / `3` | 알림창·클래스·윈도우 정찰 | Compose 알림창, 클래스로더 구조 |
| `dialog_bypass_v8.js` | XShield 다이얼로그 억제 | 호출 안 됨 |
| `verdict_hunt_v9.js` | com.xshield 전수 관찰 | 콜백 `security.b` 발견 |
| `security_recon_v10.js` | 앱 보안 콜백 관찰 | `Scanrisk` + Magisk 패키지 원인 확정 |
| `bypass_scanrisk_v11.js` | Scanrisk 억제 | **성공 (루팅)** |
| `ssl_unpin_v1.js`, `ssl_bypass_v12.js` | 이름 기반 SSL 우회 | 앱 트래픽 미적용 |
| `traffic_logger_v13.js`, `traffic_logger_v14.js` | 전 계층 트래픽 로깅 | 난독 okhttp·Cronet·WebView 확인 |
| `webview_probe_v15.js`, `webview_probe_v15b.js` | 네이티브 connect/DNS 프로브 | Cronet 프록시 경유 + 핸드셰이크 실패 확정 |
| `cronet_unpin_v16.js` | Cronet 검증 (기본 로더) | ClassNotFound |
| `cronet_unpin_v17.js` | Cronet 검증 (GMS 로더) | 성공 (mapbox) |
| `capture_v18.js` | 통합 캡처 | 대상 호스트만 [ERROR_CODE] 실패 |
| **`capture_v19.js`** | 통합 + NSC 핀 무력화 + 예외 진단 | **전부 성공** |
| `[PREV_DOC].md` | v12 시점 정리 | 이 문서의 전신 |
| `notes.md` | 전체 가설/검증 로그 | |
| `decrypted_strings.txt` | 구버전 libdxbase 복호 문자열 약 570개 | |
| `live/libdxbase_live.so`, `live/ghidra_decomp_live_base0x100000.c` | 기기 설치본 바이너리와 디컴파일 | |
| `apk/base.apk` | [APP_VERSION] base APK (split .so APK 는 미복사) | |
| `tools/emu.py`, `tools/decall.py`, `tools/crc_forge.py` | 문자열 복호 에뮬, CRC 위조 | |
| `../frida-renamed-17.31.1/` | bserver 빌드 산출물·패치·README | |
