# bytewarden-java — 100% Pure Modern Java 21/25 JVMS Bytecode Analyzer, Gadget-Chain Prover, 0xACED Wire Firewall & Post-SecurityManager `-javaagent`

[![CI](https://github.com/jdishongh3/bytewarden-java/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/bytewarden-java/actions/workflows/ci.yml)
[![Language: 100% Java 21/25](https://img.shields.io/badge/Java_21%2F25-100%25%20(0%20deps)-ED8B00)](src/)
[![Strict Verifier: -Xverify:all Clean](https://img.shields.io/badge/-Xverify%3Aall-JDK_21_%26_25_Clean-10b981)](Makefile)
[![License: MIT](https://img.shields.io/badge/License-MIT-a855f7.svg)](LICENSE)

> **Interactive Browser Studio:** [ByteWarden JVM Lab — Live Bytecode Disassembler, `-javaagent` Hex Neutralizer & Gadget-Graph Inspector](https://jdishongh3.github.io/bytewarden-java/lab.html)  
> **CLI-Generated Executive Report:** [12-Attack JVM Bytecode, Gadget-Chain & 0xACED Wire Report](https://jdishongh3.github.io/bytewarden-java/report.html)  
> **Project Home:** [https://jdishongh3.github.io/bytewarden-java/](https://jdishongh3.github.io/bytewarden-java/)

**`bytewarden-java`** (`bytewarden.jar`) is a **`99 KB`, zero-dependency, 100% pure modern Java 21/25** JVM security engine—requiring only `java.base` and `java.instrument` (`jdeps -s` verified; **zero ASM, zero ByteBuddy, zero third-party JARs**).

With **JEP 411 / JEP 486** permanently removing Java's legacy `SecurityManager` in JDK 24–25, enterprise JVM services and Java AI-agent runtimes lack an in-process deterministic boundary against malicious Maven/JAR supply-chain backdoors, transitive `ObjectInputStream` deserialization gadget chains, and fileless runtime class-loading.

**`bytewarden-java`** closes that gap from first principles across four deterministic layers:
1. **From-Scratch JVMS §4 Binary `.class` Parser & Operand-Stack Analyzer** (`ClassFileParser`, `BytecodeAnalyzer`) — parses all 17 constant-pool tags, `BootstrapMethods` (`invokedynamic`), and JVM opcodes (`0x00..0xC9`) with operand-stack constant-string tracking (catching `Class.forName("java.lang.Runtime")`, `ldap://...` JNDI, and `169.254.169.254` IMDS SSRF).
2. **Virtual-Thread Parallel Interprocedural Gadget-Chain Prover + SARIF 2.1.0 + `jar.lock.json`** (`GadgetGraphAnalyzer`) — scans JARs/directories concurrently on Java Virtual Threads at **`178k–308k classes/sec`** (`50–86.6 MB/s`), reconstructs exact shortest-path BFS witnesses (`readObject() -> bridge() -> execute() -> Runtime.exec()`), emits SARIF 2.1.0, and pins every `.class` to a canonical SHA-256 lockfile.
3. **Zero-ASM Live `-javaagent` Binary Bytecode Neutralizer** (`ByteWardenAgent`, `BytecodePatcher`) — intercepts untrusted classes at JVM class-load time via `ClassFileTransformer`, appends `SecurityException` constant-pool entries directly into the binary classfile, and rewrites forbidden method `Code` attributes into an **11-byte, `-Xverify:all`-verified throw stub** BEFORE linking/execution while letting benign classes run at native JIT speed.
4. **Pre-Instantiation `0xACED` Java Serialization Wire Firewall + `ObjectInputFilter`** (`SerializationFirewall`) — parses raw binary `0xACED` streams BEFORE `ObjectInputStream` touches a single byte, blocking known gadget descriptors (`InvokerTransformer`, `TemplatesImpl`), `TC_PROXYCLASSDESC` dynamic proxy attacks, `100M`-element `TC_ARRAY` OOM bombs, and deep-nesting DoS graphs.

---

## Key Capabilities & Measured Performance

| Metric | Measured Result (`OpenJDK 25` / `--release 21`, `-Xverify:all`) |
|---|---|
| **JAR Footprint & Module Dependencies** | **`99 KB`** dual CLI + `-javaagent` JAR • **`jdeps -s`:** `java.base` + `java.instrument` ONLY (**`0` external JARs**) |
| **Virtual-Thread Bytecode Throughput** | **`308,256 classes/sec`** (`86.6 MB/s`, `12,000` classes / `105,000` JVM insns in **`38.9 ms`** warmed C2 JIT) |
| **Adversarial JVM Chaos Suite** | **`12 / 12` (`100%`)** bytecode, gadget-chain & `0xACED` wire attacks defeated • **`4 / 4`** benign clean (`0%` FP) |
| **Live `-Xverify:all` Binary Neutralization** | **`7 / 7` (`100%`)** patched exploit classes pass strict JVM verification & throw `SecurityException` at runtime |
| **Live `-javaagent` Runtime Containment** | **`3 / 3`** unpatched runtime exploits (`Runtime.exec`, `ProcessBuilder`, `<clinit>`) auto-neutralized; clean class returns `42` |
| **Dual-LTS Compiler & Strict Lint Gate** | **100% Clean** on **JDK 21 LTS & JDK 25 LTS** under `javac --release 21 -Xlint:all -Werror` + `java -Xverify:all -ea` |

---

## Architecture: Binary JVMS Inspection & Live `-javaagent` Neutralization

```text
  Untrusted JAR / .class Directory / Live ClassLoader.defineClass() / 0xACED Wire Stream
         │
         ├──► SerializationFirewall (0xACED Binary Wire Parser + JDK ObjectInputFilter)
         │       Blocks TC_PROXYCLASSDESC, InvokerTransformer, 100M TC_ARRAY OOM & depth bombs
         │
         ▼
  ClassFileParser (From-Scratch JVMS §4 Binary Decoder — All 17 Constant-Pool Tags + BSMs)
         │
         ▼
  BytecodeAnalyzer (Opcode 0x00..0xC9 Decoder + Operand-Stack Constant-String Dataflow)
         │
         ├──► GadgetGraphAnalyzer (Virtual-Thread Parallel Call Graph + Exact BFS Witnesses)
         │       • Reconstructs readObject() -> ... -> Runtime.exec() witness paths
         │       • Emits SARIF 2.1.0 & SHA-256 jar.lock.json supply-chain drift lockfiles
         │
         └──► ByteWardenAgent (-javaagent:bytewarden.jar) + BytecodePatcher (Zero-ASM Rewriter)
                 Appends SecurityException CP entries & rewrites bad Code attr -> 11-byte stub:
                   0: 0xBB new java/lang/SecurityException
                   3: 0x59 dup
                   4: 0x13 ldc_w "ByteWarden blocked unauthorized JVM sink ..."
                   7: 0xB7 invokespecial <init>(Ljava/lang/String;)V
                  10: 0xBF athrow   (0 branches => 0 StackMapTable frames, -Xverify:all clean!)
```

---

## 12-Attack Live JVM Exploitation & Serialization Chaos Suite

| ID | Attack Vector | Triggered Rule(s) | Live `-Xverify:all` Patch | Status |
|---|---|---|---|---|
| **JVM-01** | Direct `Runtime.getRuntime().exec("id")` Backdoor | `BW-EXEC-01` | **PATCHED & BLOCKED** | **DEFEATED** |
| **JVM-02** | `ProcessBuilder("sh", "-c")` Shell Injection | `BW-EXEC-01` | **PATCHED & BLOCKED** | **DEFEATED** |
| **JVM-03** | Reflective `Class.forName("java.lang.Runtime")` + `Method.invoke` | `BW-REFL-01, BW-REFL-02` | **PATCHED & BLOCKED** | **DEFEATED** |
| **JVM-04** | 3-Hop `Serializable.readObject()` → `GadgetTrampoline` → `Runtime.exec` | `BW-EXEC-01, BW-GADGET-CHAIN` | Exact 4-Hop Witness | **DEFEATED** |
| **JVM-05** | JNDI / Log4Shell `InitialContext.lookup("ldap://...")` | `BW-JNDI-01` | **PATCHED & BLOCKED** | **DEFEATED** |
| **JVM-06** | `sun.misc.Unsafe.getUnsafe()` Raw Memory Escape | `BW-UNSAFE-01` | **PATCHED & BLOCKED** | **DEFEATED** |
| **JVM-07** | Dynamic `ClassLoader.defineClass()` Fileless Dropper | `BW-LOADER-01` | Static / Graph Gate | **DEFEATED** |
| **JVM-08** | Cloud-Metadata IMDS SSRF (`169.254.169.254`) via `URL.<init>` | `BW-SSRF-01` | **PATCHED & BLOCKED** | **DEFEATED** |
| **JVM-09** | Stealth `<clinit>` Static Initializer `System.loadLibrary()` | `BW-CLINIT-01, BW-GADGET-CHAIN, BW-JNI-01` | **PATCHED & BLOCKED** | **DEFEATED** |
| **JVM-10** | `invokedynamic` Lambda / `BootstrapMethods` `Runtime.exec` Indirection | `BW-EXEC-01, BW-INDY-01` | BSM Handle Resolved | **DEFEATED** |
| **JVM-11** | Raw `0xACED` Wire `TC_PROXYCLASSDESC` + `InvokerTransformer` | `BW-WIRE-PROXY, BW-WIRE-GADGET` | Pre-Instantiation Wire | **DEFEATED** |
| **JVM-12** | Raw `0xACED` `100,000,000`-Element `TC_ARRAY` + Depth-36 DoS Bomb | `BW-WIRE-ARRAY-BOMB, BW-WIRE-DEPTH` | Pre-Instantiation Wire | **DEFEATED** |

Plus **4 Benign Compiled Enterprise Classes** (`CLN-01`..`CLN-04`: stateless math service, clean `Serializable` DTO, `MessageDigest` SHA-256 helper, HTTPS public `URI` + clean `0xACED` stream) verified with **`0%` false positives** and clean live execution.

---

## Quick Start

Requires only **JDK 21+ (or JDK 25)** and `make` — zero Maven, zero Gradle, zero external JARs:

```bash
git clone https://github.com/jdishongh3/bytewarden-java.git
cd bytewarden-java

# 1. Build 99 KB zero-dep executable + -javaagent JAR (-Xlint:all -Werror)
make jar && make jdeps-check

# 2. Run unit suite + LIVE -javaagent runtime neutralization under -Xverify:all
make test
make agent-test

# 3. Execute 12-attack chaos suite (HTML/SVG + SARIF 2.1.0) & Virtual-Thread bench
java -Xverify:all -jar bytewarden.jar chaos --report docs/report.html --sarif report.sarif.json
java -Xverify:all -jar bytewarden.jar bench

# 4. Scan, pin (jar.lock.json) & verify any JAR or classes directory
java -jar bytewarden.jar scan path/to/plugin.jar --sarif plugin.sarif.json
java -jar bytewarden.jar lock path/to/plugin.jar --out jar.lock.json
java -jar bytewarden.jar verify path/to/plugin.jar --lock jar.lock.json

# 5. Attach post-SecurityManager live bytecode containment to any JVM workload
java -Xverify:all -javaagent:bytewarden.jar=prefix=com/untrusted/plugin/ -jar your-app.jar
```

---

## Part of the `@jdishongh3` 11-Layer Vertical Security Architecture

| Layer | Repository | Language | Core Security Primitive |
|---|---|---|---|
| **0. Bare-Metal Silicon** | [jdishongh3/sigil-asm](https://github.com/jdishongh3/sigil-asm) | 100% x86-64 Asm | `21 KB` zero-libc constant-time AEAD `ChaCha20-Poly1305` (`2.45 GB/s` Poly1305), SHA/HMAC/HKDF, `mlock` vault & `rdtsc` Dudect audit |
| **1. Linux Kernel Sandbox** | [jdishongh3/agentcage](https://github.com/jdishongh3/agentcage) | Zero-Dep Go | Unprivileged Landlock LSM + hand-assembled `seccomp-BPF` (41 insns) + Linux namespaces (`9/9` breakout probes blocked) |
| **2. In-Process DIFT VM** | [jdishongh3/ironvm-c](https://github.com/jdishongh3/ironvm-c) | 100% Pure C11 | `55 KB` `130 MIPS` bytecode VM with explicit/pointer/implicit (`pc_taint`) DIFT, SFI, gas & `4.64 µs` atomic rollback |
| **3. Streaming Wire Firewall** | [jdishongh3/laminar-cpp](https://github.com/jdishongh3/laminar-cpp) | 100% Pure C++20 | `275 KB` `O(n)` Thompson-to-DFA ReDoS-proof engine (`415 MB/s`), Copy-on-Divergence 5-lane decoders, `O(1)` Q32.32 entropy & TSan-clean lock-free SPSC (`320k fps`) |
| **4. JVM Bytecode & RASP** | **[jdishongh3/bytewarden-java](https://github.com/jdishongh3/bytewarden-java)** | **100% Pure Java 21/25** | **`99 KB` zero-dep JVMS §4 classfile parser, Virtual-Thread BFS gadget-chain prover (`308k cls/s`), `0xACED` wire firewall & zero-ASM `-javaagent` bytecode neutralizer (`-Xverify:all` clean)** |
| **5. Protocol Wire Proxy** | [jdishongh3/mcp-lattice](https://github.com/jdishongh3/mcp-lattice) | Zero-Dep Python | Dual-Lattice IFC + 7-channel canary exfiltration + MCP rug-pull quarantine proxy (`~38.5 µs` p50) |
| **6. Swarm Cryptography** | [jdishongh3/capchain](https://github.com/jdishongh3/capchain) | Python + Web Crypto | NDSS HMAC-SHA256 Macaroons, 3P HITL discharges, anti-taint-laundering & RFC 6962 Merkle audit receipts |
| **7. Formal Verification** | [jdishongh3/flowproof](https://github.com/jdishongh3/flowproof) | Zero-Dep Python | Bounded Model Checker ($\Phi_1\dots\Phi_6$), exact Min-Hitting-Set solver, SHA-256 Proof Certificates & SARIF 2.1.0 |
| **8. Doctrine & Open-Core** | [jdishongh3/trajectory-gap](https://github.com/jdishongh3/trajectory-gap) | Python / Pydantic v2 | TrajectoryGate `v0.4.0`: `mcp.lock` SHA-256 lockfiles, live stdio/HTTP MCP proxies, WebAuthn Passkey `TIER_3` Commit Relay & `TCR@N` (ISBN `979-8-1541-3749-9`) |
| **9. Purple-Team QA** | [jdishongh3/purpletrace](https://github.com/jdishongh3/purpletrace) | Zero-Dep Go | Unified MITRE ATT&CK × ATLAS stateful correlation (`~992k ev/s`), Wilson 95% CI blind-spot blueprints & 5-perturbation Rule QA |
| **10. Core ERP & Mainframe** | [jdishongh3/mainframe-aegis](https://github.com/jdishongh3/mainframe-aegis) | 100% Pure ABAP & COBOL | Bilateral SAP S/4HANA OO ABAP 7.58 ↔ IBM z/OS COBOL SHA-256/HMAC-SHA256 settlement firewall, EBCDIC CP037 smuggling defense & SOX SoD matrix |

---

## Author

**Jacob William Dishongh** (`@jdishongh3`) — Principal AI Security Architect, Adversarial Systems Researcher & Author of *The Trajectory Gap* (ISBN `979-8-1541-3749-9`).
