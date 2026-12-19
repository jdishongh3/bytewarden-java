# Security Policy & Responsible Research Scope

## Defensive Scope

`bytewarden-java` (`https://github.com/jdishongh3/bytewarden-java`) is a defensive, zero-dependency pure Java 21/25 JVM bytecode static analyzer, interprocedural gadget-chain reachability prover, wire-level Java Serialization (`0xACED`) firewall, and post-`SecurityManager` `-javaagent` runtime bytecode neutralizer.

All adversarial `.class` bytecode and binary `0xACED` fixtures synthesized inside `ClassFileBuilder.java` and `ChaosSuite.java` are self-contained, inert defensive validation test vectors designed to prove static detection, reachability tracing, serialization filtering, and live `-javaagent` containment without executing external exploits.

## Reporting a Vulnerability

If you discover a JVMS classfile parsing bug, bytecode verification issue, serialization firewall bypass, or `ClassFileTransformer` evasion in `bytewarden-java`, please report it privately via GitHub Security Advisories at:
`https://github.com/jdishongh3/bytewarden-java/security/advisories/new`
