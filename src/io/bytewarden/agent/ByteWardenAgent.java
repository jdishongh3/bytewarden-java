package io.bytewarden.agent;

import io.bytewarden.bytecode.BytecodeAnalyzer;
import io.bytewarden.bytecode.BytecodePatcher;
import io.bytewarden.bytecode.ClassFileParser;
import io.bytewarden.bytecode.ClassFileParser.ParsedClassFile;
import io.bytewarden.model.SecurityModels;
import io.bytewarden.model.SecurityModels.BytecodeFinding;
import io.bytewarden.model.SecurityModels.ClassAnalysis;
import io.bytewarden.model.SecurityModels.Severity;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.nio.charset.StandardCharsets;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Post-SecurityManager JVM Runtime Protection Agent (-javaagent:bytewarden.jar).
 * Inspects untrusted/sandboxed class bytecode at JVM class-load time via ClassFileTransformer,
 * rewrites dangerous methods into SecurityException throw stubs via BytecodePatcher BEFORE
 * linking/execution, and records an immutable SHA-256 runtime enforcement ledger.
 */
public final class ByteWardenAgent {
    private ByteWardenAgent() {}

    public record RuntimeEnforcementEvent(
        String className,
        List<String> neutralizedMethods,
        List<String> triggeredRuleIds,
        String originalSha256,
        String patchedSha256
    ) {}

    private static final AtomicBoolean ACTIVE = new AtomicBoolean(false);
    private static final AtomicInteger CLASSES_INSPECTED = new AtomicInteger(0);
    private static final CopyOnWriteArrayList<RuntimeEnforcementEvent> AUDIT_LOG = new CopyOnWriteArrayList<>();

    public static void premain(String agentArgs, Instrumentation inst) {
        installTransformer(agentArgs, inst);
    }

    public static void agentmain(String agentArgs, Instrumentation inst) {
        installTransformer(agentArgs, inst);
    }

    private static void installTransformer(String agentArgs, Instrumentation inst) {
        List<String> prefixes = parsePrefixArgs(agentArgs);
        ACTIVE.set(true);
        inst.addTransformer(new ByteWardenTransformer(prefixes), true);
    }

    public static boolean isActive() {
        return ACTIVE.get();
    }

    public static int classesInspected() {
        return CLASSES_INSPECTED.get();
    }

    public static List<RuntimeEnforcementEvent> auditLog() {
        return List.copyOf(AUDIT_LOG);
    }

    public static String computeAuditLedgerSha256() {
        StringBuilder sb = new StringBuilder();
        for (RuntimeEnforcementEvent ev : AUDIT_LOG) {
            sb.append(ev.className()).append('|')
              .append(String.join(",", ev.neutralizedMethods())).append('|')
              .append(String.join(",", ev.triggeredRuleIds())).append('|')
              .append(ev.originalSha256()).append('|')
              .append(ev.patchedSha256()).append('\n');
        }
        return SecurityModels.sha256Hex(sb.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static List<String> parsePrefixArgs(String agentArgs) {
        if (agentArgs == null || agentArgs.isBlank()) {
            return List.of("sandbox/");
        }
        List<String> prefixes = new ArrayList<>();
        for (String part : agentArgs.split(",")) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) continue;
            String val = trimmed.startsWith("prefix=") ? trimmed.substring("prefix=".length()) : trimmed;
            for (String sub : val.split("[;:]")) {
                String p = sub.trim().replace('.', '/');
                if (p.equals("*") || p.equalsIgnoreCase("all")) {
                    return List.of(); // Empty list = guard all non-JDK/non-agent classes
                }
                if (!p.isEmpty()) {
                    prefixes.add(p);
                }
            }
        }
        return prefixes.isEmpty() ? List.of("sandbox/") : List.copyOf(prefixes);
    }

    private static final class ByteWardenTransformer implements ClassFileTransformer {
        private static final ThreadLocal<Boolean> IN_TRANSFORM = ThreadLocal.withInitial(() -> Boolean.FALSE);

        private final List<String> targetPrefixes;
        private final ClassLoader agentLoader = ByteWardenAgent.class.getClassLoader();
        private final ClassLoader platformLoader = ClassLoader.getPlatformClassLoader();

        ByteWardenTransformer(List<String> targetPrefixes) {
            this.targetPrefixes = targetPrefixes;
        }

        private boolean isTrustedSystemClass(ClassLoader loader, String className) {
            if (loader == null || loader == platformLoader) {
                if (className.startsWith("java/") || className.startsWith("jdk/")
                    || className.startsWith("sun/") || className.startsWith("javax/")
                    || className.startsWith("com/sun/")) {
                    return true;
                }
            }
            return loader == agentLoader && className.startsWith("io/bytewarden/");
        }

        private boolean matchesTargetPrefix(String className) {
            if (targetPrefixes.isEmpty()) {
                return true;
            }
            for (String prefix : targetPrefixes) {
                if (className.startsWith(prefix)) {
                    return true;
                }
            }
            return false;
        }

        @Override
        public byte[] transform(
            ClassLoader loader,
            String className,
            Class<?> classBeingRedefined,
            ProtectionDomain protectionDomain,
            byte[] classfileBuffer
        ) {
            if (classfileBuffer == null || Boolean.TRUE.equals(IN_TRANSFORM.get())) {
                return null;
            }

            IN_TRANSFORM.set(Boolean.TRUE);
            try {
                ParsedClassFile parsed = null;
                String effectiveName = className;
                if (effectiveName == null) {
                    // ClassLoader.defineClass(null, ...) arrives with className == null.
                    // Extract internal class name directly from binary classfile so it cannot evade inspection.
                    try {
                        parsed = ClassFileParser.parse(classfileBuffer);
                        effectiveName = parsed.className();
                    } catch (Throwable t) {
                        if (targetPrefixes.isEmpty()) {
                            return failClosed("<unnamed-malformed>", classfileBuffer);
                        }
                        return null;
                    }
                }
                if (effectiveName == null || effectiveName.isEmpty()) {
                    return null;
                }
                // Never interfere with trusted JDK bootstrap/platform classes or ByteWarden's own classloader
                if (isTrustedSystemClass(loader, effectiveName)) {
                    return null;
                }
                if (!matchesTargetPrefix(effectiveName)) {
                    return null;
                }

                CLASSES_INSPECTED.incrementAndGet();
                try {
                    // Single-parse representation parity: parse once, share ParsedClassFile across analyze & patch
                    if (parsed == null) {
                        parsed = ClassFileParser.parse(classfileBuffer);
                    }
                    ClassAnalysis analysis = BytecodeAnalyzer.analyze(parsed);
                    if (!analysis.hasBlockingFindings()) {
                        return null; // Benign class runs untouched at native JIT speed!
                    }

                    Set<String> badMethods = new HashSet<>();
                    List<String> ruleIds = new ArrayList<>();
                    for (BytecodeFinding bf : analysis.findings()) {
                        if (bf.severity().weight() >= Severity.HIGH.weight()) {
                            // Use exact name+descriptor so clean overloads remain untouched
                            badMethods.add(bf.methodName() + bf.methodDescriptor());
                            if (!ruleIds.contains(bf.ruleId())) {
                                ruleIds.add(bf.ruleId());
                            }
                        }
                    }

                    BytecodePatcher.PatchResult patched = BytecodePatcher.neutralizeMethods(
                        parsed, badMethods, String.join(",", ruleIds)
                    );
                    if (patched.methodsNeutralized() == 0) {
                        return failClosed(effectiveName, classfileBuffer);
                    }
                    AUDIT_LOG.add(new RuntimeEnforcementEvent(
                        effectiveName,
                        patched.neutralizedMethods(),
                        List.copyOf(ruleIds),
                        analysis.sha256Hex(),
                        SecurityModels.sha256Hex(patched.patchedBytes())
                    ));
                    return patched.patchedBytes();
                } catch (Throwable t) {
                    // Fail-closed: never allow unpatched/malformed bytecode in a guarded prefix to slip past an exception.
                    return failClosed(effectiveName, classfileBuffer);
                }
            } finally {
                IN_TRANSFORM.remove();
            }
        }

        // Non-empty non-CAFEBABE sentinel: sun.instrument.TransformerManager ignores 0-length arrays (fail-open),
        // whereas a 4-byte invalid-magic array forces HotSpot to abort class loading with ClassFormatError.
        private static final byte[] FAIL_CLOSED_SENTINEL = new byte[]{
            (byte) 0xDE, (byte) 0xAD, (byte) 0xFA, (byte) 0x11
        };

        private byte[] failClosed(String effectiveName, byte[] originalBytes) {
            byte[] rejectBytes = FAIL_CLOSED_SENTINEL.clone();
            AUDIT_LOG.add(new RuntimeEnforcementEvent(
                effectiveName,
                List.of("<FAIL_CLOSED>"),
                List.of("BW-AGENT-FAIL-CLOSED"),
                SecurityModels.sha256Hex(originalBytes),
                SecurityModels.sha256Hex(rejectBytes)
            ));
            return rejectBytes;
        }
    }
}
