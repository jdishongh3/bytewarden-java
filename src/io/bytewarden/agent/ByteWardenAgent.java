package io.bytewarden.agent;

import io.bytewarden.bytecode.BytecodeAnalyzer;
import io.bytewarden.bytecode.BytecodePatcher;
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
        String prefix = parsePrefixArg(agentArgs);
        ACTIVE.set(true);
        inst.addTransformer(new ByteWardenTransformer(prefix), false);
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
              .append(ev.originalSha256()).append('|')
              .append(ev.patchedSha256()).append('\n');
        }
        return SecurityModels.sha256Hex(sb.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static String parsePrefixArg(String agentArgs) {
        if (agentArgs == null || agentArgs.isBlank()) {
            return "sandbox/";
        }
        for (String part : agentArgs.split(",")) {
            String trimmed = part.trim();
            if (trimmed.startsWith("prefix=")) {
                return trimmed.substring("prefix=".length()).replace('.', '/');
            }
        }
        return agentArgs.trim().replace('.', '/');
    }

    private static final class ByteWardenTransformer implements ClassFileTransformer {
        private final String targetPrefix;

        ByteWardenTransformer(String targetPrefix) {
            this.targetPrefix = targetPrefix;
        }

        @Override
        public byte[] transform(
            ClassLoader loader,
            String className,
            Class<?> classBeingRedefined,
            ProtectionDomain protectionDomain,
            byte[] classfileBuffer
        ) {
            if (className == null || classfileBuffer == null) {
                return null;
            }
            // Never interfere with JDK bootstrap classes or ByteWarden itself
            if (className.startsWith("java/") || className.startsWith("jdk/")
                || className.startsWith("sun/") || className.startsWith("io/bytewarden/")) {
                return null;
            }
            if (!targetPrefix.isEmpty() && !className.startsWith(targetPrefix)) {
                return null;
            }

            CLASSES_INSPECTED.incrementAndGet();
            ClassAnalysis analysis = BytecodeAnalyzer.analyze(classfileBuffer);
            if (!analysis.hasBlockingFindings()) {
                return null; // Benign class runs untouched at native JIT speed!
            }

            Set<String> badMethods = new HashSet<>();
            List<String> ruleIds = new ArrayList<>();
            for (BytecodeFinding bf : analysis.findings()) {
                if (bf.severity().weight() >= Severity.HIGH.weight()) {
                    badMethods.add(bf.methodName());
                    if (!ruleIds.contains(bf.ruleId())) {
                        ruleIds.add(bf.ruleId());
                    }
                }
            }

            BytecodePatcher.PatchResult patched = BytecodePatcher.neutralizeMethods(
                classfileBuffer, badMethods, String.join(",", ruleIds)
            );
            AUDIT_LOG.add(new RuntimeEnforcementEvent(
                className,
                patched.neutralizedMethods(),
                List.copyOf(ruleIds),
                analysis.sha256Hex(),
                SecurityModels.sha256Hex(patched.patchedBytes())
            ));
            return patched.patchedBytes();
        }
    }
}
