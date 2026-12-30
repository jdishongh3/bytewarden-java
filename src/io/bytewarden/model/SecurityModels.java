package io.bytewarden.model;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.Set;

/**
 * Core algebraic data types (Java 21 records & sealed interfaces) for ByteWarden.
 */
public final class SecurityModels {
    private SecurityModels() {}

    public static final String VERSION = "1.0.0";

    public enum Severity {
        INFO(1),
        MEDIUM(2),
        HIGH(3),
        CRITICAL(4);

        private final int weight;

        Severity(int weight) {
            this.weight = weight;
        }

        public int weight() {
            return weight;
        }
    }

    public enum SinkKind {
        PROCESS_EXEC("Process / Shell Execution", Severity.CRITICAL),
        REFLECTION_INVOKE("Reflective Code Execution", Severity.HIGH),
        UNSAFE_MEMORY("sun.misc.Unsafe / Raw Memory Access", Severity.CRITICAL),
        CLASSLOADER_DEFINE("Dynamic In-Memory Class Loading", Severity.CRITICAL),
        JNDI_LOOKUP("JNDI Remote Lookup (Log4Shell Vector)", Severity.CRITICAL),
        SSRF_METADATA("Cloud-Metadata / Internal SSRF Target", Severity.CRITICAL),
        NATIVE_JNI("Native Library Load (JNI)", Severity.HIGH),
        SCRIPT_ENGINE("Dynamic ScriptEngine Eval", Severity.CRITICAL),
        INVOKEDYNAMIC_SINK("InvokeDynamic Bootstrap Sink Indirection", Severity.HIGH),
        STATIC_INIT_SINK("Stealth Static Initializer (<clinit>) Sink", Severity.CRITICAL),
        DESER_GADGET_CHAIN("Transitive Deserialization Gadget Chain", Severity.CRITICAL),
        WIRE_DESER_ATTACK("Java Serialization (0xACED) Wire Attack", Severity.CRITICAL);

        private final String label;
        private final Severity defaultSeverity;

        SinkKind(String label, Severity defaultSeverity) {
            this.label = label;
            this.defaultSeverity = defaultSeverity;
        }

        public String label() {
            return label;
        }

        public Severity defaultSeverity() {
            return defaultSeverity;
        }
    }

    public sealed interface SecurityEvent permits BytecodeFinding, GadgetChainWitness, WireStreamFinding {
        String ruleId();
        Severity severity();
        String summary();
    }

    public record BytecodeFinding(
        String ruleId,
        SinkKind sinkKind,
        Severity severity,
        String className,
        String methodName,
        String methodDescriptor,
        int bytecodeOffset,
        String targetCall,
        String stackEvidence
    ) implements SecurityEvent {
        @Override
        public String summary() {
            return className + "." + methodName + methodDescriptor + " @pc=" + bytecodeOffset
                + " -> " + targetCall + (stackEvidence.isEmpty() ? "" : " [" + stackEvidence + "]");
        }
    }

    public record MethodCallEdge(
        String callerClass,
        String callerMethod,
        String callerDescriptor,
        String calleeClass,
        String calleeMethod,
        String calleeDescriptor,
        int bytecodeOffset
    ) {
        public String callerKey() {
            return callerClass + "#" + callerMethod + callerDescriptor;
        }

        public String calleeKey() {
            return calleeClass + "#" + calleeMethod + calleeDescriptor;
        }
    }

    public record DecodedInstruction(
        int pc,
        int opcode,
        String mnemonic,
        String operand,
        boolean dangerous
    ) {}

    public record MethodAnalysis(
        String className,
        String name,
        String descriptor,
        int accessFlags,
        int maxStack,
        int maxLocals,
        int codeLength,
        List<DecodedInstruction> instructions,
        List<MethodCallEdge> callEdges,
        List<BytecodeFinding> findings
    ) {
        public String key() {
            return className + "#" + name + descriptor;
        }

        public boolean isEntryPoint() {
            return name.equals("readObject")
                || name.equals("readObjectNoData")
                || name.equals("readResolve")
                || name.equals("readExternal")
                || name.equals("validateObject")
                || name.equals("finalize")
                || name.equals("<clinit>")
                || name.equals("invoke")
                || name.equals("main");
        }
    }

    public record ClassAnalysis(
        String className,
        String superName,
        List<String> interfaces,
        int majorVersion,
        int minorVersion,
        int accessFlags,
        int constantPoolCount,
        String sha256Hex,
        boolean serializable,
        boolean classLoaderSubtype,
        List<MethodAnalysis> methods,
        List<BytecodeFinding> findings
    ) {
        public boolean hasBlockingFindings() {
            return findings.stream().anyMatch(f -> f.severity().weight() >= Severity.HIGH.weight());
        }
    }

    public record GadgetChainWitness(
        String ruleId,
        String entryMethodKey,
        String sinkMethodKey,
        SinkKind sinkKind,
        Severity severity,
        List<String> hopChain
    ) implements SecurityEvent {
        @Override
        public String summary() {
            return String.join(" -> ", hopChain);
        }
    }

    public record WireStreamFinding(
        String ruleId,
        Severity severity,
        String category,
        int byteOffset,
        String detail
    ) implements SecurityEvent {
        @Override
        public String summary() {
            return category + " @byte=" + byteOffset + ": " + detail;
        }
    }

    public record LockEntry(
        String className,
        String sha256Hex,
        int majorVersion,
        int methodCount,
        int findingCount
    ) {}

    public record JarLockDocument(
        String lockVersion,
        String overallSha256,
        List<LockEntry> classes
    ) {}

    public record ScanReport(
        String targetLabel,
        int classesAnalyzed,
        int methodsAnalyzed,
        int totalInstructionsDecoded,
        List<ClassAnalysis> classes,
        List<BytecodeFinding> bytecodeFindings,
        List<GadgetChainWitness> gadgetChains,
        Set<SinkKind> observedSinks,
        String aggregateSha256,
        long elapsedNanos
    ) {
        public boolean hasCriticalOrHighFindings() {
            return !gadgetChains.isEmpty()
                || bytecodeFindings.stream().anyMatch(f -> f.severity().weight() >= Severity.HIGH.weight());
        }
    }

    private static final MessageDigest SHA256_PROTOTYPE = initSha256Prototype();
    private static final boolean SHA256_CLONEABLE = testCloneable(SHA256_PROTOTYPE);

    private static MessageDigest initSha256Prototype() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable in JDK", e);
        }
    }

    private static boolean testCloneable(MessageDigest proto) {
        try {
            proto.clone();
            return true;
        } catch (CloneNotSupportedException e) {
            return false;
        }
    }

    public static String sha256Hex(byte[] data) {
        MessageDigest md;
        if (SHA256_CLONEABLE) {
            try {
                // Zero-contention, read-only prototype clone (no JCA lookup, no shared atomics, no ThreadLocal leak)
                md = (MessageDigest) SHA256_PROTOTYPE.clone();
            } catch (CloneNotSupportedException e) {
                md = initSha256Prototype();
            }
        } else {
            md = initSha256Prototype();
        }
        return toHex(md.digest(data));
    }

    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(
            a.getBytes(StandardCharsets.UTF_8),
            b.getBytes(StandardCharsets.UTF_8)
        );
    }

    private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

    public static String toHex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = HEX_DIGITS[v >>> 4];
            out[i * 2 + 1] = HEX_DIGITS[v & 0x0F];
        }
        return new String(out);
    }
}
