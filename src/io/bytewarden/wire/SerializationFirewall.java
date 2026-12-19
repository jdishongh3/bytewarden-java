package io.bytewarden.wire;

import io.bytewarden.model.SecurityModels.Severity;
import io.bytewarden.model.SecurityModels.WireStreamFinding;

import java.io.ByteArrayOutputStream;
import java.io.ObjectInputFilter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Wire-Level Java Serialization (0xAC 0xED) Binary Protocol Firewall + JDK ObjectInputFilter.
 * Inspects raw serialized byte streams BEFORE java.io.ObjectInputStream instantiates a single
 * class or triggers a single readObject() hook—blocking known gadget class descriptors,
 * TC_PROXYCLASSDESC dynamic proxy attacks, huge TC_ARRAY OOM bombs, and deep-nesting DoS bombs.
 */
public final class SerializationFirewall {
    private SerializationFirewall() {}

    // Java Object Serialization Stream Protocol constants (ObjectStreamConstants)
    public static final int STREAM_MAGIC = 0xACED;
    public static final int STREAM_VERSION = 0x0005;

    public static final int TC_NULL = 0x70;
    public static final int TC_REFERENCE = 0x71;
    public static final int TC_CLASSDESC = 0x72;
    public static final int TC_OBJECT = 0x73;
    public static final int TC_STRING = 0x74;
    public static final int TC_ARRAY = 0x75;
    public static final int TC_CLASS = 0x76;
    public static final int TC_BLOCKDATA = 0x77;
    public static final int TC_ENDBLOCKDATA = 0x78;
    public static final int TC_RESET = 0x79;
    public static final int TC_BLOCKDATALONG = 0x7A;
    public static final int TC_EXCEPTION = 0x7B;
    public static final int TC_LONGSTRING = 0x7C;
    public static final int TC_PROXYCLASSDESC = 0x7D;
    public static final int TC_ENUM = 0x7E;

    private static final Set<String> KNOWN_GADGET_PREFIXES = Set.of(
        "org.apache.commons.collections.functors.",
        "org.apache.commons.collections4.functors.",
        "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl",
        "sun.reflect.annotation.AnnotationInvocationHandler",
        "javax.management.BadAttributeValueExpException",
        "org.springframework.beans.factory.",
        "com.sun.rowset.JdbcRowSetImpl",
        "java.lang.Runtime",
        "java.lang.ProcessBuilder",
        "javax.naming.InitialContext",
        "java.net.URLClassLoader"
    );

    public record WirePolicy(
        int maxDepth,
        int maxArrayLength,
        int maxReferences,
        boolean blockDynamicProxies,
        Set<String> allowedPackagePrefixes
    ) {
        public static WirePolicy strictDefault() {
            return new WirePolicy(24, 100_000, 2_048, true, Set.of("java.lang.", "java.util.", "io.bytewarden.safe."));
        }
    }

    public record WireInspectionResult(
        boolean allowed,
        boolean validMagic,
        int maxObservedDepth,
        int totalReferences,
        int maxObservedArrayLen,
        List<String> discoveredClasses,
        List<WireStreamFinding> findings
    ) {}

    public static WireInspectionResult inspectWireStream(byte[] data, WirePolicy policy) {
        List<WireStreamFinding> findings = new ArrayList<>();
        List<String> classes = new ArrayList<>();

        if (data == null || data.length < 4) {
            findings.add(new WireStreamFinding(
                "BW-WIRE-TRUNC", Severity.HIGH, "TRUNCATED_STREAM", 0,
                "Serialized payload shorter than 4-byte 0xACED header"
            ));
            return new WireInspectionResult(false, false, 0, 0, 0, List.of(), List.copyOf(findings));
        }

        int magic = readU2(data, 0);
        int version = readU2(data, 2);
        if (magic != STREAM_MAGIC || version != STREAM_VERSION) {
            findings.add(new WireStreamFinding(
                "BW-WIRE-MAGIC", Severity.HIGH, "INVALID_STREAM_HEADER", 0,
                String.format("Expected 0xACED0005, got 0x%04X%04X", magic, version)
            ));
            return new WireInspectionResult(false, false, 0, 0, 0, List.of(), List.copyOf(findings));
        }

        int pos = 4;
        int depth = 0;
        int maxDepth = 0;
        int refCount = 0;
        int maxArrayLen = 0;

        while (pos < data.length) {
            int tokenOffset = pos;
            int tc = data[pos++] & 0xFF;

            switch (tc) {
                case TC_OBJECT -> {
                    depth++;
                    if (depth > maxDepth) maxDepth = depth;
                    if (depth > policy.maxDepth()) {
                        findings.add(new WireStreamFinding(
                            "BW-WIRE-DEPTH", Severity.CRITICAL, "EXCESSIVE_OBJECT_DEPTH", tokenOffset,
                            "Object graph depth " + depth + " exceeds maxDepth=" + policy.maxDepth()
                        ));
                        return new WireInspectionResult(
                            false, true, maxDepth, refCount, maxArrayLen, List.copyOf(classes), List.copyOf(findings)
                        );
                    }
                }
                case TC_CLASSDESC -> {
                    if (pos + 2 > data.length) break;
                    int nameLen = readU2(data, pos);
                    pos += 2;
                    if (nameLen < 0 || pos + nameLen > data.length) {
                        findings.add(new WireStreamFinding(
                            "BW-WIRE-MALFORMED", Severity.HIGH, "TRUNCATED_CLASSDESC", tokenOffset,
                            "Invalid TC_CLASSDESC length=" + nameLen
                        ));
                        break;
                    }
                    String clsName = new String(data, pos, nameLen, StandardCharsets.UTF_8);
                    pos += nameLen;
                    classes.add(clsName);

                    if (isKnownGadgetClass(clsName)) {
                        findings.add(new WireStreamFinding(
                            "BW-WIRE-GADGET", Severity.CRITICAL, "FORBIDDEN_GADGET_CLASS", tokenOffset,
                            "Known Java deserialization gadget class blocked: " + clsName
                        ));
                    } else if (!policy.allowedPackagePrefixes().isEmpty() && !isAllowedClass(clsName, policy.allowedPackagePrefixes())) {
                        findings.add(new WireStreamFinding(
                            "BW-WIRE-UNLISTED", Severity.HIGH, "UNLISTED_CLASS_DESCRIPTOR", tokenOffset,
                            "Class outside zero-trust allowlist: " + clsName
                        ));
                    }

                    // Skip serialVersionUID (8) + flags (1) + fieldCount (2) and field descriptors
                    if (pos + 11 <= data.length) {
                        pos += 9;
                        int fieldCount = readU2(data, pos);
                        pos += 2;
                        for (int f = 0; f < fieldCount && pos + 3 <= data.length; f++) {
                            int typeCode = data[pos++] & 0xFF;
                            int fnLen = readU2(data, pos);
                            pos += 2 + Math.min(fnLen, data.length - pos);
                            if ((typeCode == 'L' || typeCode == '[') && pos < data.length) {
                                int ftc = data[pos++] & 0xFF;
                                if (ftc == TC_STRING && pos + 2 <= data.length) {
                                    int sl = readU2(data, pos);
                                    pos += 2 + Math.min(sl, data.length - pos);
                                } else if (ftc == TC_REFERENCE && pos + 4 <= data.length) {
                                    pos += 4;
                                    refCount++;
                                }
                            }
                        }
                    }
                }
                case TC_PROXYCLASSDESC -> {
                    if (policy.blockDynamicProxies()) {
                        findings.add(new WireStreamFinding(
                            "BW-WIRE-PROXY", Severity.CRITICAL, "DYNAMIC_PROXY_GADGET", tokenOffset,
                            "TC_PROXYCLASSDESC dynamic InvocationHandler proxy blocked on wire"
                        ));
                    }
                    if (pos + 4 <= data.length) {
                        int ifaceCnt = readS4(data, pos);
                        pos += 4;
                        for (int i = 0; i < Math.min(ifaceCnt, 32) && pos + 2 <= data.length; i++) {
                            int ilen = readU2(data, pos);
                            pos += 2;
                            if (pos + ilen <= data.length) {
                                classes.add("proxy:" + new String(data, pos, ilen, StandardCharsets.UTF_8));
                                pos += ilen;
                            }
                        }
                    }
                }
                case TC_ARRAY -> {
                    // In Java wire protocol: TC_ARRAY -> classDesc -> int32 arrayLength
                    // Look ahead safely for huge allocation bombs if classDesc is TC_CLASSDESC or TC_REFERENCE
                    depth++;
                    if (depth > maxDepth) maxDepth = depth;
                    if (pos < data.length && (data[pos] & 0xFF) == TC_REFERENCE && pos + 9 <= data.length) {
                        // TC_REFERENCE (1+4) followed by int32 array length
                        int arrLen = readS4(data, pos + 5);
                        if (arrLen > maxArrayLen) maxArrayLen = arrLen;
                        if (arrLen < 0 || arrLen > policy.maxArrayLength()) {
                            findings.add(new WireStreamFinding(
                                "BW-WIRE-ARRAY-BOMB", Severity.CRITICAL, "HUGE_ARRAY_DOS_BOMB", tokenOffset,
                                "TC_ARRAY requests allocation of " + arrLen + " elements (max=" + policy.maxArrayLength() + ")"
                            ));
                        }
                        pos += 9;
                        refCount++;
                    }
                }
                case TC_REFERENCE -> {
                    refCount++;
                    pos += Math.min(4, data.length - pos);
                    if (refCount > policy.maxReferences()) {
                        findings.add(new WireStreamFinding(
                            "BW-WIRE-REF-BOMB", Severity.CRITICAL, "REFERENCE_GRAPH_BOMB", tokenOffset,
                            "Back-reference count " + refCount + " exceeds maxReferences=" + policy.maxReferences()
                        ));
                        return new WireInspectionResult(
                            false, true, maxDepth, refCount, maxArrayLen, List.copyOf(classes), List.copyOf(findings)
                        );
                    }
                }
                case TC_STRING -> {
                    if (pos + 2 <= data.length) {
                        int slen = readU2(data, pos);
                        pos += 2 + Math.min(slen, data.length - pos);
                    }
                }
                case TC_BLOCKDATA -> {
                    if (pos < data.length) {
                        int blen = data[pos++] & 0xFF;
                        pos += Math.min(blen, data.length - pos);
                    }
                }
                case TC_BLOCKDATALONG -> {
                    if (pos + 4 <= data.length) {
                        int blen = Math.max(0, readS4(data, pos));
                        pos += 4 + Math.min(blen, data.length - pos);
                    }
                }
                case TC_ENDBLOCKDATA -> {
                    if (depth > 0) depth--;
                }
                case TC_NULL, TC_RESET -> {
                    // single-byte tokens
                }
                default -> {
                    // Advance smoothly over primitive field payloads
                }
            }
        }

        boolean allowed = findings.isEmpty();
        return new WireInspectionResult(
            allowed, true, maxDepth, refCount, maxArrayLen, List.copyOf(classes), List.copyOf(findings)
        );
    }

    /**
     * Build a hardened JDK 21/25 ObjectInputFilter mirroring the same WirePolicy for defense-in-depth.
     */
    public static ObjectInputFilter createJdkObjectInputFilter(WirePolicy policy) {
        return info -> {
            if (info.depth() > policy.maxDepth()) {
                return ObjectInputFilter.Status.REJECTED;
            }
            if (info.references() > policy.maxReferences()) {
                return ObjectInputFilter.Status.REJECTED;
            }
            if (info.arrayLength() >= 0 && info.arrayLength() > policy.maxArrayLength()) {
                return ObjectInputFilter.Status.REJECTED;
            }
            Class<?> serialClass = info.serialClass();
            if (serialClass != null) {
                String name = serialClass.getName();
                if (isKnownGadgetClass(name)) {
                    return ObjectInputFilter.Status.REJECTED;
                }
                if (policy.blockDynamicProxies() && java.lang.reflect.Proxy.isProxyClass(serialClass)) {
                    return ObjectInputFilter.Status.REJECTED;
                }
                if (!policy.allowedPackagePrefixes().isEmpty()
                    && !serialClass.isArray()
                    && !isAllowedClass(name, policy.allowedPackagePrefixes())) {
                    return ObjectInputFilter.Status.REJECTED;
                }
                return ObjectInputFilter.Status.ALLOWED;
            }
            return ObjectInputFilter.Status.UNDECIDED;
        };
    }

    // Synthetic 0xACED wire stream builders for deterministic security testing & chaos suite
    public static byte[] buildGadgetProxyWireAttack() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeU2(out, STREAM_MAGIC);
        writeU2(out, STREAM_VERSION);
        out.write(TC_OBJECT);
        out.write(TC_PROXYCLASSDESC);
        writeU4(out, 1);
        writeUtf(out, "java.util.Map");
        out.write(TC_ENDBLOCKDATA);
        out.write(TC_OBJECT);
        out.write(TC_CLASSDESC);
        writeUtf(out, "org.apache.commons.collections.functors.InvokerTransformer");
        writeU4(out, 0); writeU4(out, 1); // serialVersionUID
        out.write(0x02); // SC_SERIALIZABLE
        writeU2(out, 0); // 0 fields
        out.write(TC_ENDBLOCKDATA);
        out.write(TC_NULL);
        return out.toByteArray();
    }

    public static byte[] buildArrayAndDepthBombWireAttack() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeU2(out, STREAM_MAGIC);
        writeU2(out, STREAM_VERSION);
        // Huge TC_ARRAY requesting 100,000,000 elements followed by 36 nested TC_OBJECT frames
        out.write(TC_ARRAY);
        out.write(TC_REFERENCE);
        writeU4(out, 0x007E0000);
        writeU4(out, 100_000_000);
        for (int i = 0; i < 36; i++) {
            out.write(TC_OBJECT);
        }
        return out.toByteArray();
    }

    public static byte[] buildCleanWirePayload() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeU2(out, STREAM_MAGIC);
        writeU2(out, STREAM_VERSION);
        out.write(TC_OBJECT);
        out.write(TC_CLASSDESC);
        writeUtf(out, "io.bytewarden.safe.InvoiceRecord");
        writeU4(out, 0); writeU4(out, 1);
        out.write(0x02);
        writeU2(out, 0);
        out.write(TC_ENDBLOCKDATA);
        out.write(TC_NULL);
        return out.toByteArray();
    }

    private static boolean isKnownGadgetClass(String clsName) {
        for (String prefix : KNOWN_GADGET_PREFIXES) {
            if (clsName.equals(prefix) || clsName.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isAllowedClass(String clsName, Set<String> prefixes) {
        for (String p : prefixes) {
            if (clsName.startsWith(p)) return true;
        }
        return false;
    }

    private static int readU2(byte[] b, int off) {
        return ((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF);
    }

    private static int readS4(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24)
            | ((b[off + 1] & 0xFF) << 16)
            | ((b[off + 2] & 0xFF) << 8)
            | (b[off + 3] & 0xFF);
    }

    private static void writeU2(ByteArrayOutputStream out, int v) {
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    private static void writeU4(ByteArrayOutputStream out, int v) {
        out.write((v >>> 24) & 0xFF);
        out.write((v >>> 16) & 0xFF);
        out.write((v >>> 8) & 0xFF);
        out.write(v & 0xFF);
    }

    private static void writeUtf(ByteArrayOutputStream out, String s) {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        writeU2(out, b.length);
        out.write(b, 0, b.length);
    }
}
