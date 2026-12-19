package io.bytewarden.bytecode;

import io.bytewarden.bytecode.ClassFileParser.BootstrapMethod;
import io.bytewarden.bytecode.ClassFileParser.InvokeDynamicRef;
import io.bytewarden.bytecode.ClassFileParser.MemberRef;
import io.bytewarden.bytecode.ClassFileParser.MethodInfo;
import io.bytewarden.bytecode.ClassFileParser.ParsedClassFile;
import io.bytewarden.model.SecurityModels.BytecodeFinding;
import io.bytewarden.model.SecurityModels.ClassAnalysis;
import io.bytewarden.model.SecurityModels.DecodedInstruction;
import io.bytewarden.model.SecurityModels.MethodAnalysis;
import io.bytewarden.model.SecurityModels.MethodCallEdge;
import io.bytewarden.model.SecurityModels.Severity;
import io.bytewarden.model.SecurityModels.SinkKind;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Full JVMS §6 bytecode decoder, abstract operand-stack constant-string tracker,
 * call-graph edge extractor, and enterprise JVM sink detector.
 */
public final class BytecodeAnalyzer {
    private BytecodeAnalyzer() {}

    private static final Set<String> DANGEROUS_REFLECTIVE_CLASSES = Set.of(
        "java.lang.Runtime",
        "java.lang.ProcessBuilder",
        "javax.script.ScriptEngineManager",
        "javax.naming.InitialContext",
        "sun.misc.Unsafe",
        "jdk.internal.misc.Unsafe",
        "java.lang.ClassLoader"
    );

    private static final Set<String> SSRF_METADATA_MARKERS = Set.of(
        "169.254.169.254",
        "metadata.google.internal",
        "100.100.100.200",
        "fd00:ec2::254",
        "169.254.170.2"
    );

    public static ClassAnalysis analyze(byte[] classBytes) {
        return analyze(ClassFileParser.parse(classBytes));
    }

    public static ClassAnalysis analyze(ParsedClassFile cf) {
        boolean serializable = cf.interfaces().contains("java/io/Serializable")
            || cf.interfaces().contains("java/io/Externalizable");
        boolean classLoaderSub = cf.superName().equals("java/lang/ClassLoader")
            || cf.superName().equals("java/security/SecureClassLoader")
            || cf.superName().equals("java/net/URLClassLoader");

        List<MethodAnalysis> methodAnalyses = new ArrayList<>(cf.methods().size());
        List<BytecodeFinding> allFindings = new ArrayList<>();

        for (MethodInfo mi : cf.methods()) {
            MethodAnalysis ma = analyzeMethod(cf, mi);
            methodAnalyses.add(ma);
            allFindings.addAll(ma.findings());
        }

        return new ClassAnalysis(
            cf.className(),
            cf.superName(),
            cf.interfaces(),
            cf.majorVersion(),
            cf.minorVersion(),
            cf.accessFlags(),
            cf.constantPoolCount(),
            cf.sha256Hex(),
            serializable,
            classLoaderSub,
            List.copyOf(methodAnalyses),
            List.copyOf(allFindings)
        );
    }

    private static MethodAnalysis analyzeMethod(ParsedClassFile cf, MethodInfo mi) {
        if (mi.codeAttr() == null) {
            return new MethodAnalysis(
                cf.className(), mi.name(), mi.descriptor(), mi.accessFlags(),
                0, 0, 0, List.of(), List.of(), List.of()
            );
        }

        byte[] code = mi.codeAttr().code();
        List<DecodedInstruction> instructions = new ArrayList<>();
        List<MethodCallEdge> edges = new ArrayList<>();
        List<BytecodeFinding> findings = new ArrayList<>();
        // Abstract rolling window of recent constant strings pushed via ldc/ldc_w onto the operand stack
        Deque<String> recentStrings = new ArrayDeque<>(8);

        int pc = 0;
        while (pc < code.length) {
            int startPc = pc;
            int op = code[pc++] & 0xFF;
            String mnemonic = opcodeName(op);
            String operand = "";
            boolean dangerous = false;

            switch (op) {
                case 0x12 -> { // ldc (u1)
                    int idx = readU1(code, pc);
                    pc += 1;
                    String s = cf.resolveStringConstant(idx);
                    if (s != null) {
                        operand = "\"" + truncate(s, 64) + "\"";
                        pushString(recentStrings, s);
                    } else {
                        operand = "#" + idx;
                    }
                }
                case 0x13, 0x14 -> { // ldc_w, ldc2_w (u2)
                    int idx = readU2(code, pc);
                    pc += 2;
                    String s = cf.resolveStringConstant(idx);
                    if (s != null) {
                        operand = "\"" + truncate(s, 64) + "\"";
                        pushString(recentStrings, s);
                    } else {
                        operand = "#" + idx;
                    }
                }
                case 0x10, 0xBC -> { // bipush, newarray
                    int v = readU1(code, pc);
                    pc += 1;
                    operand = String.valueOf(v);
                }
                case 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3A, 0xA9 -> {
                    int slot = readU1(code, pc);
                    pc += 1;
                    operand = "local_" + slot;
                }
                case 0x11 -> { // sipush
                    int v = readS2(code, pc);
                    pc += 2;
                    operand = String.valueOf(v);
                }
                case 0x84 -> { // iinc
                    int slot = readU1(code, pc);
                    int inc = (pc + 1 < code.length) ? code[pc + 1] : 0;
                    pc += 2;
                    operand = "local_" + slot + ", " + inc;
                }
                case 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4,
                     0xA5, 0xA6, 0xA7, 0xA8, 0xC6, 0xC7 -> { // 2-byte branch
                    int off = readS2(code, pc);
                    pc += 2;
                    operand = "->" + (startPc + off);
                }
                case 0xC8, 0xC9 -> { // goto_w, jsr_w
                    int off = readS4(code, pc);
                    pc += 4;
                    operand = "->" + (startPc + off);
                }
                case 0xB2, 0xB3, 0xB4, 0xB5 -> { // getstatic, putstatic, getfield, putfield
                    int idx = readU2(code, pc);
                    pc += 2;
                    MemberRef ref = cf.resolveMemberRef(idx);
                    operand = ref != null ? ref.pretty() : ("#" + idx);
                    if (ref != null && isUnsafeOwner(ref.owner())) {
                        dangerous = true;
                        addFinding(findings, "BW-UNSAFE-01", SinkKind.UNSAFE_MEMORY, cf, mi, startPc,
                            ref.pretty(), joinRecent(recentStrings));
                    }
                }
                case 0xB6, 0xB7, 0xB8 -> { // invokevirtual, invokespecial, invokestatic
                    int idx = readU2(code, pc);
                    pc += 2;
                    MemberRef ref = cf.resolveMemberRef(idx);
                    operand = ref != null ? ref.pretty() : ("#" + idx);
                    if (ref != null) {
                        edges.add(new MethodCallEdge(
                            cf.className(), mi.name(), mi.descriptor(),
                            ref.owner(), ref.name(), ref.descriptor(), startPc
                        ));
                        dangerous = classifyInvocation(cf, mi, startPc, ref, recentStrings, findings);
                    }
                }
                case 0xB9 -> { // invokeinterface (u2 index, u1 count, u1 zero)
                    int idx = readU2(code, pc);
                    pc += 4;
                    MemberRef ref = cf.resolveMemberRef(idx);
                    operand = ref != null ? ref.pretty() : ("#" + idx);
                    if (ref != null) {
                        edges.add(new MethodCallEdge(
                            cf.className(), mi.name(), mi.descriptor(),
                            ref.owner(), ref.name(), ref.descriptor(), startPc
                        ));
                        dangerous = classifyInvocation(cf, mi, startPc, ref, recentStrings, findings);
                    }
                }
                case 0xBA -> { // invokedynamic (u2 index, u2 zero)
                    int idx = readU2(code, pc);
                    pc += 4;
                    InvokeDynamicRef indy = cf.resolveInvokeDynamic(idx);
                    if (indy != null) {
                        operand = indy.name() + indy.descriptor() + " [bsm#" + indy.bootstrapMethodAttrIndex() + "]";
                        dangerous = analyzeInvokeDynamic(cf, mi, startPc, indy, edges, findings, recentStrings);
                    } else {
                        operand = "#" + idx;
                    }
                }
                case 0xBB, 0xBD, 0xC0, 0xC1 -> { // new, anewarray, checkcast, instanceof
                    int idx = readU2(code, pc);
                    pc += 2;
                    String cls = cf.resolveClass(idx);
                    operand = cls.isEmpty() ? ("#" + idx) : cls;
                    if (op == 0xBB && isUnsafeOwner(cls)) {
                        dangerous = true;
                        addFinding(findings, "BW-UNSAFE-02", SinkKind.UNSAFE_MEMORY, cf, mi, startPc,
                            "new " + cls, joinRecent(recentStrings));
                    }
                }
                case 0xC5 -> { // multianewarray (u2 index, u1 dims)
                    int idx = readU2(code, pc);
                    int dims = readU1(code, pc + 2);
                    pc += 3;
                    operand = cf.resolveClass(idx) + " dims=" + dims;
                }
                case 0xC4 -> { // wide
                    int subOp = readU1(code, pc);
                    pc += (subOp == 0x84) ? 5 : 3;
                    operand = "wide(" + opcodeName(subOp) + ")";
                }
                case 0xAA -> { // tableswitch
                    int pad = (4 - (pc % 4)) % 4;
                    pc += pad;
                    int defOff = readS4(code, pc);
                    int low = readS4(code, pc + 4);
                    int high = readS4(code, pc + 8);
                    pc += 12;
                    int count = Math.max(0, high - low + 1);
                    pc += count * 4;
                    operand = "default->" + (startPc + defOff) + " [" + low + ".." + high + "]";
                }
                case 0xAB -> { // lookupswitch
                    int pad = (4 - (pc % 4)) % 4;
                    pc += pad;
                    int defOff = readS4(code, pc);
                    int npairs = Math.max(0, readS4(code, pc + 4));
                    pc += 8 + npairs * 8;
                    operand = "default->" + (startPc + defOff) + " pairs=" + npairs;
                }
                default -> {
                    // 0-operand instruction
                }
            }

            instructions.add(new DecodedInstruction(startPc, op, mnemonic, operand, dangerous));
        }

        // Elevate stealth <clinit> backdoors explicitly when a static initializer hits a high/critical sink
        if ("<clinit>".equals(mi.name()) && !findings.isEmpty()) {
            BytecodeFinding first = findings.get(0);
            findings.add(new BytecodeFinding(
                "BW-CLINIT-01",
                SinkKind.STATIC_INIT_SINK,
                Severity.CRITICAL,
                cf.className(),
                mi.name(),
                mi.descriptor(),
                first.bytecodeOffset(),
                first.targetCall(),
                "Executes automatically during class initialization before any method invocation"
            ));
        }

        return new MethodAnalysis(
            cf.className(),
            mi.name(),
            mi.descriptor(),
            mi.accessFlags(),
            mi.codeAttr().maxStack(),
            mi.codeAttr().maxLocals(),
            code.length,
            List.copyOf(instructions),
            List.copyOf(edges),
            List.copyOf(findings)
        );
    }

    private static boolean classifyInvocation(
        ParsedClassFile cf,
        MethodInfo mi,
        int pc,
        MemberRef ref,
        Deque<String> recentStrings,
        List<BytecodeFinding> findings
    ) {
        String owner = ref.owner();
        String name = ref.name();
        String pretty = ref.pretty();
        String evidence = joinRecent(recentStrings);

        // 1. Direct Process Execution
        if (("java/lang/Runtime".equals(owner) && "exec".equals(name))
            || ("java/lang/ProcessBuilder".equals(owner) && ("start".equals(name) || "<init>".equals(name)))) {
            addFinding(findings, "BW-EXEC-01", SinkKind.PROCESS_EXEC, cf, mi, pc, pretty, evidence);
            return true;
        }

        // 2. Reflective Execution / Bypass
        if ("java/lang/reflect/Method".equals(owner) && "invoke".equals(name)) {
            addFinding(findings, "BW-REFL-01", SinkKind.REFLECTION_INVOKE, cf, mi, pc, pretty, evidence);
            return true;
        }
        if ("java/lang/Class".equals(owner) && "forName".equals(name)) {
            for (String s : recentStrings) {
                if (DANGEROUS_REFLECTIVE_CLASSES.contains(s)) {
                    addFinding(findings, "BW-REFL-02", SinkKind.REFLECTION_INVOKE, cf, mi, pc,
                        pretty, "Reflectively resolves sensitive class: " + s);
                    return true;
                }
            }
        }
        if ("java/lang/reflect/AccessibleObject".equals(owner) && "setAccessible".equals(name)) {
            addFinding(findings, "BW-REFL-03", SinkKind.REFLECTION_INVOKE, cf, mi, pc, pretty, evidence);
            return true;
        }

        // 3. JNDI Lookup (Log4Shell / RMI / LDAP injection)
        if (("javax/naming/InitialContext".equals(owner) || "javax/naming/Context".equals(owner))
            && "lookup".equals(name)) {
            addFinding(findings, "BW-JNDI-01", SinkKind.JNDI_LOOKUP, cf, mi, pc, pretty, evidence);
            return true;
        }

        // 4. sun.misc.Unsafe / jdk.internal.misc.Unsafe
        if (isUnsafeOwner(owner)) {
            addFinding(findings, "BW-UNSAFE-01", SinkKind.UNSAFE_MEMORY, cf, mi, pc, pretty, evidence);
            return true;
        }

        // 5. Dynamic ClassLoader.defineClass / URLClassLoader
        if ((owner.endsWith("ClassLoader") || "java/lang/invoke/MethodHandles$Lookup".equals(owner))
            && ("defineClass".equals(name) || "defineHiddenClass".equals(name))) {
            addFinding(findings, "BW-LOADER-01", SinkKind.CLASSLOADER_DEFINE, cf, mi, pc, pretty, evidence);
            return true;
        }

        // 6. Native JNI Load
        if (("java/lang/System".equals(owner) || "java/lang/Runtime".equals(owner))
            && ("load".equals(name) || "loadLibrary".equals(name))) {
            addFinding(findings, "BW-JNI-01", SinkKind.NATIVE_JNI, cf, mi, pc, pretty, evidence);
            return true;
        }

        // 7. Dynamic ScriptEngine Eval
        if ("javax/script/ScriptEngine".equals(owner) && "eval".equals(name)) {
            addFinding(findings, "BW-SCRIPT-01", SinkKind.SCRIPT_ENGINE, cf, mi, pc, pretty, evidence);
            return true;
        }

        // 8. Cloud-Metadata SSRF via URL / URI / HttpRequest
        if (("java/net/URL".equals(owner) && "<init>".equals(name))
            || ("java/net/URI".equals(owner) && "create".equals(name))
            || ("java/net/http/HttpRequest".equals(owner) && "newBuilder".equals(name))) {
            for (String s : recentStrings) {
                String low = s.toLowerCase(Locale.ROOT);
                for (String marker : SSRF_METADATA_MARKERS) {
                    if (low.contains(marker)) {
                        addFinding(findings, "BW-SSRF-01", SinkKind.SSRF_METADATA, cf, mi, pc,
                            pretty, "Targets cloud metadata endpoint: " + s);
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private static boolean analyzeInvokeDynamic(
        ParsedClassFile cf,
        MethodInfo mi,
        int pc,
        InvokeDynamicRef indy,
        List<MethodCallEdge> edges,
        List<BytecodeFinding> findings,
        Deque<String> recentStrings
    ) {
        int bsmIdx = indy.bootstrapMethodAttrIndex();
        if (bsmIdx < 0 || bsmIdx >= cf.bootstrapMethods().size()) {
            return false;
        }
        BootstrapMethod bsm = cf.bootstrapMethods().get(bsmIdx);
        boolean flagged = false;
        for (int argIdx : bsm.bootstrapArguments()) {
            MemberRef target = cf.resolveMethodHandleTarget(argIdx);
            if (target != null) {
                edges.add(new MethodCallEdge(
                    cf.className(), mi.name(), mi.descriptor(),
                    target.owner(), target.name(), target.descriptor(), pc
                ));
                List<BytecodeFinding> subFindings = new ArrayList<>();
                if (classifyInvocation(cf, mi, pc, target, recentStrings, subFindings)) {
                    flagged = true;
                    findings.addAll(subFindings);
                    addFinding(findings, "BW-INDY-01", SinkKind.INVOKEDYNAMIC_SINK, cf, mi, pc,
                        "invokedynamic -> " + target.pretty(),
                        "Lambda/MethodHandle indirection via BootstrapMethod #" + bsmIdx);
                }
            }
        }
        return flagged;
    }

    private static void addFinding(
        List<BytecodeFinding> findings,
        String ruleId,
        SinkKind kind,
        ParsedClassFile cf,
        MethodInfo mi,
        int pc,
        String targetCall,
        String evidence
    ) {
        findings.add(new BytecodeFinding(
            ruleId,
            kind,
            kind.defaultSeverity(),
            cf.className(),
            mi.name(),
            mi.descriptor(),
            pc,
            targetCall,
            evidence
        ));
    }

    private static boolean isUnsafeOwner(String owner) {
        return "sun/misc/Unsafe".equals(owner) || "jdk/internal/misc/Unsafe".equals(owner);
    }

    private static void pushString(Deque<String> dq, String s) {
        if (dq.size() >= 6) {
            dq.removeFirst();
        }
        dq.addLast(s);
    }

    private static String joinRecent(Deque<String> dq) {
        if (dq.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (String s : dq) {
            if (!sb.isEmpty()) sb.append(", ");
            sb.append('"').append(truncate(s, 48)).append('"');
        }
        return "stack_consts=[" + sb + "]";
    }

    private static String truncate(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }

    private static int readU1(byte[] code, int pos) {
        return pos < code.length ? (code[pos] & 0xFF) : 0;
    }

    private static int readU2(byte[] code, int pos) {
        if (pos + 1 >= code.length) return 0;
        return ((code[pos] & 0xFF) << 8) | (code[pos + 1] & 0xFF);
    }

    private static int readS2(byte[] code, int pos) {
        return (short) readU2(code, pos);
    }

    private static int readS4(byte[] code, int pos) {
        if (pos + 3 >= code.length) return 0;
        return ((code[pos] & 0xFF) << 24)
            | ((code[pos + 1] & 0xFF) << 16)
            | ((code[pos + 2] & 0xFF) << 8)
            | (code[pos + 3] & 0xFF);
    }

    public static String opcodeName(int op) {
        return switch (op) {
            case 0x00 -> "nop";
            case 0x01 -> "aconst_null";
            case 0x02 -> "iconst_m1";
            case 0x03 -> "iconst_0";
            case 0x04 -> "iconst_1";
            case 0x05 -> "iconst_2";
            case 0x06 -> "iconst_3";
            case 0x07 -> "iconst_4";
            case 0x08 -> "iconst_5";
            case 0x10 -> "bipush";
            case 0x11 -> "sipush";
            case 0x12 -> "ldc";
            case 0x13 -> "ldc_w";
            case 0x14 -> "ldc2_w";
            case 0x15 -> "iload";
            case 0x19 -> "aload";
            case 0x1A -> "iload_0";
            case 0x1B -> "iload_1";
            case 0x1C -> "iload_2";
            case 0x1D -> "iload_3";
            case 0x2A -> "aload_0";
            case 0x2B -> "aload_1";
            case 0x2C -> "aload_2";
            case 0x2D -> "aload_3";
            case 0x32 -> "aaload";
            case 0x36 -> "istore";
            case 0x3A -> "astore";
            case 0x4B -> "astore_0";
            case 0x4C -> "astore_1";
            case 0x4D -> "astore_2";
            case 0x4E -> "astore_3";
            case 0x53 -> "aastore";
            case 0x57 -> "pop";
            case 0x59 -> "dup";
            case 0x60 -> "iadd";
            case 0x84 -> "iinc";
            case 0xA7 -> "goto";
            case 0xAC -> "ireturn";
            case 0xB0 -> "areturn";
            case 0xB1 -> "return";
            case 0xB2 -> "getstatic";
            case 0xB3 -> "putstatic";
            case 0xB4 -> "getfield";
            case 0xB5 -> "putfield";
            case 0xB6 -> "invokevirtual";
            case 0xB7 -> "invokespecial";
            case 0xB8 -> "invokestatic";
            case 0xB9 -> "invokeinterface";
            case 0xBA -> "invokedynamic";
            case 0xBB -> "new";
            case 0xBC -> "newarray";
            case 0xBD -> "anewarray";
            case 0xBE -> "arraylength";
            case 0xBF -> "athrow";
            case 0xC0 -> "checkcast";
            case 0xC1 -> "instanceof";
            case 0xC4 -> "wide";
            case 0xC5 -> "multianewarray";
            default -> String.format("op_0x%02x", op);
        };
    }
}
