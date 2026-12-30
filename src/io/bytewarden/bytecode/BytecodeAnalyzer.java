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
import java.util.HashSet;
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
        "java.lang.ProcessImpl",
        "java.lang.UNIXProcess",
        "javax.script.ScriptEngineManager",
        "javax.naming.InitialContext",
        "javax.naming.directory.InitialDirContext",
        "sun.misc.Unsafe",
        "jdk.internal.misc.Unsafe",
        "java.lang.ClassLoader",
        "java.net.URLClassLoader",
        "java.lang.foreign.Linker",
        "java.lang.foreign.SymbolLookup"
    );

    private static final Set<String> SSRF_METADATA_MARKERS = Set.of(
        "169.254.169.254",
        "metadata.google.internal",
        "100.100.100.200",
        "fd00:ec2::254",
        "169.254.170.2",
        "169.254.169.253",
        "169.254.169.250",
        "metadata.azure.com",
        "/computemetadata/v1",
        "http://metadata/"
    );

    private static final Set<String> REFLECT_ACCESSIBLE_OWNERS = Set.of(
        "java/lang/reflect/AccessibleObject",
        "java/lang/reflect/Method",
        "java/lang/reflect/Field",
        "java/lang/reflect/Constructor"
    );

    public static ClassAnalysis analyze(byte[] classBytes) {
        return analyze(ClassFileParser.parseInternal(classBytes, false));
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
            MethodAnalysis ma = analyzeMethod(cf, mi, classLoaderSub);
            methodAnalyses.add(ma);
            if (!ma.findings().isEmpty()) {
                allFindings.addAll(ma.findings());
            }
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
            methodAnalyses.isEmpty() ? List.of() : List.copyOf(methodAnalyses),
            allFindings.isEmpty() ? List.of() : List.copyOf(allFindings)
        );
    }

    private static MethodAnalysis analyzeMethod(ParsedClassFile cf, MethodInfo mi, boolean classLoaderSub) {
        if (mi.codeAttr() == null) {
            return new MethodAnalysis(
                cf.className(), mi.name(), mi.descriptor(), mi.accessFlags(),
                0, 0, 0, List.of(), List.of(), List.of()
            );
        }

        byte[] code = mi.codeAttr().code();
        List<DecodedInstruction> instructions = new ArrayList<>(Math.max(4, code.length / 2));
        List<MethodCallEdge> edges = new ArrayList<>();
        List<BytecodeFinding> findings = new ArrayList<>();
        // Abstract rolling window of recent constant strings + method-wide string set to defeat window-eviction bypasses
        Deque<String> recentStrings = null;
        Set<String> methodStrings = null;

        int pc = 0;
        while (pc < code.length) {
            int startPc = pc;
            int op = code[pc++] & 0xFF;
            String mnemonic = opcodeName(op);
            String operand = "";
            boolean dangerous = false;

            switch (op) {
                case 0x12 -> { // ldc (u1)
                    ensureRemaining(code, pc, 1, cf, mi, startPc);
                    int idx = readU1(code, pc);
                    pc += 1;
                    String s = cf.resolveStringConstant(idx);
                    if (s != null) {
                        operand = "\"" + truncate(s, 64) + "\"";
                        if (recentStrings == null) recentStrings = new ArrayDeque<>(8);
                        if (methodStrings == null) methodStrings = new HashSet<>();
                        pushString(recentStrings, methodStrings, s);
                    } else {
                        operand = "#" + idx;
                        LdcInspection ldc = inspectNonStringConstant(
                            cf, mi, startPc, idx, classLoaderSub, edges, findings, recentStrings, methodStrings
                        );
                        dangerous = ldc.dangerous();
                        if (ldc.operand() != null) operand = ldc.operand();
                        if (ldc.recordedString() != null) {
                            if (recentStrings == null) recentStrings = new ArrayDeque<>(8);
                            if (methodStrings == null) methodStrings = new HashSet<>();
                            pushString(recentStrings, methodStrings, ldc.recordedString());
                        }
                    }
                }
                case 0x13, 0x14 -> { // ldc_w, ldc2_w (u2)
                    ensureRemaining(code, pc, 2, cf, mi, startPc);
                    int idx = readU2(code, pc);
                    pc += 2;
                    String s = cf.resolveStringConstant(idx);
                    if (s != null) {
                        operand = "\"" + truncate(s, 64) + "\"";
                        if (recentStrings == null) recentStrings = new ArrayDeque<>(8);
                        if (methodStrings == null) methodStrings = new HashSet<>();
                        pushString(recentStrings, methodStrings, s);
                    } else {
                        operand = "#" + idx;
                        LdcInspection ldc = inspectNonStringConstant(
                            cf, mi, startPc, idx, classLoaderSub, edges, findings, recentStrings, methodStrings
                        );
                        dangerous = ldc.dangerous();
                        if (ldc.operand() != null) operand = ldc.operand();
                        if (ldc.recordedString() != null) {
                            if (recentStrings == null) recentStrings = new ArrayDeque<>(8);
                            if (methodStrings == null) methodStrings = new HashSet<>();
                            pushString(recentStrings, methodStrings, ldc.recordedString());
                        }
                    }
                }
                case 0x10 -> { // bipush (signed byte)
                    ensureRemaining(code, pc, 1, cf, mi, startPc);
                    int v = code[pc++];
                    operand = String.valueOf(v);
                }
                case 0xBC -> { // newarray (unsigned atype)
                    ensureRemaining(code, pc, 1, cf, mi, startPc);
                    int v = readU1(code, pc);
                    pc += 1;
                    operand = String.valueOf(v);
                }
                case 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3A, 0xA9 -> {
                    ensureRemaining(code, pc, 1, cf, mi, startPc);
                    int slot = readU1(code, pc);
                    pc += 1;
                    operand = "local_" + slot;
                }
                case 0x11 -> { // sipush
                    ensureRemaining(code, pc, 2, cf, mi, startPc);
                    int v = readS2(code, pc);
                    pc += 2;
                    operand = String.valueOf(v);
                }
                case 0x84 -> { // iinc
                    ensureRemaining(code, pc, 2, cf, mi, startPc);
                    int slot = readU1(code, pc);
                    int inc = code[pc + 1];
                    pc += 2;
                    operand = "local_" + slot + ", " + inc;
                }
                case 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4,
                     0xA5, 0xA6, 0xA7, 0xA8, 0xC6, 0xC7 -> { // 2-byte branch
                    ensureRemaining(code, pc, 2, cf, mi, startPc);
                    int off = readS2(code, pc);
                    pc += 2;
                    operand = "->" + (startPc + off);
                }
                case 0xC8, 0xC9 -> { // goto_w, jsr_w
                    ensureRemaining(code, pc, 4, cf, mi, startPc);
                    int off = readS4(code, pc);
                    pc += 4;
                    operand = "->" + (startPc + off);
                }
                case 0xB2, 0xB3, 0xB4, 0xB5 -> { // getstatic, putstatic, getfield, putfield
                    ensureRemaining(code, pc, 2, cf, mi, startPc);
                    int idx = readU2(code, pc);
                    pc += 2;
                    MemberRef ref = cf.resolveMemberRef(idx);
                    operand = ref != null ? ref.pretty() : ("#" + idx);
                    if (ref != null && isUnsafeOwner(ref.owner())) {
                        dangerous = true;
                        addFinding(findings, "BW-UNSAFE-01", SinkKind.UNSAFE_MEMORY, cf, mi, startPc,
                            operand, joinRecent(recentStrings));
                    }
                }
                case 0xB6, 0xB7, 0xB8 -> { // invokevirtual, invokespecial, invokestatic
                    ensureRemaining(code, pc, 2, cf, mi, startPc);
                    int idx = readU2(code, pc);
                    pc += 2;
                    MemberRef ref = cf.resolveMemberRef(idx);
                    operand = ref != null ? ref.pretty() : ("#" + idx);
                    if (ref != null) {
                        edges.add(new MethodCallEdge(
                            cf.className(), mi.name(), mi.descriptor(),
                            ref.owner(), ref.name(), ref.descriptor(), startPc
                        ));
                        dangerous = classifyInvocation(
                            cf, mi, startPc, ref, operand, classLoaderSub, recentStrings, methodStrings, findings
                        );
                    }
                }
                case 0xB9 -> { // invokeinterface (u2 index, u1 count, u1 zero)
                    ensureRemaining(code, pc, 4, cf, mi, startPc);
                    int idx = readU2(code, pc);
                    pc += 4;
                    MemberRef ref = cf.resolveMemberRef(idx);
                    operand = ref != null ? ref.pretty() : ("#" + idx);
                    if (ref != null) {
                        edges.add(new MethodCallEdge(
                            cf.className(), mi.name(), mi.descriptor(),
                            ref.owner(), ref.name(), ref.descriptor(), startPc
                        ));
                        dangerous = classifyInvocation(
                            cf, mi, startPc, ref, operand, classLoaderSub, recentStrings, methodStrings, findings
                        );
                    }
                }
                case 0xBA -> { // invokedynamic (u2 index, u2 zero)
                    ensureRemaining(code, pc, 4, cf, mi, startPc);
                    int idx = readU2(code, pc);
                    pc += 4;
                    InvokeDynamicRef indy = cf.resolveInvokeDynamic(idx);
                    if (indy != null) {
                        operand = indy.name() + indy.descriptor() + " [bsm#" + indy.bootstrapMethodAttrIndex() + "]";
                        if (recentStrings == null) recentStrings = new ArrayDeque<>(8);
                        if (methodStrings == null) methodStrings = new HashSet<>();
                        dangerous = analyzeBootstrapSite(
                            cf, mi, startPc, indy.bootstrapMethodAttrIndex(), classLoaderSub,
                            edges, findings, recentStrings, methodStrings, 0
                        );
                    } else {
                        operand = "#" + idx;
                    }
                }
                case 0xBB, 0xBD, 0xC0, 0xC1 -> { // new, anewarray, checkcast, instanceof
                    ensureRemaining(code, pc, 2, cf, mi, startPc);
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
                    ensureRemaining(code, pc, 3, cf, mi, startPc);
                    int idx = readU2(code, pc);
                    int dims = readU1(code, pc + 2);
                    pc += 3;
                    operand = cf.resolveClass(idx) + " dims=" + dims;
                }
                case 0xC4 -> { // wide
                    ensureRemaining(code, pc, 1, cf, mi, startPc);
                    int subOp = readU1(code, pc);
                    int extra = (subOp == 0x84) ? 5 : 3;
                    ensureRemaining(code, pc, extra, cf, mi, startPc);
                    pc += extra;
                    operand = "wide(" + opcodeName(subOp) + ")";
                }
                case 0xAA -> { // tableswitch
                    int pad = (4 - (pc % 4)) % 4;
                    ensureRemaining(code, pc, pad + 12, cf, mi, startPc);
                    pc += pad;
                    int defOff = readS4(code, pc);
                    int low = readS4(code, pc + 4);
                    int high = readS4(code, pc + 8);
                    pc += 12;
                    long count = (long) high - (long) low + 1L;
                    if (high < low || count > (code.length - pc) / 4L) {
                        throw new IllegalArgumentException(
                            "Malformed tableswitch bounds [" + low + ".." + high + "] in "
                                + cf.className() + "." + mi.name() + " @pc=" + startPc
                        );
                    }
                    pc += (int) (count * 4L);
                    operand = "default->" + (startPc + defOff) + " [" + low + ".." + high + "]";
                }
                case 0xAB -> { // lookupswitch
                    int pad = (4 - (pc % 4)) % 4;
                    ensureRemaining(code, pc, pad + 8, cf, mi, startPc);
                    pc += pad;
                    int defOff = readS4(code, pc);
                    int npairs = readS4(code, pc + 4);
                    pc += 8;
                    if (npairs < 0 || npairs > (code.length - pc) / 8) {
                        throw new IllegalArgumentException(
                            "Malformed lookupswitch npairs=" + npairs + " in "
                                + cf.className() + "." + mi.name() + " @pc=" + startPc
                        );
                    }
                    pc += npairs * 8;
                    operand = "default->" + (startPc + defOff) + " pairs=" + npairs;
                }
                default -> {
                    // 0-operand instruction
                }
            }

            instructions.add(new DecodedInstruction(startPc, op, mnemonic, operand, dangerous));
        }

        // Elevate stealth <clinit> backdoors explicitly when a static initializer hits a high/critical sink
        if ("<clinit>".equals(mi.name())) {
            BytecodeFinding firstHigh = null;
            for (BytecodeFinding f : findings) {
                if (f.severity().weight() >= Severity.HIGH.weight()) {
                    firstHigh = f;
                    break;
                }
            }
            if (firstHigh != null) {
                findings.add(new BytecodeFinding(
                    "BW-CLINIT-01",
                    SinkKind.STATIC_INIT_SINK,
                    Severity.CRITICAL,
                    cf.className(),
                    mi.name(),
                    mi.descriptor(),
                    firstHigh.bytecodeOffset(),
                    firstHigh.targetCall(),
                    "Executes automatically during class initialization before any method invocation"
                ));
            }
        }

        return new MethodAnalysis(
            cf.className(),
            mi.name(),
            mi.descriptor(),
            mi.accessFlags(),
            mi.codeAttr().maxStack(),
            mi.codeAttr().maxLocals(),
            code.length,
            instructions.isEmpty() ? List.of() : List.copyOf(instructions),
            edges.isEmpty() ? List.of() : List.copyOf(edges),
            findings.isEmpty() ? List.of() : List.copyOf(findings)
        );
    }

    private record LdcInspection(boolean dangerous, String operand, String recordedString) {}

    private static LdcInspection inspectNonStringConstant(
        ParsedClassFile cf,
        MethodInfo mi,
        int pc,
        int cpIdx,
        boolean classLoaderSub,
        List<MethodCallEdge> edges,
        List<BytecodeFinding> findings,
        Deque<String> recentStrings,
        Set<String> methodStrings
    ) {
        // 1. ldc CONSTANT_MethodHandle targeting a dangerous sink
        MemberRef mhTarget = cf.resolveMethodHandleTarget(cpIdx);
        if (mhTarget != null) {
            edges.add(new MethodCallEdge(
                cf.className(), mi.name(), mi.descriptor(),
                mhTarget.owner(), mhTarget.name(), mhTarget.descriptor(), pc
            ));
            List<BytecodeFinding> subFindings = new ArrayList<>();
            String mhPretty = mhTarget.pretty();
            boolean flagged = classifyInvocation(
                cf, mi, pc, mhTarget, mhPretty, classLoaderSub, recentStrings, methodStrings, subFindings
            );
            if (flagged) {
                findings.addAll(subFindings);
                addFinding(findings, "BW-INDY-01", SinkKind.INVOKEDYNAMIC_SINK, cf, mi, pc,
                    "ldc MethodHandle -> " + mhPretty,
                    "Constant-pool MethodHandle reference to restricted JVM sink");
            }
            return new LdcInspection(flagged, "MH:" + mhPretty, null);
        }

        // 2. ldc CONSTANT_Dynamic (condy) bootstrap indirection
        InvokeDynamicRef condy = cf.resolveConstantDynamic(cpIdx);
        if (condy != null) {
            Deque<String> dq = recentStrings != null ? recentStrings : new ArrayDeque<>(4);
            Set<String> ms = methodStrings != null ? methodStrings : new HashSet<>();
            boolean flagged = analyzeBootstrapSite(
                cf, mi, pc, condy.bootstrapMethodAttrIndex(), classLoaderSub, edges, findings, dq, ms, 0
            );
            String firstStr = (recentStrings == null && !dq.isEmpty()) ? dq.peekLast() : null;
            return new LdcInspection(
                flagged,
                "condy:" + condy.name() + ":" + condy.descriptor() + " [bsm#" + condy.bootstrapMethodAttrIndex() + "]",
                firstStr
            );
        }

        // 3. ldc CONSTANT_Class (e.g. Unsafe.class or Runtime.class)
        String cls = cf.resolveClass(cpIdx);
        if (!cls.isEmpty()) {
            if (isUnsafeOwner(cls)) {
                addFinding(findings, "BW-UNSAFE-02", SinkKind.UNSAFE_MEMORY, cf, mi, pc,
                    cls + ".class", joinRecent(recentStrings));
                return new LdcInspection(true, cls + ".class", null);
            }
            String dotName = cls.replace('/', '.');
            if (DANGEROUS_REFLECTIVE_CLASSES.contains(dotName)) {
                return new LdcInspection(false, cls + ".class", dotName);
            }
            return new LdcInspection(false, cls + ".class", null);
        }
        return new LdcInspection(false, null, null);
    }

    private static boolean classifyInvocation(
        ParsedClassFile cf,
        MethodInfo mi,
        int pc,
        MemberRef ref,
        String prettyCall,
        boolean classLoaderSub,
        Deque<String> recentStrings,
        Set<String> methodStrings,
        List<BytecodeFinding> findings
    ) {
        String owner = ref.owner();
        String name = ref.name();

        // 1. Direct Process Execution
        if (("java/lang/Runtime".equals(owner) && "exec".equals(name))
            || ("java/lang/ProcessBuilder".equals(owner)
                && ("start".equals(name) || "<init>".equals(name) || "startPipeline".equals(name)))) {
            addFinding(findings, "BW-EXEC-01", SinkKind.PROCESS_EXEC, cf, mi, pc,
                prettyCall, joinRecent(recentStrings));
            return true;
        }

        // 2. Reflective / MethodHandle Execution & Access Bypass
        if (("java/lang/reflect/Method".equals(owner) && "invoke".equals(name))
            || ("java/lang/invoke/MethodHandle".equals(owner)
                && ("invoke".equals(name) || "invokeExact".equals(name) || "invokeWithArguments".equals(name)))) {
            addFinding(findings, "BW-REFL-01", SinkKind.REFLECTION_INVOKE, cf, mi, pc,
                prettyCall, joinRecent(recentStrings));
            return true;
        }
        if ("java/lang/reflect/Constructor".equals(owner) && "newInstance".equals(name)) {
            String sensitive = findDangerousReflectiveString(recentStrings, methodStrings);
            if (sensitive != null) {
                addFinding(findings, "BW-REFL-01", SinkKind.REFLECTION_INVOKE, cf, mi, pc,
                    prettyCall, "Reflectively instantiates sensitive class: " + sensitive);
                return true;
            }
        }
        if (("java/lang/Class".equals(owner) && "forName".equals(name))
            || ((owner.endsWith("ClassLoader") || (classLoaderSub && owner.equals(cf.className())))
                && "loadClass".equals(name))) {
            String sensitive = findDangerousReflectiveString(recentStrings, methodStrings);
            if (sensitive != null) {
                addFinding(findings, "BW-REFL-02", SinkKind.REFLECTION_INVOKE, cf, mi, pc,
                    prettyCall, "Reflectively resolves sensitive class: " + sensitive);
                return true;
            }
        }
        if (REFLECT_ACCESSIBLE_OWNERS.contains(owner)
            && ("setAccessible".equals(name) || "trySetAccessible".equals(name))) {
            addFinding(findings, "BW-REFL-03", SinkKind.REFLECTION_INVOKE, cf, mi, pc,
                prettyCall, joinRecent(recentStrings));
            return true;
        }

        // 3. JNDI / RMI Remote Lookup (Log4Shell / RMI / LDAP injection)
        if ((("javax/naming/InitialContext".equals(owner)
                || "javax/naming/Context".equals(owner)
                || "javax/naming/directory/InitialDirContext".equals(owner)
                || "javax/naming/directory/DirContext".equals(owner))
                && ("lookup".equals(name) || "lookupLink".equals(name) || "doLookup".equals(name)))
            || ("javax/naming/spi/NamingManager".equals(owner) && "getObjectInstance".equals(name))
            || (("java/rmi/Naming".equals(owner) || "java/rmi/registry/Registry".equals(owner))
                && "lookup".equals(name))
            || ("com/sun/rowset/JdbcRowSetImpl".equals(owner)
                && ("setDataSourceName".equals(name) || "setAutoCommit".equals(name)))) {
            addFinding(findings, "BW-JNDI-01", SinkKind.JNDI_LOOKUP, cf, mi, pc,
                prettyCall, joinRecent(recentStrings));
            return true;
        }

        // 4. sun.misc.Unsafe / jdk.internal.misc.Unsafe
        if (isUnsafeOwner(owner)) {
            addFinding(findings, "BW-UNSAFE-01", SinkKind.UNSAFE_MEMORY, cf, mi, pc,
                prettyCall, joinRecent(recentStrings));
            return true;
        }

        // 5. Dynamic ClassLoader.defineClass / URLClassLoader / MethodHandles.Lookup.defineHiddenClass
        if (((owner.endsWith("ClassLoader")
                || (classLoaderSub && owner.equals(cf.className()))
                || "java/lang/invoke/MethodHandles$Lookup".equals(owner))
                && ("defineClass".equals(name)
                    || "defineHiddenClass".equals(name)
                    || "defineHiddenClassWithClassData".equals(name)))
            || ("java/net/URLClassLoader".equals(owner) && ("<init>".equals(name) || "newInstance".equals(name)))) {
            addFinding(findings, "BW-LOADER-01", SinkKind.CLASSLOADER_DEFINE, cf, mi, pc,
                prettyCall, joinRecent(recentStrings));
            return true;
        }

        // 6. Native JNI Load & JDK 21/25 Foreign Function & Memory (FFM) Native Linker
        if ((("java/lang/System".equals(owner) || "java/lang/Runtime".equals(owner))
                && ("load".equals(name) || "loadLibrary".equals(name)))
            || ("java/lang/foreign/Linker".equals(owner)
                && ("nativeLinker".equals(name) || "downcallHandle".equals(name)))
            || ("java/lang/foreign/SymbolLookup".equals(owner) && "libraryLookup".equals(name))) {
            addFinding(findings, "BW-JNI-01", SinkKind.NATIVE_JNI, cf, mi, pc,
                prettyCall, joinRecent(recentStrings));
            return true;
        }

        // 7. Dynamic ScriptEngine Eval / Lookup / XMLDecoder RCE
        if (("javax/script/ScriptEngine".equals(owner) && "eval".equals(name))
            || ("javax/script/Compilable".equals(owner) && "compile".equals(name))
            || ("javax/script/Invocable".equals(owner)
                && ("invokeFunction".equals(name) || "invokeMethod".equals(name)))
            || ("javax/script/ScriptEngineManager".equals(owner)
                && ("getEngineByName".equals(name)
                    || "getEngineByExtension".equals(name)
                    || "getEngineByMimeType".equals(name)))
            || ("java/beans/XMLDecoder".equals(owner) && "readObject".equals(name))) {
            addFinding(findings, "BW-SCRIPT-01", SinkKind.SCRIPT_ENGINE, cf, mi, pc,
                prettyCall, joinRecent(recentStrings));
            return true;
        }

        // 8. Cloud-Metadata SSRF via URL / URI / HttpRequest / InetAddress / Socket
        if (("java/net/URL".equals(owner) && ("<init>".equals(name) || "openConnection".equals(name) || "openStream".equals(name)))
            || ("java/net/URI".equals(owner) && ("create".equals(name) || "<init>".equals(name)))
            || ("java/net/http/HttpRequest".equals(owner) && "newBuilder".equals(name))
            || ("java/net/InetAddress".equals(owner) && "getByName".equals(name))
            || ("java/net/Socket".equals(owner) && "<init>".equals(name))) {
            String ssrfHit = findSsrfMetadataString(recentStrings, methodStrings);
            if (ssrfHit != null) {
                addFinding(findings, "BW-SSRF-01", SinkKind.SSRF_METADATA, cf, mi, pc,
                    prettyCall, "Targets cloud metadata endpoint: " + ssrfHit);
                return true;
            }
        }

        return false;
    }

    private static boolean analyzeBootstrapSite(
        ParsedClassFile cf,
        MethodInfo mi,
        int pc,
        int bsmIdx,
        boolean classLoaderSub,
        List<MethodCallEdge> edges,
        List<BytecodeFinding> findings,
        Deque<String> recentStrings,
        Set<String> methodStrings,
        int recursionDepth
    ) {
        if (recursionDepth > 4 || bsmIdx < 0 || bsmIdx >= cf.bootstrapMethods().size()) {
            return false;
        }
        BootstrapMethod bsm = cf.bootstrapMethods().get(bsmIdx);
        boolean flagged = false;

        // 1. Inspect the bootstrap method handle itself (catches custom/malicious bootstrap methods)
        MemberRef bsmHandle = cf.resolveMethodHandleTarget(bsm.methodHandleIndex());
        if (bsmHandle != null) {
            edges.add(new MethodCallEdge(
                cf.className(), mi.name(), mi.descriptor(),
                bsmHandle.owner(), bsmHandle.name(), bsmHandle.descriptor(), pc
            ));
            String bsmPretty = bsmHandle.pretty();
            List<BytecodeFinding> bsmSubFindings = new ArrayList<>();
            if (classifyInvocation(
                cf, mi, pc, bsmHandle, bsmPretty, classLoaderSub, recentStrings, methodStrings, bsmSubFindings
            )) {
                flagged = true;
                findings.addAll(bsmSubFindings);
                addFinding(findings, "BW-INDY-01", SinkKind.INVOKEDYNAMIC_SINK, cf, mi, pc,
                    "invokedynamic bsm -> " + bsmPretty,
                    "BootstrapMethod #" + bsmIdx + " directly invokes restricted sink");
            }
        }

        // 2. Inspect static bootstrap arguments (MethodHandles, StringConcatFactory recipes, nested condy)
        for (int argIdx : bsm.bootstrapArguments()) {
            String recipeStr = cf.resolveStringConstant(argIdx);
            if (recipeStr != null) {
                pushString(recentStrings, methodStrings, recipeStr);
                continue;
            }
            InvokeDynamicRef nestedCondy = cf.resolveConstantDynamic(argIdx);
            if (nestedCondy != null) {
                if (analyzeBootstrapSite(
                    cf, mi, pc, nestedCondy.bootstrapMethodAttrIndex(), classLoaderSub,
                    edges, findings, recentStrings, methodStrings, recursionDepth + 1
                )) {
                    flagged = true;
                }
                continue;
            }
            MemberRef target = cf.resolveMethodHandleTarget(argIdx);
            if (target != null) {
                edges.add(new MethodCallEdge(
                    cf.className(), mi.name(), mi.descriptor(),
                    target.owner(), target.name(), target.descriptor(), pc
                ));
                String targetPretty = target.pretty();
                List<BytecodeFinding> subFindings = new ArrayList<>();
                if (classifyInvocation(
                    cf, mi, pc, target, targetPretty, classLoaderSub, recentStrings, methodStrings, subFindings
                )) {
                    flagged = true;
                    findings.addAll(subFindings);
                    addFinding(findings, "BW-INDY-01", SinkKind.INVOKEDYNAMIC_SINK, cf, mi, pc,
                        "invokedynamic -> " + targetPretty,
                        "Lambda/MethodHandle indirection via BootstrapMethod #" + bsmIdx);
                }
            }
        }
        return flagged;
    }

    private static String findDangerousReflectiveString(Deque<String> recentStrings, Set<String> methodStrings) {
        if (recentStrings != null) {
            for (String s : recentStrings) {
                if (DANGEROUS_REFLECTIVE_CLASSES.contains(s)) return s;
            }
        }
        if (methodStrings != null) {
            for (String s : methodStrings) {
                if (DANGEROUS_REFLECTIVE_CLASSES.contains(s)) return s;
            }
        }
        return null;
    }

    private static String findSsrfMetadataString(Deque<String> recentStrings, Set<String> methodStrings) {
        if (recentStrings != null) {
            for (String s : recentStrings) {
                if (containsSsrfMarker(s)) return s;
            }
        }
        if (methodStrings != null) {
            for (String s : methodStrings) {
                if (containsSsrfMarker(s)) return s;
            }
        }
        return null;
    }

    private static boolean containsSsrfMarker(String s) {
        String low = s.toLowerCase(Locale.ROOT);
        for (String marker : SSRF_METADATA_MARKERS) {
            if (low.contains(marker)) return true;
        }
        return false;
    }

    private static void ensureRemaining(
        byte[] code, int pc, int needed, ParsedClassFile cf, MethodInfo mi, int startPc
    ) {
        if (needed < 0 || needed > code.length - pc) {
            throw new IllegalArgumentException(
                "Truncated JVM bytecode instruction in " + cf.className() + "." + mi.name() + " @pc=" + startPc
            );
        }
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

    private static void pushString(Deque<String> dq, Set<String> methodStrings, String s) {
        if (dq.size() >= 6) {
            dq.removeFirst();
        }
        dq.addLast(s);
        methodStrings.add(s);
    }

    private static String joinRecent(Deque<String> dq) {
        if (dq == null || dq.isEmpty()) return "";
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

    private static final String[] OPCODE_NAMES = buildOpcodeTable();

    private static String[] buildOpcodeTable() {
        String[] t = new String[256];
        for (int i = 0; i < 256; i++) {
            t[i] = String.format(Locale.ROOT, "op_0x%02x", i);
        }
        String[] std = {
            "nop", "aconst_null", "iconst_m1", "iconst_0", "iconst_1", "iconst_2", "iconst_3", "iconst_4",
            "iconst_5", "lconst_0", "lconst_1", "fconst_0", "fconst_1", "fconst_2", "dconst_0", "dconst_1",
            "bipush", "sipush", "ldc", "ldc_w", "ldc2_w", "iload", "lload", "fload",
            "dload", "aload", "iload_0", "iload_1", "iload_2", "iload_3", "lload_0", "lload_1",
            "lload_2", "lload_3", "fload_0", "fload_1", "fload_2", "fload_3", "dload_0", "dload_1",
            "dload_2", "dload_3", "aload_0", "aload_1", "aload_2", "aload_3", "iaload", "laload",
            "faload", "daload", "aaload", "baload", "caload", "saload", "istore", "lstore",
            "fstore", "dstore", "astore", "istore_0", "istore_1", "istore_2", "istore_3", "lstore_0",
            "lstore_1", "lstore_2", "lstore_3", "fstore_0", "fstore_1", "fstore_2", "fstore_3", "dstore_0",
            "dstore_1", "dstore_2", "dstore_3", "astore_0", "astore_1", "astore_2", "astore_3", "iastore",
            "lastore", "fastore", "dastore", "aastore", "bastore", "castore", "sastore", "pop",
            "pop2", "dup", "dup_x1", "dup_x2", "dup2", "dup2_x1", "dup2_x2", "swap",
            "iadd", "ladd", "fadd", "dadd", "isub", "lsub", "fsub", "dsub",
            "imul", "lmul", "fmul", "dmul", "idiv", "ldiv", "fdiv", "ddiv",
            "irem", "lrem", "frem", "drem", "ineg", "lneg", "fneg", "dneg",
            "ishl", "lshl", "ishr", "lshr", "iushr", "lushr", "iand", "land",
            "ior", "lor", "ixor", "lxor", "iinc", "i2l", "i2f", "i2d",
            "l2i", "l2f", "l2d", "f2i", "f2l", "f2d", "d2i", "d2l",
            "d2f", "i2b", "i2c", "i2s", "lcmp", "fcmpl", "fcmpg", "dcmpl",
            "dcmpg", "ifeq", "ifne", "iflt", "ifge", "ifgt", "ifle", "if_icmpeq",
            "if_icmpne", "if_icmplt", "if_icmpge", "if_icmpgt", "if_icmple", "if_acmpeq", "if_acmpne", "goto",
            "jsr", "ret", "tableswitch", "lookupswitch", "ireturn", "lreturn", "freturn", "dreturn",
            "areturn", "return", "getstatic", "putstatic", "getfield", "putfield", "invokevirtual", "invokespecial",
            "invokestatic", "invokeinterface", "invokedynamic", "new", "newarray", "anewarray", "arraylength", "athrow",
            "checkcast", "instanceof", "monitorenter", "monitorexit", "wide", "multianewarray", "ifnull", "ifnonnull",
            "goto_w", "jsr_w"
        };
        System.arraycopy(std, 0, t, 0, std.length);
        return t;
    }

    public static String opcodeName(int op) {
        return OPCODE_NAMES[op & 0xFF];
    }
}
