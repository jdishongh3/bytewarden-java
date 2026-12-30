package io.bytewarden;

import io.bytewarden.agent.ByteWardenAgent;
import io.bytewarden.bytecode.BytecodeAnalyzer;
import io.bytewarden.bytecode.BytecodePatcher;
import io.bytewarden.bytecode.ClassFileBuilder;
import io.bytewarden.bytecode.ClassFileParser;
import io.bytewarden.chaos.ChaosSuite;
import io.bytewarden.chaos.ChaosSuite.ChaosSummary;
import io.bytewarden.chaos.ChaosSuite.InMemoryClassLoader;
import io.bytewarden.graph.GadgetGraphAnalyzer;
import io.bytewarden.graph.GadgetGraphAnalyzer.LockDiffReport;
import io.bytewarden.model.SecurityModels;
import io.bytewarden.model.SecurityModels.ClassAnalysis;
import io.bytewarden.model.SecurityModels.JarLockDocument;
import io.bytewarden.model.SecurityModels.LockEntry;
import io.bytewarden.model.SecurityModels.ScanReport;
import io.bytewarden.wire.SerializationFirewall;
import io.bytewarden.wire.SerializationFirewall.WireInspectionResult;
import io.bytewarden.wire.SerializationFirewall.WirePolicy;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InvalidClassException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Zero-dependency test suite verifying JVMS parsing, gadget-chain reachability,
 * jar.lock drift detection, 0xACED wire firewall, -Xverify:all bytecode patching,
 * and live -javaagent runtime neutralization.
 */
public final class ByteWardenTest {
    private static int passed = 0;
    private static int failed = 0;

    public static void main(String[] args) throws Exception {
        boolean liveAgentMode = args.length > 0 && "--live-agent".equals(args[0]);
        System.out.println("=== ByteWarden Java 21/25 Test Suite"
            + (liveAgentMode ? " (LIVE -javaagent + -Xverify:all Mode)" : "") + " ===");

        if (liveAgentMode) {
            run("live_javaagent_runtime_neutralization", ByteWardenTest::testLiveJavaAgent);
        } else {
            run("self_parse_bytewarden_jar", ByteWardenTest::testSelfParseByteWardenJar);
            run("chaos_12_attacks_and_4_benign", ByteWardenTest::testChaosSuite);
            run("gadget_chain_3hop_bfs_witness", ByteWardenTest::testGadgetChainWitness);
            run("jar_lock_pinning_and_drift", ByteWardenTest::testJarLockDrift);
            run("wire_0xaced_firewall_and_jdk_filter", ByteWardenTest::testSerializationFirewall);
            run("sarif_210_generation", ByteWardenTest::testSarifOutput);
            run("parser_bounds_overflow_and_modified_utf8", ByteWardenTest::testParserBoundsAndModifiedUtf8);
            run("bytecode_evasion_bypasses_closed", ByteWardenTest::testBytecodeEvasionBypassesClosed);
            run("patcher_overload_precision_and_init", ByteWardenTest::testPatcherOverloadPrecisionAndInit);
            run("polymorphic_cha_gadget_chain", ByteWardenTest::testPolymorphicChaGadgetChain);
            run("wire_firewall_bypasses_and_real_streams", ByteWardenTest::testWireFirewallHardening);
            run("lockfile_json_escaping_and_shadowing", ByteWardenTest::testLockfileJsonAndShadowing);
            run("pass2_wire_second_order_invariants", ByteWardenTest::testPass2WireSecondOrderInvariants);
            run("pass2_bytecode_opcodes_and_sinks", ByteWardenTest::testPass2BytecodeOpcodesAndSinks);
            run("pass2_ratchet_lock_and_path_guards", ByteWardenTest::testPass2RatchetLockAndPathGuards);
        }

        System.out.println("Result: " + passed + " / " + (passed + failed) + " test suites passed.");
        if (failed > 0) {
            System.exit(1);
        }
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void run(String name, ThrowingRunnable test) {
        try {
            test.run();
            passed++;
            System.out.println("  [PASS] " + name);
        } catch (Throwable t) {
            failed++;
            System.err.println("  [FAIL] " + name + ": " + t);
            t.printStackTrace(System.err);
        }
    }

    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    private static void testSelfParseByteWardenJar() throws Exception {
        // Parse every real javac-compiled .class inside bytewarden.jar (records, lambdas, switches, indy!)
        ScanReport rep = GadgetGraphAnalyzer.analyzePath(Path.of("bytewarden.jar"));
        check(rep.classesAnalyzed() >= 15, "Expected >= 15 compiled classes in bytewarden.jar, got " + rep.classesAnalyzed());
        check(rep.totalInstructionsDecoded() >= 1500,
            "Expected >= 1500 decoded JVM instructions across bytewarden.jar, got " + rep.totalInstructionsDecoded());

        // Confirm parser rejects truncated / bad-magic binaries cleanly
        boolean threw = false;
        try {
            ClassFileParser.parse(new byte[]{0x00, 0x01, 0x02, 0x03});
        } catch (IllegalArgumentException expected) {
            threw = true;
        }
        check(threw, "Expected IllegalArgumentException on bad classfile magic");
    }

    private static void testChaosSuite() {
        ChaosSummary sum = ChaosSuite.runChaosSuite();
        check(sum.attacksDefeated() == 12, "Expected 12/12 attacks defeated, got " + sum.attacksDefeated());
        check(sum.benignPassed() == 4, "Expected 4/4 benign workloads clean, got " + sum.benignPassed());
        check(sum.liveNeutralizedCount() == 7,
            "Expected 7/7 live -Xverify:all patched exploits blocked, got " + sum.liveNeutralizedCount());
        check(sum.benchPoints().size() == 3, "Expected 3 benchmark points");
        String html = ChaosSuite.renderHtmlReport(sum);
        check(html.contains("<svg") && html.contains("DEFEATED") && html.contains("CLEAN ALLOW"),
            "HTML report missing SVG or tables");
    }

    private static void testGadgetChainWitness() {
        List<byte[]> chainClasses = ChaosSuite.build3HopGadgetChainClasses();
        ScanReport rep = GadgetGraphAnalyzer.analyzeClassBytes("gadget-3hop", chainClasses, true);
        check(!rep.gadgetChains().isEmpty(), "Expected transitive gadget chain witness");
        var witness = rep.gadgetChains().get(0);
        check(witness.hopChain().size() == 4, "Expected 4-node witness path, got " + witness.hopChain());
        check(witness.hopChain().get(0).contains("GadgetEntry#readObject"), "Wrong entry: " + witness.hopChain());
        check(witness.hopChain().get(1).contains("GadgetTrampoline#bridge"), "Wrong hop 1: " + witness.hopChain());
        check(witness.hopChain().get(2).contains("GadgetSink#execute"), "Wrong hop 2: " + witness.hopChain());
        check(witness.hopChain().get(3).contains("java/lang/Runtime.exec"), "Wrong sink: " + witness.hopChain());
    }

    private static void testJarLockDrift() {
        byte[] cleanA = ChaosSuite.buildCleanMathServiceClass("demo/CleanA", 10);
        byte[] cleanB = ChaosSuite.buildCleanSerializableDtoClass("demo/CleanB");
        ScanReport baseRep = GadgetGraphAnalyzer.analyzeClassBytes("base", List.of(cleanA, cleanB), false);
        JarLockDocument lockDoc = GadgetGraphAnalyzer.buildLockDocument(baseRep);

        // JSON round-trip & clean verify
        String json = GadgetGraphAnalyzer.serializeLockJson(lockDoc);
        JarLockDocument parsed = GadgetGraphAnalyzer.parseLockJson(json);
        LockDiffReport cleanDiff = GadgetGraphAnalyzer.verifyLockDocument(parsed, lockDoc);
        check(cleanDiff.verified(), "Expected clean lock verification");

        // Mutate CleanA (supply-chain rug-pull!) and verify drift detection catches it
        byte[] mutatedA = ChaosSuite.buildRuntimeExecBackdoorClass("demo/CleanA");
        ScanReport driftedRep = GadgetGraphAnalyzer.analyzeClassBytes("drift", List.of(mutatedA, cleanB), false);
        JarLockDocument driftedLock = GadgetGraphAnalyzer.buildLockDocument(driftedRep);
        LockDiffReport driftDiff = GadgetGraphAnalyzer.verifyLockDocument(parsed, driftedLock);
        check(!driftDiff.verified(), "Expected drift detection failure");
        check(driftDiff.mutatedClasses().contains("demo/CleanA"), "Expected demo/CleanA in mutatedClasses");
    }

    private static void testSerializationFirewall() throws Exception {
        WirePolicy policy = WirePolicy.strictDefault();

        WireInspectionResult proxyRes = SerializationFirewall.inspectWireStream(
            SerializationFirewall.buildGadgetProxyWireAttack(), policy
        );
        check(!proxyRes.allowed(), "Expected gadget + proxy wire stream to be blocked");
        check(proxyRes.findings().stream().anyMatch(f -> f.ruleId().equals("BW-WIRE-PROXY")),
            "Expected BW-WIRE-PROXY finding");
        check(proxyRes.findings().stream().anyMatch(f -> f.ruleId().equals("BW-WIRE-GADGET")),
            "Expected BW-WIRE-GADGET finding");

        WireInspectionResult bombRes = SerializationFirewall.inspectWireStream(
            SerializationFirewall.buildArrayAndDepthBombWireAttack(), policy
        );
        check(!bombRes.allowed(), "Expected array + depth DoS bomb to be blocked");
        check(bombRes.findings().stream().anyMatch(f -> f.ruleId().equals("BW-WIRE-ARRAY-BOMB")),
            "Expected BW-WIRE-ARRAY-BOMB finding");
        check(bombRes.findings().stream().anyMatch(f -> f.ruleId().equals("BW-WIRE-DEPTH")),
            "Expected BW-WIRE-DEPTH finding");

        WireInspectionResult cleanRes = SerializationFirewall.inspectWireStream(
            SerializationFirewall.buildCleanWirePayload(), policy
        );
        check(cleanRes.allowed(), "Expected clean wire stream to pass");

        // Verify live JDK ObjectInputStream + ObjectInputFilter rejects unlisted class
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(baos)) {
            oos.writeObject(new HashMap<>(Map.of("k", "v")));
        }
        WirePolicy tightPolicy = new WirePolicy(8, 100, 64, true, Set.of("io.bytewarden.safe."));
        boolean filterRejected = false;
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(baos.toByteArray()))) {
            ois.setObjectInputFilter(SerializationFirewall.createJdkObjectInputFilter(tightPolicy));
            ois.readObject();
        } catch (InvalidClassException expected) {
            filterRejected = true;
        }
        check(filterRejected, "Expected JDK ObjectInputFilter to reject unlisted HashMap under tight policy");
    }

    private static void testSarifOutput() {
        byte[] execCls = ChaosSuite.buildRuntimeExecBackdoorClass("sarif/EvilPlugin");
        ClassAnalysis ca = BytecodeAnalyzer.analyze(execCls);
        check(ca.hasBlockingFindings(), "Expected blocking finding");
        ScanReport rep = GadgetGraphAnalyzer.analyzeClassBytes("sarif", List.of(execCls), false);
        String sarif = GadgetGraphAnalyzer.renderSarif210(rep);
        check(sarif.contains("\"version\": \"2.1.0\"") && sarif.contains("BW-EXEC-01"),
            "SARIF 2.1.0 output missing expected version or BW-EXEC-01 rule");
    }

    private static void testLiveJavaAgent() throws Exception {
        check(ByteWardenAgent.isActive(),
            "ByteWardenAgent must be attached via -javaagent:bytewarden.jar=prefix=sandbox/");

        // Define RAW UNPATCHED adversarial .class binaries via standard ClassLoader.defineClass!
        // The live JVM triggers ByteWardenAgent's ClassFileTransformer automatically before linking!
        byte[] rawExec = ChaosSuite.buildRuntimeExecBackdoorClass("sandbox/LiveAgentExec");
        byte[] rawPb = ChaosSuite.buildProcessBuilderBackdoorClass("sandbox/LiveAgentPb");
        byte[] rawClinit = ChaosSuite.buildClinitStealthBackdoorClass("sandbox/LiveAgentClinit");
        byte[] rawClean = ChaosSuite.buildCleanMathServiceClass("sandbox/LiveAgentClean", 42);

        // 1. Live Runtime.exec backdoor must be neutralized automatically by -javaagent
        InMemoryClassLoader l1 = new InMemoryClassLoader("sandbox.LiveAgentExec", rawExec);
        Class<?> c1 = l1.loadClass("sandbox.LiveAgentExec");
        boolean blocked1 = false;
        try {
            c1.getDeclaredMethod("run").invoke(null);
        } catch (InvocationTargetException ite) {
            blocked1 = ite.getCause() instanceof SecurityException
                && ite.getCause().getMessage().contains("ByteWarden blocked");
        }
        check(blocked1, "Expected live -javaagent to neutralize sandbox.LiveAgentExec.run()");

        // 2. Live ProcessBuilder backdoor must be neutralized automatically by -javaagent
        InMemoryClassLoader l2 = new InMemoryClassLoader("sandbox.LiveAgentPb", rawPb);
        Class<?> c2 = l2.loadClass("sandbox.LiveAgentPb");
        boolean blocked2 = false;
        try {
            c2.getDeclaredMethod("run").invoke(null);
        } catch (InvocationTargetException ite) {
            blocked2 = ite.getCause() instanceof SecurityException
                && ite.getCause().getMessage().contains("ByteWarden blocked");
        }
        check(blocked2, "Expected live -javaagent to neutralize sandbox.LiveAgentPb.run()");

        // 3. Live <clinit> stealth backdoor must be neutralized before native loadLibrary runs!
        InMemoryClassLoader l3 = new InMemoryClassLoader("sandbox.LiveAgentClinit", rawClinit);
        Class<?> c3 = l3.loadClass("sandbox.LiveAgentClinit");
        boolean blocked3 = false;
        try {
            c3.getDeclaredConstructor().newInstance();
        } catch (ExceptionInInitializerError e) {
            blocked3 = e.getCause() instanceof SecurityException
                && e.getCause().getMessage().contains("ByteWarden blocked");
        }
        check(blocked3, "Expected live -javaagent to neutralize sandbox.LiveAgentClinit.<clinit>");

        // 4. Clean benign sandbox class MUST execute untouched and return 42!
        InMemoryClassLoader l4 = new InMemoryClassLoader("sandbox.LiveAgentClean", rawClean);
        Class<?> c4 = l4.loadClass("sandbox.LiveAgentClean");
        Object cleanOut = c4.getDeclaredMethod("compute").invoke(null);
        check(Integer.valueOf(42).equals(cleanOut), "Expected clean class to return 42, got " + cleanOut);

        // 5. Overloaded methods: clean run(int) stays intact while malicious run(String) is neutralized!
        byte[] rawOverload = buildOverloadedMixedClass("sandbox/LiveAgentOverload");
        InMemoryClassLoader l5 = new InMemoryClassLoader("sandbox.LiveAgentOverload", rawOverload);
        Class<?> c5 = l5.loadClass("sandbox.LiveAgentOverload");
        Object cleanOverload = c5.getDeclaredMethod("compute", int.class).invoke(null, 55);
        check(Integer.valueOf(55).equals(cleanOverload),
            "Expected clean overload compute(int) to return 55, got " + cleanOverload);
        boolean blockedOverload = false;
        try {
            c5.getDeclaredMethod("compute", String.class).invoke(null, "id");
        } catch (InvocationTargetException ite) {
            blockedOverload = ite.getCause() instanceof SecurityException
                && ite.getCause().getMessage().contains("ByteWarden blocked");
        }
        check(blockedOverload, "Expected live -javaagent to neutralize compute(String) while sparing compute(int)");

        // 6. Null-name ClassLoader.defineClass(null, ...) arrives in ClassFileTransformer with className == null!
        //    ByteWardenAgent MUST parse internal className from classfileBuffer and neutralize it.
        byte[] rawNullNameExec = ChaosSuite.buildRuntimeExecBackdoorClass("sandbox/LiveAgentNullNameExec");
        Class<?> nullNameCls = new ClassLoader(ByteWardenTest.class.getClassLoader()) {
            Class<?> defineUnnamed(byte[] b) {
                return defineClass(null, b, 0, b.length);
            }
        }.defineUnnamed(rawNullNameExec);
        boolean blockedNullName = false;
        try {
            nullNameCls.getDeclaredMethod("run").invoke(null);
        } catch (InvocationTargetException ite) {
            blockedNullName = ite.getCause() instanceof SecurityException
                && ite.getCause().getMessage().contains("ByteWarden blocked");
        }
        check(blockedNullName, "Expected live -javaagent to neutralize ClassLoader.defineClass(null, ...)");

        // 7. Sandbox class attempting Lookup.defineHiddenClass() must be neutralized at load time (BW-LOADER-01)
        //    BEFORE it can spawn an unmonitored hidden class!
        ClassFileBuilder hdBuilder = new ClassFileBuilder("sandbox/LiveAgentHiddenDropper", "java/lang/Object")
            .addDefaultConstructor();
        int mhLookup = hdBuilder.addMethodRef(
            "java/lang/invoke/MethodHandles", "lookup", "()Ljava/lang/invoke/MethodHandles$Lookup;"
        );
        int defHidden = hdBuilder.addMethodRef(
            "java/lang/invoke/MethodHandles$Lookup", "defineHiddenClass",
            "([BZ[Ljava/lang/invoke/MethodHandles$Lookup$ClassOption;)Ljava/lang/invoke/MethodHandles$Lookup;"
        );
        int optCls = hdBuilder.addClass("java/lang/invoke/MethodHandles$Lookup$ClassOption");
        ByteArrayOutputStream hdCode = new ByteArrayOutputStream();
        ClassFileBuilder.emitOpU2(hdCode, 0xB8, mhLookup);
        hdCode.write(0x2A); // aload_0 ([B)
        hdCode.write(0x03); // iconst_0 (false)
        hdCode.write(0x03); // iconst_0
        ClassFileBuilder.emitOpU2(hdCode, 0xBD, optCls); // anewarray ClassOption
        ClassFileBuilder.emitOpU2(hdCode, 0xB6, defHidden);
        hdCode.write(0x57); // pop
        hdCode.write(0xB1); // return
        hdBuilder.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC,
            "drop", "([B)V", 4, 1, hdCode.toByteArray());
        InMemoryClassLoader l7a = new InMemoryClassLoader("sandbox.LiveAgentHiddenDropper", hdBuilder.build());
        Class<?> hdCls = l7a.loadClass("sandbox.LiveAgentHiddenDropper");
        boolean blockedHiddenDropper = false;
        try {
            hdCls.getDeclaredMethod("drop", byte[].class).invoke(null, (Object) rawClean);
        } catch (InvocationTargetException ite) {
            blockedHiddenDropper = ite.getCause() instanceof SecurityException
                && ite.getCause().getMessage().contains("BW-LOADER-01");
        }
        check(blockedHiddenDropper, "Expected live -javaagent to neutralize defineHiddenClass caller via BW-LOADER-01");

        // 8. Fail-closed test: valid malicious class with near-full constant pool (65500+ entries -> CP overflow on patch)
        //    must be REJECTED with ClassFormatError instead of failing open and executing Runtime.exec!
        byte[] rawCpOverflowExec = buildCpOverflowExecClass("sandbox/LiveAgentCpOverflow");
        InMemoryClassLoader l8 = new InMemoryClassLoader("sandbox.LiveAgentCpOverflow", rawCpOverflowExec);
        boolean failedClosed = false;
        try {
            l8.loadClass("sandbox.LiveAgentCpOverflow");
        } catch (ClassFormatError expected) {
            failedClosed = true;
        }
        check(failedClosed, "Expected live -javaagent to fail closed (ClassFormatError) on CP overflow instead of failing open");
        check(ByteWardenAgent.auditLog().stream()
            .anyMatch(e -> e.className().equals("sandbox/LiveAgentCpOverflow")
                && e.triggeredRuleIds().contains("BW-AGENT-FAIL-CLOSED")),
            "Expected BW-AGENT-FAIL-CLOSED event in immutable audit log");

        // 9. Verify immutable runtime audit ledger recorded all 7 enforcement events (6 patches + 1 fail-closed)!
        check(ByteWardenAgent.classesInspected() >= 8, "Expected >= 8 inspected classes");
        check(ByteWardenAgent.auditLog().size() == 7,
            "Expected exactly 7 runtime enforcement events, got " + ByteWardenAgent.auditLog().size());
        check(ByteWardenAgent.computeAuditLedgerSha256().length() == 64, "Invalid audit ledger SHA-256");
    }

    private static byte[] buildCpOverflowExecClass(String internalName) {
        ClassFileBuilder b = new ClassFileBuilder(internalName, "java/lang/Object").addDefaultConstructor();
        int getRt = b.addMethodRef("java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;");
        int cmd = b.addString("id");
        int exec = b.addMethodRef("java/lang/Runtime", "exec", "(Ljava/lang/String;)Ljava/lang/Process;");
        ByteArrayOutputStream code = new ByteArrayOutputStream();
        ClassFileBuilder.emitOpU2(code, 0xB8, getRt);
        ClassFileBuilder.emitOpU2(code, 0x13, cmd);
        ClassFileBuilder.emitOpU2(code, 0xB6, exec);
        code.write(0x57);
        code.write(0xB1);
        b.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC, "run", "()V", 2, 0, code.toByteArray());
        // Pad constant pool to 65530+ entries (< 65535 valid classfile, but +8 SecurityException entries overflows u2)
        int pad = 0;
        while (b.addUtf8("p" + (pad++)) < 65530) {
            // fill constant pool near u2 ceiling
        }
        return b.build();
    }

    // ========================================================================
    // Pass 1 Regression Tests for Parser, Analyzer, Patcher, CHA & Wire Firewall
    // ========================================================================

    private static void expectIllegalArg(ThrowingRunnable r, String msg) {
        boolean threw = false;
        try {
            r.run();
        } catch (IllegalArgumentException expected) {
            threw = true;
        } catch (Exception other) {
            throw new AssertionError(msg + " (got unexpected " + other + ")", other);
        }
        check(threw, msg);
    }

    private static void testParserBoundsAndModifiedUtf8() throws Exception {
        // 1. Overflowing attribute length (Integer.MAX_VALUE) must throw IllegalArgumentException (no int overflow)
        ByteArrayOutputStream ovf = new ByteArrayOutputStream();
        DataOutputStream d = new DataOutputStream(ovf);
        d.writeInt(ClassFileParser.CAFEBABE);
        d.writeShort(0); d.writeShort(61);
        d.writeShort(4); // cpCount = 4
        d.writeByte(ClassFileParser.CONSTANT_UTF8); d.writeUTF("T");
        d.writeByte(ClassFileParser.CONSTANT_CLASS); d.writeShort(1);
        d.writeByte(ClassFileParser.CONSTANT_UTF8); d.writeUTF("Attr");
        d.writeShort(0x0021); d.writeShort(2); d.writeShort(0); // flags, this, super
        d.writeShort(0); d.writeShort(0); d.writeShort(0); // ifaces, fields, methods
        d.writeShort(1); d.writeShort(3); d.writeInt(Integer.MAX_VALUE); // class attr with INT_MAX len
        expectIllegalArg(() -> ClassFileParser.parse(ovf.toByteArray()),
            "Expected IllegalArgumentException on overflowing class attribute length");

        // 2. CONSTANT_LONG at final CP index (cpCount - 1) must throw IllegalArgumentException
        ByteArrayOutputStream badLong = new ByteArrayOutputStream();
        DataOutputStream dl = new DataOutputStream(badLong);
        dl.writeInt(ClassFileParser.CAFEBABE);
        dl.writeShort(0); dl.writeShort(61);
        dl.writeShort(2); // only slot 1 exists, cannot hold 2-slot Long
        dl.writeByte(ClassFileParser.CONSTANT_LONG); dl.writeLong(12345L);
        dl.write(new byte[20]);
        expectIllegalArg(() -> ClassFileParser.parse(badLong.toByteArray()),
            "Expected IllegalArgumentException for CONSTANT_LONG at final CP index");

        // 3. Modified UTF-8 with BOTH 0xC0 0x80 (\0) AND multi-byte UTF-8 (é = 0xC3 0xA9) must decode accurately
        ByteArrayOutputStream mutf = new ByteArrayOutputStream();
        DataOutputStream dm = new DataOutputStream(mutf);
        dm.writeInt(ClassFileParser.CAFEBABE);
        dm.writeShort(0); dm.writeShort(61);
        dm.writeShort(4);
        dm.writeByte(ClassFileParser.CONSTANT_UTF8);
        byte[] rawMutf = new byte[]{(byte) 0xC0, (byte) 0x80, (byte) 0xC3, (byte) 0xA9, 'A'}; // "\0éA"
        dm.writeShort(rawMutf.length);
        dm.write(rawMutf);
        dm.writeByte(ClassFileParser.CONSTANT_UTF8); dm.writeUTF("sandbox/MutfTest");
        dm.writeByte(ClassFileParser.CONSTANT_CLASS); dm.writeShort(2);
        dm.writeShort(0x0021); dm.writeShort(3); dm.writeShort(0);
        dm.writeShort(0); dm.writeShort(0); dm.writeShort(0); dm.writeShort(0);
        ClassFileParser.ParsedClassFile parsedMutf = ClassFileParser.parse(mutf.toByteArray());
        check("\0\u00E9A".equals(parsedMutf.resolveUtf8(1)),
            "Modified UTF-8 corrupted multi-byte char: " + parsedMutf.resolveUtf8(1));

        // 4. tableswitch integer overflow (high - low + 1) must fail closed without infinite loop
        ClassFileBuilder ts = new ClassFileBuilder("sandbox/BadTableSwitch", "java/lang/Object").addDefaultConstructor();
        ByteArrayOutputStream tsCode = new ByteArrayOutputStream();
        DataOutputStream tsd = new DataOutputStream(tsCode);
        tsd.writeByte(0xAA); // tableswitch at pc=0 -> pad=3 bytes
        tsd.write(new byte[3]);
        tsd.writeInt(0);                 // default
        tsd.writeInt(Integer.MIN_VALUE); // low
        tsd.writeInt(Integer.MAX_VALUE); // high -> count overflows signed int
        ts.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC, "bad", "(I)V", 1, 1, tsCode.toByteArray());
        expectIllegalArg(() -> BytecodeAnalyzer.analyze(ts.build()),
            "Expected IllegalArgumentException on overflowing tableswitch");

        // 5. lookupswitch integer overflow (npairs = 0x20000000) must fail closed without infinite loop
        ClassFileBuilder ls = new ClassFileBuilder("sandbox/BadLookupSwitch", "java/lang/Object").addDefaultConstructor();
        ByteArrayOutputStream lsCode = new ByteArrayOutputStream();
        DataOutputStream lsd = new DataOutputStream(lsCode);
        lsd.writeByte(0xAB); // lookupswitch at pc=0 -> pad=3 bytes
        lsd.write(new byte[3]);
        lsd.writeInt(0);          // default
        lsd.writeInt(0x20000000); // npairs * 8 overflows signed int to 0!
        ls.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC, "bad", "(I)V", 1, 1, lsCode.toByteArray());
        expectIllegalArg(() -> BytecodeAnalyzer.analyze(ls.build()),
            "Expected IllegalArgumentException on overflowing lookupswitch");

        // 6. Truncated bytecode instruction must fail closed
        ClassFileBuilder trunc = new ClassFileBuilder("sandbox/TruncInsn", "java/lang/Object").addDefaultConstructor();
        trunc.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC, "bad", "()V", 1, 0, new byte[]{(byte) 0xB8, 0x00});
        expectIllegalArg(() -> BytecodeAnalyzer.analyze(trunc.build()),
            "Expected IllegalArgumentException on truncated invokestatic");
    }

    private static void testBytecodeEvasionBypassesClosed() {
        // 1. Defeat rolling-window eviction: 1 IMDS URL + 8 dummy ldc strings before URL.<init>
        ClassFileBuilder evict = new ClassFileBuilder("sandbox/SsrfWindowEvict", "java/lang/Object").addDefaultConstructor();
        int imds = evict.addString("http://169.254.169.254/latest/meta-data/");
        int urlCls = evict.addClass("java/net/URL");
        int urlInit = evict.addMethodRef("java/net/URL", "<init>", "(Ljava/lang/String;)V");
        ByteArrayOutputStream ec = new ByteArrayOutputStream();
        ClassFileBuilder.emitOpU2(ec, 0x13, imds);
        ec.write(0x4B); // astore_0
        for (int i = 0; i < 8; i++) {
            ClassFileBuilder.emitOpU2(ec, 0x13, evict.addString("benign_padding_" + i));
            ec.write(0x57); // pop
        }
        ClassFileBuilder.emitOpU2(ec, 0xBB, urlCls);
        ec.write(0x59);
        ec.write(0x2A); // aload_0
        ClassFileBuilder.emitOpU2(ec, 0xB7, urlInit);
        ec.write(0x57);
        ec.write(0xB1);
        evict.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC, "run", "()V", 4, 1, ec.toByteArray());
        ClassAnalysis caEvict = BytecodeAnalyzer.analyze(evict.build());
        check(caEvict.findings().stream().anyMatch(f -> f.ruleId().equals("BW-SSRF-01")),
            "Expected BW-SSRF-01 even after 8 dummy strings flushed rolling window");

        // 2. Method.setAccessible(boolean) (real javac owner, not AccessibleObject) -> BW-REFL-03
        ClassFileBuilder setAcc = new ClassFileBuilder("sandbox/MethodSetAccessible", "java/lang/Object").addDefaultConstructor();
        int mSetAcc = setAcc.addMethodRef("java/lang/reflect/Method", "setAccessible", "(Z)V");
        ByteArrayOutputStream sc = new ByteArrayOutputStream();
        sc.write(0x01); sc.write(0x04);
        ClassFileBuilder.emitOpU2(sc, 0xB6, mSetAcc);
        sc.write(0xB1);
        setAcc.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC, "run", "()V", 2, 0, sc.toByteArray());
        check(BytecodeAnalyzer.analyze(setAcc.build()).findings().stream().anyMatch(f -> f.ruleId().equals("BW-REFL-03")),
            "Expected BW-REFL-03 on Method.setAccessible");

        // 3. MethodHandle.invokeExact -> BW-REFL-01
        ClassFileBuilder mhInv = new ClassFileBuilder("sandbox/MethodHandleExec", "java/lang/Object").addDefaultConstructor();
        int mhRef = mhInv.addMethodRef("java/lang/invoke/MethodHandle", "invokeExact", "()V");
        ByteArrayOutputStream mc = new ByteArrayOutputStream();
        mc.write(0x01);
        ClassFileBuilder.emitOpU2(mc, 0xB6, mhRef);
        mc.write(0xB1);
        mhInv.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC, "run", "()V", 1, 0, mc.toByteArray());
        check(BytecodeAnalyzer.analyze(mhInv.build()).findings().stream().anyMatch(f -> f.ruleId().equals("BW-REFL-01")),
            "Expected BW-REFL-01 on MethodHandle.invokeExact");

        // 4. Custom ClassLoader subclass whose name does NOT end with "ClassLoader" calling this.defineClass -> BW-LOADER-01
        ClassFileBuilder rogue = new ClassFileBuilder("sandbox/StealthDropper", "java/lang/ClassLoader").addDefaultConstructor();
        int selfDef = rogue.addMethodRef("sandbox/StealthDropper", "defineClass", "(Ljava/lang/String;[BII)Ljava/lang/Class;");
        ByteArrayOutputStream rc = new ByteArrayOutputStream();
        rc.write(0x2A); rc.write(0x01); rc.write(0x2B); rc.write(0x03); rc.write(0x03);
        ClassFileBuilder.emitOpU2(rc, 0xB6, selfDef);
        rc.write(0xB0);
        rogue.addMethod(ClassFileBuilder.ACC_PUBLIC, "drop", "([B)Ljava/lang/Class;", 5, 2, rc.toByteArray());
        check(BytecodeAnalyzer.analyze(rogue.build()).findings().stream().anyMatch(f -> f.ruleId().equals("BW-LOADER-01")),
            "Expected BW-LOADER-01 on custom ClassLoader subclass calling self defineClass");

        // 5. JDK 21/25 FFM Linker.nativeLinker -> BW-JNI-01
        ClassFileBuilder ffm = new ClassFileBuilder("sandbox/FfmEscape", "java/lang/Object").addDefaultConstructor();
        int linker = ffm.addMethodRef("java/lang/foreign/Linker", "nativeLinker", "()Ljava/lang/foreign/Linker;");
        ByteArrayOutputStream fc = new ByteArrayOutputStream();
        ClassFileBuilder.emitOpU2(fc, 0xB8, linker);
        fc.write(0x57); fc.write(0xB1);
        ffm.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC, "run", "()V", 1, 0, fc.toByteArray());
        check(BytecodeAnalyzer.analyze(ffm.build()).findings().stream().anyMatch(f -> f.ruleId().equals("BW-JNI-01")),
            "Expected BW-JNI-01 on java.lang.foreign.Linker.nativeLinker");

        // 6. Java 21 StringConcatFactory makeConcatWithConstants IMDS recipe -> BW-SSRF-01
        ClassFileBuilder concat = new ClassFileBuilder("sandbox/IndyConcatSsrf", "java/lang/Object").addDefaultConstructor();
        int scfRef = concat.addMethodRef(
            "java/lang/invoke/StringConcatFactory", "makeConcatWithConstants",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"
                + "Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;"
        );
        int scfMh = concat.addMethodHandle(6, scfRef);
        int recipe = concat.addString("http://169.254.169.254/latest/\u0001");
        int bsmIdx = concat.addBootstrapMethod(scfMh, recipe);
        int indyIdx = concat.addInvokeDynamic(bsmIdx, "makeConcatWithConstants", "(Ljava/lang/String;)Ljava/lang/String;");
        int uriCreate = concat.addMethodRef("java/net/URI", "create", "(Ljava/lang/String;)Ljava/net/URI;");
        ByteArrayOutputStream cc = new ByteArrayOutputStream();
        ClassFileBuilder.emitOpU2(cc, 0x13, concat.addString("meta-data"));
        ClassFileBuilder.emitOpU2(cc, 0xBA, indyIdx); cc.write(0); cc.write(0);
        ClassFileBuilder.emitOpU2(cc, 0xB8, uriCreate);
        cc.write(0x57); cc.write(0xB1);
        concat.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC, "run", "()V", 2, 0, cc.toByteArray());
        check(BytecodeAnalyzer.analyze(concat.build()).findings().stream().anyMatch(f -> f.ruleId().equals("BW-SSRF-01")),
            "Expected BW-SSRF-01 via StringConcatFactory makeConcatWithConstants recipe");

        // 7. ldc CONSTANT_MethodHandle targeting Runtime.exec -> BW-EXEC-01 & BW-INDY-01
        ClassFileBuilder ldcMh = new ClassFileBuilder("sandbox/LdcMethodHandle", "java/lang/Object").addDefaultConstructor();
        int execRef = ldcMh.addMethodRef("java/lang/Runtime", "exec", "(Ljava/lang/String;)Ljava/lang/Process;");
        int execMh = ldcMh.addMethodHandle(5, execRef);
        ByteArrayOutputStream lc = new ByteArrayOutputStream();
        ClassFileBuilder.emitOpU2(lc, 0x13, execMh);
        lc.write(0x57); lc.write(0xB1);
        ldcMh.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC, "run", "()V", 1, 0, lc.toByteArray());
        ClassAnalysis caMh = BytecodeAnalyzer.analyze(ldcMh.build());
        check(caMh.findings().stream().anyMatch(f -> f.ruleId().equals("BW-EXEC-01")),
            "Expected BW-EXEC-01 on ldc CONSTANT_MethodHandle -> Runtime.exec");
        check(caMh.findings().stream().anyMatch(f -> f.ruleId().equals("BW-INDY-01")),
            "Expected BW-INDY-01 on ldc CONSTANT_MethodHandle");
    }

    private static byte[] buildOverloadedMixedClass(String internalName) {
        ClassFileBuilder b = new ClassFileBuilder(internalName, "java/lang/Object").addDefaultConstructor();
        // Clean overload: public static int compute(int x) { return x; }
        b.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC, "compute", "(I)I", 1, 1,
            new byte[]{0x1A, (byte) 0xAC}); // iload_0, ireturn
        // Malicious overload: public static void compute(String cmd) { Runtime.getRuntime().exec(cmd); }
        int getRt = b.addMethodRef("java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;");
        int exec = b.addMethodRef("java/lang/Runtime", "exec", "(Ljava/lang/String;)Ljava/lang/Process;");
        ByteArrayOutputStream bad = new ByteArrayOutputStream();
        ClassFileBuilder.emitOpU2(bad, 0xB8, getRt);
        bad.write(0x2A); // aload_0
        ClassFileBuilder.emitOpU2(bad, 0xB6, exec);
        bad.write(0x57);
        bad.write(0xB1);
        b.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC, "compute", "(Ljava/lang/String;)V", 2, 1, bad.toByteArray());
        return b.build();
    }

    private static void testPatcherOverloadPrecisionAndInit() throws Exception {
        // 1. Descriptor-qualified patch neutralizes ONLY compute(String)V, leaving compute(I)I returning 77
        byte[] raw = buildOverloadedMixedClass("sandbox/OverloadPrecision");
        BytecodePatcher.PatchResult patched = BytecodePatcher.neutralizeMethods(
            raw, Set.of("compute(Ljava/lang/String;)V"), "BW-EXEC-01"
        );
        check(patched.methodsNeutralized() == 1, "Expected exactly 1 method neutralized, got " + patched.methodsNeutralized());
        InMemoryClassLoader loader = new InMemoryClassLoader("sandbox.OverloadPrecision", patched.patchedBytes());
        Class<?> cls = loader.loadClass("sandbox.OverloadPrecision");
        Object cleanRes = cls.getDeclaredMethod("compute", int.class).invoke(null, 77);
        check(Integer.valueOf(77).equals(cleanRes), "Clean overload corrupted: " + cleanRes);
        boolean threwSec = false;
        try {
            cls.getDeclaredMethod("compute", String.class).invoke(null, "id");
        } catch (InvocationTargetException ite) {
            threwSec = ite.getCause() instanceof SecurityException;
        }
        check(threwSec, "Malicious overload was not neutralized");

        // 2. Neutralizing malicious <init>()V constructor passes -Xverify:all and throws SecurityException
        ClassFileBuilder evilCtor = new ClassFileBuilder("sandbox/EvilInit", "java/lang/Object");
        int superInit = evilCtor.addMethodRef("java/lang/Object", "<init>", "()V");
        int getRt = evilCtor.addMethodRef("java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;");
        int cmd = evilCtor.addString("id");
        int exec = evilCtor.addMethodRef("java/lang/Runtime", "exec", "(Ljava/lang/String;)Ljava/lang/Process;");
        ByteArrayOutputStream cc = new ByteArrayOutputStream();
        cc.write(0x2A); ClassFileBuilder.emitOpU2(cc, 0xB7, superInit);
        ClassFileBuilder.emitOpU2(cc, 0xB8, getRt);
        ClassFileBuilder.emitOpU2(cc, 0x13, cmd);
        ClassFileBuilder.emitOpU2(cc, 0xB6, exec);
        cc.write(0x57); cc.write(0xB1);
        evilCtor.addMethod(ClassFileBuilder.ACC_PUBLIC, "<init>", "()V", 3, 1, cc.toByteArray());
        BytecodePatcher.PatchResult patchedCtor = BytecodePatcher.neutralizeMethods(
            evilCtor.build(), Set.of("<init>()V"), "BW-EXEC-01"
        );
        InMemoryClassLoader ctorLoader = new InMemoryClassLoader("sandbox.EvilInit", patchedCtor.patchedBytes());
        Class<?> ctorCls = ctorLoader.loadClass("sandbox.EvilInit");
        boolean ctorBlocked = false;
        try {
            ctorCls.getDeclaredConstructor().newInstance();
        } catch (InvocationTargetException ite) {
            ctorBlocked = ite.getCause() instanceof SecurityException
                && ite.getCause().getMessage().contains("ByteWarden blocked");
        }
        check(ctorBlocked, "Expected neutralized <init>()V constructor to throw SecurityException under -Xverify:all");
    }

    private static void testPolymorphicChaGadgetChain() {
        // Class 1: Entry implements Serializable { readObject -> interface sandbox/PolyTransform.apply() }
        ClassFileBuilder entry = new ClassFileBuilder("sandbox/PolyEntry", "java/lang/Object")
            .addInterface("java/io/Serializable")
            .addDefaultConstructor();
        int callIface = entry.addMethodRef("sandbox/PolyTransform", "apply", "()V");
        ByteArrayOutputStream c1 = new ByteArrayOutputStream();
        c1.write(0x01); // aconst_null
        ClassFileBuilder.emitOpU2(c1, 0xB6, callIface);
        c1.write(0xB1);
        entry.addMethod(ClassFileBuilder.ACC_PUBLIC, "readObject", "(Ljava/io/ObjectInputStream;)V", 2, 2, c1.toByteArray());

        // Class 2: EvilPolyTransform implements sandbox/PolyTransform { apply() -> Runtime.exec() }
        ClassFileBuilder impl = new ClassFileBuilder("sandbox/EvilPolyTransform", "java/lang/Object")
            .addInterface("sandbox/PolyTransform")
            .addDefaultConstructor();
        int getRt = impl.addMethodRef("java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;");
        int cmd = impl.addString("id");
        int exec = impl.addMethodRef("java/lang/Runtime", "exec", "(Ljava/lang/String;)Ljava/lang/Process;");
        ByteArrayOutputStream c2 = new ByteArrayOutputStream();
        ClassFileBuilder.emitOpU2(c2, 0xB8, getRt);
        ClassFileBuilder.emitOpU2(c2, 0x13, cmd);
        ClassFileBuilder.emitOpU2(c2, 0xB6, exec);
        c2.write(0x57); c2.write(0xB1);
        impl.addMethod(ClassFileBuilder.ACC_PUBLIC, "apply", "()V", 2, 1, c2.toByteArray());

        ScanReport rep = GadgetGraphAnalyzer.analyzeClassBytes("poly-cha", List.of(entry.build(), impl.build()), false);
        check(!rep.gadgetChains().isEmpty(), "Expected CHA polymorphic gadget chain witness");
        var chain = rep.gadgetChains().get(0).hopChain();
        check(chain.size() == 3
            && chain.get(0).contains("PolyEntry#readObject")
            && chain.get(1).contains("EvilPolyTransform#apply")
            && chain.get(2).contains("java/lang/Runtime.exec"),
            "Unexpected CHA witness: " + chain);
    }

    private static final class NestedNode implements Serializable {
        private static final long serialVersionUID = 1L;
        final int marker = 0x7D727375; // Raw primitive bytes matching TC_PROXYCLASSDESC/TC_CLASSDESC/TC_OBJECT/TC_ARRAY!
        final NestedNode next;
        NestedNode(NestedNode next) { this.next = next; }
    }

    private static void testWireFirewallHardening() throws Exception {
        WirePolicy policy = WirePolicy.strictDefault();

        // 1. TC_ARRAY with inline TC_CLASSDESC "[B" and 50M elements MUST trigger BW-WIRE-ARRAY-BOMB!
        ByteArrayOutputStream inlineArr = new ByteArrayOutputStream();
        DataOutputStream da = new DataOutputStream(inlineArr);
        da.writeShort(SerializationFirewall.STREAM_MAGIC);
        da.writeShort(SerializationFirewall.STREAM_VERSION);
        da.writeByte(SerializationFirewall.TC_ARRAY);
        da.writeByte(SerializationFirewall.TC_CLASSDESC);
        da.writeUTF("[B");
        da.writeLong(1L);
        da.writeByte(0x02);
        da.writeShort(0);
        da.writeByte(SerializationFirewall.TC_ENDBLOCKDATA);
        da.writeByte(SerializationFirewall.TC_NULL);
        da.writeInt(50_000_000);
        WireInspectionResult arrRes = SerializationFirewall.inspectWireStream(inlineArr.toByteArray(), policy);
        check(!arrRes.allowed() && arrRes.findings().stream().anyMatch(f -> f.ruleId().equals("BW-WIRE-ARRAY-BOMB")),
            "Expected BW-WIRE-ARRAY-BOMB for TC_ARRAY with inline TC_CLASSDESC");

        // 2. Array of gadget class "[Lorg.apache.commons.collections.functors.InvokerTransformer;" blocked even with empty allowlist
        ByteArrayOutputStream gadArr = new ByteArrayOutputStream();
        DataOutputStream dg = new DataOutputStream(gadArr);
        dg.writeShort(SerializationFirewall.STREAM_MAGIC);
        dg.writeShort(SerializationFirewall.STREAM_VERSION);
        dg.writeByte(SerializationFirewall.TC_ARRAY);
        dg.writeByte(SerializationFirewall.TC_CLASSDESC);
        dg.writeUTF("[Lorg.apache.commons.collections.functors.InvokerTransformer;");
        dg.writeLong(1L); dg.writeByte(0x02); dg.writeShort(0);
        dg.writeByte(SerializationFirewall.TC_ENDBLOCKDATA);
        dg.writeByte(SerializationFirewall.TC_NULL);
        dg.writeInt(0);
        WirePolicy openAllowlist = new WirePolicy(24, 100_000, 2_048, true, Set.of());
        WireInspectionResult gadArrRes = SerializationFirewall.inspectWireStream(gadArr.toByteArray(), openAllowlist);
        check(!gadArrRes.allowed() && gadArrRes.findings().stream().anyMatch(f -> f.ruleId().equals("BW-WIRE-GADGET")),
            "Expected BW-WIRE-GADGET for array of InvokerTransformer");

        // 3. Oversized TC_LONGSTRING fails closed with BW-WIRE-MALFORMED
        ByteArrayOutputStream longStr = new ByteArrayOutputStream();
        DataOutputStream dls = new DataOutputStream(longStr);
        dls.writeShort(SerializationFirewall.STREAM_MAGIC);
        dls.writeShort(SerializationFirewall.STREAM_VERSION);
        dls.writeByte(SerializationFirewall.TC_LONGSTRING);
        dls.writeLong(Long.MAX_VALUE);
        WireInspectionResult lsRes = SerializationFirewall.inspectWireStream(longStr.toByteArray(), policy);
        check(!lsRes.allowed() && lsRes.findings().stream().anyMatch(f -> f.ruleId().equals("BW-WIRE-MALFORMED")),
            "Expected BW-WIRE-MALFORMED for oversized TC_LONGSTRING");

        // 4. Real ObjectOutputStream 30-deep nested object graph triggers BW-WIRE-DEPTH!
        NestedNode chain = null;
        for (int i = 0; i < 30; i++) chain = new NestedNode(chain);
        ByteArrayOutputStream deepBytes = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(deepBytes)) {
            oos.writeObject(chain);
        }
        WirePolicy allowNode = new WirePolicy(24, 100_000, 2_048, true, Set.of("io.bytewarden."));
        WireInspectionResult deepRes = SerializationFirewall.inspectWireStream(deepBytes.toByteArray(), allowNode);
        check(!deepRes.allowed() && deepRes.findings().stream().anyMatch(f -> f.ruleId().equals("BW-WIRE-DEPTH")),
            "Expected BW-WIRE-DEPTH on real 30-deep ObjectOutputStream nested graph, got " + deepRes.findings());

        // 5. Real ObjectOutputStream benign object containing 0x7D727375 primitive bytes + String[] + byte[] -> 0 FP!
        NestedNode shallow = new NestedNode(new NestedNode(null));
        ByteArrayOutputStream benignReal = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(benignReal)) {
            oos.writeObject(shallow);
            oos.writeObject(new byte[]{0x72, 0x73, 0x75, 0x7D});
            oos.writeObject(new String[]{"ok", "clean"});
            oos.writeObject(new HashMap<>(Map.of("k", "v")));
        }
        WirePolicy allowBenign = new WirePolicy(24, 100_000, 2_048, true,
            Set.of("java.lang.", "java.util.", "io.bytewarden."));
        WireInspectionResult realClean = SerializationFirewall.inspectWireStream(benignReal.toByteArray(), allowBenign);
        check(realClean.allowed(), "False positive on real benign ObjectOutputStream: " + realClean.findings());

        // 6. JDK ObjectInputFilter MUST reject array of unlisted class (HashMap[])!
        ByteArrayOutputStream arrMapBytes = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(arrMapBytes)) {
            oos.writeObject(new HashMap<?, ?>[1]);
        }
        WirePolicy tightPolicy = new WirePolicy(8, 100, 64, true, Set.of("io.bytewarden.safe"));
        boolean arrRejected = false;
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(arrMapBytes.toByteArray()))) {
            ois.setObjectInputFilter(SerializationFirewall.createJdkObjectInputFilter(tightPolicy));
            ois.readObject();
        } catch (InvalidClassException expected) {
            arrRejected = true;
        }
        check(arrRejected, "Expected JDK ObjectInputFilter to reject unlisted HashMap[] array");

        // 7. Prefix-boundary confusion: allowlist "io.bytewarden.safe" MUST reject "io.bytewarden.safeevil.X"
        ByteArrayOutputStream prefixEvil = new ByteArrayOutputStream();
        DataOutputStream dp = new DataOutputStream(prefixEvil);
        dp.writeShort(SerializationFirewall.STREAM_MAGIC);
        dp.writeShort(SerializationFirewall.STREAM_VERSION);
        dp.writeByte(SerializationFirewall.TC_OBJECT);
        dp.writeByte(SerializationFirewall.TC_CLASSDESC);
        dp.writeUTF("io.bytewarden.safeevil.Exploit");
        dp.writeLong(1L); dp.writeByte(0x02); dp.writeShort(0);
        dp.writeByte(SerializationFirewall.TC_ENDBLOCKDATA);
        dp.writeByte(SerializationFirewall.TC_NULL);
        WireInspectionResult pfxRes = SerializationFirewall.inspectWireStream(prefixEvil.toByteArray(), tightPolicy);
        check(!pfxRes.allowed() && pfxRes.findings().stream().anyMatch(f -> f.ruleId().equals("BW-WIRE-UNLISTED")),
            "Expected prefix-boundary check to block io.bytewarden.safeevil.Exploit");
    }

    private static void testLockfileJsonAndShadowing() {
        // 1. Round-trip with quotes, backslashes, closing brace, and control chars in className
        String weirdName = "weird/Cls}\"\\\u0001Test";
        JarLockDocument doc = new JarLockDocument("1.0", "abcd1234",
            List.of(new LockEntry(weirdName, "deadbeef", 65, 2, 0)));
        String json = GadgetGraphAnalyzer.serializeLockJson(doc);
        check(!json.contains("\u0001"), "Control character must be JSON-escaped");
        JarLockDocument parsed = GadgetGraphAnalyzer.parseLockJson(json);
        check(parsed.classes().size() == 1 && weirdName.equals(parsed.classes().get(0).className()),
            "Lockfile JSON round-trip corrupted special className: " + parsed.classes());

        // 2. Malformed lock JSON fails closed
        expectIllegalArg(() -> GadgetGraphAnalyzer.parseLockJson("{}"),
            "Expected IllegalArgumentException on missing required lock fields");
        expectIllegalArg(() -> GadgetGraphAnalyzer.parseLockJson(json + " TRAILING"),
            "Expected IllegalArgumentException on trailing garbage in lock JSON");

        // 3. Duplicate class shadowing detection
        JarLockDocument shadowed = new JarLockDocument("1.0", "sha-shadow",
            List.of(
                new LockEntry("demo/Auth", "evil_hash", 65, 1, 1),
                new LockEntry("demo/Auth", "good_hash", 65, 1, 0)
            ));
        JarLockDocument expected = new JarLockDocument("1.0", "sha-good",
            List.of(new LockEntry("demo/Auth", "good_hash", 65, 1, 0)));
        LockDiffReport diff = GadgetGraphAnalyzer.verifyLockDocument(expected, shadowed);
        check(!diff.verified() && diff.mutatedClasses().contains("demo/Auth"),
            "Expected duplicate-class shadowing to be flagged in mutatedClasses");

        // 4. SARIF 2.1.0 escapes control chars and includes locations on gadget chains
        List<byte[]> chainClasses = ChaosSuite.build3HopGadgetChainClasses();
        ScanReport chainRep = GadgetGraphAnalyzer.analyzeClassBytes("sarif-chain", chainClasses, false);
        String sarif = GadgetGraphAnalyzer.renderSarif210(chainRep);
        check(sarif.contains("\"Gadget chain:") && sarif.contains("sandbox/GadgetEntry.class"),
            "Expected SARIF 2.1.0 gadget chain entry to include physicalLocation uri");
    }

    private static final class BenignHandler implements InvocationHandler, Serializable {
        private static final long serialVersionUID = 1L;
        @Override
        public Object invoke(Object proxy, Method method, Object[] args) {
            return null;
        }
    }

    private static void testPass2WireSecondOrderInvariants() throws Exception {
        WirePolicy policy = WirePolicy.strictDefault();

        // 1. Truncated TC_CLASSDESC missing trailing TC_ENDBLOCKDATA must fail closed
        ByteArrayOutputStream unclosed = new ByteArrayOutputStream();
        DataOutputStream du = new DataOutputStream(unclosed);
        du.writeShort(SerializationFirewall.STREAM_MAGIC);
        du.writeShort(SerializationFirewall.STREAM_VERSION);
        du.writeByte(SerializationFirewall.TC_OBJECT);
        du.writeByte(SerializationFirewall.TC_CLASSDESC);
        du.writeUTF("io.bytewarden.safe.InvoiceRecord");
        du.writeLong(1L); du.writeByte(0x02); du.writeShort(0);
        // Deliberately omit TC_ENDBLOCKDATA
        WireInspectionResult unclosedRes = SerializationFirewall.inspectWireStream(unclosed.toByteArray(), policy);
        check(!unclosedRes.allowed() && unclosedRes.findings().stream().anyMatch(f -> f.ruleId().equals("BW-WIRE-MALFORMED")),
            "Expected BW-WIRE-MALFORMED on truncated classAnnotation missing TC_ENDBLOCKDATA");

        // 2. Cyclic superClassDesc (TC_REFERENCE pointing to own handle 0x007E0000) must fail closed
        ByteArrayOutputStream cyclic = new ByteArrayOutputStream();
        DataOutputStream dc = new DataOutputStream(cyclic);
        dc.writeShort(SerializationFirewall.STREAM_MAGIC);
        dc.writeShort(SerializationFirewall.STREAM_VERSION);
        dc.writeByte(SerializationFirewall.TC_OBJECT);
        dc.writeByte(SerializationFirewall.TC_CLASSDESC);
        dc.writeUTF("io.bytewarden.safe.Cyclic");
        dc.writeLong(1L); dc.writeByte(0x02); dc.writeShort(0);
        dc.writeByte(SerializationFirewall.TC_ENDBLOCKDATA);
        dc.writeByte(SerializationFirewall.TC_REFERENCE);
        dc.writeInt(0x007E0000); // self-reference!
        WireInspectionResult cycRes = SerializationFirewall.inspectWireStream(cyclic.toByteArray(), policy);
        check(!cycRes.allowed() && cycRes.findings().stream().anyMatch(f -> f.ruleId().equals("BW-WIRE-MALFORMED")),
            "Expected BW-WIRE-MALFORMED on cyclic superClassDesc reference");

        // 3. TC_OBJECT TC_NULL must fail closed
        byte[] objNull = new byte[]{(byte) 0xAC, (byte) 0xED, 0x00, 0x05, SerializationFirewall.TC_OBJECT, SerializationFirewall.TC_NULL};
        WireInspectionResult objNullRes = SerializationFirewall.inspectWireStream(objNull, policy);
        check(!objNullRes.allowed() && objNullRes.findings().stream().anyMatch(f -> f.ruleId().equals("BW-WIRE-MALFORMED")),
            "Expected BW-WIRE-MALFORMED on TC_OBJECT TC_NULL");

        // 4. TC_ARRAY with unresolved handle & small length must fail closed
        ByteArrayOutputStream badArr = new ByteArrayOutputStream();
        DataOutputStream dba = new DataOutputStream(badArr);
        dba.writeShort(SerializationFirewall.STREAM_MAGIC);
        dba.writeShort(SerializationFirewall.STREAM_VERSION);
        dba.writeByte(SerializationFirewall.TC_ARRAY);
        dba.writeByte(SerializationFirewall.TC_REFERENCE);
        dba.writeInt(0x007E0099);
        dba.writeInt(1);
        WireInspectionResult badArrRes = SerializationFirewall.inspectWireStream(badArr.toByteArray(), policy);
        check(!badArrRes.allowed() && badArrRes.findings().stream().anyMatch(f -> f.ruleId().equals("BW-WIRE-MALFORMED")),
            "Expected BW-WIRE-MALFORMED on TC_ARRAY with unresolved handle");

        // 5. Real ObjectOutputStream-serialized dynamic Proxy -> blocked by default, and inner handler inspected when proxies allowed
        Object proxy = Proxy.newProxyInstance(
            ByteWardenTest.class.getClassLoader(),
            new Class<?>[]{Runnable.class, Serializable.class},
            new BenignHandler()
        );
        ByteArrayOutputStream proxyBytes = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(proxyBytes)) {
            oos.writeObject(proxy);
        }
        WireInspectionResult proxyBlocked = SerializationFirewall.inspectWireStream(proxyBytes.toByteArray(), policy);
        check(!proxyBlocked.allowed() && proxyBlocked.findings().stream().anyMatch(f -> f.ruleId().equals("BW-WIRE-PROXY")),
            "Expected BW-WIRE-PROXY on real serialized dynamic Proxy");
        WirePolicy allowProxyTight = new WirePolicy(24, 100_000, 2_048, false, Set.of("java.lang."));
        WireInspectionResult proxyHandlerChecked = SerializationFirewall.inspectWireStream(proxyBytes.toByteArray(), allowProxyTight);
        check(!proxyHandlerChecked.allowed()
            && proxyHandlerChecked.discoveredClasses().stream().anyMatch(c -> c.contains("BenignHandler")),
            "Expected wire parser to traverse Proxy.h and discover inner InvocationHandler class");

        // 6. WirePolicy negative bounds rejected & null policy throws NPE
        expectIllegalArg(() -> new WirePolicy(-1, 10, 10, true, Set.of()),
            "Expected IllegalArgumentException for negative WirePolicy.maxDepth");
        WirePolicy nullSetNormalized = new WirePolicy(4, 10, 10, true, null);
        check(nullSetNormalized.allowedPackagePrefixes().isEmpty(), "Expected null prefixes to normalize to empty Set");
    }

    private static void testPass2BytecodeOpcodesAndSinks() {
        // 1. Complete JVMS §6.5 opcode table verification
        check("ifeq".equals(BytecodeAnalyzer.opcodeName(0x99)), "Wrong mnemonic for 0x99");
        check("tableswitch".equals(BytecodeAnalyzer.opcodeName(0xAA)), "Wrong mnemonic for 0xAA");
        check("lookupswitch".equals(BytecodeAnalyzer.opcodeName(0xAB)), "Wrong mnemonic for 0xAB");
        check("monitorenter".equals(BytecodeAnalyzer.opcodeName(0xC2)), "Wrong mnemonic for 0xC2");
        check("monitorexit".equals(BytecodeAnalyzer.opcodeName(0xC3)), "Wrong mnemonic for 0xC3");
        check("goto_w".equals(BytecodeAnalyzer.opcodeName(0xC8)), "Wrong mnemonic for 0xC8");
        check("op_0xff".equals(BytecodeAnalyzer.opcodeName(0xFF)), "Wrong fallback mnemonic for 0xFF");

        // 2. XMLDecoder.readObject -> BW-SCRIPT-01
        ClassFileBuilder xml = new ClassFileBuilder("sandbox/XmlDecoderRce", "java/lang/Object").addDefaultConstructor();
        int xmlRead = xml.addMethodRef("java/beans/XMLDecoder", "readObject", "()Ljava/lang/Object;");
        ByteArrayOutputStream xc = new ByteArrayOutputStream();
        xc.write(0x01); ClassFileBuilder.emitOpU2(xc, 0xB6, xmlRead); xc.write(0x57); xc.write(0xB1);
        xml.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC, "run", "()V", 1, 0, xc.toByteArray());
        check(BytecodeAnalyzer.analyze(xml.build()).findings().stream().anyMatch(f -> f.ruleId().equals("BW-SCRIPT-01")),
            "Expected BW-SCRIPT-01 for java/beans/XMLDecoder.readObject");

        // 3. Constructor.newInstance with ProcessBuilder evidence -> BW-REFL-01, without evidence -> clean
        ClassFileBuilder ctorBad = new ClassFileBuilder("sandbox/CtorPb", "java/lang/Object").addDefaultConstructor();
        int pbStr = ctorBad.addString("java.lang.ProcessBuilder");
        int ctorNew = ctorBad.addMethodRef("java/lang/reflect/Constructor", "newInstance", "([Ljava/lang/Object;)Ljava/lang/Object;");
        ByteArrayOutputStream cbc = new ByteArrayOutputStream();
        ClassFileBuilder.emitOpU2(cbc, 0x13, pbStr); cbc.write(0x57);
        cbc.write(0x01); cbc.write(0x01); ClassFileBuilder.emitOpU2(cbc, 0xB6, ctorNew); cbc.write(0x57); cbc.write(0xB1);
        ctorBad.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC, "run", "()V", 2, 0, cbc.toByteArray());
        check(BytecodeAnalyzer.analyze(ctorBad.build()).findings().stream().anyMatch(f -> f.ruleId().equals("BW-REFL-01")),
            "Expected BW-REFL-01 for Constructor.newInstance with ProcessBuilder string");

        ClassFileBuilder ctorBenign = new ClassFileBuilder("sandbox/CtorSafe", "java/lang/Object").addDefaultConstructor();
        int ctorNewSafe = ctorBenign.addMethodRef("java/lang/reflect/Constructor", "newInstance", "([Ljava/lang/Object;)Ljava/lang/Object;");
        ByteArrayOutputStream csc = new ByteArrayOutputStream();
        csc.write(0x01); csc.write(0x01); ClassFileBuilder.emitOpU2(csc, 0xB6, ctorNewSafe); csc.write(0x57); csc.write(0xB1);
        ctorBenign.addMethod(ClassFileBuilder.ACC_PUBLIC | ClassFileBuilder.ACC_STATIC, "run", "()V", 2, 0, csc.toByteArray());
        check(BytecodeAnalyzer.analyze(ctorBenign.build()).findings().isEmpty(),
            "Expected zero false positives for benign Constructor.newInstance without sensitive class evidence");
    }

    private static void testPass2RatchetLockAndPathGuards() throws Exception {
        // 1. Constant-time equality checks
        check(SecurityModels.constantTimeEquals("abc", "abc"), "constantTimeEquals failed on equal strings");
        check(!SecurityModels.constantTimeEquals("abc", "abd"), "constantTimeEquals failed on unequal strings");
        check(!SecurityModels.constantTimeEquals("abc", "ab"), "constantTimeEquals failed on different lengths");
        check(!SecurityModels.constantTimeEquals(null, "abc"), "constantTimeEquals failed on null");

        // 2. Forged overallSha256 (matching actual forged value, but inconsistent with classes[]) MUST fail verification
        JarLockDocument forged = new JarLockDocument("1.0", "forged_not_matching_classes",
            List.of(new LockEntry("demo/Clean", "1111", 65, 1, 0)));
        LockDiffReport forgedDiff = GadgetGraphAnalyzer.verifyLockDocument(forged, forged);
        check(!forgedDiff.verified(), "Expected verifyLockDocument to reject forged/inconsistent overallSha256");

        // 3. Single-parse BytecodePatcher overload produces byte-identical output to byte[] overload
        byte[] rawExec = ChaosSuite.buildRuntimeExecBackdoorClass("sandbox/ParityTest");
        var cf = ClassFileParser.parse(rawExec);
        var p1 = BytecodePatcher.neutralizeMethods(rawExec, Set.of("run()V"), "BW-EXEC-01");
        var p2 = BytecodePatcher.neutralizeMethods(cf, Set.of("run()V"), "BW-EXEC-01");
        check(Arrays.equals(p1.patchedBytes(), p2.patchedBytes()),
            "Single-parse BytecodePatcher overload must match byte[] overload byte-for-byte");

        // 4. Unsupported regular file type fails closed with IOException
        boolean unsupportedRejected = false;
        try {
            GadgetGraphAnalyzer.loadClassBytesFromPath(Path.of("README.md"));
        } catch (IOException expected) {
            unsupportedRejected = true;
        }
        check(unsupportedRejected, "Expected IOException for unsupported regular file README.md");

        // 5. Symlink escape inside scanned directory is NOT followed
        Path tmpDir = Files.createTempDirectory("bw-symlink-test-");
        Path outsideClass = Files.createTempFile("bw-outside-", ".class");
        try {
            byte[] evil = ChaosSuite.buildRuntimeExecBackdoorClass("sandbox/OutsideEvil");
            Files.write(outsideClass, evil);
            Path link = tmpDir.resolve("Escaped.class");
            Files.createSymbolicLink(link, outsideClass);
            List<byte[]> loaded = GadgetGraphAnalyzer.loadClassBytesFromPath(tmpDir);
            check(loaded.isEmpty(), "Symlinked .class file outside directory must not be followed");
        } finally {
            Files.deleteIfExists(tmpDir.resolve("Escaped.class"));
            Files.deleteIfExists(tmpDir);
            Files.deleteIfExists(outsideClass);
        }

        // 6. Reverse-reachability pruned BFS yields exact 4-node witness inside 200-class mixed corpus
        List<byte[]> bigCorpus = new ArrayList<>(200);
        for (int i = 0; i < 197; i++) {
            bigCorpus.add(ChaosSuite.buildCleanSerializableDtoClass("corpus/CleanDto" + i));
        }
        bigCorpus.addAll(ChaosSuite.build3HopGadgetChainClasses());
        ScanReport bigRep = GadgetGraphAnalyzer.analyzeClassBytes("big-200", bigCorpus, true);
        check(bigRep.classesAnalyzed() == 200 && bigRep.gadgetChains().size() == 1
            && bigRep.gadgetChains().get(0).hopChain().size() == 4,
            "Reverse-reachability pruned BFS failed on 200-class corpus: " + bigRep.gadgetChains());
    }
}
