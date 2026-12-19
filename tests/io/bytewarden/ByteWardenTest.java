package io.bytewarden;

import io.bytewarden.agent.ByteWardenAgent;
import io.bytewarden.bytecode.BytecodeAnalyzer;
import io.bytewarden.bytecode.ClassFileParser;
import io.bytewarden.chaos.ChaosSuite;
import io.bytewarden.chaos.ChaosSuite.ChaosSummary;
import io.bytewarden.chaos.ChaosSuite.InMemoryClassLoader;
import io.bytewarden.graph.GadgetGraphAnalyzer;
import io.bytewarden.graph.GadgetGraphAnalyzer.LockDiffReport;
import io.bytewarden.model.SecurityModels.ClassAnalysis;
import io.bytewarden.model.SecurityModels.JarLockDocument;
import io.bytewarden.model.SecurityModels.ScanReport;
import io.bytewarden.wire.SerializationFirewall;
import io.bytewarden.wire.SerializationFirewall.WireInspectionResult;
import io.bytewarden.wire.SerializationFirewall.WirePolicy;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InvalidClassException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.lang.reflect.InvocationTargetException;
import java.nio.file.Path;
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

        // 5. Verify immutable runtime audit ledger recorded all 3 neutralizations!
        check(ByteWardenAgent.classesInspected() >= 4, "Expected >= 4 inspected classes");
        check(ByteWardenAgent.auditLog().size() == 3,
            "Expected exactly 3 runtime neutralization events, got " + ByteWardenAgent.auditLog().size());
        check(ByteWardenAgent.computeAuditLedgerSha256().length() == 64, "Invalid audit ledger SHA-256");
    }
}
