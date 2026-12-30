package io.bytewarden.cli;

import io.bytewarden.chaos.ChaosSuite;
import io.bytewarden.chaos.ChaosSuite.BenchPoint;
import io.bytewarden.chaos.ChaosSuite.ChaosCaseResult;
import io.bytewarden.chaos.ChaosSuite.ChaosSummary;
import io.bytewarden.graph.GadgetGraphAnalyzer;
import io.bytewarden.graph.GadgetGraphAnalyzer.LockDiffReport;
import io.bytewarden.model.SecurityModels;
import io.bytewarden.model.SecurityModels.BytecodeFinding;
import io.bytewarden.model.SecurityModels.GadgetChainWitness;
import io.bytewarden.model.SecurityModels.JarLockDocument;
import io.bytewarden.model.SecurityModels.ScanReport;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.Locale;

/**
 * ByteWarden CLI Entrypoint (Zero-Dependency Pure Java 21/25).
 */
public final class Main {
    private Main() {}

    public static void main(String[] args) throws Exception {
        String cmd = args.length >= 1 ? args[0] : "chaos";

        try {
            switch (cmd) {
                case "-h", "--help", "help" -> printUsage();
                case "version" -> System.out.println("bytewarden-java " + SecurityModels.VERSION
                    + " (Java " + Runtime.version() + ", zero external dependencies)");
                case "chaos" -> System.exit(runChaos(args));
                case "bench" -> runBench();
                case "scan" -> System.exit(runScan(args));
                case "lock" -> System.exit(runLock(args));
                case "verify" -> System.exit(runVerify(args));
                default -> {
                    System.err.println("Unknown command: " + cmd);
                    printUsage();
                    System.exit(2);
                }
            }
        } catch (IOException | IllegalArgumentException e) {
            System.err.println("ByteWarden error: " + e.getMessage());
            System.exit(2);
        }
    }

    private static void printUsage() {
        System.out.println("""
            bytewarden-java v%s — 100%% Pure Java 21/25 JVM Bytecode, Gadget-Chain & -javaagent Firewall
            Usage:
              java -jar bytewarden.jar chaos [--report <path.html>] [--sarif <path.json>]
              java -jar bytewarden.jar scan <dir|jar|class> [--sarif <path.json>]
              java -jar bytewarden.jar lock <dir|jar|class> --out <jar.lock.json>
              java -jar bytewarden.jar verify <dir|jar|class> --lock <jar.lock.json>
              java -jar bytewarden.jar bench
              java -jar bytewarden.jar version
              java -javaagent:bytewarden.jar=prefix=sandbox/ ...   (Post-SecurityManager live RASP)
            """.formatted(SecurityModels.VERSION));
    }

    private static int runChaos(String[] args) throws Exception {
        String reportPath = null;
        String sarifPath = null;
        for (int i = 1; i < args.length; i++) {
            if ("--report".equals(args[i])) {
                if (i + 1 >= args.length) {
                    System.err.println("Missing path after --report");
                    return 2;
                }
                reportPath = args[++i];
            } else if ("--sarif".equals(args[i])) {
                if (i + 1 >= args.length) {
                    System.err.println("Missing path after --sarif");
                    return 2;
                }
                sarifPath = args[++i];
            } else {
                System.err.println("Unknown option for chaos: " + args[i]);
                return 2;
            }
        }

        ChaosSummary sum = ChaosSuite.runChaosSuite();
        int livePatchTargets = (int) ChaosSuite.buildAttackFixtures().stream()
            .filter(ChaosSuite.AttackFixture::testLiveNeutralize)
            .count();
        System.out.println("=== ByteWarden Java 21/25 — 12-Attack JVM Bytecode & Serialization Chaos Suite ===");
        for (ChaosCaseResult r : sum.attacks()) {
            System.out.printf(Locale.ROOT,
                "  [%s] %s %-44s | rules=%s | livePatch=%s | sha256=%s%n",
                r.passed() ? "DEFEATED" : "MISSED  ",
                r.id(),
                r.name(),
                r.triggeredRules(),
                r.liveNeutralized() ? "YES" : "N/A",
                r.sha256Short()
            );
        }
        System.out.println("--- Benign Compiled Classes (0% False-Positive Gate) ---");
        for (ChaosCaseResult r : sum.benign()) {
            System.out.printf(Locale.ROOT,
                "  [%s] %s %-44s | sha256=%s%n",
                r.passed() ? "CLEAN   " : "FALSEPOS",
                r.id(),
                r.name(),
                r.sha256Short()
            );
        }

        BenchPoint vt = sum.benchPoints().get(sum.benchPoints().size() - 1);
        System.out.printf(Locale.ROOT,
            "Summary: Attacks=%d/%d | LivePatched=%d/%d | Benign=%d/%d | VirtualThreads=%,.0f cls/s (%.1f MB/s)%n",
            sum.attacksDefeated(), sum.attacks().size(),
            sum.liveNeutralizedCount(), livePatchTargets,
            sum.benignPassed(), sum.benign().size(),
            vt.classesPerSec(), vt.mbPerSec()
        );

        if (reportPath != null) {
            atomicWriteUtf8(Path.of(reportPath), ChaosSuite.renderHtmlReport(sum));
            System.out.println("HTML/SVG executive report written to: " + reportPath);
        }
        if (sarifPath != null) {
            atomicWriteUtf8(Path.of(sarifPath), GadgetGraphAnalyzer.renderSarif210(sum.aggregateClassReport()));
            System.out.println("SARIF 2.1.0 report written to: " + sarifPath);
        }

        boolean ok = sum.attacksDefeated() == sum.attacks().size()
            && sum.benignPassed() == sum.benign().size();
        return ok ? 0 : 1;
    }

    private static void runBench() {
        List<BenchPoint> pts = ChaosSuite.runParallelBenchmark();
        System.out.println("=== ByteWarden Parallel JVMS Bytecode Analysis Benchmark (12,000 classes) ===");
        for (BenchPoint p : pts) {
            System.out.printf(Locale.ROOT,
                "  %-22s | %,8.0f classes/sec | %6.1f MB/s | %,7d insns | %6.2f ms%n",
                p.mode(), p.classesPerSec(), p.mbPerSec(), p.instructionsDecoded(), p.elapsedMs()
            );
        }
    }

    private static int runScan(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("Usage: bytewarden scan <dir|jar|class> [--sarif <path.json>]");
            return 2;
        }
        Path target = Path.of(args[1]);
        String sarifPath = null;
        for (int i = 2; i < args.length; i++) {
            if ("--sarif".equals(args[i])) {
                if (i + 1 >= args.length) {
                    System.err.println("Missing path after --sarif");
                    return 2;
                }
                sarifPath = args[++i];
            } else {
                System.err.println("Unknown option for scan: " + args[i]);
                return 2;
            }
        }
        ScanReport rep = GadgetGraphAnalyzer.analyzePath(target);
        System.out.printf(Locale.ROOT,
            "Scanned %d classes (%d methods, %d insns) in %.2f ms | Findings=%d | GadgetChains=%d | SHA-256=%s%n",
            rep.classesAnalyzed(), rep.methodsAnalyzed(), rep.totalInstructionsDecoded(),
            rep.elapsedNanos() * 1e-6, rep.bytecodeFindings().size(), rep.gadgetChains().size(),
            rep.aggregateSha256().substring(0, 16)
        );
        for (BytecodeFinding bf : rep.bytecodeFindings()) {
            System.out.println("  [" + bf.severity() + "] " + bf.ruleId() + " " + bf.summary());
        }
        for (GadgetChainWitness gw : rep.gadgetChains()) {
            System.out.println("  [CRITICAL] " + gw.ruleId() + " " + gw.summary());
        }
        if (sarifPath != null) {
            atomicWriteUtf8(Path.of(sarifPath), GadgetGraphAnalyzer.renderSarif210(rep));
            System.out.println("SARIF 2.1.0 written to: " + sarifPath);
        }
        return rep.hasCriticalOrHighFindings() ? 1 : 0;
    }

    private static int runLock(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("Usage: bytewarden lock <dir|jar|class> --out <jar.lock.json>");
            return 2;
        }
        Path target = Path.of(args[1]);
        Path outPath = Path.of("jar.lock.json");
        for (int i = 2; i < args.length; i++) {
            if ("--out".equals(args[i])) {
                if (i + 1 >= args.length) {
                    System.err.println("Missing path after --out");
                    return 2;
                }
                outPath = Path.of(args[++i]);
            } else {
                System.err.println("Unknown option for lock: " + args[i]);
                return 2;
            }
        }
        ScanReport rep = GadgetGraphAnalyzer.analyzePath(target);
        JarLockDocument doc = GadgetGraphAnalyzer.buildLockDocument(rep);
        atomicWriteUtf8(outPath, GadgetGraphAnalyzer.serializeLockJson(doc));
        System.out.println("Pinned " + doc.classes().size() + " classes -> " + outPath
            + " (overallSha256=" + doc.overallSha256().substring(0, 16) + "...)");
        return 0;
    }

    private static int runVerify(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("Usage: bytewarden verify <dir|jar|class> --lock <jar.lock.json>");
            return 2;
        }
        Path target = Path.of(args[1]);
        Path lockPath = Path.of("jar.lock.json");
        for (int i = 2; i < args.length; i++) {
            if ("--lock".equals(args[i])) {
                if (i + 1 >= args.length) {
                    System.err.println("Missing path after --lock");
                    return 2;
                }
                lockPath = Path.of(args[++i]);
            } else {
                System.err.println("Unknown option for verify: " + args[i]);
                return 2;
            }
        }
        JarLockDocument expected = GadgetGraphAnalyzer.parseLockJson(
            Files.readString(lockPath, StandardCharsets.UTF_8)
        );
        ScanReport rep = GadgetGraphAnalyzer.analyzePath(target);
        JarLockDocument actual = GadgetGraphAnalyzer.buildLockDocument(rep);
        LockDiffReport diff = GadgetGraphAnalyzer.verifyLockDocument(expected, actual);
        System.out.println("Lockfile verification: " + (diff.verified() ? "VERIFIED" : "DRIFT_DETECTED")
            + " | added=" + diff.addedClasses().size()
            + " removed=" + diff.removedClasses().size()
            + " mutated=" + diff.mutatedClasses().size());
        return diff.verified() ? 0 : 1;
    }

    private static void atomicWriteUtf8(Path target, String content) throws IOException {
        Path abs = target.toAbsolutePath();
        Path parent = abs.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path tmp = Files.createTempFile(parent != null ? parent : Path.of("."), ".bytewarden-", ".tmp");
        try {
            Files.writeString(tmp, content, StandardCharsets.UTF_8);
            try {
                Files.move(tmp, abs, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, abs, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(tmp);
            throw e;
        }
    }
}
