package io.bytewarden.graph;

import io.bytewarden.bytecode.BytecodeAnalyzer;
import io.bytewarden.model.SecurityModels;
import io.bytewarden.model.SecurityModels.BytecodeFinding;
import io.bytewarden.model.SecurityModels.ClassAnalysis;
import io.bytewarden.model.SecurityModels.GadgetChainWitness;
import io.bytewarden.model.SecurityModels.JarLockDocument;
import io.bytewarden.model.SecurityModels.LockEntry;
import io.bytewarden.model.SecurityModels.MethodAnalysis;
import io.bytewarden.model.SecurityModels.MethodCallEdge;
import io.bytewarden.model.SecurityModels.ScanReport;
import io.bytewarden.model.SecurityModels.Severity;
import io.bytewarden.model.SecurityModels.SinkKind;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Interprocedural Call-Graph & Deserialization Gadget-Chain Reachability Prover.
 * Uses Java 21+ Virtual Threads to parse & analyze directories/JARs concurrently, runs exact
 * shortest-path BFS from Serialization/Lifecycle entry points to critical JVM sinks, emits
 * SARIF 2.1.0 security reports, and builds/verifies deterministic SHA-256 jar.lock manifests.
 */
public final class GadgetGraphAnalyzer {
    private GadgetGraphAnalyzer() {}

    public record LockDiffReport(
        boolean verified,
        String expectedOverallSha256,
        String actualOverallSha256,
        List<String> addedClasses,
        List<String> removedClasses,
        List<String> mutatedClasses
    ) {}

    public static ScanReport analyzePath(Path target) throws IOException {
        List<byte[]> rawClasses = loadClassBytesFromPath(target);
        return analyzeClassBytes(target.toString(), rawClasses, true);
    }

    public static List<byte[]> loadClassBytesFromPath(Path target) throws IOException {
        List<byte[]> collected = new ArrayList<>();
        if (Files.isRegularFile(target)) {
            String lower = target.getFileName().toString().toLowerCase();
            if (lower.endsWith(".class")) {
                collected.add(Files.readAllBytes(target));
            } else if (lower.endsWith(".jar") || lower.endsWith(".zip") || lower.endsWith(".war")) {
                try (InputStream is = Files.newInputStream(target);
                     ZipInputStream zis = new ZipInputStream(is)) {
                    ZipEntry ze;
                    while ((ze = zis.getNextEntry()) != null) {
                        if (!ze.isDirectory() && ze.getName().endsWith(".class")
                            && !ze.getName().endsWith("module-info.class")) {
                            collected.add(zis.readAllBytes());
                        }
                    }
                }
            }
        } else if (Files.isDirectory(target)) {
            try (Stream<Path> walk = Files.walk(target)) {
                List<Path> files = walk
                    .filter(Files::isRegularFile)
                    .filter(p -> p.toString().endsWith(".class") && !p.getFileName().toString().equals("module-info.class"))
                    .sorted()
                    .toList();
                for (Path f : files) {
                    collected.add(Files.readAllBytes(f));
                }
            }
        } else {
            throw new IOException("Target path does not exist: " + target);
        }
        return collected;
    }

    public static ScanReport analyzeClassBytes(
        String label,
        List<byte[]> classByteList,
        boolean useVirtualThreads
    ) {
        long t0 = System.nanoTime();
        List<ClassAnalysis> analyzed;

        if (useVirtualThreads && classByteList.size() > 1) {
            try (ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor()) {
                List<Future<ClassAnalysis>> futures = new ArrayList<>(classByteList.size());
                for (byte[] bytes : classByteList) {
                    futures.add(exec.submit(() -> BytecodeAnalyzer.analyze(bytes)));
                }
                analyzed = new ArrayList<>(classByteList.size());
                for (Future<ClassAnalysis> fut : futures) {
                    analyzed.add(fut.get());
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new RuntimeException("Virtual-thread analysis interrupted", e);
            } catch (ExecutionException e) {
                throw new RuntimeException("Bytecode analysis task failed", e.getCause());
            }
        } else {
            analyzed = new ArrayList<>(classByteList.size());
            for (byte[] bytes : classByteList) {
                analyzed.add(BytecodeAnalyzer.analyze(bytes));
            }
        }

        // Deterministic canonical ordering by internal class name
        analyzed.sort(Comparator.comparing(ClassAnalysis::className));

        int totalMethods = 0;
        int totalInsns = 0;
        List<BytecodeFinding> allFindings = new ArrayList<>();
        Set<SinkKind> observedSinks = EnumSet.noneOf(SinkKind.class);

        // Build interprocedural call graph: methodKey -> outgoing callee methodKeys
        Map<String, List<String>> adjacency = new HashMap<>();
        Map<String, List<BytecodeFinding>> directSinksByMethod = new HashMap<>();
        List<String> entryPoints = new ArrayList<>();

        StringBuilder aggHashBuilder = new StringBuilder();
        for (ClassAnalysis ca : analyzed) {
            aggHashBuilder.append(ca.className()).append(':').append(ca.sha256Hex()).append('\n');
            allFindings.addAll(ca.findings());
            for (BytecodeFinding bf : ca.findings()) {
                observedSinks.add(bf.sinkKind());
            }
            for (MethodAnalysis ma : ca.methods()) {
                totalMethods++;
                totalInsns += ma.instructions().size();
                String mKey = ma.key();
                List<String> outEdges = adjacency.computeIfAbsent(mKey, k -> new ArrayList<>());
                for (MethodCallEdge edge : ma.callEdges()) {
                    outEdges.add(edge.calleeKey());
                }
                if (!ma.findings().isEmpty()) {
                    directSinksByMethod.put(mKey, ma.findings());
                }
                if (ma.isEntryPoint() || (ca.serializable() && ma.name().equals("readObject"))) {
                    entryPoints.add(mKey);
                }
            }
        }

        // Exact shortest-path BFS from every entry point to any method reaching a high/critical sink
        List<GadgetChainWitness> gadgetChains = new ArrayList<>();
        Set<String> dedupChains = new HashSet<>();

        for (String entry : entryPoints) {
            Map<String, String> parent = new HashMap<>();
            Deque<String> queue = new ArrayDeque<>();
            parent.put(entry, null);
            queue.add(entry);

            while (!queue.isEmpty()) {
                String curr = queue.poll();
                List<BytecodeFinding> sinkList = directSinksByMethod.get(curr);
                if (sinkList != null && !sinkList.isEmpty()) {
                    // Reconstruct shortest witness path from entry -> ... -> curr -> terminal sink
                    List<String> hops = reconstructPath(parent, curr);
                    // Only record multi-hop transitive chains OR Serialization/clinit entry chains
                    for (BytecodeFinding sf : sinkList) {
                        if (sf.severity().weight() >= Severity.HIGH.weight()
                            && (hops.size() >= 2 || entry.contains("#readObject") || entry.contains("#<clinit>"))) {
                            List<String> fullPath = new ArrayList<>(hops);
                            fullPath.add(sf.targetCall());
                            String sig = entry + "=>" + sf.targetCall() + "@" + sf.sinkKind();
                            if (dedupChains.add(sig)) {
                                observedSinks.add(SinkKind.DESER_GADGET_CHAIN);
                                gadgetChains.add(new GadgetChainWitness(
                                    "BW-GADGET-CHAIN",
                                    entry,
                                    curr,
                                    sf.sinkKind(),
                                    Severity.CRITICAL,
                                    List.copyOf(fullPath)
                                ));
                            }
                        }
                    }
                }

                for (String next : adjacency.getOrDefault(curr, List.of())) {
                    if (!parent.containsKey(next) && adjacency.containsKey(next)) {
                        parent.put(next, curr);
                        queue.add(next);
                    }
                }
            }
        }

        String aggSha = SecurityModels.sha256Hex(aggHashBuilder.toString().getBytes(StandardCharsets.UTF_8));
        long elapsed = System.nanoTime() - t0;

        return new ScanReport(
            label,
            analyzed.size(),
            totalMethods,
            totalInsns,
            List.copyOf(analyzed),
            List.copyOf(allFindings),
            List.copyOf(gadgetChains),
            Collections.unmodifiableSet(observedSinks),
            aggSha,
            elapsed
        );
    }

    private static List<String> reconstructPath(Map<String, String> parent, String target) {
        List<String> rev = new ArrayList<>();
        String cur = target;
        while (cur != null) {
            rev.add(cur);
            cur = parent.get(cur);
        }
        Collections.reverse(rev);
        return rev;
    }

    public static JarLockDocument buildLockDocument(ScanReport report) {
        List<LockEntry> entries = new ArrayList<>(report.classes().size());
        StringBuilder overall = new StringBuilder();
        for (ClassAnalysis ca : report.classes()) {
            entries.add(new LockEntry(
                ca.className(),
                ca.sha256Hex(),
                ca.majorVersion(),
                ca.methods().size(),
                ca.findings().size()
            ));
            overall.append(ca.className()).append('=').append(ca.sha256Hex()).append('\n');
        }
        String overallSha = SecurityModels.sha256Hex(overall.toString().getBytes(StandardCharsets.UTF_8));
        return new JarLockDocument("1.0", overallSha, List.copyOf(entries));
    }

    public static LockDiffReport verifyLockDocument(JarLockDocument expected, JarLockDocument actual) {
        Map<String, String> expMap = new LinkedHashMap<>();
        for (LockEntry e : expected.classes()) expMap.put(e.className(), e.sha256Hex());

        Map<String, String> actMap = new LinkedHashMap<>();
        for (LockEntry e : actual.classes()) actMap.put(e.className(), e.sha256Hex());

        List<String> added = new ArrayList<>();
        List<String> removed = new ArrayList<>();
        List<String> mutated = new ArrayList<>();

        for (var entry : actMap.entrySet()) {
            String prev = expMap.get(entry.getKey());
            if (prev == null) {
                added.add(entry.getKey());
            } else if (!prev.equals(entry.getValue())) {
                mutated.add(entry.getKey());
            }
        }
        for (String name : expMap.keySet()) {
            if (!actMap.containsKey(name)) {
                removed.add(name);
            }
        }
        boolean ok = expected.overallSha256().equals(actual.overallSha256())
            && added.isEmpty() && removed.isEmpty() && mutated.isEmpty();
        return new LockDiffReport(ok, expected.overallSha256(), actual.overallSha256(), added, removed, mutated);
    }

    public static String serializeLockJson(JarLockDocument doc) {
        StringBuilder sb = new StringBuilder(512);
        sb.append("{\n");
        sb.append("  \"lockVersion\": \"").append(jsonEsc(doc.lockVersion())).append("\",\n");
        sb.append("  \"overallSha256\": \"").append(jsonEsc(doc.overallSha256())).append("\",\n");
        sb.append("  \"classes\": [\n");
        for (int i = 0; i < doc.classes().size(); i++) {
            LockEntry e = doc.classes().get(i);
            sb.append("    {\"className\": \"").append(jsonEsc(e.className()))
              .append("\", \"sha256Hex\": \"").append(jsonEsc(e.sha256Hex()))
              .append("\", \"majorVersion\": ").append(e.majorVersion())
              .append(", \"methodCount\": ").append(e.methodCount())
              .append(", \"findingCount\": ").append(e.findingCount())
              .append("}").append(i + 1 < doc.classes().size() ? ",\n" : "\n");
        }
        sb.append("  ]\n}\n");
        return sb.toString();
    }

    public static JarLockDocument parseLockJson(String json) {
        String overall = extractJsonString(json, "overallSha256");
        List<LockEntry> entries = new ArrayList<>();
        int idx = 0;
        while ((idx = json.indexOf("\"className\"", idx)) != -1) {
            int objEnd = json.indexOf('}', idx);
            if (objEnd == -1) break;
            String slice = json.substring(idx, objEnd + 1);
            String cls = extractJsonString(slice, "className");
            String sha = extractJsonString(slice, "sha256Hex");
            int maj = extractJsonInt(slice, "majorVersion");
            int mc = extractJsonInt(slice, "methodCount");
            int fc = extractJsonInt(slice, "findingCount");
            entries.add(new LockEntry(cls, sha, maj, mc, fc));
            idx = objEnd + 1;
        }
        return new JarLockDocument("1.0", overall, List.copyOf(entries));
    }

    public static String renderSarif210(ScanReport report) {
        StringBuilder sb = new StringBuilder(2048);
        sb.append("{\n");
        sb.append("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
        sb.append("  \"version\": \"2.1.0\",\n");
        sb.append("  \"runs\": [{\n");
        sb.append("    \"tool\": {\n");
        sb.append("      \"driver\": {\n");
        sb.append("        \"name\": \"ByteWarden\",\n");
        sb.append("        \"version\": \"").append(SecurityModels.VERSION).append("\",\n");
        sb.append("        \"informationUri\": \"https://github.com/jdishongh3/bytewarden-java\"\n");
        sb.append("      }\n");
        sb.append("    },\n");
        sb.append("    \"results\": [\n");

        List<String> items = new ArrayList<>();
        for (BytecodeFinding bf : report.bytecodeFindings()) {
            String level = bf.severity() == Severity.CRITICAL || bf.severity() == Severity.HIGH ? "error" : "warning";
            items.add("      {\"ruleId\": \"" + jsonEsc(bf.ruleId())
                + "\", \"level\": \"" + level
                + "\", \"message\": {\"text\": \"" + jsonEsc(bf.summary())
                + "\"}, \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": \""
                + jsonEsc(bf.className() + ".class") + "\"}}}]}");
        }
        for (GadgetChainWitness gw : report.gadgetChains()) {
            items.add("      {\"ruleId\": \"" + jsonEsc(gw.ruleId())
                + "\", \"level\": \"error\", \"message\": {\"text\": \"Gadget chain: "
                + jsonEsc(gw.summary()) + "\"}}");
        }
        sb.append(String.join(",\n", items));
        sb.append("\n    ]\n  }]\n}\n");
        return sb.toString();
    }

    private static String extractJsonString(String src, String key) {
        String marker = "\"" + key + "\"";
        int p = src.indexOf(marker);
        if (p < 0) return "";
        int colon = src.indexOf(':', p + marker.length());
        int q1 = src.indexOf('"', colon + 1);
        int q2 = src.indexOf('"', q1 + 1);
        return (q1 >= 0 && q2 > q1) ? src.substring(q1 + 1, q2) : "";
    }

    private static int extractJsonInt(String src, String key) {
        String marker = "\"" + key + "\"";
        int p = src.indexOf(marker);
        if (p < 0) return 0;
        int colon = src.indexOf(':', p + marker.length());
        int i = colon + 1;
        while (i < src.length() && Character.isWhitespace(src.charAt(i))) i++;
        int start = i;
        while (i < src.length() && Character.isDigit(src.charAt(i))) i++;
        return start < i ? Integer.parseInt(src.substring(start, i)) : 0;
    }

    private static String jsonEsc(String s) {
        StringBuilder out = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> out.append(c);
            }
        }
        return out.toString();
    }
}
