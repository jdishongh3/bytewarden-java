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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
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

    private static final int MAX_CLASS_ENTRY_BYTES = 16 * 1024 * 1024;
    private static final long MAX_ARCHIVE_TOTAL_BYTES = 512L * 1024L * 1024L;
    private static final int MAX_ARCHIVE_ENTRIES = 100_000;

    private static final Set<String> SERIALIZABLE_GADGET_CALLBACKS = Set.of(
        "readObject",
        "readObjectNoData",
        "readResolve",
        "readExternal",
        "validateObject",
        "hashCode",
        "equals",
        "toString",
        "compare",
        "compareTo"
    );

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
            String lower = target.getFileName().toString().toLowerCase(Locale.ROOT);
            if (lower.endsWith(".class")) {
                long sz = Files.size(target);
                if (sz > MAX_CLASS_ENTRY_BYTES) {
                    throw new IOException("Class file exceeds max allowed size (" + MAX_CLASS_ENTRY_BYTES + " bytes): " + target);
                }
                collected.add(Files.readAllBytes(target));
            } else if (lower.endsWith(".jar") || lower.endsWith(".zip") || lower.endsWith(".war")) {
                long totalBytes = 0L;
                int entryCount = 0;
                try (InputStream is = Files.newInputStream(target);
                     ZipInputStream zis = new ZipInputStream(is)) {
                    ZipEntry ze;
                    while ((ze = zis.getNextEntry()) != null) {
                        entryCount++;
                        if (entryCount > MAX_ARCHIVE_ENTRIES) {
                            throw new IOException("Archive exceeds max entry limit (" + MAX_ARCHIVE_ENTRIES + "): " + target);
                        }
                        String name = ze.getName();
                        if (!ze.isDirectory() && name.endsWith(".class")
                            && !name.endsWith("module-info.class")) {
                            long remaining = MAX_ARCHIVE_TOTAL_BYTES - totalBytes;
                            int limit = (int) Math.min(MAX_CLASS_ENTRY_BYTES, remaining);
                            byte[] classBytes = readBounded(zis, limit, name);
                            totalBytes += classBytes.length;
                            collected.add(classBytes);
                        }
                    }
                }
            } else {
                throw new IOException(
                    "Unsupported target file type (expected .class, .jar, .zip, .war, or directory): " + target
                );
            }
        } else if (Files.isDirectory(target)) {
            long totalBytes = 0L;
            try (Stream<Path> walk = Files.walk(target)) {
                List<Path> files = walk
                    .filter(p -> Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS))
                    .filter(p -> p.toString().endsWith(".class") && !p.getFileName().toString().equals("module-info.class"))
                    .sorted()
                    .toList();
                for (Path f : files) {
                    long sz = Files.size(f);
                    if (sz > MAX_CLASS_ENTRY_BYTES || totalBytes + sz > MAX_ARCHIVE_TOTAL_BYTES) {
                        throw new IOException("Directory class corpus exceeds max allowed size limit at: " + f);
                    }
                    byte[] bytes = Files.readAllBytes(f);
                    totalBytes += bytes.length;
                    collected.add(bytes);
                }
            }
        } else {
            throw new IOException("Target path does not exist: " + target);
        }
        return collected;
    }

    private static byte[] readBounded(InputStream in, int maxBytes, String entryName) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(4096);
        byte[] buf = new byte[8192];
        int total = 0;
        int n;
        while ((n = in.read(buf)) != -1) {
            total += n;
            if (total > maxBytes) {
                throw new IOException(
                    "Archive entry exceeds decompression safety limit (" + maxBytes + " bytes): " + entryName
                );
            }
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    public static ScanReport analyzeClassBytes(
        String label,
        List<byte[]> classByteList,
        boolean useVirtualThreads
    ) {
        long t0 = System.nanoTime();
        List<ClassAnalysis> analyzed;

        if (useVirtualThreads && classByteList.size() > 1) {
            int chunks = Math.min(classByteList.size(), Math.max(16, Runtime.getRuntime().availableProcessors() * 4));
            int per = (classByteList.size() + chunks - 1) / chunks;
            try (ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor()) {
                List<Future<List<ClassAnalysis>>> futures = new ArrayList<>(chunks);
                for (int start = 0; start < classByteList.size(); start += per) {
                    int s = start;
                    int e = Math.min(classByteList.size(), start + per);
                    futures.add(exec.submit(() -> {
                        List<ClassAnalysis> batch = new ArrayList<>(e - s);
                        for (int i = s; i < e; i++) {
                            batch.add(BytecodeAnalyzer.analyze(classByteList.get(i)));
                        }
                        return batch;
                    }));
                }
                analyzed = new ArrayList<>(classByteList.size());
                for (Future<List<ClassAnalysis>> fut : futures) {
                    analyzed.addAll(fut.get());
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

        // Deterministic canonical ordering by internal class name, then SHA-256 tie-breaker
        analyzed.sort(Comparator.comparing(ClassAnalysis::className).thenComparing(ClassAnalysis::sha256Hex));

        int totalMethods = 0;
        int totalInsns = 0;
        List<BytecodeFinding> allFindings = new ArrayList<>();
        Set<SinkKind> observedSinks = EnumSet.noneOf(SinkKind.class);

        // Class Hierarchy Analysis (CHA) structures for polymorphic interface & subclass call edges
        Map<String, String> superByClass = new HashMap<>(analyzed.size() * 2);
        Map<String, List<String>> directSubtypes = new HashMap<>();
        Set<String> definedMethods = new HashSet<>();

        StringBuilder aggHashBuilder = new StringBuilder();
        for (ClassAnalysis ca : analyzed) {
            aggHashBuilder.append(ca.className()).append(':').append(ca.sha256Hex()).append('\n');
            allFindings.addAll(ca.findings());
            for (BytecodeFinding bf : ca.findings()) {
                observedSinks.add(bf.sinkKind());
            }
            if (!ca.superName().isEmpty()) {
                superByClass.put(ca.className(), ca.superName());
                directSubtypes.computeIfAbsent(ca.superName(), k -> new ArrayList<>()).add(ca.className());
            }
            for (String iface : ca.interfaces()) {
                if (!iface.isEmpty()) {
                    directSubtypes.computeIfAbsent(iface, k -> new ArrayList<>()).add(ca.className());
                }
            }
            for (MethodAnalysis ma : ca.methods()) {
                totalMethods++;
                totalInsns += ma.instructions().size();
                definedMethods.add(ma.key());
            }
        }

        // Build interprocedural call graph: methodKey -> deduplicated outgoing callee methodKeys (direct + CHA polymorphic)
        Map<String, Set<String>> adjacency = new HashMap<>();
        Map<String, List<BytecodeFinding>> directSinksByMethod = new HashMap<>();
        List<String> entryPoints = new ArrayList<>();
        Map<String, Set<String>> transitiveSubtypeCache = new HashMap<>();

        for (ClassAnalysis ca : analyzed) {
            for (MethodAnalysis ma : ca.methods()) {
                String mKey = ma.key();
                Set<String> outEdges = adjacency.computeIfAbsent(mKey, k -> new LinkedHashSet<>());
                for (MethodCallEdge edge : ma.callEdges()) {
                    String directKey = edge.calleeKey();
                    outEdges.add(directKey);
                    String sig = "#" + edge.calleeMethod() + edge.calleeDescriptor();

                    // Inherited method lookup if calleeClass inherits method from a scanned superclass
                    if (!definedMethods.contains(directKey)) {
                        String sup = superByClass.get(edge.calleeClass());
                        int hops = 0;
                        while (sup != null && !sup.isEmpty() && hops++ < 64) {
                            String supKey = sup + sig;
                            if (definedMethods.contains(supKey)) {
                                outEdges.add(supKey);
                                break;
                            }
                            sup = superByClass.get(sup);
                        }
                    }

                    // Polymorphic dispatch to scanned subclasses / interface implementors
                    Set<String> subs = resolveTransitiveSubtypes(
                        edge.calleeClass(), directSubtypes, transitiveSubtypeCache
                    );
                    for (String sub : subs) {
                        String subKey = sub + sig;
                        if (definedMethods.contains(subKey)) {
                            outEdges.add(subKey);
                        }
                    }
                }
                if (!ma.findings().isEmpty()) {
                    directSinksByMethod.put(mKey, ma.findings());
                }
                if (ma.isEntryPoint() || (ca.serializable() && SERIALIZABLE_GADGET_CALLBACKS.contains(ma.name()))) {
                    entryPoints.add(mKey);
                }
            }
        }

        // Exact shortest-path BFS with O(V+E) reverse-reachability pruning from high/critical sinks
        List<GadgetChainWitness> gadgetChains = new ArrayList<>();
        Set<String> dedupChains = new HashSet<>();

        Set<String> highSinkMethods = new HashSet<>();
        for (var e : directSinksByMethod.entrySet()) {
            for (BytecodeFinding bf : e.getValue()) {
                if (bf.severity().weight() >= Severity.HIGH.weight()) {
                    highSinkMethods.add(e.getKey());
                    break;
                }
            }
        }

        if (!highSinkMethods.isEmpty() && !entryPoints.isEmpty()) {
            Map<String, List<String>> reverseAdj = new HashMap<>();
            for (var e : adjacency.entrySet()) {
                String caller = e.getKey();
                for (String callee : e.getValue()) {
                    if (adjacency.containsKey(callee)) {
                        reverseAdj.computeIfAbsent(callee, k -> new ArrayList<>()).add(caller);
                    }
                }
            }
            Set<String> canReachSink = new HashSet<>(highSinkMethods);
            Deque<String> revQueue = new ArrayDeque<>(highSinkMethods);
            while (!revQueue.isEmpty()) {
                String node = revQueue.poll();
                for (String caller : reverseAdj.getOrDefault(node, List.of())) {
                    if (canReachSink.add(caller)) {
                        revQueue.add(caller);
                    }
                }
            }

            for (String entry : entryPoints) {
                if (!canReachSink.contains(entry)) {
                    continue;
                }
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
                                && (hops.size() >= 2
                                    || entry.contains("#readObject")
                                    || entry.contains("#readResolve")
                                    || entry.contains("#readExternal")
                                    || entry.contains("#<clinit>"))) {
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

                    for (String next : adjacency.getOrDefault(curr, Set.of())) {
                        if (!parent.containsKey(next) && canReachSink.contains(next)) {
                            parent.put(next, curr);
                            queue.add(next);
                        }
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

    private static Set<String> resolveTransitiveSubtypes(
        String root,
        Map<String, List<String>> directSubtypes,
        Map<String, Set<String>> cache
    ) {
        Set<String> cached = cache.get(root);
        if (cached != null) return cached;

        List<String> immediate = directSubtypes.get(root);
        if (immediate == null || immediate.isEmpty()) {
            cache.put(root, Set.of());
            return Set.of();
        }
        Set<String> all = new LinkedHashSet<>();
        Deque<String> stack = new ArrayDeque<>(immediate);
        while (!stack.isEmpty()) {
            String sub = stack.pop();
            if (all.add(sub)) {
                List<String> children = directSubtypes.get(sub);
                if (children != null) {
                    for (String c : children) {
                        if (!all.contains(c)) stack.push(c);
                    }
                }
            }
        }
        Set<String> frozen = Collections.unmodifiableSet(all);
        cache.put(root, frozen);
        return frozen;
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

    private static String computeCanonicalLockSha256(List<LockEntry> entries) {
        StringBuilder overall = new StringBuilder(entries.size() * 96);
        for (LockEntry e : entries) {
            overall.append(e.className()).append('=').append(e.sha256Hex()).append('\n');
        }
        return SecurityModels.sha256Hex(overall.toString().getBytes(StandardCharsets.UTF_8));
    }

    public static LockDiffReport verifyLockDocument(JarLockDocument expected, JarLockDocument actual) {
        Map<String, String> expMap = new LinkedHashMap<>();
        Set<String> duplicateClasses = new LinkedHashSet<>();
        for (LockEntry e : expected.classes()) {
            if (expMap.put(e.className(), e.sha256Hex()) != null) {
                duplicateClasses.add(e.className());
            }
        }

        Map<String, String> actMap = new LinkedHashMap<>();
        for (LockEntry e : actual.classes()) {
            if (actMap.put(e.className(), e.sha256Hex()) != null) {
                duplicateClasses.add(e.className());
            }
        }

        List<String> added = new ArrayList<>();
        List<String> removed = new ArrayList<>();
        Set<String> mutatedSet = new LinkedHashSet<>(duplicateClasses);

        for (var entry : actMap.entrySet()) {
            String prev = expMap.get(entry.getKey());
            if (prev == null) {
                added.add(entry.getKey());
            } else if (!SecurityModels.constantTimeEquals(prev, entry.getValue())) {
                mutatedSet.add(entry.getKey());
            }
        }
        for (String name : expMap.keySet()) {
            if (!actMap.containsKey(name)) {
                removed.add(name);
            }
        }
        List<String> mutated = List.copyOf(mutatedSet);
        String expectedRecomputed = computeCanonicalLockSha256(expected.classes());
        String actualRecomputed = computeCanonicalLockSha256(actual.classes());
        boolean expectedConsistent = SecurityModels.constantTimeEquals(expected.overallSha256(), expectedRecomputed);
        boolean actualConsistent = SecurityModels.constantTimeEquals(actual.overallSha256(), actualRecomputed);
        boolean ok = expectedConsistent
            && actualConsistent
            && SecurityModels.constantTimeEquals(expected.overallSha256(), actual.overallSha256())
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
        if (json == null || json.isBlank()) {
            throw new IllegalArgumentException("Empty jar.lock JSON document");
        }
        JsonScanner sc = new JsonScanner(json);
        sc.expect('{');
        String lockVersion = "1.0";
        String overall = null;
        List<LockEntry> entries = null;

        while (!sc.peek('}')) {
            String key = sc.readString();
            sc.expect(':');
            switch (key) {
                case "lockVersion" -> lockVersion = sc.readString();
                case "overallSha256" -> overall = sc.readString();
                case "classes" -> {
                    entries = new ArrayList<>();
                    sc.expect('[');
                    while (!sc.peek(']')) {
                        sc.expect('{');
                        String cls = "";
                        String sha = "";
                        int maj = 0;
                        int mc = 0;
                        int fc = 0;
                        while (!sc.peek('}')) {
                            String ek = sc.readString();
                            sc.expect(':');
                            switch (ek) {
                                case "className" -> cls = sc.readString();
                                case "sha256Hex" -> sha = sc.readString();
                                case "majorVersion" -> maj = sc.readInt();
                                case "methodCount" -> mc = sc.readInt();
                                case "findingCount" -> fc = sc.readInt();
                                default -> sc.skipValue(0);
                            }
                            if (!sc.consumeIf(',')) break;
                        }
                        sc.expect('}');
                        entries.add(new LockEntry(cls, sha, maj, mc, fc));
                        if (!sc.consumeIf(',')) break;
                    }
                    sc.expect(']');
                }
                default -> sc.skipValue(0);
            }
            if (!sc.consumeIf(',')) break;
        }
        sc.expect('}');
        sc.expectEof();
        if (overall == null || overall.isEmpty() || entries == null) {
            throw new IllegalArgumentException("Malformed jar.lock JSON: missing overallSha256 or classes");
        }
        return new JarLockDocument(lockVersion, overall, List.copyOf(entries));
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
            int hashIdx = gw.entryMethodKey().indexOf('#');
            String entryCls = hashIdx > 0 ? gw.entryMethodKey().substring(0, hashIdx) : gw.entryMethodKey();
            items.add("      {\"ruleId\": \"" + jsonEsc(gw.ruleId())
                + "\", \"level\": \"error\", \"message\": {\"text\": \"Gadget chain: "
                + jsonEsc(gw.summary())
                + "\"}, \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": \""
                + jsonEsc(entryCls + ".class") + "\"}}}]}");
        }
        sb.append(String.join(",\n", items));
        sb.append("\n    ]\n  }]\n}\n");
        return sb.toString();
    }

    private static final class JsonScanner {
        private final String s;
        private int pos = 0;

        JsonScanner(String s) {
            this.s = s;
        }

        private void skipWs() {
            while (pos < s.length() && Character.isWhitespace(s.charAt(pos))) pos++;
        }

        boolean peek(char ch) {
            skipWs();
            return pos < s.length() && s.charAt(pos) == ch;
        }

        boolean consumeIf(char ch) {
            skipWs();
            if (pos < s.length() && s.charAt(pos) == ch) {
                pos++;
                return true;
            }
            return false;
        }

        void expect(char ch) {
            skipWs();
            if (pos >= s.length() || s.charAt(pos) != ch) {
                throw new IllegalArgumentException("Expected '" + ch + "' at JSON offset " + pos);
            }
            pos++;
        }

        String readString() {
            expect('"');
            StringBuilder out = new StringBuilder();
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') {
                    return out.toString();
                }
                if (c == '\\') {
                    if (pos >= s.length()) {
                        throw new IllegalArgumentException("Unterminated escape in JSON string");
                    }
                    char esc = s.charAt(pos++);
                    switch (esc) {
                        case '"', '\\', '/' -> out.append(esc);
                        case 'b' -> out.append('\b');
                        case 'f' -> out.append('\f');
                        case 'n' -> out.append('\n');
                        case 'r' -> out.append('\r');
                        case 't' -> out.append('\t');
                        case 'u' -> {
                            if (pos + 4 > s.length()) {
                                throw new IllegalArgumentException("Truncated \\u escape at JSON offset " + pos);
                            }
                            int cp = Integer.parseInt(s.substring(pos, pos + 4), 16);
                            out.append((char) cp);
                            pos += 4;
                        }
                        default -> throw new IllegalArgumentException("Invalid JSON escape \\" + esc);
                    }
                } else {
                    out.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated JSON string");
        }

        int readInt() {
            skipWs();
            int start = pos;
            if (pos < s.length() && s.charAt(pos) == '-') pos++;
            while (pos < s.length() && Character.isDigit(s.charAt(pos))) pos++;
            if (start == pos || (pos == start + 1 && s.charAt(start) == '-')) {
                throw new IllegalArgumentException("Expected integer at JSON offset " + start);
            }
            try {
                return Integer.parseInt(s.substring(start, pos));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid integer in JSON at offset " + start, e);
            }
        }

        void expectEof() {
            skipWs();
            if (pos != s.length()) {
                throw new IllegalArgumentException("Trailing content at JSON offset " + pos);
            }
        }

        void skipValue(int depth) {
            if (depth > 64) {
                throw new IllegalArgumentException("Excessive JSON nesting depth");
            }
            skipWs();
            if (pos >= s.length()) throw new IllegalArgumentException("Unexpected EOF in JSON");
            char c = s.charAt(pos);
            if (c == '"') {
                readString();
            } else if (c == '{') {
                pos++;
                while (!peek('}')) {
                    readString();
                    expect(':');
                    skipValue(depth + 1);
                    if (!consumeIf(',')) break;
                }
                expect('}');
            } else if (c == '[') {
                pos++;
                while (!peek(']')) {
                    skipValue(depth + 1);
                    if (!consumeIf(',')) break;
                }
                expect(']');
            } else {
                int start = pos;
                while (pos < s.length() && ",}]".indexOf(s.charAt(pos)) < 0 && !Character.isWhitespace(s.charAt(pos))) {
                    pos++;
                }
                if (start == pos) throw new IllegalArgumentException("Unexpected token at JSON offset " + pos);
            }
        }
    }

    private static String jsonEsc(String s) {
        StringBuilder out = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.toString();
    }
}
