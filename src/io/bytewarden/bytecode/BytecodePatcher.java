package io.bytewarden.bytecode;

import io.bytewarden.bytecode.ClassFileParser.MethodInfo;
import io.bytewarden.bytecode.ClassFileParser.ParsedClassFile;
import io.bytewarden.bytecode.ClassFileParser.RawCodeAttr;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;

/**
 * Zero-dependency binary JVMS .class file rewriter (no ASM, no ByteBuddy).
 * Appends SecurityException constant-pool entries to the binary constant pool and replaces
 * quarantined method Code attributes with a minimal, -Xverify:all-compliant 11-byte throw stub:
 *
 *   0: new java/lang/SecurityException
 *   3: dup
 *   4: ldc_w "ByteWarden blocked unauthorized JVM sink in <class>.<method>"
 *   7: invokespecial java/lang/SecurityException.<init>(Ljava/lang/String;)V
 *  10: athrow
 */
public final class BytecodePatcher {
    private BytecodePatcher() {}

    private static final int MAX_MESSAGE_CHARS = 1024;

    public record PatchResult(
        byte[] patchedBytes,
        int methodsNeutralized,
        List<String> neutralizedMethods
    ) {}

    public static PatchResult neutralizeMethods(
        byte[] rawClassBytes,
        Set<String> blockedMethodNames,
        String policyReason
    ) {
        if (blockedMethodNames == null || blockedMethodNames.isEmpty()) {
            return new PatchResult(rawClassBytes, 0, List.of());
        }
        ParsedClassFile cf = ClassFileParser.parseInternal(rawClassBytes, false);
        return neutralizeMethods(cf, blockedMethodNames, policyReason);
    }

    public static PatchResult neutralizeMethods(
        ParsedClassFile cf,
        Set<String> blockedMethodNames,
        String policyReason
    ) {
        byte[] rawClassBytes = cf.rawBytes();
        if (blockedMethodNames == null || blockedMethodNames.isEmpty()) {
            return new PatchResult(rawClassBytes, 0, List.of());
        }
        List<MethodInfo> targets = new ArrayList<>();
        for (MethodInfo mi : cf.methods()) {
            if (mi.codeAttr() != null
                && (blockedMethodNames.contains(mi.name())
                    || blockedMethodNames.contains(mi.name() + mi.descriptor()))) {
                targets.add(mi);
            }
        }
        if (targets.isEmpty()) {
            return new PatchResult(rawClassBytes, 0, List.of());
        }

        // 1. Prepare appended constant-pool entries:
        //    +0: Utf8 "java/lang/SecurityException"
        //    +1: Class -> (+0)
        //    +2: Utf8 "<init>"
        //    +3: Utf8 "(Ljava/lang/String;)V"
        //    +4: NameAndType -> (+2, +3)
        //    +5: Methodref -> (+1, +4)
        //    For each target method i:
        //    +6 + 2*i: Utf8 message
        //    +7 + 2*i: String -> (+6 + 2*i)
        int baseCp = cf.constantPoolCount();
        int newCpCount = baseCp + 6 + targets.size() * 2;
        if (newCpCount > 65535) {
            throw new IllegalStateException("Constant pool overflow during ByteWarden neutralization");
        }

        int secExUtf8 = baseCp;
        int secExClass = baseCp + 1;
        int initUtf8 = baseCp + 2;
        int initDescUtf8 = baseCp + 3;
        int initNat = baseCp + 4;
        int initMethodRef = baseCp + 5;

        ByteArrayOutputStream appendedCp = new ByteArrayOutputStream();
        writeUtf8Cp(appendedCp, "java/lang/SecurityException");
        writeU1U2(appendedCp, ClassFileParser.CONSTANT_CLASS, secExClass - 1);
        writeUtf8Cp(appendedCp, "<init>");
        writeUtf8Cp(appendedCp, "(Ljava/lang/String;)V");
        writeU1U2U2(appendedCp, ClassFileParser.CONSTANT_NAME_AND_TYPE, initUtf8, initDescUtf8);
        writeU1U2U2(appendedCp, ClassFileParser.CONSTANT_METHODREF, secExClass, initNat);

        int[] msgStringIndices = new int[targets.size()];
        List<String> neutralizedNames = new ArrayList<>(targets.size());
        for (int i = 0; i < targets.size(); i++) {
            MethodInfo mi = targets.get(i);
            String reason = (policyReason == null || policyReason.isBlank()) ? "POLICY" : policyReason;
            String msg = "ByteWarden blocked unauthorized JVM sink in "
                + cf.className().replace('/', '.') + "." + mi.name()
                + " (" + reason + ")";
            if (msg.length() > MAX_MESSAGE_CHARS) {
                msg = msg.substring(0, MAX_MESSAGE_CHARS - 3) + "...";
            }
            int msgUtf8 = baseCp + 6 + i * 2;
            int msgStr = msgUtf8 + 1;
            writeUtf8Cp(appendedCp, msg);
            writeU1U2(appendedCp, ClassFileParser.CONSTANT_STRING, msgUtf8);
            msgStringIndices[i] = msgStr;
            neutralizedNames.add(mi.name() + mi.descriptor());
        }

        // 2. Reassemble classfile bytes cleanly:
        //    [0..8): magic + minor + major
        //    [8..10): updated constant_pool_count
        //    [10..cpEnd): original constant pool bytes
        //    appendedCp: new SecurityException + message entries
        //    [cpEnd..EOF): splice each target method's Code attribute in ascending offset order
        ByteArrayOutputStream out = new ByteArrayOutputStream(rawClassBytes.length + 256);
        out.write(rawClassBytes, 0, 8);
        writeU2(out, newCpCount);
        out.write(rawClassBytes, 10, cf.constantPoolEndOffset() - 10);
        byte[] extraCpBytes = appendedCp.toByteArray();
        out.write(extraCpBytes, 0, extraCpBytes.length);

        record CodeReplacement(RawCodeAttr oldAttr, int msgStrIdx) {}
        List<CodeReplacement> replacements = new ArrayList<>(targets.size());
        for (int i = 0; i < targets.size(); i++) {
            replacements.add(new CodeReplacement(targets.get(i).codeAttr(), msgStringIndices[i]));
        }
        replacements.sort(Comparator.comparingInt(r -> r.oldAttr().attrStartOffset()));

        int cursor = cf.constantPoolEndOffset();
        for (CodeReplacement rep : replacements) {
            RawCodeAttr oldAttr = rep.oldAttr();
            // Write bytes unchanged up to the Code attribute header
            out.write(rawClassBytes, cursor, oldAttr.attrStartOffset() - cursor);

            // Preserve original attribute_name_index (2 bytes pointing to "Code")
            out.write(rawClassBytes, oldAttr.attrStartOffset(), 2);

            // Build minimal 11-byte throw stub (zero branches => zero StackMapTable frames needed!)
            byte[] stub = new byte[11];
            stub[0] = (byte) 0xBB; // new
            stub[1] = (byte) ((secExClass >>> 8) & 0xFF);
            stub[2] = (byte) (secExClass & 0xFF);
            stub[3] = (byte) 0x59; // dup
            stub[4] = (byte) 0x13; // ldc_w
            stub[5] = (byte) ((rep.msgStrIdx() >>> 8) & 0xFF);
            stub[6] = (byte) (rep.msgStrIdx() & 0xFF);
            stub[7] = (byte) 0xB7; // invokespecial
            stub[8] = (byte) ((initMethodRef >>> 8) & 0xFF);
            stub[9] = (byte) (initMethodRef & 0xFF);
            stub[10] = (byte) 0xBF; // athrow

            // Code attribute payload:
            //   max_stack (2) + max_locals (2) + code_length (4) + code (11)
            //   + exception_table_length (2) + attributes_count (2) = 23 bytes
            int newAttrLen = 2 + 2 + 4 + stub.length + 2 + 2;
            writeU4(out, newAttrLen);
            writeU2(out, Math.max(3, oldAttr.maxStack()));
            writeU2(out, oldAttr.maxLocals());
            writeU4(out, stub.length);
            out.write(stub, 0, stub.length);
            writeU2(out, 0); // exception_table_length = 0
            writeU2(out, 0); // attributes_count = 0 (strips stale StackMapTable/LineNumberTable)

            cursor = oldAttr.attrEndOffset();
        }

        // Write remaining class bytes after last patched Code attribute
        out.write(rawClassBytes, cursor, rawClassBytes.length - cursor);

        return new PatchResult(out.toByteArray(), targets.size(), List.copyOf(neutralizedNames));
    }

    private static void writeUtf8Cp(ByteArrayOutputStream out, String s) {
        // Encode JVMS §4.4.7 Modified UTF-8 safely (NUL -> 0xC0 0x80, 16-bit length guarded)
        ByteArrayOutputStream utf = new ByteArrayOutputStream(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 0x0001 && c <= 0x007F) {
                utf.write(c);
            } else if (c <= 0x07FF) {
                utf.write(0xC0 | ((c >>> 6) & 0x1F));
                utf.write(0x80 | (c & 0x3F));
            } else {
                utf.write(0xE0 | ((c >>> 12) & 0x0F));
                utf.write(0x80 | ((c >>> 6) & 0x3F));
                utf.write(0x80 | (c & 0x3F));
            }
        }
        byte[] bytes = utf.toByteArray();
        if (bytes.length > 65535) {
            throw new IllegalStateException("Modified UTF-8 constant exceeds JVMS 65535-byte limit");
        }
        out.write(ClassFileParser.CONSTANT_UTF8);
        writeU2(out, bytes.length);
        out.write(bytes, 0, bytes.length);
    }

    private static void writeU1U2(ByteArrayOutputStream out, int tag, int u2) {
        out.write(tag);
        writeU2(out, u2);
    }

    private static void writeU1U2U2(ByteArrayOutputStream out, int tag, int a, int b) {
        out.write(tag);
        writeU2(out, a);
        writeU2(out, b);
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
}
